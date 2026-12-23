"""The order the trees are pushed in, as data on the source descriptors
(ADR 0066), and what the run tells a source built from the others' trees."""

import itertools
import logging
import random
import unittest
from typing import Any, Collection, List, Mapping, Sequence, Tuple
from unittest.mock import MagicMock

from _testsupport import FakeFlags, as_mock, make_node
from test_manager import StubConnector, TreeStub, bare_manager

from ardoq_sync.architecture.product_capabilities import library_of
from ardoq_sync.architecture.product_reference import SOURCE_NAME as REFERENCE
from ardoq_sync.architecture.scorecard_fields import SOURCE_NAME as SCORECARDS
from ardoq_sync.connectors.architecture_scorecard import ArchitectureScorecardConnector
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.contract import TakesTrees
from ardoq_sync.connectors.product_reference import BUILT_AFTER, ProductReferenceConnector
from ardoq_sync.models import ResourceNode
from ardoq_sync.source_descriptors import (
    ARCHITECTURE_SOURCE,
    PUSH_STAGES,
    SOURCE_NAMES,
    SOURCES,
    stage_of,
)
from ardoq_sync.sync.push_order import push_order, push_rank
from ardoq_sync.sync.rotation_posture import ROTATION_INPUT
from ardoq_sync.sync.trees_so_far import RunSoFar

STAGES = (
    "cmdb",
    "estate",
    "after_estate",
    "designs",
    "code",
    "architecture",
    "products",
    "scorecards",
)

# Every source that is not pushed with the estate, and its stage.
STAGED: Mapping[str, str] = {
    "ServiceNow": "cmdb",
    "Kubernetes": "after_estate",
    "AwsIam": "after_estate",
    "GCPIdentity": "after_estate",
    "OCIIdentity": "after_estate",
    "Lucidchart": "designs",
    "TerraformCloud": "code",
    "ArchitectureAsCode": "architecture",
    "ProductReference": "products",
    "ArchitectureScorecard": "scorecards",
}

UNDESCRIBED = ("Stub", "Another")
EVERY_NAME: Tuple[str, ...] = (*SOURCE_NAMES, *UNDESCRIBED)


def former_key(source: str, designs_on: bool) -> Tuple[bool, ...]:
    """The sort key the tree stage had before the order was data: seven terms,
    the last the most significant to come first. The three it took from a
    connector's class are written here by the name that class always has."""
    return (
        source == "ArchitectureScorecard",
        source == "ProductReference",
        source == "ArchitectureAsCode",
        source == "TerraformCloud",
        designs_on and source == "Lucidchart",
        source in ("Kubernetes", "AwsIam", "GCPIdentity", "OCIIdentity"),
        source != "ServiceNow",
    )


def names(connectors: Sequence[SourceConnector]) -> List[str]:
    return [c.source_name for c in connectors]


class TestTheStages(unittest.TestCase):
    def test_the_stages_are_pushed_in_this_order(self) -> None:
        self.assertEqual(PUSH_STAGES, STAGES)

    def test_each_source_is_pushed_in_its_stage_and_the_rest_with_the_estate(self) -> None:
        self.assertEqual(
            {source.name: source.stage for source in SOURCES if source.stage != "estate"}, STAGED
        )
        self.assertEqual({stage_of(name) for name in UNDESCRIBED}, {"estate"})

    def test_the_connectors_the_order_was_once_read_from_bear_those_names(self) -> None:
        self.assertEqual((REFERENCE, SCORECARDS), ("ProductReference", "ArchitectureScorecard"))
        self.assertEqual(ARCHITECTURE_SOURCE, "ArchitectureAsCode")
        reference = ProductReferenceConnector(library_of(None))
        self.assertEqual(reference.source_name, REFERENCE)

    def test_the_designs_are_pushed_with_the_estate_while_their_workspace_is_off(self) -> None:
        estate = PUSH_STAGES.index("estate")
        self.assertEqual(push_rank("Lucidchart", False), estate)
        self.assertEqual(push_rank("Lucidchart", True), PUSH_STAGES.index("designs"))
        for name in EVERY_NAME:
            if name != "Lucidchart":
                with self.subTest(source=name):
                    self.assertEqual(push_rank(name, True), push_rank(name, False))
                    self.assertEqual(push_rank(name, True), PUSH_STAGES.index(stage_of(name)))


class TestTheOrderIsWhatItWas(unittest.TestCase):
    """``sorted`` is stable, so two keys give one order for every list exactly
    when they compare every pair of sources alike. Every pair is compared, and
    then lists are sorted both ways all the same."""

    def test_every_pair_of_sources_compares_as_it_did(self) -> None:
        self.assertGreaterEqual(len(EVERY_NAME), 25)
        pairs = 0
        for designs_on in (False, True):
            for first, second in itertools.product(EVERY_NAME, repeat=2):
                was = (former_key(first, designs_on) > former_key(second, designs_on)) - (
                    former_key(first, designs_on) < former_key(second, designs_on)
                )
                now = (push_rank(first, designs_on) > push_rank(second, designs_on)) - (
                    push_rank(first, designs_on) < push_rank(second, designs_on)
                )
                if was != now:
                    self.fail(f"{first} and {second} compare {now}, and compared {was}")
                pairs += 1
        self.assertEqual(pairs, 2 * len(EVERY_NAME) ** 2)

    def test_every_subset_of_one_source_a_stage_is_ordered_as_it_was(self) -> None:
        # One source of each stage, two more of the estate and one more after
        # it: 2**11 subsets, each in two orders, with the designs on and off.
        chosen = ["Azure", "Stub", "AWS", "OCIIdentity", *STAGED]
        chosen = sorted(set(chosen) - {"AwsIam", "GCPIdentity"})
        self.assertEqual(len(chosen), 11)
        self.assertEqual({stage_of(name) for name in chosen}, set(STAGES))
        checked = 0
        for size in range(len(chosen) + 1):
            for subset in itertools.combinations(chosen, size):
                for given in (subset, subset[::-1]):
                    connectors = [StubConnector(name) for name in given]
                    for designs_on in (False, True):
                        was = sorted(given, key=lambda name: former_key(name, designs_on))
                        self.assertEqual(names(push_order(connectors, designs_on)), was)
                        checked += 1
        self.assertEqual(checked, 2**11 * 4)

    def test_lists_of_every_source_in_any_order_are_ordered_as_they_were(self) -> None:
        shuffled = random.Random(66)  # noqa: S311 - a fixed seed for repeatable lists
        for _ in range(3000):
            given = shuffled.sample(EVERY_NAME, shuffled.randint(0, len(EVERY_NAME)))
            connectors = [StubConnector(name) for name in given]
            for designs_on in (False, True):
                was = sorted(given, key=lambda name: former_key(name, designs_on))
                self.assertEqual(names(push_order(connectors, designs_on)), was)

    def test_the_sources_of_one_stage_keep_the_order_they_were_given_in(self) -> None:
        given = ["GCP", "ServiceNow", "Azure", "OCIIdentity", "Stub", "AwsIam", "AWS"]
        ordered = push_order([StubConnector(name) for name in given], True)
        self.assertEqual(
            names(ordered), ["ServiceNow", "GCP", "Azure", "Stub", "AWS", "OCIIdentity", "AwsIam"]
        )
        self.assertEqual(
            names(push_order(ordered[::-1], True))[1:5], ["AWS", "Stub", "Azure", "GCP"]
        )

    def test_the_whole_estate_is_pushed_stage_by_stage(self) -> None:
        ordered = names(push_order([StubConnector(name) for name in sorted(EVERY_NAME)], True))
        stages = [PUSH_STAGES.index(stage_of(name)) for name in ordered]
        self.assertEqual(stages, sorted(stages))
        self.assertEqual(ordered[0], "ServiceNow")
        self.assertEqual(
            ordered[-5:],
            ["Lucidchart", "TerraformCloud", "ArchitectureAsCode", REFERENCE, SCORECARDS],
        )

    def test_the_run_pushes_in_that_order(self) -> None:
        given = [SCORECARDS, "AwsIam", "AWS", "ArchitectureAsCode", "ServiceNow", "Azure"]
        connectors: List[Any] = [
            TreeStub([make_node(name, name, source=name)], name, workspace=f"ws-{name}")
            for name in given
        ]
        mgr = bare_manager(connectors, FakeFlags())
        mgr.state.orphan_marks = {}
        as_mock(mgr.state.store.read_source_raw).return_value = None
        as_mock(mgr.state.ardoq.fetch_components).return_value = []
        mgr.trees.push_model_trees()
        pushed = [call.args[1] for call in as_mock(mgr.state.ardoq.push_model_tree).call_args_list]
        self.assertEqual(
            pushed,
            [
                "ws-ServiceNow",
                "ws-AWS",
                "ws-Azure",
                "ws-AwsIam",
                "ws-ArchitectureAsCode",
                f"ws-{SCORECARDS}",
            ],
        )


class Unloaded(StubConnector):
    """A source that names what it did not load."""

    def __init__(self, name: str, unloaded: Tuple[str, ...]) -> None:
        super().__init__(name)
        self._unloaded = unloaded

    def unloaded_inputs(self) -> Tuple[str, ...]:
        return self._unloaded


class TestWhatTheRunTellsAConnector(unittest.TestCase):
    def test_the_sources_with_a_tree_are_those_of_the_run_and_those_left_out(self) -> None:
        mgr = bare_manager([StubConnector("Flat"), TreeStub([], "Read")], FakeFlags())
        mgr.state.excluded = [TreeStub([], "LeftOut"), StubConnector("FlatLeftOut")]
        self.assertEqual(RunSoFar(mgr.state, set()).tree_sources(), ["Read", "LeftOut"])

    def test_a_source_read_whole_without_a_tree_is_among_the_pushed_with_none(self) -> None:
        mgr = bare_manager([], FakeFlags())
        node = make_node("a", "A", source="AWS")
        mgr.state.pushed_trees = {"AWS": [node]}
        whole = {"Empty"}
        so_far = RunSoFar(mgr.state, whole)
        self.assertEqual(so_far.pushed_trees(), {"Empty": (), "AWS": [node]})
        # A tree pushed after all stands, and the set is read when asked.
        whole.add("AWS")
        self.assertEqual(so_far.pushed_trees(), {"Empty": (), "AWS": [node]})

    def test_the_start_is_read_from_the_run_id_or_is_empty(self) -> None:
        mgr = bare_manager([], FakeFlags())
        so_far = RunSoFar(mgr.state, set())
        for run_id, started in (
            ("20261222T101500Z-abc", "2026-12-22T10:15:00Z"),
            ("not-a-run", ""),
            ("", ""),
            (None, ""),
        ):
            with self.subTest(run_id=run_id):
                mgr.state.run_id = run_id
                self.assertEqual(so_far.started_at(), started)

    def test_what_was_not_loaded_is_named_by_the_source_that_says_so(self) -> None:
        mgr = bare_manager(
            [Unloaded("Says", ("costs",)), Unloaded("SaysNone", ()), StubConnector("Silent")],
            FakeFlags(),
        )
        mgr.state.excluded = [Unloaded("LeftOut", ("x",))]
        mgr.state.rotation_posture = None
        so_far = RunSoFar(mgr.state, set())
        self.assertEqual(so_far.unloaded_inputs(), {"Says": ("costs",)})
        rotation = MagicMock()
        rotation.unloaded_inputs.return_value = ("rotation_due",)
        mgr.state.rotation_posture = rotation
        self.assertEqual(
            so_far.unloaded_inputs(), {"Says": ("costs",), ROTATION_INPUT: ("rotation_due",)}
        )
        rotation.unloaded_inputs.return_value = ()
        self.assertEqual(so_far.unloaded_inputs(), {"Says": ("costs",)})


class FixedSoFar:
    """A run that says what a test gives it."""

    def __init__(
        self,
        tree_sources: Sequence[str] = (),
        pushed: Collection[str] = (),
        unloaded: Mapping[str, Sequence[str]] = {},  # noqa: B006
    ) -> None:
        self._tree_sources = tree_sources
        self._pushed = pushed
        self._unloaded = unloaded
        self.asked_unloaded = 0

    def tree_sources(self) -> Sequence[str]:
        return self._tree_sources

    def pushed_trees(self) -> Mapping[str, Sequence[ResourceNode]]:
        return {source: [make_node(source, source, source=source)] for source in self._pushed}

    def started_at(self) -> str:
        return "2026-12-22T10:15:00Z"

    def unloaded_inputs(self) -> Mapping[str, Sequence[str]]:
        self.asked_unloaded += 1
        return self._unloaded


class Scored(ArchitectureScorecardConnector):
    """The scorecards, with the fields a rule cannot be given set by the test."""

    def __init__(self, unsettled: Sequence[str] = ()) -> None:
        SourceConnector.__init__(self, SCORECARDS)
        self._trees = {}
        self._scored_at = ""
        self._cannot = list(unsettled)
        self.released = 0

    def unsettled(
        self, unloaded: Mapping[str, Sequence[str]], answered: Collection[str] = ()
    ) -> List[str]:
        self.given = (dict(unloaded), tuple(answered))
        return self._cannot

    def release_run_data(self) -> None:
        self.released += 1
        super().release_run_data()


class TestWhyATreeIsNotBuilt(unittest.TestCase):
    def test_a_source_read_from_its_own_system_has_no_reason(self) -> None:
        self.assertIsNone(StubConnector("AWS").withhold_reason(FixedSoFar(["AWS", "Azure"])))
        self.assertIsNone(TreeStub([], "AWS").withhold_reason(FixedSoFar(["AWS", "Azure"])))

    def test_the_reference_names_the_trees_it_was_not_handed(self) -> None:
        reference = ProductReferenceConnector(library_of(None))
        every = FixedSoFar(["GCP", "AWS", REFERENCE, SCORECARDS, "Azure"])
        self.assertEqual(
            reference.withhold_reason(every), "the tree of AWS, Azure, GCP was not read whole"
        )
        reference.observe("AWS", [])
        reference.observe("GCP", [])
        self.assertEqual(reference.withhold_reason(every), "the tree of Azure was not read whole")
        reference.observe("Azure", [])
        self.assertIsNone(reference.withhold_reason(every))

    def test_the_reference_does_not_wait_for_what_is_built_from_it(self) -> None:
        self.assertEqual(BUILT_AFTER, {SCORECARDS})

    def test_a_name_that_is_not_safe_to_log_is_made_safe_in_the_reason(self) -> None:
        reference = ProductReferenceConnector(library_of(None))
        reason = reference.withhold_reason(FixedSoFar(["A\nB"]))
        assert reason is not None
        self.assertNotIn("\n", reason)
        scorecards = Scored()
        reason = scorecards.withhold_reason(FixedSoFar(["A\nB"]))
        assert reason is not None
        self.assertNotIn("\n", reason)
        reason = Scored(["x\ny"]).withhold_reason(FixedSoFar())
        assert reason is not None
        self.assertNotIn("\n", reason)

    def test_the_scorecards_take_the_trees_and_name_the_ones_not_pushed(self) -> None:
        scorecards = Scored(["never asked"])
        run = FixedSoFar(["GCP", "AWS", SCORECARDS, REFERENCE, "Azure"], pushed=["AWS"])
        self.assertEqual(
            scorecards.withhold_reason(run), "the tree of Azure, GCP was not pushed whole"
        )
        # Nothing is built, so the trees are let go; and the fields are not asked for.
        self.assertEqual((scorecards.released, scorecards._trees, run.asked_unloaded), (1, {}, 0))
        self.assertEqual(scorecards._scored_at, "2026-12-22T10:15:00Z")

    def test_the_scorecards_name_the_fields_a_rule_reads_that_were_not_read(self) -> None:
        scorecards = Scored(["cost", "owner"])
        run = FixedSoFar(["AWS"], pushed=["AWS"], unloaded={"AWS": ("cost",)})
        self.assertEqual(
            scorecards.withhold_reason(run), "cost, owner could not be read, and a rule reads it"
        )
        self.assertEqual(scorecards.released, 1)
        unloaded, answered = scorecards.given
        self.assertEqual(unloaded, {"AWS": ("cost",)})
        self.assertGreater(len(answered), 0)

    def test_the_scorecards_keep_the_trees_when_nothing_is_missing(self) -> None:
        scorecards = Scored()
        run = FixedSoFar(["AWS", "Azure"], pushed=["Azure", "AWS"])
        self.assertIsNone(scorecards.withhold_reason(run))
        self.assertEqual((scorecards.released, sorted(scorecards._trees)), (0, ["AWS", "Azure"]))


class Refusing(TreeStub):
    """A source with a tree that says why it cannot be built."""

    def __init__(self, name: str, reason: str) -> None:
        super().__init__([make_node("n", "N", source=name)], name, workspace="ws")
        self._reason = reason
        self.asked: List[object] = []

    def withhold_reason(self, run: object) -> str:
        self.asked.append(run)
        return self._reason


class TestTheRunAsksEachConnector(unittest.TestCase):
    def test_a_tree_with_a_reason_is_not_read_or_pushed_and_the_run_says_why(self) -> None:
        refusing = Refusing("Derived", "the tree of AWS was not read whole")
        mgr = bare_manager([refusing], FakeFlags())
        with self.assertLogs("test.SyncManager", logging.WARNING) as logs:
            mgr.trees.push_model_trees()
        self.assertEqual(
            [record.getMessage() for record in logs.records],
            [
                "[Derived] Not built this run: the tree of AWS was not read whole; "
                "what Ardoq holds is kept."
            ],
        )
        self.assertEqual(mgr.state.withheld_this_run, {"Derived"})
        self.assertEqual(refusing.asked, [mgr.trees.so_far])
        as_mock(mgr.state.ardoq.push_model_tree).assert_not_called()
        self.assertEqual(
            (mgr.state.failed_trees, mgr.state.push_failures, mgr.state.pushed_trees),
            (set(), set(), {}),
        )

    def said_of(self, reason: str) -> str:
        mgr = bare_manager([Refusing("Derived", reason)], FakeFlags())
        with self.assertLogs("test.SyncManager", logging.WARNING) as logs:
            mgr.trees.push_model_trees()
        (record,) = logs.records
        return record.getMessage()

    def test_the_reasons_the_connectors_give_are_said_as_they_wrote_them(self) -> None:
        # More names than fit the length a value is cut to: each connector cuts
        # its own list and ends its sentence, and the run says the whole of it.
        many = [f"Source{number:02d}WithALongName" for number in range(40)]
        reasons = [
            ProductReferenceConnector(library_of(None)).withhold_reason(FixedSoFar(many)),
            Scored().withhold_reason(FixedSoFar(many)),
            Scored(many).withhold_reason(FixedSoFar()),
            ProductReferenceConnector(library_of(None)).withhold_reason(FixedSoFar(["AWS"])),
        ]
        ends = ("was not read whole", "was not pushed whole", "a rule reads it", "read whole")
        for reason, end in zip(reasons, ends, strict=True):
            assert reason is not None
            with self.subTest(reason=reason[:40]):
                self.assertTrue(reason.endswith(end))
                self.assertEqual(
                    self.said_of(reason),
                    f"[Derived] Not built this run: {reason}; what Ardoq holds is kept.",
                )
        self.assertEqual([len(reason or "") > 200 for reason in reasons], [True, True, True, False])
        self.assertLess(max(len(reason or "") for reason in reasons), 400)

    def test_a_reason_is_made_safe_to_log_whatever_the_connector_did(self) -> None:
        self.assertEqual(
            self.said_of("the tree\nERROR forged\r\x1b[0m was not read"),
            "[Derived] Not built this run: the treeERROR forged[0m was not read; "
            "what Ardoq holds is kept.",
        )
        said = self.said_of("x" * 5000)
        self.assertEqual(
            said,
            f"[Derived] Not built this run: {'x' * 400} [TRUNCATED]; what Ardoq holds is kept.",
        )

    def test_a_source_without_a_tree_is_not_asked(self) -> None:
        class Flat(StubConnector):
            def withhold_reason(self, run: object) -> str:
                raise AssertionError("a flat source builds no tree to withhold")

        mgr = bare_manager([Flat("Flat")], FakeFlags())
        mgr.trees.push_model_trees()
        self.assertEqual(mgr.state.withheld_this_run, set())

    def test_the_run_tells_a_connector_of_the_sources_it_found_whole_and_empty(self) -> None:
        mgr = bare_manager([TreeStub([], "Empty", workspace="ws")], FakeFlags())
        mgr.state.orphan_marks = {}
        as_mock(mgr.state.store.read_source_raw).return_value = None
        as_mock(mgr.state.ardoq.fetch_components).return_value = []
        mgr.trees.push_model_trees()
        self.assertEqual(mgr.trees.so_far.pushed_trees(), {"Empty": ()})
        # The next run starts from nothing, and the connector is told the same way.
        mgr.state.connectors = []
        mgr.trees.push_model_trees()
        self.assertEqual(mgr.trees.so_far.pushed_trees(), {})

    def test_only_a_source_built_from_trees_is_handed_them(self) -> None:
        reference = ProductReferenceConnector(library_of(None))
        self.assertIsInstance(reference, TakesTrees)
        for other in (StubConnector("AWS"), TreeStub([], "AWS"), Scored()):
            with self.subTest(connector=type(other).__name__):
                self.assertNotIsInstance(other, TakesTrees)


if __name__ == "__main__":
    unittest.main()
