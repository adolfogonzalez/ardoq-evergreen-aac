"""The links between trees as an ordered list of steps (ADR 0066): the order,
and that the run reconciles every one and adds up what each left unresolved."""

import unittest
from typing import List
from unittest.mock import MagicMock, patch

from _catalog_doubles import scripted
from _testsupport import FakeFlags
from test_manager import StubConnector, bare_manager

from ardoq_sync.sync.link_steps import (
    LINK_STEPS,
    LINK_STEPS_BY_NAME,
    LinkStep,
    link_reconciler,
    link_step_names,
    reconcile_links,
)
from ardoq_sync.sync.tree_step import TreeRun

# The kinds of link, in the order they are reconciled.
ORDER = (
    "repository",
    "threat_model",
    "runtime",
    "threat_engine",
    "servicenow",
    "terraform",
    "kubernetes",
    "aws_iam",
    "gcp_identity",
    "oci_identity",
    "design",
    "merged_record",
)


def counting(name: str, unresolved: int, seen: List[str]) -> LinkStep:
    """A step that says it ran and leaves ``unresolved`` references."""

    def links(run: TreeRun) -> int:
        seen.append(name)
        return unresolved

    return LinkStep(name, links)


class TestTheRegistry(unittest.TestCase):
    def test_the_links_are_listed_in_the_order_they_are_reconciled(self) -> None:
        self.assertEqual(tuple(step.name for step in LINK_STEPS), ORDER)
        self.assertEqual(tuple(LINK_STEPS_BY_NAME), ORDER)

    def test_no_two_steps_reconcile_with_the_same_function(self) -> None:
        self.assertEqual(len({step.links for step in LINK_STEPS}), len(ORDER))

    def test_a_step_without_a_name_of_its_own_is_refused(self) -> None:
        seen: List[str] = []
        first = counting("same", 0, seen)
        for steps in ([first, counting("same", 0, seen)], [counting("", 0, seen)]):
            with self.subTest(names=[step.name for step in steps]), self.assertRaises(ValueError):
                link_step_names(steps)
        self.assertEqual(link_step_names([first]), {"same": first})


class TestReconcilingTheLinks(unittest.TestCase):
    def test_every_step_runs_in_the_order_given_and_the_unresolved_add_up(self) -> None:
        seen: List[str] = []
        mgr = bare_manager([], FakeFlags())
        mgr.state.unresolved_links = 5
        steps = [counting("a", 1, seen), counting("b", 20, seen), counting("c", 300, seen)]
        reconcile_links(steps, mgr.trees.run)
        self.assertEqual(seen, ["a", "b", "c"])
        self.assertEqual(mgr.state.unresolved_links, 326)
        reconcile_links(list(reversed(steps)), mgr.trees.run)
        self.assertEqual(seen, ["a", "b", "c", "c", "b", "a"])

    def test_the_run_reconciles_the_registry_whole_and_in_its_order(self) -> None:
        seen: List[str] = []
        mgr = bare_manager([], FakeFlags())
        mgr.state.unresolved_links = 0
        steps = [counting(name, 10**place, seen) for place, name in enumerate(ORDER)]
        with patch("ardoq_sync.sync.manager_trees.LINK_STEPS", steps):
            mgr.trees.reconcile_links()
        self.assertEqual(tuple(seen), ORDER)
        # Each step left a different power of ten: none was dropped or counted twice.
        self.assertEqual(mgr.state.unresolved_links, int("1" * len(ORDER)))

    def test_a_step_hands_its_function_the_run_and_returns_what_it_returned(self) -> None:
        mgr = bare_manager([], FakeFlags())
        got: List[TreeRun] = []

        def links(run: TreeRun) -> int:
            got.append(run)
            return 7

        self.assertEqual(LinkStep("x", links).reconcile(mgr.trees.run), 7)
        self.assertEqual(got, [mgr.trees.run])

    def test_the_cmdb_s_links_are_planned_over_the_trees_without_the_designs(self) -> None:
        mgr = bare_manager([], FakeFlags())
        mgr.state.pushed_trees = {"AWS": [], "Lucidchart": []}
        mgr.state.kept_nodes = {"ServiceNow": []}
        design = MagicMock()
        design.without_designs.return_value = {"AWS": []}
        run = TreeRun(mgr.state, mgr.trees.run.gaps, design, MagicMock())
        with patch("ardoq_sync.sync.link_steps.ServiceNowLinks") as links:
            links.return_value.reconcile.return_value = 4
            self.assertEqual(LINK_STEPS_BY_NAME["servicenow"].reconcile(run), 4)
        design.without_designs.assert_called_once_with(mgr.state.pushed_trees)
        links.return_value.reconcile.assert_called_once_with(
            {"AWS": []}, mgr.state.runtime_index, mgr.state.kept_nodes
        )

    def test_the_reconciler_leaves_out_every_source_that_failed_this_run(self) -> None:
        names = ["Read", "Tree", "Push", "Withheld", "Tripped", "Whole"]
        mgr = bare_manager([StubConnector(name) for name in names], FakeFlags())
        mgr.state.failed_sources = {"Read"}
        mgr.state.failed_trees = {"Tree"}
        mgr.state.push_failures = {"Push"}
        mgr.state.withheld_this_run = {"Withheld"}
        scripted(mgr.state.lifecycle).tripped_sources = frozenset({"Tripped"})
        reconciler = link_reconciler(mgr.state)
        self.assertEqual([c.source_name for c in reconciler.connectors], ["Whole"])
        self.assertIs(reconciler.log, mgr.state.log)
        self.assertIs(reconciler.ardoq, mgr.state.ardoq)
        self.assertIs(reconciler.flags, mgr.state.flags)
        self.assertIs(reconciler.configured, mgr.state.configured)


if __name__ == "__main__":
    unittest.main()
