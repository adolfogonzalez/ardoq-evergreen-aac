import json
import logging
import random
import unittest
from datetime import datetime, timedelta, timezone
from typing import Any, Collection, Dict, List, Optional, Sequence, Set
from unittest.mock import MagicMock, patch

from _ardoq_doubles import OneEnvironment, one_environment
from _fake_ardoq import BASE_URL, FakeArdoq, fake_session
from _testsupport import ConfigSandbox, FakeFlags, make_node

from ardoq_sync.config import Config
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.aligner import (
    RETIRED_SOURCES,
    ModelAligner,
    accept_withheld_orphans,
    component_owner,
    deleted_by_kind,
)
from ardoq_sync.sync.client import ArdoqClient, ArdoqTarget, owner_of
from ardoq_sync.sync.multi_client import ArdoqMultiClient
from ardoq_sync.sync.unread_kinds import not_read_line
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.identity_names import NAMES_HIDDEN_FIELD, keyed_description
from ardoq_sync.utils.security import REDACTED


class TestModelAligner(unittest.TestCase):
    def setUp(self):
        self.ardoq = MagicMock()
        self.ardoq.fetch_components.return_value = []
        self.aligner = ModelAligner(one_environment(self.ardoq))

    def test_empty_target_set_is_a_no_op(self):
        self.aligner.align_workspace("ws1", [])
        self.ardoq.fetch_components.assert_not_called()
        self.ardoq.push_model_tree.assert_not_called()

    def test_nodes_are_pushed_after_reconciliation(self):
        nodes = [make_node("n1", "App A")]
        self.aligner.align_workspace("ws1", nodes)
        self.ardoq.push_model_tree.assert_called_once()
        self.assertEqual(self.ardoq.push_model_tree.call_args.args[0], nodes)

    def test_fetch_failure_skips_the_push(self):
        # No existing state to reconcile against, so nothing is pushed.
        self.ardoq.fetch_components.side_effect = APIError("down")
        self.aligner.align_workspace("ws1", [make_node()])
        self.ardoq.push_model_tree.assert_not_called()

    def test_push_failure_is_contained(self):
        self.ardoq.push_model_tree.side_effect = APIError("rejected")
        self.aligner.align_workspace("ws1", [make_node()])  # must not raise
        self.assertFalse(self.aligner.last_push_succeeded)

    def test_the_outcome_of_the_push_is_reported(self):
        self.aligner.align_workspace("ws1", [make_node()])
        self.assertTrue(self.aligner.last_push_succeeded)
        self.ardoq.fetch_components.side_effect = APIError("down")
        self.aligner.align_workspace("ws1", [make_node()])
        self.assertFalse(self.aligner.last_push_succeeded)

    def test_without_marks_orphans_are_reported_but_not_deleted(self):
        self.ardoq.fetch_components.return_value = [
            {"_id": "c1", "name": "Still here"},
            {"_id": "c2", "name": "Orphan"},
        ]
        with self.assertLogs("ardoq_sync.sync.aligner.ModelAligner", level="WARNING") as logs:
            self.aligner.align_workspace("ws1", [make_node("n1", "Still here")])
        self.assertIn("Orphan", "\n".join(logs.output))
        self.ardoq.delete_owned_components.assert_not_called()

    def test_components_without_names_are_ignored(self):
        self.ardoq.fetch_components.return_value = [{"_id": "c1"}, {"_id": "c2", "name": ""}]
        self.aligner.align_workspace("ws1", [make_node("n1", "App")])
        self.ardoq.push_model_tree.assert_called_once()

    def test_orphan_log_is_capped(self):
        self.ardoq.fetch_components.return_value = [
            {"_id": f"c{i}", "name": f"Orphan {i}"} for i in range(50)
        ]
        with self.assertLogs("ardoq_sync.sync.aligner.ModelAligner", level="WARNING") as logs:
            self.aligner.align_workspace("ws1", [make_node("n1", "App")])
        message = "\n".join(logs.output)
        self.assertIn("50 orphaned", message)
        self.assertIn("...", message)


NOW = datetime(2026, 11, 9, 12, 0, tzinfo=timezone.utc)


def owned(name: str, source: str = "AWS", component_id: Any = None):
    return {
        "_id": component_id or f"id-{name}",
        "name": name,
        "description": f"Some text\n\nSource: {source} | Type: AWS-S3-Bucket",
    }


def typed(name: str, resource_type: str) -> Dict[str, Any]:
    return {
        "_id": f"id-{name}",
        "name": name,
        "description": f"About it\n\nSource: AWS | Type: {resource_type}",
    }


class TestOrphanDeletion(unittest.TestCase):
    """The aligner deletes only its own orphans, after the grace period."""

    def setUp(self):
        self.ardoq = MagicMock()
        self.aligner = ModelAligner(one_environment(self.ardoq))
        self.tree = [make_node(f"n{i}", f"Keep {i}") for i in range(10)]
        self.existing = [owned(f"Keep {i}") for i in range(10)]

    def align(
        self, marks: Dict[str, str], now: datetime = NOW, extra: Sequence[Dict[str, Any]] = ()
    ) -> Dict[str, str]:
        self.ardoq.fetch_components.return_value = self.existing + list(extra)
        updated = self.aligner.align_workspace("ws1", self.tree, "AWS", marks, now)
        assert updated is not None
        return updated

    def test_a_new_orphan_is_marked_not_deleted(self):
        marks = self.align({}, extra=[owned("Gone")])
        self.assertEqual(marks, {"Gone": NOW.isoformat()})
        self.ardoq.delete_owned_components.assert_not_called()

    def test_an_orphan_missing_for_seven_days_is_deleted_and_unmarked(self):
        week_ago = (NOW - timedelta(days=7)).isoformat()
        marks = self.align({"Gone": week_ago}, extra=[owned("Gone")])
        self.ardoq.delete_owned_components.assert_called_once_with(
            "ws1", ["Gone"], ["AWS", "ThreatEngine"]
        )
        self.assertEqual(marks, {})

    def test_with_deletion_off_the_mark_of_an_unread_kind_is_kept(self):
        self.aligner = ModelAligner(one_environment(self.ardoq), judges=False)
        self.ardoq.fetch_components.return_value = [*self.existing, typed("Policy 0", "Policy")]
        marks = self.aligner.align_workspace(
            "ws1",
            self.tree,
            "AWS",
            {"Policy 0": NOW.isoformat(), "Keep 0": NOW.isoformat()},
            NOW,
            unread_types=("Policy",),
        )
        self.assertEqual(marks, {"Policy 0": NOW.isoformat()})
        self.ardoq.delete_owned_components.assert_not_called()

    def test_an_orphan_under_seven_days_is_kept(self):
        six_days = (NOW - timedelta(days=6)).isoformat()
        self.assertEqual(self.align({"Gone": six_days}, extra=[owned("Gone")]), {"Gone": six_days})
        self.ardoq.delete_owned_components.assert_not_called()

    def test_a_component_that_holds_a_spared_one_is_kept_with_it(self):
        week_ago = (NOW - timedelta(days=7)).isoformat()
        region = typed("Region", "Region")
        policy = {**typed("Policy 0", "Policy"), "parent": "id-Region"}
        # A component the tree carries that holds a spared one is no orphan,
        # and is not counted among those kept with it; nor is a spared one
        # that holds another, or one Ardoq gave no ID.
        carried = {**typed("Policy 1", "Policy"), "parent": "id-Keep 0"}
        under = {**typed("Policy 2", "Policy"), "parent": "id-Policy 0"}
        unnumbered = {"name": "Policy 3", "description": typed("Policy 3", "Policy")["description"]}
        self.ardoq.fetch_components.return_value = self.existing + [
            region,
            policy,
            carried,
            under,
            unnumbered,
        ]
        with self.assertLogs("ardoq_sync.sync.aligner.ModelAligner", level="INFO") as logs:
            marks = self.aligner.align_workspace(
                "ws1", self.tree, "AWS", {}, NOW, unread_types=("Policy",)
            )
        self.assertIn(": 1 AWS component(s) that hold a spared one", "\n".join(logs.output))
        # Asked to go, the region would stay in Ardoq for the policy it holds:
        # it is not marked, nor counted as spared, and goes with the policy
        # once a run has read the kind and still lacks it.
        self.assertEqual(self.aligner.last_spared, ["Policy 0", "Policy 1", "Policy 2", "Policy 3"])
        self.assertEqual(self.aligner.last_spared_kinds, {"Policy": 4})
        self.assertEqual(marks, {})
        # A mark it had keeps its day, due as it is.
        marks = self.aligner.align_workspace(
            "ws1", self.tree, "AWS", {"Region": week_ago}, NOW, unread_types=("Policy",)
        )
        self.assertEqual(marks, {"Region": week_ago})
        self.assertEqual(self.aligner.last_deleted, {})
        self.ardoq.delete_owned_components.assert_not_called()

    def test_an_orphan_due_that_ardoq_leaves_keeps_its_mark_and_is_not_said_deleted(self):
        week_ago = (NOW - timedelta(days=8)).isoformat()
        day_ago = (NOW - timedelta(days=1)).isoformat()
        region = typed("Region", "Region")
        subnet = {**typed("Subnet", "Subnet"), "parent": "id-Region"}
        # The region's mark is from an earlier run; its subnet was found gone a
        # day ago. Ardoq leaves the region for the subnet it holds and names it,
        # with a name it was not asked about: the region keeps its mark and its
        # day, and is not said to be deleted.
        self.ardoq.delete_owned_components.return_value = {
            "Region": ["UAT"],
            "Not asked": ["PROD"],
        }
        with self.assertLogs("ardoq_sync", level="INFO") as logs:
            marks = self.align({"Region": week_ago, "Subnet": day_ago}, extra=[region, subnet])
        said = "\n".join(logs.output)
        # The line and the event name it, and the environment that left it.
        self.assertIn(
            "1 AWS orphan(s) due are left where each holds a component that stays, in UAT; "
            "they keep their mark until it goes: Region (UAT)",
            said,
        )
        self.assertNotIn("orphan(s) missing for", said)
        (event,) = left_events(logs.records)
        self.assertEqual(
            {k: event[k] for k in ("workspace_id", "source", "count", "environments", "names")},
            {
                "workspace_id": "ws1",
                "source": "AWS",
                "count": "1",
                "environments": "UAT",
                "names": "Region (UAT)",
            },
        )
        self.assertEqual(marks, {"Region": week_ago, "Subnet": day_ago})
        self.assertEqual(self.aligner.last_deleted, {})
        self.ardoq.delete_owned_components.assert_called_once_with(
            "ws1", ["Region"], ["AWS", "ThreatEngine"]
        )
        # Due together, both go; an answer that is no mapping of names says
        # that nothing was left.
        self.ardoq.reset_mock()
        self.ardoq.delete_owned_components.return_value = None
        marks = self.align(marks, NOW + timedelta(days=6), extra=[region, subnet])
        self.ardoq.delete_owned_components.assert_called_once_with(
            "ws1", ["Region", "Subnet"], ["AWS", "ThreatEngine"]
        )
        self.assertEqual(marks, {})
        self.assertEqual(self.aligner.last_deleted, {"Region": ["Region"], "Subnet": ["Subnet"]})

    def test_names_left_are_capped_and_a_person_s_are_never_given(self):
        week_ago = (NOW - timedelta(days=8)).isoformat()
        held = [owned(f"Held\n{i:02d}") for i in range(12)]
        self.ardoq.delete_owned_components.return_value = {
            component["name"]: ["PROD", "UAT"] for component in held
        }
        marks = {str(component["name"]): week_ago for component in held}
        with self.assertLogs("ardoq_sync", level="INFO") as logs:
            self.assertEqual(self.align(marks, extra=held), marks)
        said = "\n".join(logs.output)
        self.assertIn("12 AWS orphan(s) due are left", said)
        self.assertIn("in PROD, UAT;", said)
        self.assertIn("Held09 (PROD, UAT) and 2 more", said)
        self.assertNotIn("Held10", said)
        self.assertNotIn("Held\n", said)
        # A source that returned no tree, whose components carry a person's
        # key, has them counted: no tree says whether its names are hidden.
        keyed = [
            {**component, "description": keyed_description(str(component["description"]), f"p{i}")}
            for i, component in enumerate(held)
        ]
        self.ardoq.fetch_components.return_value = keyed
        with self.assertLogs("ardoq_sync", level="INFO") as logs:
            self.assertEqual(self.aligner.align_workspace("ws1", [], "AWS", marks, NOW), marks)
        said = "\n".join(logs.output)
        self.assertIn(
            "12 AWS orphan(s) due are left where each holds a component that stays, in "
            "PROD, UAT; they keep their mark until it goes.",
            said,
        )
        self.assertNotIn("Held", said)

    def test_names_left_by_a_tree_read_with_names_hidden_are_never_given(self):
        week_ago = (NOW - timedelta(days=8)).isoformat()
        self.tree[0].extra_fields[NAMES_HIDDEN_FIELD] = True
        self.ardoq.delete_owned_components.return_value = {"Gone": ["PROD"]}
        with self.assertLogs("ardoq_sync", level="INFO") as logs:
            marks = self.align({"Gone": week_ago}, extra=[owned("Gone")])
        self.assertEqual(marks, {"Gone": week_ago})
        said = "\n".join(logs.output)
        self.assertIn("1 AWS orphan(s) due are left", said)
        self.assertNotIn("Gone", said)
        (event,) = left_events(logs.records)
        self.assertEqual((event["environments"], event["names"]), ("PROD", ""))

    def test_components_of_a_kind_that_was_not_read_are_spared(self):
        def kind(name: str, resource_type: str) -> Dict[str, Any]:
            return {
                "_id": f"id-{name}",
                "name": name,
                "description": f"About it\n\nSource: AWS | Type: {resource_type}",
            }

        week_ago = (NOW - timedelta(days=7)).isoformat()
        policies = [kind(f"Policy {i}", "Policy") for i in range(5)]
        self.ardoq.fetch_components.return_value = (
            self.existing + policies + [kind("Gone", "Bucket")]
        )
        with self.assertLogs("ardoq_sync.sync.aligner.ModelAligner", level="WARNING") as logs:
            marks = self.aligner.align_workspace(
                "ws1",
                self.tree,
                "AWS",
                {"Policy 0": week_ago, "Gone": week_ago},
                NOW,
                unread_types=("Policy",),
            )
        self.assertIn("5 AWS component(s) of a kind that was not read", "\n".join(logs.output))
        self.assertEqual(self.aligner.last_spared, [f"Policy {i}" for i in range(5)])
        # Five of sixteen missing would trip the breaker; spared, they are not
        # counted, not marked and not deleted. The mark one had keeps its day,
        # due as it is: the run did not read its kind.
        self.assertEqual(self.aligner.last_withheld, [])
        self.assertEqual(marks, {"Policy 0": week_ago})
        self.ardoq.delete_owned_components.assert_called_once_with(
            "ws1", ["Gone"], ["AWS", "ThreatEngine"]
        )

    def test_a_mark_held_while_its_kind_is_unread_is_judged_by_the_next_read(self):
        def policy(name: str) -> Dict[str, Any]:
            return {
                "_id": f"id-{name}",
                "name": name,
                "description": "About it\n\nSource: AWS | Type: Policy",
            }

        five_days = (NOW - timedelta(days=5)).isoformat()
        self.ardoq.fetch_components.return_value = self.existing + [policy("Old"), policy("Back")]
        marks: Optional[Dict[str, str]] = {"Old": five_days, "Back": five_days}
        # Refused on the two days the grace period ends: both are kept, and
        # their marks keep the day the read first lacked them.
        for day in (2, 3):
            with self.assertLogs("ardoq_sync.sync.aligner.ModelAligner", level="WARNING"):
                marks = self.aligner.align_workspace(
                    "ws1",
                    self.tree,
                    "AWS",
                    marks,
                    NOW + timedelta(days=day),
                    unread_types=("Policy",),
                )
            self.assertEqual(marks, {"Old": five_days, "Back": five_days}, day)
        self.ardoq.delete_owned_components.assert_not_called()
        # The next read of the kind lacks one and finds the other: the one it
        # lacks goes at once, and the mark of the one it finds is cleared.
        tree = [*self.tree, make_node("back", "Back")]
        marks = self.aligner.align_workspace("ws1", tree, "AWS", marks, NOW + timedelta(days=4))
        self.assertEqual(marks, {})
        self.ardoq.delete_owned_components.assert_called_once_with(
            "ws1", ["Old"], ["AWS", "ThreatEngine"]
        )

    def test_a_marked_name_the_primary_lost_goes_nowhere_while_a_kind_is_unread(self):
        def policy(name: str) -> Dict[str, Any]:
            return {
                "_id": f"id-{name}",
                "name": name,
                "description": "About it\n\nSource: AWS | Type: Policy",
            }

        # The kind is read on day 0, which lacks the policy, and refused from
        # day 1. A person deletes the policy in the primary environment alone,
        # on the day the refusals start or later; another still holds it.
        for lost_on in (1, 3):
            with self.subTest(lost_on=lost_on):
                self.setUp()
                marks: Optional[Dict[str, str]] = self.align({}, extra=[policy("Gone")])
                self.assertEqual(marks, {"Gone": NOW.isoformat()})
                for day in range(1, 12):
                    held = [] if day >= lost_on else [policy("Gone")]
                    self.ardoq.fetch_components.return_value = self.existing + held
                    with self.assertLogs("ardoq_sync.sync.aligner", level="INFO"):
                        marks = self.aligner.align_workspace(
                            "ws1",
                            self.tree,
                            "AWS",
                            marks,
                            NOW + timedelta(days=day),
                            unread_types=("Policy",),
                        )
                    self.assertEqual(marks, {"Gone": NOW.isoformat()}, day)
                self.ardoq.delete_owned_components.assert_not_called()
                # The first run that reads the kind again deletes it everywhere.
                marks = self.aligner.align_workspace(
                    "ws1", self.tree, "AWS", marks, NOW + timedelta(days=12)
                )
                self.assertEqual(marks, {})
                self.ardoq.delete_owned_components.assert_called_once_with(
                    "ws1", ["Gone"], ["AWS", "ThreatEngine"]
                )

    def test_a_lost_name_known_in_a_tree_listed_whole_is_judged(self):
        week_ago = (NOW - timedelta(days=7)).isoformat()
        # Known in a tree that listed the kind whole, it is judged; but not
        # while another type it may be is unread where it stood.
        for known, unread, deleted in (
            ({"Gone"}, ("Policy",), True),
            ({"Other"}, ("Policy",), False),
            ({"Gone"}, ("Policy", "Bucket"), False),
        ):
            with self.subTest(known=known, unread=unread):
                self.setUp()
                self.ardoq.fetch_components.return_value = self.existing
                marks = self.aligner.align_workspace(
                    "ws1",
                    self.tree,
                    "AWS",
                    {"Gone": week_ago},
                    NOW,
                    unread_types=unread,
                    listed_whole={"Policy": known},
                )
                self.assertEqual(marks, {} if deleted else {"Gone": week_ago})
                self.assertEqual(self.ardoq.delete_owned_components.called, deleted)

    def test_a_spared_mark_that_is_no_date_starts_over_when_next_judged(self):
        # A mark an earlier release saved redacted is no date and would never
        # come due: while its kind is unread it is not carried, and the next
        # run that reads the kind marks the name afresh.
        policy = {
            "_id": "id-Hidden",
            "name": "Hidden",
            "description": "About it\n\nSource: AWS | Type: Policy",
        }
        self.ardoq.fetch_components.return_value = [*self.existing, policy]
        with self.assertLogs("ardoq_sync.sync.aligner.ModelAligner", level="WARNING"):
            marks = self.aligner.align_workspace(
                "ws1", self.tree, "AWS", {"Hidden": REDACTED}, NOW, unread_types=("Policy",)
            )
        self.assertEqual(marks, {})
        tomorrow = NOW + timedelta(days=1)
        marks = self.aligner.align_workspace("ws1", self.tree, "AWS", marks, tomorrow)
        self.assertEqual(marks, {"Hidden": tomorrow.isoformat()})
        self.ardoq.delete_owned_components.assert_not_called()

    def test_with_every_type_unread_whatever_the_tree_lacks_is_spared_and_nothing_goes(self):
        def held(name: str, resource_type: str, source: str = "AWS") -> Dict[str, Any]:
            return {
                "_id": f"id-{name}",
                "name": name,
                "description": f"Source: {source} | Type: {resource_type}",
            }

        week_ago = (NOW - timedelta(days=7)).isoformat()
        # A mark of a name gone from every environment stays, as one of a name
        # still missing does; the tree holds "Keep 1" again.
        given = {"Gone": week_ago, "Keep 1": week_ago, "Elsewhere": week_ago}
        kept = {"Gone": week_ago, "Elsewhere": week_ago}
        self.ardoq.fetch_components.return_value = [
            *self.existing,
            held("Policy 0", "Policy"),
            held("Gone", "Bucket"),
            held("No type", ""),
            held("Theirs", "Bucket", "Azure"),
        ]
        marks = self.aligner.align_workspace(
            "ws1",
            self.tree,
            "AWS",
            dict(given),
            NOW,
            replaced=("AWS findings",),
            unread_types=("policy",),
            unread_lines={"policy": "Not read."},
            every_type_unread=True,
            case_insensitive_types=True,
        )
        # No mark is added or comes due, and none of a name still missing is
        # dropped: only the mark of a name the tree holds again goes.
        self.assertEqual(marks, kept)
        self.ardoq.delete_owned_components.assert_not_called()
        self.ardoq.reconcile_carried_orphans.assert_not_called()
        self.assertEqual(self.aligner.last_spared, ["Gone", "No type", "Policy 0"])
        self.assertEqual(self.aligner.last_spared_kinds, {"policy": 1, "Bucket": 1, "": 1})
        self.ardoq.mark_unread_components.assert_called_once_with(
            "ws1",
            ["Gone", "No type", "Policy 0"],
            "AWS",
            {
                "policy": "Not read.",
                "Policy": "Not read.",
                "Bucket": not_read_line(""),
                "": not_read_line(""),
            },
        )
        # So it is for a source that names no type unread at all.
        marks = self.aligner.align_workspace(
            "ws1", self.tree, "AWS", dict(given), NOW, every_type_unread=True
        )
        self.assertEqual(marks, kept)
        self.assertEqual(self.aligner.last_spared, ["Gone", "No type", "Policy 0"])
        # Without it, the bucket the tree lacks goes, as its mark is due.
        self.aligner.align_workspace("ws1", self.tree, "AWS", dict(given), NOW)
        self.ardoq.delete_owned_components.assert_called_once_with(
            "ws1", ["Elsewhere", "Gone"], ["AWS", "ThreatEngine"]
        )

    def scoped(self) -> List[Dict[str, Any]]:
        """What Ardoq holds of a source with two trees, with three policies the
        tree lacks; where each stands in Ardoq is of no account."""

        def held(name: str, parent: Optional[str], resource_type: str = "Policy") -> Dict[str, Any]:
            return {
                "_id": f"id-{name}",
                "name": name,
                "parent": f"id-{parent}" if parent else None,
                "description": f"Source: AWS | Type: {resource_type}",
            }

        return [
            held("East", None, "Root"),
            held("West", None, "Root"),
            held("Types", "East", "Group"),
            *(held(f"Kept {n}", "West", "Bucket") for n in range(9)),
            held("In the east", "Types"),
            held("In the west", "West"),
            held("Adrift", "nowhere"),
        ]

    def scoped_tree(self) -> List[ResourceNode]:
        return [
            make_node("east", "East", source="AWS"),
            make_node("west", "West", source="AWS"),
            make_node("types", "Types", source="AWS", parent_id="east"),
            *(make_node(f"k{n}", f"Kept {n}", source="AWS", parent_id="west") for n in range(9)),
        ]

    def align_scoped(self, listed_whole: Optional[Dict[str, Any]], fold: bool = False) -> Any:
        return self.aligner.align_workspace(
            "ws1",
            self.scoped_tree(),
            "AWS",
            {},
            NOW,
            unread_types=("Policy",),
            unread_lines={"Policy": "Not read."},
            listed_whole=listed_whole,
            case_insensitive_types=fold,
        )

    def test_only_a_component_known_to_stand_in_a_tree_listed_whole_is_not_spared(self):
        self.ardoq.fetch_components.return_value = self.scoped()
        marks = self.align_scoped({"Policy": {"In the west"}})
        self.assertEqual(self.aligner.last_spared, ["Adrift", "In the east"])
        self.assertEqual(self.aligner.last_spared_kinds, {"Policy": 2})
        self.assertEqual(self.aligner.last_listed_gone, {"Policy": ["In the west"]})
        # The west listed its policies whole, and this one is not among them.
        self.assertEqual(marks, {"In the west": NOW.isoformat()})
        # A kind of which no name is known is spared whole; so is one that is
        # not scoped at all, as it always was.
        nothing: List[Optional[Dict[str, Any]]] = [{"Policy": set[str]()}, {}, None]
        for nothing_known in nothing:
            self.align_scoped(nothing_known)
            self.assertEqual(self.aligner.last_spared, ["Adrift", "In the east", "In the west"])
            self.assertEqual(self.aligner.last_listed_gone, {})

    def test_a_name_listed_whole_is_found_whatever_the_case_of_its_type(self):
        held = self.scoped()
        for component in held:
            if component["name"] == "In the west":
                component["description"] = "Source: AWS | Type: policy"
        self.ardoq.fetch_components.return_value = held
        marks = self.align_scoped({"Policy": {"In the west"}}, fold=True)
        self.assertEqual(self.aligner.last_listed_gone, {"Policy": ["In the west"]})
        self.assertEqual(marks, {"In the west": NOW.isoformat()})

    def test_two_types_that_differ_in_case_alone_are_two_types(self):
        def held(name: str, resource_type: str) -> Dict[str, Any]:
            return {
                "_id": f"id-{name}",
                "name": name,
                "description": f"Source: AWS | Type: {resource_type}",
            }

        self.ardoq.fetch_components.return_value = [
            *self.existing,
            held("Upper", "Policy"),
            held("Lower", "policy"),
        ]

        def align(fold: bool) -> Any:
            return self.aligner.align_workspace(
                "ws1",
                self.tree,
                "AWS",
                {},
                NOW,
                unread_types=("Policy",),
                unread_lines={"Policy": "Not read."},
                case_insensitive_types=fold,
            )

        # Only "Policy" was not read: "policy" was, and the tree lacks it.
        self.assertEqual(align(False), {"Lower": NOW.isoformat()})
        self.assertEqual(self.aligner.last_spared, ["Upper"])
        self.assertEqual(self.aligner.last_spared_kinds, {"Policy": 1})
        self.ardoq.mark_unread_components.assert_called_once_with(
            "ws1", ["Upper"], "AWS", {"Policy": "Not read."}
        )
        # A source that names its types in no set case: they are one type.
        self.assertEqual(align(True), {})
        self.assertEqual(self.aligner.last_spared, ["Lower", "Upper"])
        self.assertEqual(self.aligner.last_spared_kinds, {"Policy": 2})

    def test_where_a_component_stands_in_ardoq_decides_nothing(self):
        # Each of these put a component of the unread tree under another top
        # component, or under one of another name, and it was then deleted.
        def moved(change: Any) -> List[Dict[str, Any]]:
            held = self.scoped()
            change({str(component["name"]): component for component in held}, held)
            return held

        def reparented_by_the_other_tree(by_name: Dict[str, Any], _: Any) -> None:
            by_name["Types"]["parent"] = "id-West"

        def root_under_a_folder(by_name: Dict[str, Any], held: List[Dict[str, Any]]) -> None:
            held.append({"_id": "id-Folder", "name": "Folder", "parent": None, "description": ""})
            by_name["East"]["parent"] = "id-Folder"

        def root_renamed(by_name: Dict[str, Any], _: Any) -> None:
            by_name["East"]["name"] = "East (renamed by hand)"

        def a_second_root_of_the_name(_: Any, held: List[Dict[str, Any]]) -> None:
            held.append({"_id": "id-other", "name": "East", "parent": None, "description": ""})

        for change in (
            reparented_by_the_other_tree,
            root_under_a_folder,
            root_renamed,
            a_second_root_of_the_name,
        ):
            with self.subTest(change.__name__):
                self.ardoq.fetch_components.return_value = moved(change)
                marks = self.align_scoped({"Policy": {"In the west"}})
                self.assertIn("In the east", self.aligner.last_spared)
                self.assertNotIn("In the east", marks or {})

    def test_a_kind_that_was_read_is_not_spared_and_another_source_s_never_is(self):
        foreign = {
            "_id": "f1",
            "name": "Their policy",
            "description": "Source: Azure | Type: Policy",
        }
        mine = {"_id": "m1", "name": "My bucket", "description": "Source: AWS | Type: Bucket"}
        self.ardoq.fetch_components.return_value = self.existing + [foreign, mine]
        marks = self.aligner.align_workspace(
            "ws1", self.tree, "AWS", {}, NOW, unread_types=("Policy",)
        )
        self.assertEqual(marks, {"My bucket": NOW.isoformat()})
        self.assertEqual(self.aligner.last_spared, [])

    def test_a_returning_orphan_is_unmarked(self):
        self.assertEqual(self.align({"Keep 1": NOW.isoformat()}), {})

    def test_foreign_and_manual_components_are_never_candidates(self):
        foreign = owned("Azure VM", source="Azure")
        manual = {"_id": "m1", "name": "Hand-made", "description": "Added by an architect"}
        self.assertEqual(self.align({}, extra=[foreign, manual]), {})

    def test_the_iriusrisk_knowledge_base_is_never_an_orphan_of_the_threat_model_tree(self):
        # Both are pushed to one workspace. The library used to carry the tree's source,
        # so the tree's aligner tripped its breaker on it or deleted it after 7 days.
        library = [
            {
                "_id": f"lib-{i}",
                "name": f"Threat {i}",
                "description": f"About it\n\nSource: {source} | Type: {kind}",
            }
            for i, (source, kind) in enumerate(
                [
                    ("IriusRiskLibrary", "Threat"),
                    ("IriusRiskLibrary", "Countermeasure"),
                    # Written by migrations that ran before the library had its own source.
                    ("IriusRisk", "Threat"),
                    ("IriusRisk", "Weakness"),
                    ("IriusRisk", "Countermeasure"),
                ]
            )
        ]
        self.existing = [
            {**component, "description": "x\n\nSource: IriusRisk | Type: IriusRiskComponent"}
            for component in self.existing
        ]
        self.ardoq.fetch_components.return_value = self.existing + library
        week_ago = (NOW - timedelta(days=8)).isoformat()
        marks = self.aligner.align_workspace(
            "ws1", self.tree, "IriusRisk", {f"Threat {i}": week_ago for i in range(5)}, NOW
        )
        assert marks is not None
        self.assertEqual(marks, {})
        self.assertEqual(self.aligner.last_withheld, [])
        self.ardoq.delete_owned_components.assert_not_called()

    def test_a_threat_model_finding_named_like_a_library_type_is_still_the_trees(self):
        finding = {
            "_id": "f1",
            "name": "Gone finding",
            "description": "Source: IriusRisk | Type: IriusRiskThreat",
        }
        kept = [
            {**component, "description": "Source: IriusRisk | Type: IriusRiskComponent"}
            for component in self.existing
        ]
        self.ardoq.fetch_components.return_value = kept + [finding]
        marks = self.aligner.align_workspace("ws1", self.tree, "IriusRisk", {}, NOW)
        assert marks is not None
        self.assertEqual(list(marks), ["Gone finding"])

    def test_threat_intel_the_tree_no_longer_carries_is_removed_when_the_tree_owns_it(self):
        stale_cve = owned("CVE-2024-0001", source="ThreatIntel")
        self.assertEqual(self.align({}, extra=[stale_cve]), {})
        marks = self.aligner.align_workspace(
            "ws1", self.tree, "AWS", {}, NOW, also_owned=("ThreatIntel",)
        )
        assert marks is not None
        self.assertEqual(list(marks), ["CVE-2024-0001"])
        week_ago = (NOW - timedelta(days=7)).isoformat()
        self.aligner.align_workspace(
            "ws1",
            self.tree,
            "AWS",
            {"CVE-2024-0001": week_ago},
            NOW,
            also_owned=("ThreatIntel",),
        )
        self.ardoq.delete_owned_components.assert_called_once_with(
            "ws1", ["CVE-2024-0001"], ["AWS", "ThreatEngine", "ThreatIntel"]
        )

    def test_vanished_threat_intel_does_not_trip_the_sources_breaker(self):
        intel = [owned(f"CVE-2024-{i:04d}", source="ThreatIntel") for i in range(50)]
        self.ardoq.fetch_components.return_value = self.existing + intel
        marks = self.aligner.align_workspace(
            "ws1", self.tree, "AWS", {}, NOW, also_owned=("ThreatIntel",)
        )
        assert marks is not None
        self.assertEqual(len(marks), 50)
        self.assertEqual(self.aligner.last_withheld, [])

    def test_nodes_that_share_a_name_are_compared_under_the_names_they_are_pushed_with(self):
        tree = [
            make_node("flow-a", "Flow A"),
            make_node("flow-b", "Flow B"),
            make_node("in-a", "HTTP Input", 1, parent_id="flow-a"),
            make_node("in-b", "HTTP Input", 1, parent_id="flow-b"),
        ]
        self.ardoq.fetch_components.return_value = [
            owned("Flow A"),
            owned("Flow B"),
            owned("HTTP Input (Flow A)"),
            owned("HTTP Input (Flow B)"),
        ]
        marks = self.aligner.align_workspace("ws1", tree, "AWS", {}, NOW)
        assert marks is not None
        self.assertEqual(marks, {})
        pushed = self.ardoq.push_model_tree.call_args.args[0]
        self.assertEqual(
            sorted(node.name for node in pushed),
            ["Flow A", "Flow B", "HTTP Input (Flow A)", "HTTP Input (Flow B)"],
        )

    def test_retired_threat_engine_components_are_removed_without_tripping_the_breaker(self):
        stray = [owned(f"Threatens: Keep {i}", source="ThreatEngine") for i in range(10)]
        marks = self.align({}, extra=stray)
        self.assertEqual(len(marks), 10)
        week_ago = (NOW - timedelta(days=7)).isoformat()
        self.align(dict.fromkeys(marks, week_ago), extra=stray)
        names = self.ardoq.delete_owned_components.call_args.args[1]
        self.assertEqual(len(names), 10)

    def test_the_breaker_withholds_deletion_and_keeps_the_marks(self):
        self.tree = self.tree[:7]  # 3 of 10 own components newly missing: 30% > 20%
        week_ago = (NOW - timedelta(days=8)).isoformat()
        given = {"Old": week_ago}
        with self.assertLogs("ardoq_sync.audit", "INFO") as audit:
            marks = self.align(given, extra=[owned("Old")])
        self.assertEqual(marks, given)
        self.ardoq.delete_owned_components.assert_not_called()
        events = [json.loads(r.getMessage())["event"] for r in audit.records]
        self.assertIn("aligner.deletion_breaker.tripped", events)

    def test_a_tripped_breaker_names_what_it_held_back(self):
        self.tree = self.tree[:7]
        with self.assertLogs("ardoq_sync.audit", "INFO"):
            self.align({})
        self.assertEqual(self.aligner.last_withheld, ["Keep 7", "Keep 8", "Keep 9"])
        self.tree = [make_node(f"n{i}", f"Keep {i}") for i in range(10)]
        self.align({})
        self.assertEqual(self.aligner.last_withheld, [])

    def test_an_accepted_removal_is_deleted_after_the_grace_period(self) -> None:
        self.tree = self.tree[:7]
        with self.assertLogs("ardoq_sync.audit", "INFO"):
            marks = self.align({})
        state: Dict[str, Any] = {
            "aligner_orphans": {"ws1|AWS": marks},
            "aligner_withheld": {"ws1|AWS": {"names": self.aligner.last_withheld}},
        }
        self.assertEqual(accept_withheld_orphans(state, "ws1", "AWS", NOW), 3)
        self.assertEqual(state["aligner_withheld"], {})
        accepted = state["aligner_orphans"]["ws1|AWS"]
        self.assertEqual(sorted(accepted), ["Keep 7", "Keep 8", "Keep 9"])
        marks = self.align(accepted)  # marked now, so the breaker no longer trips
        self.assertEqual(self.aligner.last_withheld, [])
        self.ardoq.delete_owned_components.assert_not_called()
        self.align(marks, now=NOW + timedelta(days=7))
        self.assertEqual(
            self.ardoq.delete_owned_components.call_args.args[1], ["Keep 7", "Keep 8", "Keep 9"]
        )

    def test_accepting_with_nothing_withheld_changes_nothing(self):
        state = {"aligner_orphans": {"ws1|AWS": {"A": "x"}}}
        self.assertEqual(accept_withheld_orphans(state, "ws1", "AWS", NOW), 0)
        self.assertEqual(
            accept_withheld_orphans(
                {"aligner_withheld": {"ws1|AWS": {"names": "bad"}}}, "ws1", "AWS", NOW
            ),
            0,
        )
        self.assertEqual(state, {"aligner_orphans": {"ws1|AWS": {"A": "x"}}})

    def test_accepting_keeps_an_earlier_mark(self):
        state: Dict[str, Any] = {
            "aligner_orphans": {"ws1|AWS": {"A": "2026-01-01T00:00:00+00:00"}},
            "aligner_withheld": {"ws1|AWS": {"names": ["A", "B"]}},
        }
        accept_withheld_orphans(state, "ws1", "AWS", NOW)
        self.assertEqual(
            state["aligner_orphans"]["ws1|AWS"],
            {"A": "2026-01-01T00:00:00+00:00", "B": NOW.isoformat()},
        )

    def test_a_failed_deletion_keeps_the_mark_for_the_next_run(self):
        self.ardoq.delete_owned_components.side_effect = APIError("down")
        week_ago = (NOW - timedelta(days=7)).isoformat()
        self.assertEqual(self.align({"Gone": week_ago}, extra=[owned("Gone")]), {"Gone": week_ago})

    def test_a_failed_push_changes_no_marks(self):
        self.ardoq.push_model_tree.side_effect = APIError("rejected")
        given = {"Gone": (NOW - timedelta(days=9)).isoformat()}
        self.assertEqual(self.align(given, extra=[owned("Gone")]), given)
        self.ardoq.delete_owned_components.assert_not_called()

    def test_an_exchange_swap_during_a_tripped_breaker_does_not_bypass_the_breaker(self):
        from ardoq_sync.models import CALM_UNIQUE_ID_FIELD, ELEMENT_NODE_ID_PREFIX
        from ardoq_sync.sync.calm_identity import Rename

        # 3 of 11 components go missing (27.3% > 20%), while retired v1 swaps into v2's old name.
        existing = [
            *(owned(f"Keep {i}") for i in range(8)),
            owned("Drop 0"),
            owned("Drop 1"),
            owned("Payments API"),
            owned("Payments API Next"),
        ]
        self.ardoq.fetch_components.return_value = existing
        self.ardoq.rename_calm_components.return_value = [
            Rename("c1", "Payments API", "Payments API Next"),
            Rename("c2", "Payments API Next", "Payments API"),
        ]
        tree = [
            *(make_node(f"n{i}", f"Keep {i}") for i in range(8)),
            make_node(
                f"{ELEMENT_NODE_ID_PREFIX}v2",
                "Payments API",
                extra_fields={CALM_UNIQUE_ID_FIELD: "v2"},
            ),
        ]
        with self.assertLogs("ardoq_sync.audit", "INFO"):
            marks = self.aligner.align_workspace("ws1", tree, "AWS", {}, NOW)
        # "Payments API Next" is still held on Primary by c1, so it must NOT enter marks
        # and dilute the 20% breaker on the next run.
        self.assertEqual(marks, {})
        self.assertEqual(self.aligner.last_withheld, ["Drop 0", "Drop 1", "Payments API Next"])

    def test_an_empty_tree_says_whether_the_source_holds_anything(self):
        self.ardoq.fetch_components.return_value = [owned("bucket")]
        with self.assertLogs("ardoq_sync.sync.aligner.ModelAligner", "WARNING"):
            self.assertIsNone(self.aligner.align_workspace("ws1", [], "AWS", None, NOW))
        self.assertFalse(self.aligner.last_source_absent)
        self.ardoq.delete_components.assert_not_called()
        # Another source's component is not this source's.
        self.ardoq.fetch_components.return_value = [owned("repo", source="GitHub")]
        self.aligner.align_workspace("ws1", [], "AWS", None, NOW)
        self.assertTrue(self.aligner.last_source_absent)
        # A tree that was pushed says nothing about an empty read.
        self.aligner.align_workspace("ws1", [make_node("n1", "App")], "AWS", None, NOW)
        self.assertFalse(self.aligner.last_source_absent)

    def test_empty_tree_still_reconciles_carried_secondary_orphans(self):
        self.ardoq.fetch_components.return_value = []
        marks = self.aligner.align_workspace("ws1", [], "AWS", {}, NOW)
        self.assertEqual(marks, {})
        self.ardoq.reconcile_carried_orphans.assert_called_once_with(
            "ws1", set(), ["AWS", "ThreatEngine"]
        )


class TestEmptyTree(ConfigSandbox):
    """A source that returned no tree, pushed to two environments: what it
    could not list is spared in both, and only what it read may go."""

    LINE = "Not read since 2026-11-01."

    def setUp(self) -> None:
        super().setUp()
        self.prod, self.uat = MagicMock(), MagicMock()
        Config.ARDOQ_ENVIRONMENTS = {
            4: {"url": "https://prod.ardoq.test", "token": "t", "org_label": None},
            3: {"url": "https://uat.ardoq.test", "token": "t", "org_label": None},
        }
        with patch("ardoq_sync.sync.multi_client.ArdoqClient", side_effect=[self.prod, self.uat]):
            self.aligner = ModelAligner(ArdoqMultiClient(FakeFlags()))
        self.policies = [typed(f"Policy {i}", "Policy") for i in range(10)]

    def empty(
        self, held: Sequence[Dict[str, Any]], marks: Dict[str, str], day: int, unread: Sequence[str]
    ) -> Dict[str, str]:
        self.prod.fetch_components.return_value = list(held)
        # A source that owns nothing logs only its audit events, so any logger counts.
        with self.assertLogs(level="INFO"):
            updated = self.aligner.align_workspace(
                "ws1",
                [],
                "AWS",
                marks,
                NOW + timedelta(days=day),
                unread_types=unread,
                unread_lines={kind: self.LINE for kind in unread},
            )
        assert updated is not None
        return updated

    def test_what_it_could_not_list_is_spared_and_what_it_read_goes(self) -> None:
        week_ago = (NOW - timedelta(days=7)).isoformat()
        held = [*self.policies, typed("Gone", "Bucket")]
        # A policy marked a week ago, and a name the primary no longer holds
        # that another environment may: neither is judged while the kind is
        # unread; the bucket, of a kind that was read, is marked.
        marks = self.empty(held, {"Policy 0": week_ago, "Lost": week_ago}, 0, ["Policy"])
        names = [f"Policy {i}" for i in range(10)]
        self.assertEqual(self.aligner.last_spared, sorted(names))
        self.assertEqual(self.aligner.last_withheld, [])
        self.assertEqual(marks, {"Policy 0": week_ago, "Lost": week_ago, "Gone": NOW.isoformat()})
        for environment in (self.prod, self.uat):
            environment.mark_unread_components.assert_called_once_with(
                "ws1", sorted(names), "AWS", {"Policy": self.LINE}
            )
            environment.delete_owned_components.assert_not_called()
        # Still refused once the bucket's grace period is over: it goes from
        # both environments, and nothing of the unread kind does.
        marks = self.empty(held, marks, 8, ["Policy"])
        self.assertEqual(marks, {"Policy 0": week_ago, "Lost": week_ago})
        for environment in (self.prod, self.uat):
            environment.delete_owned_components.assert_called_once_with(
                "ws1", ["Gone"], ["AWS", "ThreatEngine"]
            )

    def test_a_source_that_owns_nothing_keeps_a_marked_name_of_a_refused_kind(self) -> None:
        # The primary holds nothing of the source's; a secondary environment
        # may still hold the marked name, of the kind that cannot be listed.
        day_ago = (NOW - timedelta(days=1)).isoformat()
        for day in (8, 9):
            marks = self.empty([], {"P0": day_ago}, day, ["Policy"])
            self.assertEqual(marks, {"P0": day_ago})
        for environment in (self.prod, self.uat):
            environment.delete_owned_components.assert_not_called()
        # Once a run refuses nothing and the grace period is over, it goes.
        marks = self.empty([], marks, 10, [])
        self.assertEqual(marks, {})
        for environment in (self.prod, self.uat):
            environment.delete_owned_components.assert_called_once_with(
                "ws1", ["P0"], ["AWS", "ThreatEngine"]
            )

    def test_what_holds_a_spared_component_is_neither_marked_nor_asked_to_go(self) -> None:
        # The policies hang under a folder of a kind that was read, under a
        # region: both hold what is spared, at any depth.
        region = typed("Region", "Region")
        folder = {**typed("Folder", "Bucket"), "parent": "id-Region"}
        held = [region, folder, *({**policy, "parent": "id-Folder"} for policy in self.policies)]
        for day in (0, 8, 16):
            marks = self.empty(held, {}, day, ["Policy"])
            self.assertEqual(marks, {}, day)
            self.assertEqual(self.aligner.last_spared, sorted(f"Policy {i}" for i in range(10)))
        for environment in (self.prod, self.uat):
            environment.delete_owned_components.assert_not_called()

    def test_a_read_of_an_untold_type_spares_everything_and_keeps_every_mark(self) -> None:
        # The source read something whose type it could not tell: any of its
        # components may be what the read lacks, so none is marked or asked
        # to go, and every mark keeps its day, past the grace period too.
        long_ago = (NOW - timedelta(days=10)).isoformat()
        held = [*self.policies, typed("Bucket 1", "Bucket")]
        for owned in (held, []):
            marks = {"Gone": long_ago, "Policy 0": long_ago}
            self.prod.fetch_components.return_value = list(owned)
            updated = self.aligner.align_workspace(
                "ws1", [], "AWS", dict(marks), NOW, every_type_unread=True
            )
            self.assertEqual(updated, marks, len(owned))
            self.assertEqual(self.aligner.last_spared, sorted(c["name"] for c in owned), len(owned))
            for environment in (self.prod, self.uat):
                environment.delete_owned_components.assert_not_called()

    def test_a_decommissioned_source_s_components_are_all_orphans(self) -> None:
        held = [*self.policies, typed("Gone", "Bucket")]
        marks = self.empty(held, {}, 0, [])
        # Every one went at once: the breaker holds them back and names them.
        self.assertEqual(marks, {})
        self.assertEqual(self.aligner.last_spared, [])
        self.assertEqual(
            self.aligner.last_withheld, sorted(["Gone", *(f"Policy {i}" for i in range(10))])
        )
        for environment in (self.prod, self.uat):
            environment.mark_unread_components.assert_not_called()
            environment.delete_owned_components.assert_not_called()


def left_events(records: Sequence[logging.LogRecord]) -> List[Dict[str, Any]]:
    """The ``aligner.orphans.left`` audit events among ``records``."""
    events = [
        json.loads(record.getMessage()) for record in records if record.name == "ardoq_sync.audit"
    ]
    return [event for event in events if event["event"] == "aligner.orphans.left"]


def about(source: str, resource_type: str) -> str:
    return f"About it\n\nSource: {source} | Type: {resource_type}"


class TestDeletedInEveryEnvironment(ConfigSandbox):
    """Two environments over the fake Ardoq, each with components of its own.
    Each environment's Ardoq judges its own components one by one, and deletes
    none that holds one it keeps: what the aligner says it deleted, the marks it
    keeps and the kinds it says went hold in both."""

    def setUp(self) -> None:
        super().setUp()
        Config.TYPE_REGISTRY = {}
        Config.ATTRIBUTE_REGISTRY = {}
        Config.ATTRIBUTE_REGISTRY_DEFAULTS = frozenset()
        Config.ARDOQ_COMPONENT_TYPE_ID = "ct-general"
        Config.ARDOQ_FALLBACK_COMPONENT_TYPE_ID = "ct-general"
        Config.ARDOQ_REFERENCE_TYPE_CONTAINS = "Contains"
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        Config.ARDOQ_ENVIRONMENTS = {
            4: {"url": BASE_URL, "token": "t", "org_label": None},
            3: {"url": BASE_URL, "token": "t", "org_label": None},
        }
        self.build()

    def build(self) -> None:
        self.prod, self.uat = FakeArdoq(), FakeArdoq()
        self.ws = self.prod.create_workspace("AWS")
        self.assertEqual(self.uat.create_workspace("AWS"), self.ws)
        self.connect()
        self.marks: Dict[str, str] = {}

    def connect(self, drifted: Sequence[int] = ()) -> None:
        """A run's clients over the two environments, carrying ``drifted`` from
        the run before, as a run's start does."""
        clients = [
            ArdoqClient(base_url_override=BASE_URL, token_override="t", session=fake_session(s))
            for s in (self.prod, self.uat)
        ]
        with patch("ardoq_sync.sync.multi_client.ArdoqClient", side_effect=clients):
            self.multi = ArdoqMultiClient(FakeFlags())
        self.multi.carry_drift(drifted)
        self.aligner = ModelAligner(self.multi)

    def next_run(self) -> None:
        """The next run, carrying what this one, a full run, recorded as drifted."""
        self.connect(self.multi.drifted_environments(full_run=True))

    @staticmethod
    def tree(*names: str) -> List[ResourceNode]:
        keep = [
            make_node(f"k{i}", f"Keep {i}", source="AWS", resource_type="Bucket") for i in range(10)
        ]
        nodes = [make_node("r", "Region", source="AWS", resource_type="Region")]
        nodes += [
            make_node(name, name, 1, "AWS", parent_id="r", resource_type="Bucket") for name in names
        ]
        return [*keep, *nodes] if names else keep

    def put(
        self,
        component_id: str,
        name: str,
        parent: Optional[str],
        description: str,
        *servers: FakeArdoq,
    ) -> None:
        for server in servers or (self.prod, self.uat):
            above = parent
            if parent is not None and parent not in server.components:
                found = server.component_named(self.ws, parent)
                above = None if found is None else str(found["_id"])
            server.components[component_id] = {
                "_id": component_id,
                "name": name,
                "typeId": "ct-general",
                "parent": above,
                "description": description,
                "rootWorkspace": self.ws,
            }

    def align(
        self, day: int, nodes: Sequence[ResourceNode], unread: Sequence[str] = ()
    ) -> Dict[str, str]:
        with self.assertLogs("ardoq_sync.sync.aligner", level="INFO") as logs:
            updated = self.aligner.align_workspace(
                self.ws,
                list(nodes),
                "AWS",
                self.marks,
                NOW + timedelta(days=day),
                unread_types=tuple(unread),
                unread_lines={kind: "Not read." for kind in unread} or None,
            )
        assert updated is not None
        self.marks = updated
        self.said = "\n".join(logs.output)
        return updated

    def owned_by(self, server: FakeArdoq, name: str, source: str = "AWS") -> List[str]:
        return sorted(
            str(c["_id"])
            for c in server.components_in(self.ws)
            if c.get("name") == name and owner_of(c.get("description")) == source
        )

    def test_what_a_secondary_keeps_keeps_its_mark_and_is_not_said_deleted(self) -> None:
        self.align(0, self.tree("Folder"))
        # A person's note under the region, in the secondary environment alone.
        self.put("note", "Note", "Region", "A person's note", self.uat)
        day_one = (NOW + timedelta(days=1)).isoformat()
        self.assertEqual(self.align(1, self.tree()), {"Folder": day_one, "Region": day_one})
        # Due: the primary deletes both; the secondary keeps the region for the
        # note under it, so the region keeps its mark and its day, and only the
        # folder is said to be deleted.
        self.assertEqual(self.align(8, self.tree()), {"Region": day_one})
        self.assertIn("deleted 1 AWS orphan(s) missing for 7 days", self.said)
        self.assertIn("1 AWS orphan(s) due are left where each holds a component", self.said)
        self.assertIn("in UAT; they keep their mark until it goes: Region (UAT)", self.said)
        self.assertEqual(self.aligner.last_deleted, {"Bucket": ["Folder"]})
        self.assertEqual(self.owned_by(self.prod, "Region"), [])
        self.assertEqual(len(self.owned_by(self.uat, "Region")), 1)
        self.assertEqual(self.owned_by(self.uat, "Folder"), [])
        for day in (9, 30):
            self.assertEqual(self.align(day, self.tree()), {"Region": day_one}, day)
            self.assertNotIn("orphan(s) missing for", self.said)
            self.assertEqual(self.aligner.last_deleted, {})
        # Once the note goes, so does the region, and its mark with it.
        del self.uat.components["note"]
        self.assertEqual(self.align(31, self.tree()), {})
        self.assertIn("deleted 1 AWS orphan(s) missing for 7 days", self.said)
        self.assertEqual(self.owned_by(self.uat, "Region"), [])

    def test_what_the_catch_up_of_drift_must_leave_is_asked_again_until_it_goes(self) -> None:
        self.align(0, self.tree("Folder"))
        self.put("note", "Note", "Region", "A person's note", self.uat)
        self.align(1, self.tree())
        # The secondary cannot be reached on the day the orphans are due: the
        # primary deletes them, the marks go, and the secondary is drifted.
        uat_client = dict(self.multi._clients)[3]
        with (
            patch.object(uat_client, "delete_owned_components", side_effect=APIError("down")),
            patch("ardoq_sync.sync.multi_client.time.sleep"),
            self.assertLogs("ardoq_sync.sync.multi_client", level="WARNING"),
        ):
            self.assertEqual(self.align(8, self.tree()), {})
        self.assertEqual(self.multi.drifted_environments(full_run=True), [3])
        # Caught up, it deletes the folder and must leave the region for the
        # note under it: it says so, and stays drifted after a full run.
        self.next_run()
        with self.assertLogs("ardoq_sync.sync.multi_client", level="WARNING") as logs:
            self.align(9, self.tree())
        self.assertIn(
            "UAT keeps 1 orphan(s) in workspace 'ws-1' that its catch-up could not delete",
            "\n".join(logs.output),
        )
        self.assertEqual(self.owned_by(self.uat, "Folder"), [])
        self.assertEqual(len(self.owned_by(self.uat, "Region")), 1)
        self.assertEqual(self.multi.drifted_environments(full_run=True), [3])
        self.next_run()
        self.align(10, self.tree())
        self.assertEqual(self.multi.drifted_environments(full_run=True), [3])
        # Once the note goes, the next run's catch-up deletes the region, and a
        # full run levels the secondary.
        del self.uat.components["note"]
        self.next_run()
        self.align(11, self.tree())
        self.assertEqual(self.owned_by(self.uat, "Region"), [])
        self.assertEqual(self.multi.drifted_environments(full_run=True), [])

    def test_a_person_the_catch_up_must_leave_is_counted_and_never_named(self) -> None:
        def hidden() -> List[ResourceNode]:
            nodes = self.tree()
            for node in nodes:
                node.extra_fields[NAMES_HIDDEN_FIELD] = True
            return nodes

        def align(day: int) -> str:
            with self.assertLogs("ardoq_sync", level="INFO") as logs:
                self.align(day, hidden())
            return "\n".join([*logs.output, self.said])

        self.align(0, hidden())
        # A person's component of the source, keyed, with a person's note under
        # it in the secondary environment alone.
        self.put("p-1", "jane.doe", None, keyed_description(about("AWS", "User"), "id-1"))
        self.put("note", "Note", "p-1", "A person's note", self.uat)
        said = [align(1)]
        uat_client = dict(self.multi._clients)[3]
        with (
            patch.object(uat_client, "delete_owned_components", side_effect=APIError("down")),
            patch("ardoq_sync.sync.multi_client.time.sleep"),
        ):
            said.append(align(8))
        self.assertEqual(self.owned_by(self.prod, "jane.doe"), [])
        # Caught up on each later run, the secondary must leave the person for
        # the note: it is counted, and its name is in no line of any run.
        for day in (9, 10):
            self.next_run()
            said.append(align(day))
            self.assertIn(
                "UAT keeps 1 orphan(s) in workspace 'ws-1' that its catch-up could not delete, "
                "as each holds a component that stays there or is a duplicate that is kept; it "
                "stays drifted and is caught up "
                "again next run.",
                said[-1],
            )
            self.assertEqual(self.owned_by(self.uat, "jane.doe"), ["p-1"])
            self.assertEqual(self.multi.drifted_environments(full_run=True), [3])
        del self.uat.components["note"]
        self.next_run()
        said.append(align(11))
        self.assertEqual(self.owned_by(self.uat, "jane.doe"), [])
        self.assertEqual(self.multi.drifted_environments(full_run=True), [])
        for day, text in zip((1, 8, 9, 10, 11), said, strict=True):
            self.assertNotIn("jane", text, day)

    def test_of_two_components_that_share_a_due_name_the_free_one_goes(self) -> None:
        self.align(0, self.tree())
        # Two buckets named Folder: one under Region A holds a policy, of a kind
        # this source could not list; the other, under Region B, holds nothing.
        self.put("ra", "Region A", None, about("AWS", "Region"))
        self.put("fa", "Folder", "ra", about("AWS", "Bucket"))
        self.put("p0", "P0", "fa", about("AWS", "Policy"))
        self.put("rb", "Region B", None, about("AWS", "Region"))
        self.put("fb", "Folder", "rb", about("AWS", "Bucket"))
        day_one = (NOW + timedelta(days=1)).isoformat()
        # Only Region A holds the policy whatever it is called: it is kept with
        # it, and the name Folder, carried by one that does not, is judged.
        marks = self.align(1, self.tree(), ["Policy"])
        self.assertIn("1 AWS component(s) that hold a spared one are kept", self.said)
        self.assertEqual(self.aligner.last_spared, ["P0"])
        self.assertEqual(marks, {"Folder": day_one, "Region B": day_one})
        # Due, the free Folder goes with Region B; the other stays for the
        # policy it holds, so the name keeps its mark and its day.
        marks = self.align(8, self.tree(), ["Policy"])
        self.assertEqual(marks, {"Folder": day_one})
        self.assertEqual(self.aligner.last_deleted, {"Region": ["Region B"]})
        for server in (self.prod, self.uat):
            self.assertEqual(self.owned_by(server, "Folder"), ["fa"])
            self.assertEqual(self.owned_by(server, "Region B"), [])
            self.assertEqual(self.owned_by(server, "P0"), ["p0"])
        # Now every Folder holds the policy: the name is kept with it, marked
        # as it was, and asked to go nowhere.
        self.assertEqual(self.align(9, self.tree(), ["Policy"]), {"Folder": day_one})
        self.assertEqual(self.aligner.last_deleted, {})
        # Read and still lacking it, the policy is marked; once it is due, all go.
        day_ten = (NOW + timedelta(days=10)).isoformat()
        marks = self.align(10, self.tree())
        self.assertEqual(marks, {"Folder": day_one, "P0": day_ten, "Region A": day_ten})
        self.assertEqual(self.align(17, self.tree()), {})
        for server in (self.prod, self.uat):
            for name in ("Region A", "Folder", "P0"):
                self.assertEqual(self.owned_by(server, name), [], name)

    def test_another_source_s_namesake_that_holds_a_spared_one_keeps_nothing(self) -> None:
        region = make_node("r", "Region", source="AWS", resource_type="Region")
        bucket = make_node("b0", "B0", 1, "AWS", parent_id="r", resource_type="Bucket")
        self.align(0, [region, bucket, *self.policies()])
        # An Azure network under the region, named as the AWS bucket the tree
        # will lose, holds an AWS policy; another, of a name of its own, holds a
        # second. Both policies are of the kind the empty tree could not list.
        self.put("az", "B0", "Region", about("Azure", "VNet"))
        self.put("p98", "P98", "az", about("AWS", "Policy"))
        self.put("vnet", "VNet A", "Region", about("Azure", "VNet"))
        self.put("p99", "P99", "vnet", about("AWS", "Policy"))
        day_one = (NOW + timedelta(days=1)).isoformat()
        self.assertEqual(self.align(1, [], ["Policy"]), {"B0": day_one})
        # Only the region is the source's and holds a spared policy.
        self.assertIn("1 AWS component(s) that hold a spared one are kept", self.said)
        self.assertEqual(self.align(8, [], ["Policy"]), {})
        self.assertEqual(self.aligner.last_deleted, {"Bucket": ["B0"]})
        for server in (self.prod, self.uat):
            self.assertEqual(self.owned_by(server, "B0"), [])
            self.assertEqual(self.owned_by(server, "B0", "Azure"), ["az"])
            self.assertEqual(self.owned_by(server, "P98"), ["p98"])
            self.assertEqual(len(self.owned_by(server, "Region")), 1)

    @staticmethod
    def policies() -> List[ResourceNode]:
        return [
            make_node(f"p{i}", f"P{i}", 1, "AWS", parent_id="r", resource_type="Policy")
            for i in range(10)
        ]

    def test_what_is_said_deleted_is_gone_everywhere_and_what_is_left_keeps_its_mark(
        self,
    ) -> None:
        # Seeded forests of components of this source, of the retired one it
        # still owns, of its findings, of another source and made by hand, with
        # notes in either environment alone. Every name of the source's is
        # marked, eight days ago or one.
        kinds = [
            ("AWS", "Region"),
            ("AWS", "Bucket"),
            ("ThreatEngine", "Threat"),
            ("Azure", "VNet"),
            ("AWS security findings", "Finding"),
            (None, None),
        ]
        owners = {"AWS", *RETIRED_SOURCES}
        rng = random.Random(64064)  # noqa: S311 - a fixed seed for repeatable forests
        due_since = (NOW - timedelta(days=8)).isoformat()
        recent = (NOW - timedelta(days=1)).isoformat()
        for case in range(120):
            self.build()
            self.align(-30, self.tree())
            ids: List[str] = []
            for i in range(rng.randint(3, 14)):
                source, kind = rng.choice(kinds)
                name = rng.choice([f"n{n}" for n in range(9)])
                if source == "AWS security findings":
                    name = f"f{i}"
                parent = rng.choice([None, *ids]) if ids else None
                description = about(source, str(kind)) if source else "A person's note"
                self.put(f"c{i}", name, parent, description)
                ids.append(f"c{i}")
            for server, other in ((self.prod, "uat"), (self.uat, "prod")):
                if rng.random() < 0.5:
                    self.put(f"note-{other}", "Note", rng.choice(ids), "A note", server)
            held = {
                str(c["name"])
                for c in self.prod.components_in(self.ws)
                if owner_of(c.get("description")) in owners
                and not str(c["name"]).startswith("Keep")
            }
            self.marks = {n: due_since if rng.random() < 0.7 else recent for n in sorted(held)}
            marked = dict(self.marks)
            marks = self.align(0, self.tree())
            deleted: Set[str] = set()
            for name, since in marked.items():
                left = any(self.owned_by(s, name, o) for s in (self.prod, self.uat) for o in owners)
                if since == due_since and not left:
                    deleted.add(name)
                    self.assertNotIn(name, marks, (case, name))
                else:
                    self.assertEqual(marks.get(name), since, (case, name))
            said = {n for names in self.aligner.last_deleted.values() for n in names}
            self.assertEqual(said, deleted, case)
            if deleted:
                self.assertIn(f"deleted {len(deleted)} AWS orphan(s)", self.said, case)
            else:
                self.assertNotIn("orphan(s) missing for", self.said, case)


class TestDeletedByKind(unittest.TestCase):
    """What the aligner says it deleted is said by resource type, so that a
    record of one type is never taken for a component of another of its name."""

    @staticmethod
    def typed(name: str, resource_type: Optional[str]) -> Dict[str, Any]:
        line = f"\n\nSource: AWS | Type: {resource_type}" if resource_type else ""
        return {"_id": f"id-{name}", "name": name, "description": f"About it{line}"}

    def test_a_component_is_said_deleted_as_its_description_types_it(self):
        existing = [self.typed("dup", "Subnet"), self.typed("keep", "Firewall")]
        listed = {"Firewall": ["keep"]}
        self.assertEqual(deleted_by_kind(["dup"], existing, listed), {"Subnet": ["dup"]})

    def test_a_name_ardoq_no_longer_holds_is_said_of_every_type_listed_whole(self):
        listed = {"Firewall": ["other"], "Subnet": []}
        self.assertEqual(
            deleted_by_kind(["gone"], [], listed), {"Firewall": ["gone"], "Subnet": ["gone"]}
        )
        self.assertEqual(deleted_by_kind(["gone"], [], {}), {})

    def test_a_type_still_known_by_the_name_under_its_parent_is_left_out(self):
        existing = [self.typed("gone (Firewall (AWS (us-west-1)))", "Firewall")]
        listed: Dict[str, List[str]] = {"Firewall": [], "Subnet": []}
        self.assertEqual(deleted_by_kind(["gone"], existing, listed), {"Subnet": ["gone"]})
        untyped = [self.typed("gone (somewhere)", None)]
        self.assertEqual(deleted_by_kind(["gone"], untyped, listed), {})
        # A namesake that only starts like the name takes nothing from it.
        near = [self.typed("gone2 (Firewall (AWS (us-west-1)))", "Firewall")]
        self.assertEqual(
            deleted_by_kind(["gone"], near, listed), {"Firewall": ["gone"], "Subnet": ["gone"]}
        )

    def test_the_aligner_reports_what_it_deleted_by_type(self):
        ardoq = MagicMock()
        aligner = ModelAligner(one_environment(ardoq))
        week_ago = (NOW - timedelta(days=7)).isoformat()
        ardoq.fetch_components.return_value = [
            owned("Keep"),
            {**owned("dup"), "description": "About it\n\nSource: AWS | Type: Subnet"},
        ]
        aligner.align_workspace(
            "ws1",
            [make_node("n", "Keep")],
            "AWS",
            {"dup": week_ago, "lost": week_ago},
            NOW,
            listed_whole={"Firewall": []},
        )
        self.assertEqual(aligner.last_deleted, {"Firewall": ["lost"], "Subnet": ["dup"]})

    def test_another_source_s_namesake_is_not_said_deleted(self):
        ardoq = MagicMock()
        ardoq.delete_owned_components.return_value = []
        aligner = ModelAligner(one_environment(ardoq))
        week_ago = (NOW - timedelta(days=7)).isoformat()
        ardoq.fetch_components.return_value = [
            owned("Keep"),
            {**owned("dup"), "description": "About it\n\nSource: AWS | Type: Subnet"},
            {
                **owned("dup", "Azure", "az"),
                "description": "About it\n\nSource: Azure | Type: VNet",
            },
            {"_id": "note", "name": "dup", "description": "A person's note"},
        ]
        aligner.align_workspace("ws1", [make_node("n", "Keep")], "AWS", {"dup": week_ago}, NOW)
        # Azure's VNet of the name was neither asked to go nor deleted.
        self.assertEqual(aligner.last_deleted, {"Subnet": ["dup"]})


if __name__ == "__main__":
    unittest.main()


class TestForeignNames(unittest.TestCase):
    """A node whose name another source's component, or a hand-made
    one, held took that component over by the name upsert, and was deleted with the
    node's source later."""

    def setUp(self):
        self.ardoq = MagicMock()
        self.aligner = ModelAligner(one_environment(self.ardoq))

    def push(
        self, existing: List[Dict[str, Any]], nodes: List[ResourceNode], source: str = "GitHub"
    ) -> List[str]:
        self.ardoq.fetch_components.return_value = existing
        self.aligner.align_workspace("ws1", nodes, source, {}, NOW)
        return [n.name for n in self.ardoq.push_model_tree.call_args.args[0]]

    def test_another_sources_component_is_never_taken_over(self):
        crown = owned("Payments", source="ServiceNow")
        names = self.push([crown], [make_node("gh-1", "Payments", source="GitHub")])
        self.assertEqual(names, ["Payments (GitHub)"])

    def test_a_hand_made_component_is_never_taken_over(self):
        manual = {"_id": "m1", "name": "Payments", "description": "Drawn by an architect"}
        names = self.push([manual], [make_node("gh-1", "Payments", source="GitHub")])
        self.assertEqual(names, ["Payments (GitHub)"])

    def test_the_sources_own_and_its_old_catalogue_items_keep_their_names(self):
        mine = owned("Repo A", source="GitHub")
        legacy = {"_id": "l1", "name": "Repo B", "description": "Synced from GitHub. Type: x"}
        nodes = [
            make_node("a", "Repo A", source="GitHub"),
            make_node("b", "Repo B", source="GitHub"),
        ]
        self.assertEqual(self.push([mine, legacy], nodes), ["Repo A", "Repo B"])

    def test_the_qualified_name_is_stable_across_runs(self):
        crown = owned("Payments", source="ServiceNow")
        ours = owned("Payments (GitHub)", source="GitHub")
        names = self.push([crown, ours], [make_node("gh-1", "Payments", source="GitHub")])
        self.assertEqual(names, ["Payments (GitHub)"])

    def test_a_qualified_name_held_by_yet_another_source_gets_a_digest(self):
        taken = [owned("Payments", source="ServiceNow"), owned("Payments (GitHub)", source="AWS")]
        (name,) = self.push(taken, [make_node("gh-1", "Payments", source="GitHub")])
        self.assertRegex(name, r"^Payments \(GitHub\) \[[0-9a-f]{8}\]$")
        self.assertEqual(component_owner("Synced from Azure. Type: VM"), "Azure")
        self.assertIsNone(component_owner("Drawn by hand"))

    def test_duplicate_name_held_by_both_foreign_and_own_component_is_still_qualified(self):
        # Order-independent: even when our own component comes last in existing, the
        # foreign component sharing "Payments" keeps "Payments" treated as foreign.
        existing = [
            owned("Payments", source="ServiceNow"),
            owned("Payments", source="GitHub"),
        ]
        names = self.push(existing, [make_node("gh-1", "Payments", source="GitHub")])
        self.assertEqual(names, ["Payments (GitHub)"])


class TestTheDestinationIsAskedThroughItsProtocol(ConfigSandbox):
    """The aligner calls what ``ArdoqTarget`` declares and looks nothing up by
    name (ADR 0066), so every destination answers all of it."""

    MEMBERS = (
        "fetch_components",
        "push_model_tree",
        "delete_owned_components",
        "rename_calm_components",
        "settle_renames",
        "record_places",
        "held_as_modelled",
        "stored_forms",
        "mark_unread_components",
        "reconcile_carried_orphans",
    )

    def setUp(self) -> None:
        super().setUp()
        Config.ARDOQ_COMPONENT_TYPE_ID = "ct-default"
        Config.ARDOQ_FALLBACK_COMPONENT_TYPE_ID = "ct-general"
        Config.ARDOQ_REFERENCE_TYPE_CONTAINS = "Contains"
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        self.server = FakeArdoq()
        self.ws = self.server.create_workspace("Estate")
        self.client = ArdoqClient(
            base_url_override=BASE_URL, token_override="t", session=fake_session(self.server)
        )

    def test_the_protocol_declares_what_the_aligner_calls_and_each_client_has_it(self) -> None:
        declared = {name for name in vars(ArdoqTarget) if not name.startswith("_")}
        self.assertEqual(declared, set(self.MEMBERS))
        for client in (ArdoqClient, ArdoqMultiClient):
            for name in self.MEMBERS:
                with self.subTest(client=client.__name__, member=name):
                    self.assertTrue(callable(vars(client).get(name)))
        # Held to the protocol by the type check too.
        target: ArdoqTarget = self.client
        self.assertIs(ModelAligner(target).ardoq, self.client)

    def test_one_environment_holds_each_component_under_its_own_name(self) -> None:
        nodes = [make_node("a", "Alpha"), make_node("b", "Beta")]
        self.client.push_model_tree(nodes, self.ws)
        held = self.client.held_as_modelled(self.ws, nodes)
        self.assertEqual(held, self.client.fetch_components(self.ws))
        self.assertEqual(sorted(component["name"] for component in held), ["Alpha", "Beta"])
        self.assertEqual(
            self.client.stored_forms(["Alpha", "Beta"], self.ws),
            {"Alpha": {"Alpha"}, "Beta": {"Beta"}},
        )
        self.assertEqual(self.client.stored_forms([], self.ws), {})

    def test_one_environment_has_no_delete_to_catch_up_and_sends_nothing(self) -> None:
        self.client.push_model_tree([make_node("a", "Alpha")], self.ws)
        before = (len(self.server.batch_requests), self.server.components_in(self.ws))
        self.client.reconcile_carried_orphans(self.ws, set(), ["Source"], ["Other"])
        self.client.reconcile_carried_orphans(self.ws, {"Gone"}, ["Source"])
        after = (len(self.server.batch_requests), self.server.components_in(self.ws))
        self.assertEqual(after, before)

    def test_the_names_a_whole_listing_may_be_held_under_are_themselves(self) -> None:
        aligner = ModelAligner(self.client)
        listed = {"Role": ["Reader", "Writer"], "Group": ["Reader"], "Empty": []}
        self.assertEqual(
            aligner._held_names(self.ws, listed),
            {
                "Role": {"Reader": "Reader", "Writer": "Writer"},
                "Group": {"Reader": "Reader"},
                "Empty": {},
            },
        )
        self.assertEqual(aligner._held_names(self.ws, {"Role": []}), {"Role": {}})

    def test_the_double_of_one_environment_answers_as_the_client_does(self) -> None:
        calls = MagicMock()
        calls.fetch_components.return_value = [{"name": "Alpha"}]
        double = one_environment(calls)
        self.assertEqual(double.held_as_modelled("ws", []), [{"name": "Alpha"}])
        calls.fetch_components.assert_called_once_with("ws")
        self.assertEqual(double.stored_forms(["Alpha"], "ws"), {"Alpha": {"Alpha"}})
        double.reconcile_carried_orphans("ws", {"Alpha"}, ["Source"])
        calls.reconcile_carried_orphans.assert_called_once_with("ws", {"Alpha"}, ["Source"])

    def test_nothing_listed_asks_the_destination_for_no_name(self) -> None:
        calls = MagicMock()
        asked: List[List[str]] = []

        class Listening(OneEnvironment):
            def stored_forms(
                self, names: Collection[str], workspace_id: Optional[str] = None
            ) -> Dict[str, Set[str]]:
                asked.append(list(names))
                return super().stored_forms(names, workspace_id)

        aligner = ModelAligner(Listening(calls))
        self.assertEqual(
            aligner._held_names("ws", {"Role": [], "Group": []}), {"Role": {}, "Group": {}}
        )
        self.assertEqual(asked, [])
        self.assertEqual(
            aligner._held_names("ws", {"Role": ["b", "a"]}), {"Role": {"a": "a", "b": "b"}}
        )
        self.assertEqual(asked, [["a", "b"]])

    def test_no_line_to_write_marks_nothing_and_says_so(self) -> None:
        calls = MagicMock()
        aligner = ModelAligner(one_environment(calls))
        aligner.last_spared = ["Alpha"]
        aligner.last_spared_marked = True
        aligner._mark_spared("ws", "Source", {})
        calls.mark_unread_components.assert_not_called()
        self.assertFalse(aligner.last_spared_marked)
        aligner.last_spared_marked = True
        aligner._mark_spared("ws", "Source", {"Role": "not read"})
        calls.mark_unread_components.assert_called_once_with(
            "ws", ["Alpha"], "Source", {"Role": "not read"}
        )
        self.assertTrue(aligner.last_spared_marked)

    def test_a_catch_up_names_the_owners_and_their_dependants_in_order(self) -> None:
        calls = MagicMock()
        aligner = ModelAligner(one_environment(calls))
        aligner._reconcile_carried_orphans("ws", {"Keep"}, {"B", "A"}, ["Z", "Y"])
        calls.reconcile_carried_orphans.assert_called_once_with(
            "ws", {"Keep"}, ["A", "B"], ["Y", "Z"]
        )
        calls.reset_mock()
        aligner._reconcile_carried_orphans("ws", {"Keep"}, {"B", "A"})
        calls.reconcile_carried_orphans.assert_called_once_with("ws", {"Keep"}, ["A", "B"])
