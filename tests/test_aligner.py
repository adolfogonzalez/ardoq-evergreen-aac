import json
import unittest
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Sequence
from unittest.mock import MagicMock

from _testsupport import make_node

from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.aligner import (
    ModelAligner,
    accept_withheld_orphans,
    component_owner,
    deleted_by_kind,
)
from ardoq_sync.sync.unread_kinds import not_read_line
from ardoq_sync.utils.exceptions import APIError


class TestModelAligner(unittest.TestCase):
    def setUp(self):
        self.ardoq = MagicMock()
        self.ardoq.fetch_components.return_value = []
        self.aligner = ModelAligner(self.ardoq)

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


class TestOrphanDeletion(unittest.TestCase):
    """The aligner deletes only its own orphans, after the grace period."""

    def setUp(self):
        self.ardoq = MagicMock()
        self.aligner = ModelAligner(self.ardoq)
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

    def test_an_orphan_under_seven_days_is_kept(self):
        six_days = (NOW - timedelta(days=6)).isoformat()
        self.assertEqual(self.align({"Gone": six_days}, extra=[owned("Gone")]), {"Gone": six_days})
        self.ardoq.delete_owned_components.assert_not_called()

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
        # counted, not marked and not deleted, and the mark one had is dropped.
        self.assertEqual(self.aligner.last_withheld, [])
        self.assertEqual(marks, {})
        self.ardoq.delete_owned_components.assert_called_once_with(
            "ws1", ["Gone"], ["AWS", "ThreatEngine"]
        )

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
        aligner = ModelAligner(ardoq)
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


if __name__ == "__main__":
    unittest.main()


class TestForeignNames(unittest.TestCase):
    """A node whose name another source's component, or a hand-made
    one, held took that component over by the name upsert, and was deleted with the
    node's source later."""

    def setUp(self):
        self.ardoq = MagicMock()
        self.aligner = ModelAligner(self.ardoq)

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
