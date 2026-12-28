"""The parts that make one component stand for several records (ADR 0086): what
the state keeps, who made a reference, what each environment deletes, how a link
finds its type, and what the mapper publishes of a merged component."""

import json
import unittest
from dataclasses import replace
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Sequence, Set, Tuple, cast
from unittest.mock import MagicMock

from _fake_ardoq import BASE_URL, FakeArdoq, fake_session
from _testsupport import ConfigSandbox, FakeFlags, make_node
from test_manager import TreeStub, bare_manager
from test_masked_client import DEV, MASKING_ON, PROD, QA, WS, ThreeEnvironments

from ardoq_sync.config import Config
from ardoq_sync.default_registries import MERGED_GIVEN, MERGED_UNREAD, UNSETTLED_POSTURE_FIELDS
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.lucid_design_attributes import RESOURCE_LINK_NAME
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync import (
    aws_iam_links,
    gcp_identity_links,
    kubernetes_links,
    merged_records,
    oci_identity_links,
    servicenow_links,
    terraform_links,
)
from ardoq_sync.sync.aligner import ORPHAN_STATE_KEY
from ardoq_sync.sync.client import ArdoqClient
from ardoq_sync.sync.fold_plan import FoldPlan, FoldState, Home, RecordKey
from ardoq_sync.sync.link_authorship import (
    LINK_TEXTS,
    TREE_TEXTS,
    HomeComponent,
    StoodFor,
    linked_by_others,
    maker_of,
    sync_texts,
)
from ardoq_sync.sync.link_sets import CrossWorkspaceLink, LinkSet
from ardoq_sync.sync.link_steps import LINK_STEPS_BY_NAME
from ardoq_sync.sync.mapper import ArdoqModelMapper
from ardoq_sync.sync.merged_links import MergedLinks
from ardoq_sync.sync.merged_memory import (
    MERGED_STATE_KEY,
    Given,
    MergedMemory,
    MovedSet,
    memory_of,
)
from ardoq_sync.sync.merged_model import MergedModel
from ardoq_sync.sync.merged_records import (
    CLEARING_RUNS,
    FOLDING_SOURCES,
    CutReference,
    MergedRecords,
    build_merged_records,
)
from ardoq_sync.sync.merged_steps import FoldedRecords
from ardoq_sync.sync.tree_references import is_merged, merged_description
from ardoq_sync.utils.flag_keys import (
    FF_FEATURE_CANONICAL_DATA_MODEL,
    FF_FEATURE_MERGED_RECORD,
)

VM: RecordKey = ("Azure", "vm-1")
ITEM: RecordKey = ("ServiceNow", "ci-1")
SINCE = datetime(2026, 12, 20, 8, tzinfo=timezone.utc)


def full_memory() -> MergedMemory:
    return MergedMemory(
        FoldState(
            {"ENT-1": Home(VM, SINCE), "ENT-2": Home(("AWS", "i-2"))},
            {ITEM: VM, ("Ansible", "h"): ("AWS", "i-2")},
            {("ServiceNow", "new"): 2},
        ),
        {
            VM: Given("ws-2|Azure", "vm-web-01", {"Support_Group": 0}),
            ("GCP", "was-a-home"): Given("ws-3|GCP", "gone", {"Vendor": 2}),
        },
        {"ws-1|ServiceNow": {"web-01": "ci-1"}},
        [MovedSet("ws-1", "ws-2", 7, "Depends On", "ServiceNow", True)],
    )


class TestTheMemory(unittest.TestCase):
    def test_what_is_kept_is_read_back_from_the_text_of_a_state(self) -> None:
        memory = full_memory()
        self.assertEqual(memory_of(json.loads(json.dumps(memory.kept()))), memory)

    def test_a_memory_of_nothing_leaves_no_key_and_takes_an_old_one_away(self) -> None:
        records = MergedRecords()
        self.assertFalse(records.active)
        state: Dict[str, Any] = {"other": 1, MERGED_STATE_KEY: full_memory().kept()}
        records.keep(state)
        self.assertEqual(state, {"other": 1})
        records.recall({MERGED_STATE_KEY: full_memory().kept()})
        # What an earlier run folded is still to be taken apart with the flag off.
        self.assertTrue(records.active)
        self.assertFalse(records.enabled)

    def test_a_state_that_does_not_say_which_are_duplicates_takes_every_mark_for_one(self) -> None:
        marks: Dict[str, Any] = {
            "ws-1|ServiceNow": {"web-01": "2026-12-20"},
            "ws-2|Lucidchart": {"a design": "2026-12-20"},
            "ws-3|Azure": "damaged",
        }
        damaged: List[Any] = ["x", [], {}, {"duplicates": 1}, {"duplicates": {"p": ["a"]}}]
        damaged.append({"duplicates": {"p": {"name": 1}}})
        for held in damaged:
            with self.subTest(held=held):
                records = MergedRecords()
                with self.assertLogs("ardoq_sync.sync.merged_records", "WARNING"):
                    records.recall({MERGED_STATE_KEY: held, ORPHAN_STATE_KEY: marks})
                self.assertEqual(records.memory.duplicates, {"ws-1|ServiceNow": {"web-01": ""}})
        sound: List[Dict[str, Any]] = [{}, {MERGED_STATE_KEY: full_memory().kept()}]
        for state, memory in zip(sound, (MergedMemory(), full_memory()), strict=True):
            records = MergedRecords()
            with self.assertNoLogs("ardoq_sync.sync.merged_records", "WARNING"):
                records.recall({**state, ORPHAN_STATE_KEY: marks})
            self.assertEqual(records.memory, memory)

    def test_a_duplicate_is_told_with_the_component_that_stands_for_it(self) -> None:
        records = MergedRecords()
        records.recall({MERGED_STATE_KEY: full_memory().kept()})
        place = "ws-1|ServiceNow"
        home = HomeComponent("ws-2", frozenset({"vm-web-01"}), "Azure")
        unknown = {"web-01": StoodFor("ci-1", HomeComponent("", frozenset(), "Azure"))}
        # Its source holds it no longer: it may go before the duplicate does.
        self.assertEqual(records.stood_for(place, "ServiceNow"), unknown)
        folds = records.memory.folds
        records.memory.folds = replace(folds, homes={**folds.homes, "ENT-1": Home(VM)})
        self.assertEqual(records.stood_for(place, "ServiceNow"), {"web-01": StoodFor("ci-1", home)})
        # No push is known to have made it: no environment is known to hold it.
        del records.memory.given[VM]
        self.assertEqual(records.stood_for(place, "ServiceNow"), unknown)
        # Its record stands behind none any more: an orphan that has no home.
        records.memory.folds = FoldState()
        self.assertEqual(records.stood_for(place, "ServiceNow"), {"web-01": StoodFor("ci-1")})

    def test_an_entry_of_another_form_is_left_out_and_the_rest_is_read(self) -> None:
        others: List[Any] = [None, "x", 3, [], {}]
        for held in others:
            self.assertTrue(memory_of(held).empty)
        kept: Any = json.loads(json.dumps(full_memory().kept()))
        kept["homes"].update({"a": None, "b": ["Azure"], "c": [1, "x", None], "d": ["A", "b", 3]})
        kept["homes"]["e"] = ["Azure", "vm", "no date"]
        kept["folded"]["ServiceNow"].update({"to-nobody": "ENT-9", "wrong": 4})
        kept["folded"]["VMware"] = "x"
        kept["waiting"]["ServiceNow"].update({"a": 0, "b": True, "c": "2"})
        kept["given"]["Azure"].update({"a": [], "b": "x", "c": ["p", 1, {}], "d": [1, "n", {}]})
        kept["given"]["Azure"][VM[1]][2].update({"Region": "x", "Vendor": True})
        kept["duplicates"].update({"x": [], "y": 3, "z": {"name": 4}})
        kept["moved"] += [None, ["a"], ["a", "b", True, "t", "s", True], ["a", "b", 1, "t", "s", 1]]
        self.assertEqual(memory_of(kept), full_memory())


class TestTheSwitch(unittest.TestCase):
    def records(self, *flags: str) -> MergedRecords:
        client = MagicMock()
        built = build_merged_records(
            FakeFlags(**{flag: True for flag in flags}), client, EngineSettings()
        )
        client.assert_not_called()
        return built

    def test_it_is_off_unless_it_and_the_model_it_needs_are_on(self) -> None:
        self.assertFalse(self.records().active)
        self.assertFalse(self.records(FF_FEATURE_MERGED_RECORD).active)
        self.assertFalse(self.records(FF_FEATURE_CANONICAL_DATA_MODEL).active)
        self.assertTrue(
            self.records(FF_FEATURE_MERGED_RECORD, FF_FEATURE_CANONICAL_DATA_MODEL).enabled
        )

    def test_what_discovers_a_thing_comes_before_the_cmdb_and_no_design_is_folded(self) -> None:
        self.assertEqual(FOLDING_SOURCES[-1], "ServiceNow")
        self.assertEqual(
            set(FOLDING_SOURCES), {"AWS", "Azure", "GCP", "OCI", "VMware", "Ansible", "ServiceNow"}
        )


class TestWhoMadeAReference(unittest.TestCase):
    # What each link step writes. A step added since is to be named here, and what
    # it writes in ``LINK_TEXTS``: its links would be taken for a person's.
    WRITTEN: Mapping[str, Set[str]] = {
        "repository": {"Implemented by repository"},
        "threat_model": {"Threat-modelled by"},
        "runtime": {"Realized by runtime resource"},
        "threat_engine": {"Threatens"},
        "servicenow": {
            servicenow_links.DISCOVERY_DESCRIPTION,
            servicenow_links.APP_DESCRIPTION,
            servicenow_links.PRODUCT_DESCRIPTION,
        },
        "terraform": {terraform_links.MANAGED_DESCRIPTION},
        "kubernetes": {kubernetes_links.RUNS_ON_DESCRIPTION},
        "aws_iam": {aws_iam_links.RUNS_AS_DESCRIPTION},
        "gcp_identity": {gcp_identity_links.RUNS_AS_DESCRIPTION},
        "oci_identity": {oci_identity_links.ADMITS_DESCRIPTION},
        "design": {RESOURCE_LINK_NAME},
        "merged_record": set(),
    }
    TEXTS: FrozenSet[str] = LINK_TEXTS | TREE_TEXTS

    def test_every_link_step_s_words_are_known(self) -> None:
        self.assertEqual(set(self.WRITTEN), set(LINK_STEPS_BY_NAME))
        self.assertEqual(set[str]().union(*self.WRITTEN.values()), LINK_TEXTS)

    def test_a_type_a_setting_names_is_one_of_the_sync_s(self) -> None:
        texts = sync_texts(EngineSettings(calm_reference_type_uses="Is Used By"))
        self.assertLessEqual({"Is Used By", "Depends On", "Governs", *self.TEXTS}, texts)
        self.assertNotIn("None", texts)

    def by_others(self, component_maker: object, **reference: Any) -> bool:
        ends = {"source": "x", "target": "c", **reference}
        return linked_by_others({"c": component_maker}, [ends], self.TEXTS) == {"c"}

    def test_a_reference_in_the_sync_s_words_by_the_component_s_maker_is_the_sync_s(self) -> None:
        mine = {"_meta": {"createdBy": "sync"}}
        self.assertFalse(self.by_others("sync", description="Contains", **mine))
        self.assertFalse(
            self.by_others("sync", description="Manages\n\nSource: X | Merged record", **mine)
        )
        # Where Ardoq does not say who made one of the two, the words decide.
        self.assertFalse(self.by_others(None, description="Contains", **mine))
        self.assertFalse(self.by_others("sync", description="Contains"))

    def test_any_other_reference_is_somebody_else_s(self) -> None:
        mine = {"_meta": {"createdBy": "sync"}}
        theirs = {"_meta": {"createdBy": "ada"}}
        self.assertTrue(self.by_others("sync", description="Contains", **theirs))
        for said in ("Backs up", "", None, 3, "Contains the backup"):
            with self.subTest(description=said):
                self.assertTrue(self.by_others("sync", description=said, **mine))
        self.assertTrue(self.by_others("sync", **mine))
        # From either end, and of the components asked about alone.
        self.assertTrue(self.by_others("sync", source="c", target="x", **theirs))
        self.assertEqual(linked_by_others({"c": None}, [{"source": "a", "target": "b"}], ()), set())

    def test_a_maker_is_read_only_where_it_is_said(self) -> None:
        self.assertEqual(maker_of({"_meta": {"createdBy": "ada"}}), "ada")
        records: List[Dict[str, Any]] = [{}, {"_meta": None}, {"_meta": "ada"}, {"_meta": {}}]
        for record in records:
            self.assertIsNone(maker_of(record))


class TestDuplicatesInEveryEnvironment(ThreeEnvironments):
    """Each environment is judged by the links it holds, under its own names."""

    def test_a_link_by_hand_keeps_a_duplicate_where_it_was_drawn_and_nowhere_else(self) -> None:
        for server in self.servers.values():
            server.user = "sync"
        multi = self.push(MASKING_ON)
        held = {priority: self.pseudonyms[priority].name("vm-prod-01") for priority in (DEV, QA)}
        drawn = self.held(QA)[held[QA]]["_id"]
        self.servers[QA].references["by-hand"] = {
            "_id": "by-hand",
            "source": drawn,
            "target": self.held(QA)[self.pseudonyms[QA].name("Payments Account")]["_id"],
            "type": "Connects",
            "description": "Backs up",
            "rootWorkspace": WS,
            "_meta": {"createdBy": "ada"},
        }
        stood_for = {"vm-prod-01": StoodFor("i-1")}
        left = multi.delete_owned_components(WS, ["vm-prod-01"], ["AWS"], stood_for)
        self.assertEqual(list(left), ["vm-prod-01"])
        self.assertEqual(left["vm-prod-01"], ["QA"])
        self.assertNotIn("vm-prod-01", self.held(PROD))
        self.assertNotIn(held[DEV], self.held(DEV))
        self.assertIn(held[QA], self.held(QA))
        self.assertIn("by-hand", self.servers[QA].references)

    def test_a_duplicate_goes_only_where_its_home_is_under_the_name_it_has_there(self) -> None:
        multi = self.push(MASKING_ON)
        home = HomeComponent(WS, frozenset({"Payments Account"}), "AWS")
        name = self.pseudonyms[QA].name("Payments Account")
        self.held(QA)[name]["description"] = "By hand"
        left = multi.delete_owned_components(
            WS, ["vm-prod-01"], ["AWS"], {"vm-prod-01": StoodFor("i-1", home)}
        )
        self.assertEqual(left, {"vm-prod-01": ["QA"]})
        self.assertNotIn("vm-prod-01", self.held(PROD))
        self.assertNotIn(self.pseudonyms[DEV].name("vm-prod-01"), self.held(DEV))
        self.assertIn(self.pseudonyms[QA].name("vm-prod-01"), self.held(QA))

    def test_a_duplicate_of_a_home_no_push_is_known_to_have_made_stays_everywhere(self) -> None:
        multi = self.push()
        unmade = StoodFor("i-1", HomeComponent("", frozenset(), "AWS"))
        left = multi.delete_owned_components(WS, ["vm-prod-01"], ["AWS"], {"vm-prod-01": unmade})
        self.assertEqual(len(left["vm-prod-01"]), 3)
        self.assertIn("vm-prod-01", self.held(PROD))

    def test_an_orphan_that_is_no_duplicate_goes_with_its_links_as_ever(self) -> None:
        multi = self.push()
        held = self.held(PROD)
        self.servers[PROD].references["by-hand"] = {
            "_id": "by-hand",
            "source": held["Payments Account"]["_id"],
            "target": held["vm-prod-01"]["_id"],
            "type": "Connects",
            "rootWorkspace": WS,
        }
        self.assertEqual(multi.delete_owned_components(WS, ["vm-prod-01"], ["AWS"]), {})
        self.assertNotIn("vm-prod-01", self.held(PROD))


class TestWhatASetSpeaksFor(ConfigSandbox):
    """A merged record's links and a step's own share a type and two workspaces."""

    def setUp(self) -> None:
        super().setUp()
        Config.ARDOQ_COMPONENT_TYPE_ID = Config.ARDOQ_FALLBACK_COMPONENT_TYPE_ID = "ct-general"
        self.server = FakeArdoq()
        self.here = self.server.create_workspace("here")
        self.there = self.server.create_workspace("there")
        self.client = ArdoqClient(
            base_url_override=BASE_URL, token_override="t", session=fake_session(self.server)
        )
        self.app = make_node("app", "App", 0, "ServiceNow", resource_type="App")
        self.targets = [
            make_node(f"t{n}", f"Target {n}", 0, "Azure", resource_type="VM") for n in range(4)
        ]
        self.client.push_model_tree([self.app], self.here)
        self.client.push_model_tree(self.targets, self.there)

    def reconcile(
        self, targets: Sequence[int], by_description: bool, kept_records: int = 0
    ) -> None:
        text = merged_description("Manages", "ServiceNow") if by_description else "Manages"
        links = [CrossWorkspaceLink(self.app, self.targets[n]) for n in targets]
        asked = LinkSet(links, 5, text, by_description=by_description, kept_records=kept_records)
        self.client.reconcile_link_targets(self.here, [(self.there, [asked])])

    def held(self) -> Dict[str, str]:
        return {
            self.server.components[r["target"]]["name"]: r["description"]
            for r in self.server.references.values()
        }

    def test_neither_removes_what_the_other_made(self) -> None:
        moved = merged_description("Manages", "ServiceNow")
        self.reconcile([0], False)
        self.reconcile([1], True)
        both = {"Target 0": "Manages", "Target 1": moved}
        self.assertEqual(self.held(), both)
        self.reconcile([0], False)
        self.reconcile([1], True)
        self.assertEqual(self.held(), both)
        self.reconcile([], False)
        self.assertEqual(self.held(), {"Target 1": moved})
        self.reconcile([2], False)
        self.reconcile([], True)
        self.assertEqual(self.held(), {"Target 2": "Manages"})

    def test_a_link_that_is_there_in_other_words_is_left_as_it_is(self) -> None:
        self.reconcile([0], False)
        self.reconcile([0], True)
        self.assertEqual(self.held(), {"Target 0": "Manages"})

    def test_a_set_that_could_not_be_told_makes_and_removes_nothing_stale(self) -> None:
        self.reconcile([0], True)
        self.reconcile([1], True, kept_records=1)
        self.assertEqual(set(self.held()), {"Target 0", "Target 1"})

    def test_the_mark_is_a_merged_record_s_alone(self) -> None:
        self.assertTrue(is_merged(merged_description("Manages", "ServiceNow")))
        for said in ("Manages", None, 4, "Manages | Merged record of ours, more"):
            self.assertFalse(is_merged(said))


class TestTheTypeOfAMovedLink(unittest.TestCase):
    """A reference has a type of the workspace its source is in, which a home in
    another workspace changes."""

    def setUp(self) -> None:
        self.types: Dict[str, Any] = {
            "ws-item": [{"id": 1, "name": "Contains"}, {"id": 9, "name": "Manages"}],
            "ws-vm": [{"id": 1, "name": "Contains"}, {"id": 4, "name": "Manages"}],
        }
        connectors = [
            TreeStub([], name="Azure", workspace="ws-vm"),
            TreeStub([], name="ServiceNow", workspace="ws-item"),
            TreeStub([], name="Repository", workspace="ws-repo"),
        ]
        self.state = bare_manager(connectors, FakeFlags()).state
        self.ardoq = MagicMock()
        self.ardoq.fetch_metamodel.side_effect = self.model
        self.ardoq.reconcile_link_targets.side_effect = self.all_made
        self.state.ardoq = cast(Any, self.ardoq)
        self.vm = make_node("vm-1", "vm", 0, "Azure")
        self.item = make_node("ci-1", "web", 0, "ServiceNow")
        self.element = make_node("e", "Element", 0, "Repository")
        self.state.pushed_trees = {
            "Azure": [self.vm],
            "ServiceNow": [self.item],
            "Repository": [self.element],
        }
        plan = FoldPlan(FoldState({"E": Home(VM)}, {ITEM: VM}))
        self.state.merged.memory.folds = plan.state
        self.state.merged.run.plan = plan
        self.state.merged.run.absent = {ITEM}

    @staticmethod
    def all_made(
        workspace: str, targets: Sequence[Tuple[str, Sequence[LinkSet]]]
    ) -> List[List[SimpleNamespace]]:
        return [[SimpleNamespace(unresolved=[]) for _ in sets] for _, sets in targets]

    def model(self, workspace: str) -> Dict[str, Any]:
        if workspace not in self.types:
            raise RuntimeError("no model")
        return {"referenceTypes": self.types[workspace]}

    def made(self, reference_type: Any) -> List[MovedSet]:
        """The sets a link from the folded item to the element is moved to."""
        links = MergedLinks(self.state)
        asked = LinkSet([CrossWorkspaceLink(self.item, self.element)], reference_type, "Manages")
        ((_, (routed,)),) = links.route("ws-item", [("ws-repo", [asked])])
        self.assertEqual(list(routed.links), [])
        self.unresolved = links.reconcile()
        return list(self.state.merged.run.stated.moved)

    def test_a_type_is_found_by_its_name_in_the_home_s_workspace(self) -> None:
        self.assertEqual(
            self.made(9), [MovedSet("ws-vm", "ws-repo", 4, "Manages", "ServiceNow", False)]
        )
        self.assertEqual(self.unresolved, 0)

    def test_without_such_a_type_there_no_link_is_made_and_the_run_says_so(self) -> None:
        self.types["ws-vm"].pop()
        with self.assertLogs("test.SyncManager", "WARNING") as logs:
            self.assertEqual(self.made(9), [])
        self.assertEqual(self.unresolved, 1)
        self.assertIn("has no reference type", logs.output[-1])

    def test_a_model_that_cannot_be_read_removes_no_link_an_earlier_run_made(self) -> None:
        earlier = MovedSet("ws-vm", "ws-repo", 4, "Manages", "ServiceNow", False)
        self.state.merged.memory.moved = [earlier]
        del self.types["ws-vm"]
        self.made(9)
        self.assertEqual(self.state.merged.memory.moved, [earlier])
        for call in self.ardoq.reconcile_link_targets.call_args_list:
            for _, sets in call.args[1]:
                self.assertTrue(all(found.kept_records for found in sets))

    def test_the_types_every_model_is_set_up_with_need_no_model(self) -> None:
        self.types.clear()
        connects = 2
        self.state.configured = EngineSettings(ardoq_reference_type_connects=connects)
        self.assertEqual([entry.reference_type for entry in self.made(connects)], [connects])
        self.ardoq.fetch_metamodel.assert_not_called()

    def test_with_one_link_not_told_the_others_are_made_and_none_is_removed(self) -> None:
        links = MergedLinks(self.state)
        known = LinkSet([CrossWorkspaceLink(self.item, self.element)], 9, "Manages")
        doubt = LinkSet([], 9, "Manages", known_unresolved=["one is unknown"])
        links.route("ws-item", [("ws-repo", [known, doubt])])
        links.reconcile()
        ((_, ((_, (sent,)),)),) = [c.args for c in self.ardoq.reconcile_link_targets.mock_calls]
        self.assertEqual((len(sent.links), sent.kept_records), (1, 1))

    def test_a_reference_of_a_tree_is_stale_only_when_its_source_was_read_whole(self) -> None:
        earlier = MovedSet("ws-vm", "ws-repo", 4, "Manages", "ServiceNow", True)
        for whole, left in ((frozenset[str](), [earlier]), (frozenset({"ServiceNow"}), [])):
            with self.subTest(whole=whole):
                self.state.merged.memory.moved = [earlier]
                self.state.merged.run.whole = whole
                MergedLinks(self.state).reconcile()
                self.assertEqual(self.state.merged.memory.moved, left)

    def test_a_reference_of_a_tree_that_was_not_pushed_is_not_made(self) -> None:
        self.state.merged.run.cut = [CutReference(ITEM, ("ServiceNow", "app"), 1, "Contains")]
        self.state.pushed_trees = {
            source: nodes
            for source, nodes in self.state.pushed_trees.items()
            if source != "ServiceNow"
        }
        self.assertEqual(MergedLinks(self.state).reconcile(), 0)
        self.assertEqual(self.state.merged.run.stated.doubtful, set())

    def test_what_a_reconcile_that_failed_should_have_removed_is_still_remembered(self) -> None:
        gone = MovedSet("ws-vm", "ws-repo", 4, "Manages", "ServiceNow", False)
        self.state.merged.memory.moved = [gone]
        self.ardoq.reconcile_link_targets.side_effect = RuntimeError("down")
        links = MergedLinks(self.state)
        links.route("ws-item", [("ws-repo", [LinkSet([], 9, "Manages")])])
        with self.assertLogs("test.SyncManager", "ERROR"):
            links.reconcile()
        self.assertEqual(self.state.merged.memory.moved, [gone])

    def test_two_types_of_one_id_or_none_are_not_guessed_between(self) -> None:
        self.types["ws-item"].append({"id": 9, "name": "Manages too"})
        with self.assertLogs("test.SyncManager", "WARNING"):
            self.assertEqual(self.made(9), [])

    def test_a_reconcile_that_fails_is_tried_again_next_run(self) -> None:
        self.ardoq.reconcile_link_targets.side_effect = RuntimeError("down")
        with self.assertLogs("test.SyncManager", "ERROR"):
            self.made(9)
        self.assertEqual(
            self.state.merged.memory.moved,
            [MovedSet("ws-vm", "ws-repo", 4, "Manages", "ServiceNow", False)],
        )

    def test_a_link_whose_home_was_not_pushed_counts_as_unresolved_and_removes_nothing(
        self,
    ) -> None:
        self.state.pushed_trees = {k: v for k, v in self.state.pushed_trees.items() if k != "Azure"}
        links = MergedLinks(self.state)
        asked = LinkSet([CrossWorkspaceLink(self.item, self.element)], 9, "Manages")
        ((_, (routed,)),) = links.route("ws-item", [("ws-repo", [asked])])
        self.assertEqual(len(routed.known_unresolved), 1)

    def test_a_link_between_two_records_of_one_home_is_no_link(self) -> None:
        links = MergedLinks(self.state)
        asked = LinkSet([CrossWorkspaceLink(self.item, self.vm)], 9, "Discovered as")
        ((_, (routed,)),) = links.route("ws-item", [("ws-vm", [asked])])
        self.assertEqual((list(routed.links), list(routed.known_unresolved)), ([], []))
        self.assertEqual(self.state.merged.run.stated.moved, {})


class TestTheHomesFields(unittest.TestCase):
    def test_fields_the_home_lacks_are_filled_and_none_it_has_is_replaced(self) -> None:
        into: Dict[str, Any] = {"region": "eastus", "zone": "", "size": None}
        other = make_node(
            "o",
            "o",
            0,
            "ServiceNow",
            extra_fields={
                "region": "other",
                "zone": "2",
                "size": "B2",
                "private_note": "x",
                "empty": "",
                MERGED_GIVEN: ["Region"],
            },
        )
        registry = {name: name for name in ("region", "zone", "size", "empty")}
        self.assertEqual(ArdoqModelMapper.fill_fields(into, other, registry), ["zone", "size"])
        self.assertEqual(into, {"region": "eastus", "zone": "2", "size": "B2"})

    def test_a_posture_that_could_not_be_worked_out_is_not_judged_again(self) -> None:
        fields: Dict[str, Any] = {"end_of_life_date": "2020-01-01"}
        home = make_node("n", "n", 0, "Azure", extra_fields=dict(fields))
        self.assertIn("lifecycle_posture", merged_records._judged_again(home))
        self.assertEqual(home.extra_fields["lifecycle_posture"], "Past End of Life")
        fields[UNSETTLED_POSTURE_FIELDS] = ["lifecycle_posture"]
        home = make_node("n", "n", 0, "Azure", extra_fields=dict(fields))
        self.assertNotIn("lifecycle_posture", merged_records._judged_again(home))
        self.assertNotIn("lifecycle_posture", home.extra_fields)

    def test_the_marks_are_no_fields_and_an_unread_model_gives_no_score(self) -> None:
        def score(**extra: Any) -> Optional[object]:
            node: ResourceNode = make_node("n", "n", 0, "Azure", extra_fields=extra)
            return ArdoqModelMapper.node_quality(node)

        self.assertIsNone(score(region="x", **{MERGED_UNREAD: ["region"]}))
        self.assertEqual(score(region="x", **{MERGED_GIVEN: ["Region"]}), score(region="x"))

    def test_an_attribute_the_merged_record_decides_is_not_sent_while_it_is_not_known(self) -> None:
        registry = {"region": "Region", "size": "Size"}
        mapper = ArdoqModelMapper(settings=EngineSettings(attribute_registry=registry))

        def sent(**extra: Any) -> Dict[str, Any]:
            node = make_node("n", "n", 0, "Azure", extra_fields={"region": "x", **extra})
            return mapper._build_mapped_fields(node)

        self.assertEqual(sent()["Region"], "x")
        fields = sent(size="B2", **{MERGED_UNREAD: ["region"]})
        self.assertNotIn("Region", fields)
        self.assertEqual(fields["Size"], "B2")

    def test_a_component_that_is_no_home_any_more_is_emptied_for_some_runs(self) -> None:
        records = MergedRecords(cast(MergedModel, MagicMock(spec=MergedModel)))
        records.memory.given[VM] = Given("ws|Azure", "vm", {"Support_Group": 0})
        node = make_node("vm-1", "vm", 0, "Azure")
        settings = EngineSettings()
        for _ in range(CLEARING_RUNS):
            records.start_run()
            tree = [node]
            records.fold("Azure", tree, settings)
            self.assertEqual(tree[0].extra_fields[MERGED_GIVEN], ["Support_Group"])
            records.settle("Azure", "ws|Azure", tree, set())
        records.start_run()
        tree = [node]
        records.fold("Azure", tree, settings)
        self.assertIs(tree[0], node)
        self.assertTrue(records.memory.empty)


class TestWhatAHomeIsKnownToHave(unittest.TestCase):
    """A source without a record of its last push: Ardoq says what it holds."""

    def setUp(self) -> None:
        self.connectors = [
            TreeStub(
                [make_node(f"{source}-1", "web", 0, source)], name=source, workspace=f"ws-{source}"
            )
            for source in ("Azure", "ServiceNow")
        ]
        manager = bare_manager(self.connectors, FakeFlags())
        self.state = manager.state
        self.run_state = manager.trees.run
        self.state.merged = MergedRecords(cast(MergedModel, MagicMock(spec=MergedModel)))
        self.decided = MagicMock()
        self.state.merged.decide = self.decided  # type: ignore[method-assign]
        self.held = MagicMock()
        self.state.ardoq = cast(Any, SimpleNamespace(held_as_modelled=self.held))

    def known(self) -> Tuple[Any, Any, Any]:
        """The sources whose trees were read, the records with a component, and the
        sources of which that is not known."""
        FoldedRecords().read_ahead(self.run_state, cast(Any, self.connectors))
        trees, _, in_ardoq, _, unrecorded = self.decided.call_args.args
        return set(trees), in_ardoq, unrecorded

    def test_a_component_of_the_source_s_own_by_that_name_is_its_record_s(self) -> None:
        self.held.return_value = [{"name": "web", "description": "x\n\nSource: Azure | Type: VM"}]
        self.assertEqual(
            self.known(), ({"Azure", "ServiceNow"}, {("Azure", "Azure-1")}, set[str]())
        )

    def test_where_ardoq_cannot_be_asked_any_record_may_have_one_and_none_is_known_to(self) -> None:
        self.held.side_effect = RuntimeError("down")
        with self.assertLogs("test.SyncManager", "WARNING"):
            _, in_ardoq, unrecorded = self.known()
        self.assertEqual(in_ardoq, {("Azure", "Azure-1"), ("ServiceNow", "ServiceNow-1")})
        self.assertEqual(unrecorded, {"Azure", "ServiceNow"})

    def test_a_tree_that_could_not_be_read_ahead_is_not_read_a_second_time(self) -> None:
        self.held.return_value = []
        self.run_state.unread_ahead.add("Azure")
        self.connectors[0].fetch_resource_tree = MagicMock()  # type: ignore[method-assign]
        self.assertEqual(self.known()[0], {"ServiceNow"})
        self.connectors[0].fetch_resource_tree.assert_not_called()


class TestWhatIsLeftOutOfATree(unittest.TestCase):
    def setUp(self) -> None:
        self.records = MergedRecords(cast(MergedModel, MagicMock(spec=MergedModel)))
        self.records.run.plan = FoldPlan(FoldState({"E": Home(VM)}, {ITEM: VM}))
        self.item = make_node("ci-1", "web", 0, "ServiceNow")

    def folded(self, *more: ResourceNode) -> List[str]:
        tree = [self.item, *more]
        self.records.fold("ServiceNow", tree, EngineSettings())
        return [node.id for node in tree]

    def test_a_record_given_something_to_hold_since_it_was_judged_stays(self) -> None:
        # A step between the read and the copy may put a record under another.
        under = make_node("sw", "nginx", 1, "ServiceNow", parent_id="ci-1")
        self.assertEqual(self.folded(under), ["ci-1", "sw"])
        self.assertEqual(self.records.run.apart, {ITEM})
        self.assertEqual(self.records.home_of(ITEM), ITEM)

    def test_a_tree_is_never_emptied(self) -> None:
        self.assertEqual(self.folded(), ["ci-1"])
        self.assertEqual(self.records.run.apart, {ITEM})
        self.assertEqual(self.records.run.absent, set())
        self.assertEqual(self.folded(make_node("other", "o", 0, "ServiceNow")), ["other"])

    def test_a_name_that_is_pushed_again_is_no_duplicate(self) -> None:
        self.records.note_duplicates(
            "ws|ServiceNow", {"web": "ci-1", "old": "ci-2", "gone": "ci-3"}
        )
        self.records.settle("ServiceNow", "ws|ServiceNow", [self.item], {"web", "old"})
        self.assertEqual(
            self.records.stood_for("ws|ServiceNow", "ServiceNow"), {"old": StoodFor("ci-2")}
        )


if __name__ == "__main__":
    unittest.main()
