"""What one sync run reads: Entrio's native delta window and the catalogue it
stages for the canonical model, the source filter and full resyncs, one read per
provider shared by catalogue and tree, and the aligner's orphan marks kept in
sync state."""

import copy
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Iterator, List, Optional, Set, Tuple, Union
from unittest.mock import MagicMock, patch

from _catalog_doubles import doubled
from _testsupport import ConfigSandbox, FakeFlags, as_mock, make_node
from test_manager import DeltaStub, StubConnector, TreeStub, bare_manager

from ardoq_sync.utils.exceptions import APIError, ConfigurationError, IntegrationError
from ardoq_sync.utils.timeutils import utc_now


class AlertSource(DeltaStub):
    """A native-delta source answering from fixed alerts and companies."""

    def __init__(
        self,
        alerts: List[Dict[str, Any]],
        companies: Dict[str, Any],
        unreadable: Union[Set[str], Tuple[Any, ...]] = (),
    ):
        super().__init__("Entrio")
        self.alerts = alerts
        self.companies = companies
        self.unreadable = set(unreadable)

    def fetch_full_catalog(self):
        return list(self.companies.values())

    def fetch_alerts(self, start_date_str: str, end_date_str: str):
        return self.alerts

    def fetch_company_by_id(self, company_id: str):
        if company_id in self.unreadable:
            raise APIError("Failed to fetch Entrio company: timed out")
        if " " in company_id:
            raise IntegrationError("Security Validation Failed: Invalid Company ID format.")
        return self.companies.get(company_id)


def catalog_of(items: List[Dict[str, Any]]) -> Callable[[str], Iterator[Dict[str, Any]]]:
    """A stored catalog read afresh on every call, as DatabricksStore streams it."""

    def stream(name: str) -> Iterator[Dict[str, Any]]:
        return iter(list(items))

    return stream


class TestNativeDeltaWindow(ConfigSandbox):
    """An alert is processed, and the window moves, only when its change was read."""

    YESTERDAY = (utc_now() - timedelta(days=1)).isoformat()
    COMPANIES = {
        "c1": {"entrioID": "c1", "name": "One"},
        "c2": {"entrioID": "c2", "name": "Two"},
    }
    ALERTS = [
        {"id": "a1", "companyId": "c1"},
        {"id": "a2", "companyId": "c2"},
        {"id": "a3"},
    ]

    def _run(
        self, source: AlertSource, state: Optional[Dict[str, Any]] = None, fails: bool = False
    ):
        """Runs ``source`` alone; ``fails`` when it fails, which fails the whole run
        after the state is saved."""
        mgr = bare_manager([source])
        doubled(mgr.state.store).baseline = []
        as_mock(mgr.state.store.load_state).return_value = {
            "last_run_timestamp": self.YESTERDAY,
            "last_processed_date": utc_now().strftime("%Y-%m-%d"),
            # A push just happened, so this run's updates stay buffered in the state.
            "last_ardoq_push_timestamp": utc_now().isoformat(),
            **(state or {}),
        }
        if fails:
            with self.assertRaisesRegex(APIError, "Every source failed"):
                mgr.run()
        else:
            mgr.run()
        return mgr, as_mock(mgr.state.store.save_state).call_args.args[0]

    def test_alerts_are_processed_and_the_window_moves_when_every_company_was_read(self):
        _, state = self._run(AlertSource(self.ALERTS, self.COMPANIES))
        self.assertEqual(state["processed_alert_ids"], ["a1", "a2", "a3"])
        self.assertNotEqual(state["last_run_timestamp"], self.YESTERDAY)
        self.assertEqual(
            sorted(item["entrioID"] for item in state["pending_buffers"]["Entrio"]), ["c1", "c2"]
        )

    def test_an_unread_company_keeps_its_alert_and_the_window(self):
        # The alert used to be recorded before the company was read, and the window
        # moved regardless, so the change was never seen again.
        source = AlertSource(self.ALERTS, self.COMPANIES, unreadable={"c2"})
        with self.assertLogs("test.SyncManager", "WARNING") as logs:
            _, state = self._run(source)
        self.assertEqual(state["processed_alert_ids"], ["a1", "a3"])
        self.assertEqual(state["last_run_timestamp"], self.YESTERDAY)
        self.assertEqual([item["entrioID"] for item in state["pending_buffers"]["Entrio"]], ["c1"])
        self.assertTrue(any("read again on the next run" in line for line in logs.output))

    def test_the_unread_alert_is_read_again_and_then_the_window_moves(self):
        source = AlertSource(self.ALERTS, self.COMPANIES, unreadable={"c2"})
        with self.assertLogs("test.SyncManager", "WARNING"):
            _, state = self._run(source)
        source.unreadable.clear()
        _, state = self._run(source, {"processed_alert_ids": state["processed_alert_ids"]})
        self.assertEqual(state["processed_alert_ids"], ["a1", "a2", "a3"])
        self.assertNotEqual(state["last_run_timestamp"], self.YESTERDAY)
        self.assertEqual([item["entrioID"] for item in state["pending_buffers"]["Entrio"]], ["c2"])

    def test_a_company_entrio_has_nothing_for_still_settles_its_alert(self):
        source = AlertSource([{"id": "a9", "companyId": "gone"}], self.COMPANIES)
        _, state = self._run(source)
        self.assertEqual(state["processed_alert_ids"], ["a9"])
        self.assertNotEqual(state["last_run_timestamp"], self.YESTERDAY)

    def test_an_unusable_company_id_does_not_hold_the_window_back_for_good(self):
        source = AlertSource([{"id": "a9", "companyId": "bad id"}], self.COMPANIES)
        with self.assertLogs("test.SyncManager", "WARNING"):
            _, state = self._run(source)
        self.assertEqual(state["processed_alert_ids"], ["a9"])
        self.assertNotEqual(state["last_run_timestamp"], self.YESTERDAY)

    def test_the_whole_stored_catalog_is_staged_for_the_canonical_model(self):
        # The delta holds only what changed; staging it alone would drop the rest.
        stored = [{"entrioID": "c1", "name": "One"}, {"entrioID": "c9", "name": "Nine"}]
        mgr = bare_manager([AlertSource(self.ALERTS, self.COMPANIES)])
        mgr.state.canonical = MagicMock()
        doubled(mgr.state.store).baseline = list(stored)
        mgr._process_connector(mgr.state.connectors[0], utc_now(), self.YESTERDAY, set(), {})
        # With the companies this run's alerts named merged in.
        self.assertEqual(
            list(mgr.state.canonical_records["Entrio"]),
            [*stored, {"entrioID": "c2", "name": "Two"}],
        )

    def test_an_incomplete_delta_stages_nothing(self):
        source = AlertSource(self.ALERTS, self.COMPANIES, unreadable={"c2"})
        mgr = bare_manager([source])
        mgr.state.canonical = MagicMock()
        doubled(mgr.state.store).baseline = list([])
        with self.assertLogs("test.SyncManager", "ERROR"):
            mgr._process_connector(source, utc_now(), self.YESTERDAY, set(), {})
        self.assertNotIn("Entrio", mgr.state.canonical_records)
        mgr.state.canonical_records = {"Entrio": [{"entrioID": "c1"}]}
        self.assertEqual(mgr.handoff._canonical_batches(), {})

    def test_nothing_is_read_for_the_canonical_model_while_it_is_off(self):
        mgr = bare_manager([AlertSource(self.ALERTS, self.COMPANIES)])
        doubled(mgr.state.store).baseline = list([])
        mgr._process_connector(mgr.state.connectors[0], utc_now(), self.YESTERDAY, set(), {})
        self.assertEqual(mgr.state.canonical_records, {})

    def test_a_failed_alert_read_keeps_the_window_and_the_cache(self):
        source = AlertSource(self.ALERTS, self.COMPANIES)
        source.fetch_alerts = MagicMock(side_effect=APIError("503"))
        with self.assertLogs("test.SyncManager", "ERROR"):
            _, state = self._run(source, {"processed_alert_ids": ["a0"]}, fails=True)
        self.assertEqual(state["processed_alert_ids"], ["a0"])
        self.assertEqual(state["last_run_timestamp"], self.YESTERDAY)

    def test_a_catalog_that_cannot_be_written_records_no_alert(self):
        source = AlertSource(self.ALERTS, self.COMPANIES)
        mgr = bare_manager([source])
        doubled(mgr.state.store).cannot_stage = {"entrio"}
        as_mock(mgr.state.store.load_state).return_value = {
            "last_run_timestamp": self.YESTERDAY,
            "last_processed_date": utc_now().strftime("%Y-%m-%d"),
        }
        with self.assertLogs("test.SyncManager", "ERROR"), self.assertRaises(APIError):
            mgr.run()
        state = as_mock(mgr.state.store.save_state).call_args.args[0]
        self.assertEqual(state["processed_alert_ids"], [])
        self.assertEqual(state["last_run_timestamp"], self.YESTERDAY)

    def test_a_run_without_a_native_delta_source_leaves_the_window_alone(self):
        # While the source is switched off the window must not creep forward past
        # the changes it has not read.
        mgr = bare_manager([StubConnector("Azure")])
        as_mock(mgr.state.store.load_state).return_value = {
            "last_run_timestamp": self.YESTERDAY,
            "processed_alert_ids": ["a1"],
            "last_processed_date": "2026-10-01",
        }
        mgr.run()
        state = as_mock(mgr.state.store.save_state).call_args.args[0]
        self.assertEqual(
            (
                state["last_run_timestamp"],
                state["processed_alert_ids"],
                state["last_processed_date"],
            ),
            (self.YESTERDAY, ["a1"], "2026-10-01"),
        )


class TestSourceFilter(ConfigSandbox):
    def _manager(self, requested: Set[str]):
        mgr = bare_manager([StubConnector("Azure"), StubConnector("AWS"), DeltaStub("Entrio")])
        mgr._source_filter = set(requested)
        mgr._apply_source_filter(mgr._source_filter)
        return mgr

    def test_only_requested_sources_run_and_names_match_any_case(self):
        mgr = self._manager({"azure"})
        self.assertEqual([c.source_name for c in mgr.state.connectors], ["Azure"])
        self.assertEqual({c.source_name for c in mgr.state.excluded}, {"AWS", "Entrio"})

    def test_a_requested_source_that_is_not_enabled_stops_the_run(self):
        with self.assertRaises(ConfigurationError) as raised:
            self._manager({"azure", "gcp"})
        self.assertIn("gcp", str(raised.exception))

    def test_skipping_a_native_delta_source_keeps_its_window(self):
        mgr = self._manager({"azure"})
        as_mock(mgr.state.store.load_state).return_value = {
            "last_run_timestamp": "2026-10-01T00:00:00+00:00",
            "last_processed_date": "2026-10-01",
            "processed_alert_ids": ["a-1"],
        }
        mgr.run()
        state = as_mock(mgr.state.store.save_state).call_args.args[0]
        self.assertEqual(state["last_run_timestamp"], "2026-10-01T00:00:00+00:00")
        self.assertEqual(state["last_processed_date"], "2026-10-01")
        self.assertEqual(state["processed_alert_ids"], ["a-1"])

    def test_a_run_including_the_delta_source_moves_the_window(self):
        mgr = self._manager({"azure", "entrio", "aws"})
        as_mock(mgr.state.store.load_state).return_value = {
            "last_run_timestamp": "2026-10-01T00:00:00+00:00"
        }
        with patch.object(mgr, "_run_connectors"):
            mgr.run()
        state = as_mock(mgr.state.store.save_state).call_args.args[0]
        self.assertNotEqual(state["last_run_timestamp"], "2026-10-01T00:00:00+00:00")

    def test_a_full_resync_reads_the_delta_source_from_the_start(self):
        mgr = self._manager({"entrio"})
        as_mock(mgr.state.store.load_state).return_value = {
            "last_run_timestamp": "2026-10-01T00:00:00+00:00",
            "last_processed_date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
            "processed_alert_ids": ["a-1"],
        }
        with patch.object(mgr, "_run_connectors") as run_connectors:
            mgr.run(full_resync=True)
        self.assertIsNone(run_connectors.call_args.args[1])
        self.assertEqual(run_connectors.call_args.args[2], set())
        self.assertTrue(as_mock(mgr.state.audit.log).call_args_list[0].kwargs["full_resync"])

    def test_a_full_resync_needs_native_delta_sources_only(self):
        with self.assertRaises(ConfigurationError):
            self._manager({"azure", "entrio"}).run(full_resync=True)
        unfiltered = bare_manager([DeltaStub("Entrio")])
        with self.assertRaises(ConfigurationError):
            unfiltered.run(full_resync=True)
        as_mock(unfiltered.state.store.save_state).assert_not_called()

    def test_run_start_records_the_request_and_sources(self):
        mgr = self._manager({"aws"})
        mgr.run("job_" + "1" * 32)
        start = as_mock(mgr.state.audit.log).call_args_list[0]
        self.assertEqual(start.args[0], "run.start")
        self.assertEqual(start.kwargs["request_id"], "job_" + "1" * 32)
        self.assertEqual(start.kwargs["sources"], ["AWS"])


class CountingCloud(StubConnector):
    """A full-fetch connector that builds its tree from the records it returned."""

    def __init__(self, fail: bool = False):
        super().__init__(
            "AWS", data=[{"Identifier": "b-1", "TypeName": "AWS::S3::Bucket"}], workspace="ws-aws"
        )
        self.reads = 0
        self.fail = fail

    def fetch_data(self):
        self.reads += 1
        if self.fail:
            raise RuntimeError("provider down")
        return super().fetch_data()

    def resource_tree_from(self, data: List[Dict[str, Any]]):
        return [
            make_node(f"aws#{item['Identifier']}", item["Identifier"], depth=0, source="AWS")
            for item in data
        ]

    def fetch_resource_tree(self):
        return self.resource_tree_from(self.fetch_data())


class TestSingleProviderRead(ConfigSandbox):
    """Each provider is read once per run; the catalog and the tree share that read."""

    def flags(self):
        return FakeFlags(**{"feature.model_aligner.enabled": False})

    def test_a_run_reads_the_provider_once_and_still_pushes_the_tree(self):
        cloud = CountingCloud()
        mgr = bare_manager([cloud], self.flags())
        mgr.run()
        self.assertEqual(cloud.reads, 1)
        pushed = as_mock(mgr.state.ardoq.push_model_tree).call_args.args
        self.assertEqual(([n.id for n in pushed[0]], pushed[1]), (["aws#b-1"], "ws-aws"))

    def test_a_failed_extraction_builds_no_tree_from_a_second_read(self):
        cloud = CountingCloud(fail=True)
        mgr = bare_manager([cloud], self.flags())
        with self.assertLogs("test.SyncManager", "WARNING"), self.assertRaises(APIError):
            mgr.run()
        self.assertEqual(cloud.reads, 1)
        as_mock(mgr.state.ardoq.push_model_tree).assert_not_called()

    def test_without_an_extraction_the_tree_reads_the_provider(self):
        cloud = CountingCloud()
        mgr = bare_manager([cloud], self.flags())
        mgr.trees.push_model_trees()
        self.assertEqual(cloud.reads, 1)
        as_mock(mgr.state.ardoq.push_model_tree).assert_called_once()


class TestOrphanMarkWiring(ConfigSandbox):
    """The aligner's marks round-trip through sync state."""

    def setUp(self):
        super().setUp()
        self.source = TreeStub([make_node("n1", "Bucket")], "AWS", workspace="ws-aws")

    def run_with(self, flags: FakeFlags, state: Dict[str, Any]):
        mgr = bare_manager([self.source], flags)
        as_mock(mgr.state.store.load_state).return_value = state
        with patch("ardoq_sync.sync.manager_trees.ModelAligner") as aligner_cls:
            aligner_cls.return_value.align_workspace.return_value = {"Gone": "2026-11-01"}
            mgr.run()
        saved = as_mock(mgr.state.store.save_state).call_args.args[0]
        self.judges = aligner_cls.call_args.args[4]
        return aligner_cls.return_value.align_workspace.call_args, saved

    def test_marks_are_read_from_state_and_saved_back(self):
        call, saved = self.run_with(
            FakeFlags(),
            {
                "aligner_orphans": {
                    "ws-aws|AWS": {"Gone": "2026-10-31"},
                    "ws-other|Azure": {"X": "2026-10-01"},
                }
            },
        )
        workspace, _, source, marks, _, also_owned, replaced, unread = call.args
        self.assertEqual(tuple(unread), ())
        self.assertEqual(replaced, ())
        self.assertEqual((workspace, source, marks), ("ws-aws", "AWS", {"Gone": "2026-10-31"}))
        self.assertIs(self.judges, True)
        # No enricher ran, so threat-intel components are not this tree's to remove.
        self.assertEqual(also_owned, ())
        self.assertEqual(
            saved["aligner_orphans"],
            {
                "ws-aws|AWS": {"Gone": "2026-11-01"},
                "ws-other|Azure": {"X": "2026-10-01"},
            },
        )

    def record_of_names(self, enrich: bool) -> Tuple[List[Dict[str, bool]], Dict[str, Any]]:
        """What the aligner is given of whether each source's last tree hid its
        names, and what the state saves of it, by a sync or an enrichment run
        whose aligner says the tree it pushed hid them."""
        mgr = bare_manager([self.source], FakeFlags())
        as_mock(mgr.state.store.load_state).return_value = {
            "aligner_names_hidden": {
                "ws-aws|AWS": False,
                "ws-other|Azure": True,
                "ws-x|GCP": "yes",
            }
        }
        seen: List[Dict[str, bool]] = []
        with patch("ardoq_sync.sync.manager_trees.ModelAligner") as aligner_cls:

            def align(*_: Any, **__: Any) -> Dict[str, str]:
                seen.append(dict(aligner_cls.call_args.args[1]))
                return {}

            aligner_cls.return_value.align_workspace.side_effect = align
            aligner_cls.return_value.last_names_hidden = True
            if enrich:
                mgr.state.intel_enricher = MagicMock(providers=["GTI"])
                mgr.enrich_model_trees(["GTI"])
            else:
                mgr.run()
        saved: Dict[str, Any] = as_mock(mgr.state.store.save_state).call_args.args[0]
        return seen, saved

    def test_whether_each_source_s_last_tree_hid_its_names_is_read_and_saved_back(self):
        for enrich in (False, True):
            with self.subTest(enrich=enrich):
                seen, saved = self.record_of_names(enrich)
                self.assertEqual(seen, [{"ws-aws|AWS": False, "ws-other|Azure": True}])
                self.assertEqual(
                    saved["aligner_names_hidden"], {"ws-aws|AWS": True, "ws-other|Azure": True}
                )

    def test_with_a_switch_off_nothing_is_judged_and_each_mark_starts_over(self):
        for flag in ("feature.aligner_orphan_deletion.enabled", "feature.model_aligner.enabled"):
            with self.subTest(flag):
                before = utc_now()
                old = "2026-01-01T00:00:00+00:00"
                marks = {"ws-aws|AWS": {"A": old}, "ws-other|Azure": {"X": old}, "ws|Odd": "x"}
                call, saved = self.run_with(FakeFlags(**{flag: False}), {"aligner_orphans": marks})
                self.assertIs(self.judges, False)
                # One of a source this run does not read ages no more than another.
                handed, left = call.args[3], saved["aligner_orphans"]["ws-other|Azure"]
                self.assertEqual((list(handed), list(left)), (["A"], ["X"]))
                for since in (handed["A"], left["X"]):
                    self.assertGreaterEqual(datetime.fromisoformat(since), before)
                self.assertEqual(saved["aligner_orphans"]["ws|Odd"], "x")

    def test_a_component_that_is_back_keeps_no_mark_though_the_marks_were_saved_ahead(self):
        # The run's own save must not take what it wrote ahead for an operator's.
        old = "2026-01-01T00:00:00+00:00"
        for enrich in (False, True):
            with self.subTest(enrich=enrich):
                flags = FakeFlags(**{"feature.aligner_orphan_deletion.enabled": False})
                mgr = bare_manager([self.source], flags)
                marks = {"ws-aws|AWS": {"Bucket": old, "Gone": old}}
                disk: Dict[str, Any] = {"aligner_orphans": marks}

                def load(held: Dict[str, Any] = disk) -> Dict[str, Any]:
                    return copy.deepcopy(held)

                def save(new: Dict[str, Any], held: Dict[str, Any] = disk) -> None:
                    held.update(copy.deepcopy(new))

                def align(*args: Any, **_: Any) -> Dict[str, str]:
                    return {"Gone": args[3]["Gone"]}

                as_mock(mgr.state.store.load_state).side_effect = load
                as_mock(mgr.state.store.save_state).side_effect = save
                with patch("ardoq_sync.sync.manager_trees.ModelAligner") as aligner_cls:
                    aligner_cls.return_value.align_workspace.side_effect = align
                    if enrich:
                        mgr.state.intel_enricher = MagicMock(providers=["GTI"])
                        mgr.enrich_model_trees(["GTI"])
                    else:
                        mgr.run()
                kept = disk["aligner_orphans"]["ws-aws|AWS"]
                self.assertEqual(list(kept), ["Gone"])
                self.assertGreater(kept["Gone"], old)

    def test_what_an_operator_saves_while_leftovers_are_swept_is_kept(self):
        mgr = bare_manager(
            [self.source], FakeFlags(**{"feature.aligner_orphan_deletion.enabled": False})
        )
        old = "2026-01-01T00:00:00+00:00"
        disk: Dict[str, Any] = {"aligner_orphans": {"ws-aws|AWS": {"Gone": old}}}

        def load() -> Dict[str, Any]:
            return copy.deepcopy(disk)

        def save(new: Dict[str, Any]) -> None:
            disk.update(copy.deepcopy(new))

        def accept() -> None:
            disk["aligner_orphans"]["ws-aws|AWS"]["Accepted"] = old

        def align(*args: Any, **_: Any) -> Dict[str, str]:
            return dict(args[3])

        as_mock(mgr.state.store.load_state).side_effect = load
        as_mock(mgr.state.store.save_state).side_effect = save
        as_mock(mgr.state.store.sweep_orphans).side_effect = accept
        with patch("ardoq_sync.sync.manager_trees.ModelAligner") as aligner_cls:
            aligner_cls.return_value.align_workspace.side_effect = align
            mgr.run()
        self.assertEqual(set(disk["aligner_orphans"]["ws-aws|AWS"]), {"Gone", "Accepted"})

    def test_a_run_stopped_at_any_point_leaves_no_mark_that_aged(self):
        class Killed(BaseException):
            """The job is stopped: nothing of the run catches it."""

        old = "2026-01-01T00:00:00+00:00"
        for stage in ("_run_connectors", "_push_flat_catalogues", "push_model_trees", "enrich"):
            with self.subTest(stage):
                flags = FakeFlags(**{"feature.model_aligner.enabled": False})
                mgr = bare_manager([self.source], flags)
                disk: Dict[str, Any] = {"aligner_orphans": {"ws-aws|AWS": {"Gone": old}}}

                def save(new: Dict[str, Any], held: Dict[str, Any] = disk) -> None:
                    held.update(copy.deepcopy(new))

                as_mock(mgr.state.store.load_state).return_value = copy.deepcopy(disk)
                as_mock(mgr.state.store.save_state).side_effect = save
                enrich = stage == "enrich"
                trees = enrich or stage == "push_model_trees"
                target: Any = mgr.trees if trees else mgr
                name = "push_model_trees" if enrich else stage
                with patch.object(target, name, side_effect=Killed), self.assertRaises(Killed):
                    if enrich:
                        mgr.state.intel_enricher = MagicMock(providers=["GTI"])
                        mgr.enrich_model_trees(["GTI"])
                    else:
                        mgr.run()
                self.assertGreater(disk["aligner_orphans"]["ws-aws|AWS"]["Gone"], old)

    def test_withheld_components_are_saved_and_cleared(self):
        mgr = bare_manager([self.source], FakeFlags())
        as_mock(mgr.state.store.load_state).return_value = {
            "aligner_withheld": {"ws-x|GCP": {"names": ["Z"]}}
        }
        with patch("ardoq_sync.sync.manager_trees.ModelAligner") as aligner_cls:
            aligner_cls.return_value.align_workspace.return_value = {}
            aligner_cls.return_value.last_withheld = ["A", "B"]
            mgr.run()
        saved = as_mock(mgr.state.store.save_state).call_args.args[0]["aligner_withheld"]
        self.assertEqual(saved["ws-aws|AWS"]["names"], ["A", "B"])
        self.assertEqual(saved["ws-x|GCP"], {"names": ["Z"]})
        mgr = bare_manager([self.source], FakeFlags())
        as_mock(mgr.state.store.load_state).return_value = {"aligner_withheld": saved}
        with patch("ardoq_sync.sync.manager_trees.ModelAligner") as aligner_cls:
            aligner_cls.return_value.align_workspace.return_value = {}
            aligner_cls.return_value.last_withheld = []
            aligner_cls.return_value.last_spared = []
            mgr.run()
        self.assertNotIn(
            "ws-aws|AWS", as_mock(mgr.state.store.save_state).call_args.args[0]["aligner_withheld"]
        )

    def test_a_run_that_holds_every_type_keeps_what_the_breaker_held_back(self):
        held = {"ws-aws|AWS": {"names": ["A"], "at": "2026-11-01"}}
        self.source._report = replace(self.source._report, untyped_resources=1)
        mgr = bare_manager([self.source], FakeFlags())
        as_mock(mgr.state.store.load_state).return_value = {"aligner_withheld": dict(held)}
        with patch("ardoq_sync.sync.manager_trees.ModelAligner") as aligner_cls:
            aligner_cls.return_value.align_workspace.return_value = {}
            aligner_cls.return_value.last_withheld = []
            aligner_cls.return_value.last_spared_kinds = {}
            mgr.run()
        call = aligner_cls.return_value.align_workspace.call_args
        self.assertIs(call.kwargs["every_type_unread"], True)
        self.assertEqual(
            as_mock(mgr.state.store.save_state).call_args.args[0]["aligner_withheld"], held
        )

    def test_outside_a_sync_run_orphans_are_only_logged(self):
        mgr = bare_manager([self.source])
        with patch("ardoq_sync.sync.manager_trees.ModelAligner") as aligner_cls:
            mgr.trees.push_model_trees()
        self.assertIsNone(aligner_cls.return_value.align_workspace.call_args.args[3])


if __name__ == "__main__":
    unittest.main()
