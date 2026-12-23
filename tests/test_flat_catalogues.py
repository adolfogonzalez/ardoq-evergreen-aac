"""The flat sources of a run (ADR 0066): what ``FlatCatalogues`` adds to the
buffers, what it re-sends to an environment that drifted or whose masking
changed, what it reads of a native-delta source, and the order the manager
calls it in.
"""

import unittest
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Tuple
from unittest.mock import MagicMock, call, patch

from _catalog_doubles import doubled, scripted
from _testsupport import ConfigSandbox, as_mock
from test_manager import DeltaStub, StubConnector, bare_manager
from test_manager_reads import AlertSource

from ardoq_sync.sync.manager import SyncManager
from ardoq_sync.sync.native_delta import ENTRIO_CATALOG

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
A = {"id": "1", "name": "A"}
B = {"id": "2", "name": "B"}
B2 = {"id": "2", "name": "B", "tier": "gold"}
GONE = {"id": "9", "name": "Gone"}
KEPT = {"id": "7", "name": "Kept"}


def company(number: int) -> Dict[str, Any]:
    return {"entrioID": f"e-{number}", "name": f"Company {number}"}


def flat_manager(source: Any, resend_due: object = False) -> SyncManager:
    manager = bare_manager([source])
    as_mock(manager.state.ardoq.flat_resend_due).return_value = resend_due
    return manager


class DriftTest(ConfigSandbox):
    """An environment that drifted is sent each flat source's whole catalogue."""

    def merged(self, manager: SyncManager) -> Tuple[Dict[str, List[Any]], Dict[str, List[Any]]]:
        buffers: Dict[str, List[Any]] = {}
        deletes: Dict[str, List[Any]] = {"Flat": [KEPT]}
        manager.state.extracted_records["Flat"] = [A, B]
        manager.flat.merge(manager.state.connectors[0], ([B2], [GONE], {}), buffers, deletes)
        return buffers, deletes

    def test_without_drift_only_what_changed_is_buffered(self) -> None:
        manager = flat_manager(StubConnector("Flat"))
        manager.flat.begin(False)
        self.assertFalse(manager.flat.has_names_to_keep)
        buffers, deletes = self.merged(manager)
        self.assertEqual(buffers, {"Flat": [B2]})
        # This run's deletes join the ones still waiting to be pushed.
        self.assertEqual(deletes, {"Flat": [KEPT, GONE]})
        self.assertFalse(manager.flat.has_names_to_keep)
        manager.flat.catch_up_deletes()
        as_mock(manager.state.ardoq.reconcile_carried_flat_items).assert_not_called()

    def test_with_drift_the_whole_catalogue_is_buffered_and_its_names_kept(self) -> None:
        manager = flat_manager(StubConnector("Flat", workspace="ws-flat"))
        store = doubled(manager.state.store)
        store.committed["Flat"] = [A, {"id": "5", "name": "In grace"}, GONE]
        manager.flat.begin(True)
        with patch.object(
            store, "stream_latest_catalog", wraps=store.stream_latest_catalog
        ) as read:
            buffers, _ = self.merged(manager)
        # What the source returned, with what changed in place of its older read.
        self.assertEqual(buffers, {"Flat": [A, B2]})
        # Nothing was staged, so the stored catalogue is the committed one.
        read.assert_called_once_with("Flat", prefer_staged=False)
        self.assertTrue(manager.flat.has_names_to_keep)
        manager.flat.catch_up_deletes()
        as_mock(manager.state.ardoq.reconcile_carried_flat_items).assert_called_once_with(
            "ws-flat", {"A", "B", "In grace"}, "Flat"
        )

    def test_the_names_kept_are_those_of_the_catalogue_this_run_staged(self) -> None:
        manager = flat_manager(StubConnector("Flat", workspace="ws-flat"))
        doubled(manager.state.store).committed["Flat"] = [{"id": "5", "name": "Before"}]
        scripted(manager.state.lifecycle).stage_catalog_items("Flat", [{"id": "5", "name": "Now"}])
        manager.flat.begin(True)
        self.merged(manager)
        manager.flat.catch_up_deletes()
        as_mock(manager.state.ardoq.reconcile_carried_flat_items).assert_called_once_with(
            "ws-flat", {"A", "B", "Now"}, "Flat"
        )

    def test_a_source_whose_push_failed_is_not_caught_up(self) -> None:
        manager = flat_manager(StubConnector("Flat"))
        manager.flat.begin(True)
        self.merged(manager)
        manager.state.record_push_failure(["Flat"])
        manager.flat.catch_up_deletes()
        as_mock(manager.state.ardoq.reconcile_carried_flat_items).assert_not_called()

    def test_a_native_delta_source_is_read_from_the_catalogue_it_shares(self) -> None:
        source = DeltaStub("Entrio")
        manager = flat_manager(source)
        store = doubled(manager.state.store)
        store.committed[ENTRIO_CATALOG] = [company(1), company(2)]
        store.committed["Entrio"] = [company(8)]
        manager.flat.begin(True)
        with patch.object(
            store, "stream_latest_catalog", wraps=store.stream_latest_catalog
        ) as read:
            whole = manager.flat.whole(source, {"e-2": NOW.isoformat()})
            self.assertEqual(whole, [company(1)])
            read.assert_called_once_with(ENTRIO_CATALOG, prefer_staged=False)
            read.reset_mock()
            buffers: Dict[str, List[Any]] = {}
            manager.flat.merge(source, ([], [], {}), buffers, {})
            self.assertEqual(
                read.call_args_list,
                [call(ENTRIO_CATALOG, prefer_staged=False)] * 2,
            )
        self.assertEqual(buffers, {"Entrio": [company(1), company(2)]})


class ResendTest(ConfigSandbox):
    """A change of masking makes a flat source's whole catalogue due again."""

    def due(self, resend_due: object) -> SyncManager:
        manager = flat_manager(StubConnector("Flat", workspace="ws-flat"), resend_due)
        manager.state.extracted_records["Flat"] = [A, B]
        manager.flat.begin(False)
        manager.flat.merge(manager.state.connectors[0], ([B], [], {}), {}, {})
        return manager

    def test_the_catalogue_is_sent_once_to_the_environments_it_is_due_in(self) -> None:
        manager = self.due(True)
        manager.flat.resend()
        resend = as_mock(manager.state.ardoq.resend_flat_catalogue)
        resend.assert_called_once()
        source, operations, workspace, kept = resend.call_args.args
        self.assertEqual((source, workspace, kept), ("Flat", "ws-flat", []))
        self.assertEqual(len(operations), 2)
        # It was sent: a second call in the run has nothing left to send.
        manager.flat.resend()
        resend.assert_called_once()

    def test_only_a_plain_yes_makes_it_due(self) -> None:
        for answer in (False, None, "yes", 1, MagicMock()):
            with self.subTest(answer=answer):
                manager = self.due(answer)
                manager.flat.resend()
                as_mock(manager.state.ardoq.resend_flat_catalogue).assert_not_called()

    def test_a_new_run_starts_with_nothing_due(self) -> None:
        manager = self.due(True)
        manager.flat.begin(False)
        manager.flat.resend()
        as_mock(manager.state.ardoq.resend_flat_catalogue).assert_not_called()


class NativeDeltaTest(ConfigSandbox):
    def test_a_source_that_only_says_it_reads_a_delta_is_read_in_full(self) -> None:
        source = DeltaStub("Entrio")
        manager = flat_manager(source)
        with self.assertLogs("test.SyncManager", "ERROR") as logs:
            self.assertIsNone(manager.flat.read_native_delta(source, NOW, None, set(), {}))
        self.assertIn("falling back to full fetch", logs.output[0])
        self.assertEqual(manager.state.extracted, {})

    def test_what_was_read_deleted_and_marked_is_handed_back(self) -> None:
        # A first read of the whole catalogue: e-0 has been missing past its
        # grace period, e-1 is missing for the first time.
        source = AlertSource([], {f"e-{n}": company(n) for n in range(2, 10)})
        manager = flat_manager(source)
        manager.state.canonical = MagicMock()
        doubled(manager.state.store).committed[ENTRIO_CATALOG] = [company(n) for n in range(10)]
        long_ago = (NOW - timedelta(days=30)).isoformat()
        with patch.object(manager.handoff, "keep_canonical") as kept:
            result = manager.flat.read_native_delta(
                source, NOW, None, set(), {"Entrio": {"e-0": long_ago}}
            )
        assert result is not None
        updates, deletes, stale = result
        self.assertEqual(len(updates), 8)
        self.assertEqual(manager.state.extracted, {"Entrio": 8})
        self.assertEqual([item["entrioID"] for item in deletes], ["e-0"])
        self.assertEqual(sorted(stale), ["e-1"])
        # The canonical model is given the catalogue without what is marked stale.
        (name, records), _ = kept.call_args
        self.assertEqual(name, "Entrio")
        self.assertEqual(
            sorted(item["entrioID"] for item in records), [f"e-{n}" for n in range(2, 10)]
        )


class TheManagersCallsTest(ConfigSandbox):
    def run_of(self, manager: SyncManager) -> MagicMock:
        """Runs ``manager`` and gives back what it asked of its flat sources, in order."""
        asked = MagicMock()
        flat = manager.flat
        with (
            patch.object(flat, "push_pending", side_effect=asked.push_pending),
            patch.object(flat, "catch_up_deletes", side_effect=asked.catch_up_deletes),
            patch.object(flat, "resend", side_effect=asked.resend),
        ):
            manager.run()
        return asked

    def test_a_push_comes_before_the_catch_up_and_the_resend_last(self) -> None:
        manager = flat_manager(StubConnector("Flat", data=[A]))
        manager.state.read_model = MagicMock()
        scripted(manager.state.lifecycle).diff = ([A], [], {})
        asked = self.run_of(manager)
        self.assertEqual(
            [name for name, _, _ in asked.mock_calls],
            ["push_pending", "catch_up_deletes", "resend"],
        )
        self.assertEqual(asked.push_pending.call_args.args, ({"Flat": [A]}, {}))
        # What the source returned is counted.
        results = manager.state.read_model.publish_run_results.call_args.args[2]
        self.assertEqual([(row["source_id"], row["extracted"]) for row in results], [("Flat", 1)])

    def test_nothing_staged_outlives_the_run(self) -> None:
        manager = flat_manager(StubConnector("Flat", data=[A]))
        lifecycle = scripted(manager.state.lifecycle)

        def diff(source: str, *_: object) -> Tuple[List[Any], List[Any], Dict[str, Any]]:
            # Staged by the read and committed by nothing, as after a failed push.
            lifecycle.stage_catalog_items("Left", [A])
            return [A], [], {}

        lifecycle.diff_by = diff
        lifecycle.native_uncommitted = ["Left"]
        self.run_of(manager)
        self.assertEqual(doubled(manager.state.store).staged, {})
        self.assertFalse(lifecycle.has_staged_catalog("Left"))


class AlertWindowTest(ConfigSandbox):
    """What a run records of the alert window of its native-delta sources."""

    DAY = "2026-12-19"

    def recorded(self, manager: SyncManager, **carried: Any) -> Dict[str, Any]:
        return manager.flat.alert_window(NOW, self.DAY, {"a-1", "a-2"}, ("a-1",), **carried)

    def test_a_run_that_read_them_all_moves_the_window(self) -> None:
        manager = bare_manager([DeltaStub("Entrio")])
        # A source left out that reads no changes of its own holds nothing back.
        manager.state.excluded = [StubConnector("Flat")]
        self.assertEqual(
            self.recorded(manager),
            {
                "last_processed_date": self.DAY,
                "processed_alert_ids": ["a-1", "a-2"],
                "last_run_timestamp": NOW.isoformat(),
            },
        )

    def test_a_run_that_left_one_of_them_out_records_nothing(self) -> None:
        # The window is one for them all: moved by the sources that ran, it
        # would pass over what the one left out has still to read.
        manager = bare_manager([DeltaStub("Entrio")])
        manager.state.excluded = [StubConnector("Flat"), DeltaStub("Other")]
        self.assertEqual(self.recorded(manager), {})

    def test_a_run_without_one_of_them_records_nothing(self) -> None:
        self.assertEqual(self.recorded(bare_manager([StubConnector("Flat")])), {})

    def test_the_alerts_of_a_day_gone_by_leave_once_every_source_has_finished(self) -> None:
        manager = bare_manager([DeltaStub("Entrio")])
        self.assertEqual(
            self.recorded(manager, carried_day_alerts={"a-1"}),
            {
                "last_processed_date": NOW.strftime("%Y-%m-%d"),
                "processed_alert_ids": ["a-2"],
                "last_run_timestamp": NOW.isoformat(),
            },
        )

    def test_they_stay_with_their_day_while_a_source_has_not_finished(self) -> None:
        manager = bare_manager([DeltaStub("Entrio")])
        manager.state.failed_sources.add("Entrio")
        with self.assertLogs("test.SyncManager", "WARNING"):
            recorded = self.recorded(manager, carried_day_alerts={"a-1"})
        # What was processed stays processed, under the day it was read on,
        # and the window stays put.
        self.assertEqual(
            recorded, {"last_processed_date": self.DAY, "processed_alert_ids": ["a-1", "a-2"]}
        )


if __name__ == "__main__":
    unittest.main()
