"""The canonical pipeline's orchestration, CLI tasks and sync hook."""

import gc
import json
import re
import tempfile
import unittest
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple, cast
from unittest.mock import MagicMock, patch

from _catalog_doubles import scripted
from _testsupport import FakeFlags, as_mock, make_node, setting
from test_manager import StubConnector, TreeStub, bare_manager

from ardoq_sync import main as cli
from ardoq_sync.canonical.bronze_silver import BronzeSilverIngestor, IngestResult
from ardoq_sync.canonical.gold_reconciliation import GoldReconciler
from ardoq_sync.canonical.identity_resolution import IdentityResolver
from ardoq_sync.canonical.layout import (
    EXECUTION_JOB,
    EXECUTION_SYNC,
    SOURCE_TABLE_TOKENS,
    CanonicalSchemas,
)
from ardoq_sync.canonical.orchestrator import (
    CANONICAL_CLEANSE,
    CANONICAL_GOLD_RECONCILE,
    CANONICAL_IDENTITY_XREF,
    CANONICAL_SURVIVORSHIP,
    CANONICAL_TASKS,
    CANONICAL_TOMBSTONE_SYNC,
    LATEST_BATCH,
    CanonicalPipelineOrchestrator,
    CanonicalStager,
    build_canonical_orchestrator,
    build_canonical_publisher,
)
from ardoq_sync.canonical.settings import CanonicalSettings
from ardoq_sync.canonical.survivorship import CanonicalSurvivorship
from ardoq_sync.canonical.tombstone import CanonicalTombstoneSynchronizer
from ardoq_sync.registries import RegistryManager
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.store.stage_batches import StagedBatch
from ardoq_sync.sync.canonical_handoff import SPILL_PREFIX, SpilledRecords, spilled
from ardoq_sync.sync.manager import SyncManager
from ardoq_sync.sync.run_records import canonical_records
from ardoq_sync.utils.exceptions import APIError, IntegrationError, ValidationError
from ardoq_sync.utils.flag_keys import FF_FEATURE_CANONICAL_DATA_MODEL

RUN = "20261120T120000Z-0123abcd"
EARLIER = "20261119T120000Z-0123abcd"
VOLUME = "/Volumes/arch/inventory/sync"


class FakeStore:
    """Staged files in memory, as DatabricksStore keeps them on the volume."""

    def __init__(self) -> None:
        self.dbfs_base_path = VOLUME
        self.files: Dict[str, List[Any]] = {}
        self.unreadable: set[str] = set()
        self.newest_first = False
        self.transactions: List[Tuple[str, str]] = []

    def write_stage_batch(self, batch_id: str, name: str, rows: Iterable[Any]) -> str:
        path = f"{VOLUME}/canonical_stage/{batch_id}/{name}.jsonl"
        self.files[path] = [json.loads(json.dumps(row, default=str)) for row in rows]
        return path

    def list_stage_batches(self) -> List[StagedBatch]:
        found: List[StagedBatch] = []
        for path in self.files:
            batch_id, filename = path.split("/")[-2:]
            found.append(StagedBatch(batch_id, filename[: -len(".jsonl")], path))
        return sorted(found, reverse=self.newest_first)

    def read_stage_batch(self, path: str) -> Iterator[Any]:
        if path in self.unreadable:
            raise IntegrationError("corrupt")
        yield from self.files[path]

    def remove_stage_batch(self, path: str) -> None:
        del self.files[path]

    def begin_stage_run(self, batch_id: str) -> None:
        """A run's files are staged together from here; kept as they are written."""
        self.transactions.append(("begin", batch_id))

    def commit_stage_run(self, batch_id: str) -> None:
        """Nothing to publish: a file is where it is read from once written."""
        self.transactions.append(("commit", batch_id))

    def abort_stage_run(self, batch_id: str) -> None:
        """Nothing of an interrupted run stays staged."""
        self.transactions.append(("abort", batch_id))
        for batch in self.list_stage_batches():
            if batch.batch_id == batch_id:
                self.remove_stage_batch(batch.path)


class FakeWarehouse:
    def __init__(self, latest: Optional[str] = None) -> None:
        self.latest = latest
        self.calls: List[Tuple[str, Dict[str, str]]] = []
        self.fail_on: Optional[str] = None

    def execute(self, statement: str, params: Optional[Dict[str, str]] = None) -> List[List[Any]]:
        self.calls.append((statement, dict(params or {})))
        if statement == self.fail_on:
            raise IntegrationError("warehouse unavailable")
        return [[self.latest]] if statement == LATEST_BATCH else []


@dataclass
class Result:
    failed_stage: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.failed_stage is None


@dataclass
class FakeRunner:
    name: str
    log: List[Tuple[str, str]]
    fail: bool = False
    calls: List[str] = field(default_factory=list[str])

    def __call__(self, run_id: str) -> Result:
        self.calls.append(run_id)
        self.log.append((self.name, run_id))
        return Result("write" if self.fail else None)


class FakeIngestor:
    def __init__(self, log: List[Tuple[str, str]], failing: Iterable[str] = ()) -> None:
        self.log = log
        self.failing = set(failing)
        self.received: Dict[Tuple[str, str], List[Any]] = {}
        self.exposures: Dict[Tuple[str, str], List[Any]] = {}
        self.retention_runs = 0

    def ingest(self, source_id: str, run_id: str, records: Iterable[object]) -> IngestResult:
        self.received[(source_id, run_id)] = list(records)
        self.log.append(("ingest", f"{source_id}@{run_id}"))
        return IngestResult(
            source_id=source_id,
            run_id=run_id,
            failed_stage="silver" if source_id in self.failing else None,
        )

    def ingest_exposures(
        self, source_id: str, run_id: str, exposures: Iterable[object]
    ) -> IngestResult:
        self.exposures[(source_id, run_id)] = list(exposures)
        self.log.append(("exposures", f"{source_id}@{run_id}"))
        return IngestResult(source_id=source_id, run_id=run_id)

    def apply_retention(self) -> Dict[str, int]:
        self.retention_runs += 1
        return {}


class Harness:
    def __init__(
        self,
        execution: str = EXECUTION_SYNC,
        latest: Optional[str] = RUN,
        failing_task: Optional[str] = None,
        failing_sources: Iterable[str] = (),
        reconciled: Optional[str] = RUN,
    ) -> None:
        self.log: List[Tuple[str, str]] = []
        self.store = FakeStore()
        self.warehouse = FakeWarehouse(latest)
        self.ingestor = FakeIngestor(self.log, failing_sources)
        self.runners = {
            task: FakeRunner(task, self.log, fail=task == failing_task)
            for task in CANONICAL_TASKS[1:]
        }
        self.orchestrator = CanonicalPipelineOrchestrator(
            cast(SqlWarehouseClient, self.warehouse),
            cast(DatabricksStore, self.store),
            "arch",
            CanonicalSchemas(),
            ingestor=cast(BronzeSilverIngestor, self.ingestor),
            resolver=cast(
                IdentityResolver, MagicMock(resolve=self.runners[CANONICAL_IDENTITY_XREF])
            ),
            tombstones=cast(
                CanonicalTombstoneSynchronizer,
                MagicMock(sync=self.runners[CANONICAL_TOMBSTONE_SYNC]),
            ),
            survivorship=cast(
                CanonicalSurvivorship, MagicMock(publish=self.runners[CANONICAL_SURVIVORSHIP])
            ),
            gold=cast(
                GoldReconciler,
                MagicMock(
                    reconcile=self.runners[CANONICAL_GOLD_RECONCILE],
                    last_reconciled=MagicMock(return_value=reconciled),
                ),
            ),
            execution=execution,
        )
        self.orchestrator._audit = MagicMock()

    def events(self) -> List[str]:
        return [c.args[0] for c in as_mock(self.orchestrator._audit).log.call_args_list]


class TestPublish(unittest.TestCase):
    def test_in_the_sync_the_five_tasks_run_in_order_on_the_staged_records(self):
        harness = Harness()
        outcome = harness.orchestrator.publish(
            RUN, {"AWS": [make_node("n1", "Bucket")], "Entrio": [{"id": "e1"}]}
        )
        self.assertTrue(outcome.ok)
        self.assertEqual(outcome.staged, 2)
        self.assertEqual(
            harness.log,
            [
                ("ingest", f"AWS@{RUN}"),
                ("ingest", f"Entrio@{RUN}"),
                (CANONICAL_IDENTITY_XREF, RUN),
                (CANONICAL_TOMBSTONE_SYNC, RUN),
                (CANONICAL_SURVIVORSHIP, RUN),
                (CANONICAL_GOLD_RECONCILE, RUN),
            ],
        )
        # Tree nodes are staged as their fields, and loaded files are removed.
        self.assertEqual(harness.ingestor.received[("AWS", RUN)][0]["name"], "Bucket")
        self.assertEqual(harness.store.files, {})
        self.assertEqual([t.task for t in outcome.tasks], list(CANONICAL_TASKS))
        self.assertEqual(harness.events()[-1], "canonical.publish.success")

    def test_for_the_job_the_sync_only_stages(self):
        harness = Harness(execution=EXECUTION_JOB)
        outcome = harness.orchestrator.publish(RUN, {"AWS": [{"id": "a"}]})
        self.assertTrue(outcome.ok)
        self.assertEqual(outcome.tasks, [])
        self.assertEqual(harness.log, [])
        self.assertEqual(harness.warehouse.calls, [])
        self.assertEqual(list(harness.store.files), [f"{VOLUME}/canonical_stage/{RUN}/aws.jsonl"])
        as_mock(harness.orchestrator._audit).log.assert_called_once_with(
            "canonical.publish.success", run_id=RUN, execution=EXECUTION_JOB, staged=1, tasks=0
        )

    def test_a_failed_task_stops_the_tasks_after_it(self):
        harness = Harness(failing_task=CANONICAL_TOMBSTONE_SYNC)
        outcome = harness.orchestrator.publish(RUN, {"AWS": [{"id": "a"}]})
        self.assertEqual(outcome.failed, CANONICAL_TOMBSTONE_SYNC)
        self.assertEqual(harness.runners[CANONICAL_SURVIVORSHIP].calls, [])
        self.assertEqual(harness.runners[CANONICAL_GOLD_RECONCILE].calls, [])
        as_mock(harness.orchestrator._audit).log.assert_any_call(
            "canonical.publish.failure",
            run_id=RUN,
            execution=EXECUTION_SYNC,
            stage=CANONICAL_TOMBSTONE_SYNC,
            reason="TaskFailed",
        )

    def test_nothing_staged_means_tasks_two_to_five_do_not_run(self):
        harness = Harness()
        outcome = harness.orchestrator.publish(RUN, {})
        self.assertTrue(outcome.ok)
        self.assertEqual([t.task for t in outcome.tasks], [CANONICAL_CLEANSE])
        self.assertEqual(harness.log, [])

    def test_a_batch_an_earlier_run_left_unreconciled_is_caught_up(self):
        # A run that stopped after Task 1 left its batch out of
        # Gold until a later run staged something new.
        harness = Harness(reconciled="20261101T000000Z-0123abcd")
        outcome = harness.orchestrator.publish(RUN, {})
        self.assertTrue(outcome.ok)
        self.assertEqual([t.task for t in outcome.tasks], list(CANONICAL_TASKS))
        self.assertTrue(all(run_id == RUN for _, run_id in harness.log))

    def test_a_stage_that_fails_part_way_leaves_nothing_staged(self):
        harness = Harness(execution=EXECUTION_JOB)
        original = harness.store.write_stage_batch
        calls: List[str] = []

        def failing(batch_id: str, name: str, rows: Iterable[Any]) -> str:
            calls.append(name)
            if len(calls) == 2:
                raise IntegrationError("disk full")
            return original(batch_id, name, rows)

        harness.store.write_stage_batch = failing  # type: ignore[method-assign]
        with self.assertRaises(IntegrationError):
            harness.orchestrator.stage(RUN, {"AWS": [{"id": "a"}], "Entrio": [{"id": "e"}]})
        self.assertEqual(harness.store.files, {})
        # One transaction of the store, given up and never committed.
        self.assertEqual(harness.store.transactions, [("begin", RUN), ("abort", RUN)])

    def test_a_run_is_staged_as_one_transaction_of_its_store(self):
        harness = Harness(execution=EXECUTION_JOB)
        original = harness.store.write_stage_batch
        seen: List[List[Tuple[str, str]]] = []

        def watching(batch_id: str, name: str, rows: Iterable[Any]) -> str:
            seen.append(list(harness.store.transactions))
            return original(batch_id, name, rows)

        harness.store.write_stage_batch = watching  # type: ignore[method-assign]
        staged = harness.orchestrator.stage(RUN, {"AWS": [{"id": "a"}], "Entrio": [{"id": "e"}]})
        self.assertEqual(staged, 2)
        # Every file is written inside the transaction, which is committed once.
        self.assertEqual(seen, [[("begin", RUN)], [("begin", RUN)]])
        self.assertEqual(harness.store.transactions, [("begin", RUN), ("commit", RUN)])
        self.assertEqual(len(harness.store.files), 2)

    def test_a_run_with_nothing_to_stage_still_opens_and_commits_its_transaction(self):
        harness = Harness(execution=EXECUTION_JOB)
        self.assertEqual(harness.orchestrator.stage(RUN, {}), 0)
        self.assertEqual(harness.store.transactions, [("begin", RUN), ("commit", RUN)])

    def test_a_source_outside_the_allowlist_is_refused_and_audited(self):
        harness = Harness(execution=EXECUTION_JOB)
        outcome = harness.orchestrator.publish(RUN, {"Trello": [{"id": "j"}], "AWS": [{"id": "a"}]})
        self.assertEqual(outcome.staged, 1)
        as_mock(harness.orchestrator._audit).log.assert_any_call(
            "canonical.stage.refused", run_id=RUN, source="Trello"
        )

    def test_empty_batches_exposures_and_finops_are_staged_for_accepted_sources(self):
        # Empty batches, exposure sets and FinOps feeds for accepted sources must be staged
        # so downstream tasks advance source watermarks, age absent entities to STALE and
        # clear stale FinOps spend.
        harness = Harness(execution=EXECUTION_JOB)
        outcome = harness.orchestrator.publish(
            RUN, {"AWS": [], "Entrio": [{"id": "e"}]}, {"AWS": []}, {"ServiceNow": []}
        )
        self.assertEqual(outcome.staged, 4)
        self.assertEqual(
            sorted(harness.store.files),
            [
                f"{VOLUME}/canonical_stage/{RUN}/aws-exposures.jsonl",
                f"{VOLUME}/canonical_stage/{RUN}/aws.jsonl",
                f"{VOLUME}/canonical_stage/{RUN}/entrio.jsonl",
                f"{VOLUME}/canonical_stage/{RUN}/servicenow-finops.jsonl",
            ],
        )
        self.assertEqual(harness.store.files[f"{VOLUME}/canonical_stage/{RUN}/aws.jsonl"], [])
        self.assertEqual(
            harness.store.files[f"{VOLUME}/canonical_stage/{RUN}/servicenow-finops.jsonl"], []
        )

    def test_tasks_two_to_five_run_as_of_the_batch_task_one_loaded(self):
        harness = Harness(latest=EARLIER)
        outcome = harness.orchestrator.publish(RUN, {"AWS": [{"id": "a"}]})
        self.assertTrue(outcome.ok)
        self.assertEqual(
            [entry for entry in harness.log if entry[0] != "ingest"],
            [(task, RUN) for task in CANONICAL_TASKS[1:]],
        )

    def test_a_replayed_older_batch_does_not_take_the_later_tasks_back(self):
        # The warehouse already holds RUN; the batch loaded now is an older one.
        harness = Harness(latest=RUN)
        outcome = harness.orchestrator.publish(EARLIER, {"AWS": [{"id": "a"}]})
        self.assertTrue(outcome.ok)
        self.assertEqual(
            [entry for entry in harness.log if entry[0] != "ingest"],
            [(task, RUN) for task in CANONICAL_TASKS[1:]],
        )

    def test_the_cleanse_reports_the_newest_batch_whatever_order_files_load_in(self):
        harness = Harness(execution=EXECUTION_JOB, latest=None)
        store = harness.store
        store.write_stage_batch(RUN, "aws", [{"id": "new"}])
        store.write_stage_batch(EARLIER, "azure", [{"id": "old"}])
        store.newest_first = True
        outcome = harness.orchestrator.run_task(CANONICAL_CLEANSE)
        self.assertEqual(outcome.run_id, RUN)

    def test_an_unreadable_newest_batch_leaves_the_loaded_one(self):
        harness = Harness(execution=EXECUTION_JOB, latest=None)
        harness.store.write_stage_batch(RUN, "aws", [{"id": "a"}])
        harness.warehouse.fail_on = LATEST_BATCH
        outcome = harness.orchestrator.run_task(CANONICAL_CLEANSE)
        self.assertEqual(outcome.run_id, RUN)

    def test_a_staging_failure_is_reported_not_raised(self):
        harness = Harness()
        outcome = harness.orchestrator.publish("run-1", {"AWS": [{"id": "a"}]})
        self.assertEqual(outcome.failed, "stage")
        self.assertEqual(harness.log, [])
        as_mock(harness.orchestrator._audit).log.assert_called_once_with(
            "canonical.publish.failure",
            run_id="run-1",
            execution=EXECUTION_SYNC,
            stage="stage",
            reason="ValidationError",
        )


class TestTasks(unittest.TestCase):
    def test_cleanse_loads_older_runs_first_and_keeps_what_failed(self):
        harness = Harness(failing_sources={"Azure"})
        store = harness.store
        store.write_stage_batch(RUN, "aws", [{"id": "new"}])
        store.write_stage_batch(EARLIER, "aws", [{"id": "old"}])
        failed = store.write_stage_batch(RUN, "azure", [{"id": "z"}])
        foreign = store.write_stage_batch(RUN, "trello", [{"id": "j"}])
        outcome = harness.orchestrator.run_task(CANONICAL_CLEANSE)
        self.assertEqual(outcome.failed_stage, "ingest")
        self.assertEqual((outcome.loaded, outcome.left), (2, 2))
        self.assertEqual(harness.log[:2], [("ingest", f"AWS@{EARLIER}"), ("ingest", f"AWS@{RUN}")])
        # The failed batch is retried by the next run; a file the sync did not write stays.
        self.assertEqual(sorted(store.files), sorted([failed, foreign]))
        self.assertEqual(harness.events()[-1], "canonical.task.failure")

    def test_exposures_are_staged_beside_records_and_loaded_with_them(self):
        harness = Harness()
        outcome = harness.orchestrator.publish(
            RUN,
            {"AWS": [{"id": "a"}]},
            {"AWS": [{"source_record_id": "a", "provider": "GTI", "intel_key": "GTI:v1"}]},
        )
        self.assertTrue(outcome.ok)
        self.assertEqual(outcome.staged, 2)
        self.assertEqual(harness.log[:2], [("ingest", f"AWS@{RUN}"), ("exposures", f"AWS@{RUN}")])
        self.assertEqual(harness.ingestor.exposures[("AWS", RUN)][0]["intel_key"], "GTI:v1")
        self.assertEqual(harness.ingestor.retention_runs, 1)
        self.assertEqual(harness.store.files, {})

    def test_exposure_rows_come_from_the_report(self):
        from datetime import datetime, timezone

        from ardoq_sync.canonical.orchestrator import exposure_rows
        from ardoq_sync.intel.enricher import ThreatIntelReport
        from ardoq_sync.intel.models import Exposure, IntelObject

        report = ThreatIntelReport(datetime(2026, 11, 20, tzinfo=timezone.utc), ["GTI"])
        vulnerability = IntelObject.build(
            "GTI",
            "v1",
            "vulnerability",
            "CVE-2026-1",
            cve_id="CVE-2026-1",
            attributes={"exploitation_state": "Confirmed"},
        )
        report.objects[vulnerability.key] = vulnerability
        report.exposures.add(Exposure("node-1", vulnerability.key, "cpe", "cpe:/a:x"))
        report.exposures.add(Exposure("node-2", "Sentinel:unknown", "cve", "CVE-2026-2"))
        rows = exposure_rows(report)
        self.assertEqual(
            rows[0],
            {
                "source_record_id": "node-1",
                "provider": "GTI",
                "intel_key": "GTI:v1",
                "intel_kind": "vulnerability",
                "cve_id": "CVE-2026-1",
                "exploitation_state": "Confirmed",
                "match_method": "cpe",
                "matched_on": "cpe:/a:x",
            },
        )
        self.assertEqual((rows[1]["provider"], rows[1]["intel_kind"]), ("Sentinel", None))

    def test_an_unreadable_staged_file_fails_the_task_and_stays(self):
        harness = Harness()
        path = harness.store.write_stage_batch(RUN, "aws", [{"id": "a"}])
        harness.store.unreadable.add(path)
        outcome = harness.orchestrator.run_task(CANONICAL_CLEANSE)
        self.assertFalse(outcome.ok)
        self.assertIn(path, harness.store.files)

    def test_later_tasks_run_as_of_the_latest_ingested_batch(self):
        harness = Harness(latest=EARLIER)
        for task in CANONICAL_TASKS[1:]:
            with self.subTest(task=task):
                outcome = harness.orchestrator.run_task(task)
                self.assertTrue(outcome.ok)
                self.assertEqual(outcome.run_id, EARLIER)
                self.assertEqual(harness.runners[task].calls, [EARLIER])

    def test_before_any_batch_is_ingested_the_later_tasks_do_nothing(self):
        harness = Harness(latest=None)
        outcome = harness.orchestrator.run_task(CANONICAL_GOLD_RECONCILE)
        self.assertTrue(outcome.ok)
        self.assertIsNone(outcome.run_id)
        self.assertEqual(harness.runners[CANONICAL_GOLD_RECONCILE].calls, [])

    def test_the_latest_batch_query_reads_every_cleansed_table_once_created(self):
        harness = Harness()
        harness.orchestrator.latest_batch()
        harness.orchestrator.latest_batch()
        created = [s for s, _ in harness.warehouse.calls if s.startswith("CREATE TABLE")]
        self.assertEqual(len(created), len(SOURCE_TABLE_TOKENS) + 4)
        params = [p for s, p in harness.warehouse.calls if s == LATEST_BATCH][0]
        # A run that staged only exposures, cost rows or quarantined records is a batch too.
        self.assertEqual(
            set(params),
            {f"clean_{t}" for t in SOURCE_TABLE_TOKENS.values()}
            | {"exposures", "finops", "batch_log", "quarantine"},
        )
        self.assertEqual(params["clean_aws"], "`arch`.`02_silver_cleansed`.`aws_clean`")
        self.assertEqual(params["exposures"], "`arch`.`02_silver_cleansed`.`exposures_clean`")

    def test_a_retention_failure_keeps_what_the_cleanse_loaded(self):
        harness = Harness()
        harness.store.write_stage_batch(RUN, "aws", [{"id": "a"}])
        harness.ingestor.apply_retention = MagicMock(  # type: ignore[method-assign]
            side_effect=IntegrationError("down")
        )
        with self.assertLogs("ardoq_sync.canonical.orchestrator", "ERROR"):
            outcome = harness.orchestrator.run_task(CANONICAL_CLEANSE)
        # The failure stopped Tasks 2 to 5 on batches already
        # loaded, and their staged files were gone.
        self.assertEqual((outcome.loaded, outcome.run_id, outcome.failed_stage), (1, RUN, None))
        self.assertIn("canonical.cleanse.retention_failure", harness.events())
        self.assertEqual(harness.events()[-1], "canonical.task.success")

    def test_a_warehouse_failure_before_a_task_is_reported(self):
        harness = Harness()
        harness.warehouse.execute = MagicMock(side_effect=IntegrationError("down"))  # type: ignore[method-assign]
        outcome = harness.orchestrator.run_task(CANONICAL_IDENTITY_XREF)
        self.assertEqual(outcome.failed_stage, "setup")
        self.assertEqual(harness.events(), ["canonical.task.start", "canonical.task.failure"])

    def test_tasks_are_audited_and_unknown_ones_refused(self):
        harness = Harness()
        harness.orchestrator.run_task(CANONICAL_SURVIVORSHIP)
        self.assertEqual(harness.events(), ["canonical.task.start", "canonical.task.success"])
        with self.assertRaises(ValueError):
            harness.orchestrator.run_task("canonical_everything")

    def test_settings_are_validated(self):
        with self.assertRaises(ValidationError):
            Harness(execution="inline")
        store = FakeStore()
        store.dbfs_base_path = "/data/sync"
        with self.assertRaises(ValidationError):
            CanonicalPipelineOrchestrator(
                cast(SqlWarehouseClient, FakeWarehouse()),
                cast(DatabricksStore, store),
                "arch",
                CanonicalSchemas(),
                *(cast(Any, MagicMock()) for _ in range(5)),
            )


class TestStager(unittest.TestCase):
    def test_the_job_mode_sync_stages_without_a_warehouse(self):
        store = FakeStore()
        stager = CanonicalStager(cast(DatabricksStore, store))
        self.assertEqual(stager.execution, EXECUTION_JOB)
        with patch.object(stager, "_audit") as audit:
            outcome = stager.publish(RUN, {"AWS": [{"id": "n1"}]}, {"AWS": [{"intel_key": "x"}]})
        self.assertTrue(outcome.ok)
        self.assertEqual((outcome.staged, outcome.tasks), (2, []))
        stage = f"{VOLUME}/canonical_stage/{RUN}"
        self.assertEqual(
            sorted(store.files), [f"{stage}/aws-exposures.jsonl", f"{stage}/aws.jsonl"]
        )
        audit.log.assert_called_once_with(
            "canonical.publish.success", run_id=RUN, execution=EXECUTION_JOB, staged=2, tasks=0
        )

    def test_it_needs_the_volume_the_job_watches(self):
        store = FakeStore()
        store.dbfs_base_path = "/data/sync"
        with self.assertRaises(ValidationError):
            CanonicalStager(cast(DatabricksStore, store))


class TestBuilder(unittest.TestCase):
    def test_off_without_the_flag(self):
        self.assertIsNone(
            build_canonical_orchestrator(FakeFlags(), cast(DatabricksStore, FakeStore()))
        )
        self.assertIsNone(
            build_canonical_publisher(FakeFlags(), cast(DatabricksStore, FakeStore()))
        )

    def test_the_sync_needs_no_warehouse_when_the_job_runs_the_tasks(self):
        flags = FakeFlags(**{FF_FEATURE_CANONICAL_DATA_MODEL: True})
        factory = MagicMock()
        with (
            setting("CANONICAL_EXECUTION", EXECUTION_JOB),
            setting("DATABRICKS_SQL_WAREHOUSE_ID", None),
            setting("DATABRICKS_HOST", None),
        ):
            publisher = build_canonical_publisher(
                flags, cast(DatabricksStore, FakeStore()), factory
            )
        self.assertIs(type(publisher), CanonicalStager)
        factory.assert_not_called()

    def test_the_sync_runs_the_tasks_itself_with_a_warehouse(self):
        flags = FakeFlags(**{FF_FEATURE_CANONICAL_DATA_MODEL: True})
        client = MagicMock()
        with (
            setting("CANONICAL_EXECUTION", EXECUTION_SYNC),
            setting("DATABRICKS_HOST", "https://adb-1234567890123456.7.azuredatabricks.net"),
            setting("DATABRICKS_SQL_WAREHOUSE_ID", "abcdef0123456789"),
            setting("UNITY_CATALOG_CATALOG", "arch"),
            setting("CANONICAL_MATCH_REGISTRY", RegistryManager.DEFAULT_CANONICAL_MATCH_REGISTRY),
            setting(
                "CANONICAL_SURVIVORSHIP_REGISTRY",
                RegistryManager.DEFAULT_CANONICAL_SURVIVORSHIP_REGISTRY,
            ),
            setting("DATABRICKS_DLT_PIPELINE_ID", None),
        ):
            publisher = build_canonical_publisher(
                flags, cast(DatabricksStore, FakeStore()), lambda: client
            )
        assert isinstance(publisher, CanonicalPipelineOrchestrator)
        self.assertIs(publisher._client, client)

    def test_sync_execution_runs_survivorship_on_warehouse_even_when_dlt_pipeline_id_is_set(
        self,
    ) -> None:
        flags = FakeFlags(**{FF_FEATURE_CANONICAL_DATA_MODEL: True})
        client = MagicMock()
        client.execute.return_value = []
        with (
            setting("CANONICAL_EXECUTION", EXECUTION_SYNC),
            setting("DATABRICKS_HOST", "https://adb-1234567890123456.7.azuredatabricks.net"),
            setting("DATABRICKS_SQL_WAREHOUSE_ID", "abcdef0123456789"),
            setting("UNITY_CATALOG_CATALOG", "arch"),
            setting("CANONICAL_MATCH_REGISTRY", RegistryManager.DEFAULT_CANONICAL_MATCH_REGISTRY),
            setting(
                "CANONICAL_SURVIVORSHIP_REGISTRY",
                RegistryManager.DEFAULT_CANONICAL_SURVIVORSHIP_REGISTRY,
            ),
            setting("DATABRICKS_DLT_PIPELINE_ID", "11111111-2222-3333-4444-555555555555"),
        ):
            publisher = build_canonical_publisher(
                flags, cast(DatabricksStore, FakeStore()), lambda: client
            )
        assert isinstance(publisher, CanonicalPipelineOrchestrator)
        survivorship_task = cast(Any, publisher._runners[CANONICAL_SURVIVORSHIP]).__self__
        self.assertEqual(survivorship_task.mode, "warehouse")

    def test_the_configured_tasks_share_one_client_and_the_execution(self):
        flags = FakeFlags(**{FF_FEATURE_CANONICAL_DATA_MODEL: True})
        client = MagicMock()
        with (
            patch.object(CanonicalSettings, "warehouse_client", return_value=client),
            setting("DATABRICKS_HOST", "https://adb-1234567890123456.7.azuredatabricks.net"),
            setting("DATABRICKS_SQL_WAREHOUSE_ID", "abcdef0123456789"),
            setting("UNITY_CATALOG_CATALOG", "arch"),
            setting("CANONICAL_MATCH_REGISTRY", RegistryManager.DEFAULT_CANONICAL_MATCH_REGISTRY),
            setting(
                "CANONICAL_SURVIVORSHIP_REGISTRY",
                RegistryManager.DEFAULT_CANONICAL_SURVIVORSHIP_REGISTRY,
            ),
            setting("CANONICAL_EXECUTION", EXECUTION_JOB),
            setting("DATABRICKS_DLT_PIPELINE_ID", "0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9"),
        ):
            orchestrator = build_canonical_orchestrator(flags, cast(DatabricksStore, FakeStore()))
        assert orchestrator is not None
        self.assertEqual(orchestrator.execution, EXECUTION_JOB)
        self.assertIs(orchestrator._client, client)
        survivorship = cast(Any, orchestrator._runners[CANONICAL_SURVIVORSHIP]).__self__
        self.assertEqual(survivorship.mode, "pipeline")


class TestCommandLine(unittest.TestCase):
    def test_each_task_is_an_operation_routed_to_its_runner(self):
        for task in CANONICAL_TASKS:
            with (
                self.subTest(task=task),
                patch.object(cli, "setup_root_logger"),
                patch.object(cli, "run_canonical_task", return_value=cli.EXIT_OK) as run,
            ):
                self.assertEqual(cli.main(["--operation", task]), cli.EXIT_OK)
                run.assert_called_once_with(task)

    def test_a_failed_task_exits_nonzero(self):
        with (
            patch.object(cli, "setup_root_logger"),
            patch.object(cli, "run_canonical_task", return_value=cli.EXIT_FAILURE),
        ):
            self.assertEqual(cli.main(["--operation", CANONICAL_CLEANSE]), cli.EXIT_FAILURE)

    def test_task_operations_take_no_api_or_sync_options(self):
        for extra in (
            ["--request-id", "job_" + "0" * 32],
            ["--sources", "AWS"],
            ["--workspace-id", "ws1"],
        ):
            with (
                self.subTest(extra=extra),
                patch.object(cli, "setup_root_logger"),
                self.assertRaises(SystemExit),
            ):
                cli.main(["--operation", CANONICAL_GOLD_RECONCILE, *extra])

    def run_task(self, orchestrator: Any) -> Tuple[int, MagicMock]:
        flags = MagicMock()
        with (
            patch.object(cli, "_load_config"),
            patch.object(cli, "_build_flags", return_value=flags),
            patch.object(cli, "_new_store"),
            patch.object(cli, "build_canonical_orchestrator", return_value=orchestrator),
        ):
            code = cli.run_canonical_task(CANONICAL_IDENTITY_XREF)
        return code, flags

    def test_run_canonical_task_maps_the_outcome_and_closes_flags(self):
        for ok, expected in ((True, cli.EXIT_OK), (False, cli.EXIT_FAILURE)):
            orchestrator = MagicMock()
            orchestrator.run_task.return_value = Result(None if ok else "write")
            code, flags = self.run_task(orchestrator)
            with self.subTest(ok=ok):
                self.assertEqual(code, expected)
                orchestrator.run_task.assert_called_once_with(CANONICAL_IDENTITY_XREF)
                flags.close.assert_called_once()

    def test_a_disabled_model_fails_the_task(self):
        with self.assertLogs("ardoq_sync.main", "ERROR"):
            code, flags = self.run_task(None)
        self.assertEqual(code, cli.EXIT_FAILURE)
        flags.close.assert_called_once()


class BoundTreeStub(TreeStub):
    """A tree source that keeps runtime bindings beside its tree, as the architecture
    connector does."""

    last_canonical_bindings: Dict[str, Any] = {}


class TestSyncHook(unittest.TestCase):
    def manager(self, connectors: Optional[List[Any]] = None) -> SyncManager:
        mgr = bare_manager(connectors)
        mgr.state.run_id = RUN
        mgr.state.canonical = MagicMock(execution=EXECUTION_SYNC)
        scripted(mgr.state.lifecycle).tripped_sources = frozenset({"GCP"})
        return mgr

    def test_accepted_sources_are_handed_over_after_unity_catalog(self):
        mgr = self.manager()
        mgr.state.extracted_records = {
            "Entrio": [{"id": "e"}],
            "GCP": [{"id": "g"}],
            "Collibra": [{"id": "c"}],
        }
        mgr.state.canonical_records = {"AWS": [{"id": "n1"}]}
        mgr.state.failed_sources = {"Collibra"}
        mgr.state.canonical_exposures = {
            "AWS": [{"intel_key": "GTI:x"}],
            "Collibra": [{"intel_key": "GTI:y"}],
        }
        mgr.handoff.publish_canonical()
        as_mock(mgr.state.canonical).publish.assert_called_once_with(
            RUN,
            {"Entrio": [{"id": "e"}], "AWS": [{"id": "n1"}]},
            {"AWS": [{"intel_key": "GTI:x"}]},
            {},
        )

    def test_exposures_of_a_report_with_errors_are_not_staged(self):
        # A partial report replaced the complete exposures the
        # canonical model held, so a CVE looked remediated when GTI ran out of budget.
        for errors, staged in (([], True), (["GTI: request budget exhausted"], False)):
            mgr = self.manager()
            report = MagicMock(errors=errors, is_empty=True, exposures=set(), objects={})
            mgr.state.intel_enricher = MagicMock()
            mgr.state.intel_enricher.enrich.return_value = ([], report)
            with self.subTest(errors=errors):
                mgr.trees.threats.apply("AWS", [make_node("n1")])
                self.assertEqual("AWS" in mgr.state.canonical_exposures, staged)

    def test_a_tree_sources_raw_records_are_never_staged_in_place_of_its_nodes(self):
        # Raw records carry other IDs and fields than the tree's nodes.
        mgr = self.manager([TreeStub([], name="AWS"), StubConnector(name="Entrio")])
        mgr.state.extracted_records = {"AWS": [{"Identifier": "i-1"}], "Entrio": [{"id": "e"}]}
        mgr.handoff.publish_canonical()
        as_mock(mgr.state.canonical).publish.assert_called_once_with(
            RUN,
            {"Entrio": [{"id": "e"}]},
            {},
            {},
        )

    def test_a_tree_that_comes_back_empty_stages_its_catalogue(self):
        # IriusRisk without IRIUSRISK_PROJECTS builds no tree but has a catalogue.
        mgr = self.manager([TreeStub([], name="IriusRisk")])
        mgr.state.flags = FakeFlags(**{"feature.model_aligner.enabled": False})
        mgr.state.extracted_records = {"IriusRisk": [{"name": "Badger App", "ref": "badger"}]}
        mgr.trees.push_model_trees()
        mgr.handoff.publish_canonical()
        as_mock(mgr.state.canonical).publish.assert_called_once_with(
            RUN,
            {"IriusRisk": [{"name": "Badger App", "ref": "badger"}]},
            {},
            {},
        )

    def test_a_tree_that_failed_stages_nothing_from_its_catalogue(self):
        mgr = self.manager([TreeStub(APIError("IriusRisk down"), name="IriusRisk")])
        mgr.state.extracted_records = {"IriusRisk": [{"name": "Badger App"}]}
        with self.assertLogs("test.SyncManager", "ERROR"):
            mgr.trees.push_model_trees()
        mgr.handoff.publish_canonical()
        as_mock(mgr.state.canonical).publish.assert_called_once_with(RUN, {}, {}, {})

    def test_bronze_trees_carry_architecture_bindings_with_or_without_the_model(self):
        node = make_node("aac-db", "Ledger DB")
        binding = {"runtime": {"provider": "vmware", "resourceId": "vm-101"}}
        tree = BoundTreeStub([node], name="ArchitectureAsCode", workspace="ws-aac")
        tree.last_canonical_bindings = {"aac-db": binding}
        for canonical in (MagicMock(execution=EXECUTION_SYNC), None):
            with self.subTest(canonical_model=canonical is not None):
                mgr = self.manager([tree])
                mgr.state.canonical = canonical
                mgr.state.flags = FakeFlags(**{"feature.model_aligner.enabled": False})
                mgr.trees.push_model_trees()
                name, records = as_mock(mgr.state.store.write_source_raw).call_args.args
                self.assertEqual(name, "ArchitectureAsCode_tree")
                self.assertEqual(records[0]["runtime"], binding["runtime"])

    def test_a_source_that_left_alerts_unread_is_not_staged(self):
        mgr = self.manager()
        mgr.state.canonical_records = {"Entrio": [{"entrioID": "c1"}], "AWS": [{"id": "n1"}]}
        mgr.state.canonical_exposures = {"Entrio": [{"intel_key": "GTI:x"}]}
        mgr.state.delta_incomplete = {"Entrio"}
        mgr.handoff.publish_canonical()
        as_mock(mgr.state.canonical).publish.assert_called_once_with(
            RUN, {"AWS": [{"id": "n1"}]}, {}, {}
        )

    def test_an_unexpected_failure_never_fails_the_sync(self):
        mgr = self.manager()
        as_mock(mgr.state.canonical).publish.side_effect = RuntimeError("bug")
        with self.assertLogs("test.SyncManager", "ERROR"):
            mgr.handoff.publish_canonical()
        as_mock(mgr.state.audit).log.assert_called_once_with(
            "canonical.publish.failure",
            run_id=RUN,
            execution=EXECUTION_SYNC,
            stage="unexpected",
            reason="RuntimeError",
        )

    def test_off_without_an_orchestrator(self):
        mgr = self.manager()
        mgr.state.canonical = None
        mgr.handoff.publish_canonical()
        as_mock(mgr.state.audit).log.assert_not_called()

    def test_tree_nodes_are_captured_before_entrio_renames_them(self):
        node = make_node("n1", "web-01.prod")
        tree = TreeStub([node], name="AWS", workspace="ws-aws")
        mgr = self.manager([tree])
        mgr.state.flags = FakeFlags(**{"feature.model_aligner.enabled": False})

        def cleanse(nodes: List[Any]) -> List[Any]:
            for each in nodes:
                each.name = "Web 01"
            return nodes

        mgr.state.entrio_enrichment = MagicMock(cleansed_roots=cleanse)
        mgr.trees.push_model_trees()
        self.assertEqual(list(mgr.state.canonical_records["AWS"])[0]["name"], "web-01.prod")
        self.assertEqual(node.name, "Web 01")

    def test_records_kept_for_staging_are_on_disk_and_freed_with_the_run(self) -> None:
        tree = TreeStub([make_node("n1", "web-01")], name="AWS", workspace="ws-aws")
        mgr = self.manager([tree])
        mgr.state.flags = FakeFlags(**{"feature.model_aligner.enabled": False})
        mgr.trees.push_model_trees()
        kept = mgr.state.canonical_records["AWS"]
        assert isinstance(kept, SpilledRecords)
        path = Path(str(kept._path))
        self.assertTrue(path.name.startswith(SPILL_PREFIX))
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(
            [record["id"] for record in mgr.handoff._canonical_batches()["AWS"]], ["n1"]
        )
        mgr._release_run_data()
        self.assertFalse(path.exists())
        self.assertEqual(mgr.state.canonical_records, {})

    def test_a_run_that_ends_early_still_frees_its_records(self) -> None:
        # A run that raises, and an enrichment, never reach the release step.
        mgr = self.manager()
        mgr.handoff.keep_canonical("AWS", [{"id": "n1"}])
        kept = mgr.state.canonical_records["AWS"]
        assert isinstance(kept, SpilledRecords)
        path = Path(str(kept._path))
        mgr.close()
        self.assertFalse(path.exists())

    def test_the_records_of_a_tree_that_did_not_reach_ardoq_are_freed(self) -> None:
        mgr = self.manager()
        mgr.handoff.keep_canonical("AWS", [{"id": "n1"}])
        kept = mgr.state.canonical_records["AWS"]
        assert isinstance(kept, SpilledRecords)
        path = Path(str(kept._path))
        mgr.state.failed_trees = {"AWS"}
        self.assertEqual(mgr._roll_back_unpushed_trees({}, {}), {"AWS"})
        self.assertFalse(path.exists())
        self.assertNotIn("AWS", mgr.state.canonical_records)

    def test_an_empty_read_reaches_the_canonical_handoff_only_when_it_is_whole(self) -> None:
        empty_aws = TreeStub([], name="AWS", workspace="ws-aws")
        snow = TreeStub([make_node("sn-1", "App")], name="ServiceNow", workspace="ws-snow")
        snow.last_finops_records = []  # type: ignore[attr-defined]
        snow.finops_read = True  # type: ignore[attr-defined]
        # AWS holds nothing in Ardoq, so its empty tree is a whole read.
        mgr = self.manager([empty_aws, snow])
        as_mock(mgr.state.ardoq.fetch_components).return_value = []
        mgr.trees.push_model_trees()
        mgr.handoff.publish_canonical()
        published_args = as_mock(mgr.state.canonical).publish.call_args
        self.assertEqual(list(published_args.args[1]["AWS"]), [])
        self.assertEqual(list(published_args.args[3]["ServiceNow"]), [])

        # With the aligner off the workspace is still read to learn that; when it
        # cannot be read, nothing says the source is gone and it is held back.
        unconfirmed = self.manager([empty_aws])
        unconfirmed.state.flags = FakeFlags(**{"feature.model_aligner.enabled": False})
        unconfirmed.state.flags = unconfirmed.state.flags
        as_mock(unconfirmed.state.ardoq.fetch_components).side_effect = APIError("unavailable")
        with self.assertLogs("test.SyncManager", "WARNING"):
            unconfirmed.trees.push_model_trees()
        unconfirmed.handoff.publish_canonical()
        self.assertEqual(unconfirmed.state.withheld_this_run, {"AWS"})
        self.assertNotIn("AWS", as_mock(unconfirmed.state.canonical).publish.call_args.args[1])

    def test_pushed_trees_are_held_as_link_views(self) -> None:
        node = make_node("n1", "web-01", extra_fields={"dog_tag_apm": "APM00001"})
        node.description = "A long description only the push needs."
        node.connections = ["n2"]
        tree = TreeStub([node], name="AWS", workspace="ws-aws")
        mgr = self.manager([tree])
        mgr.state.flags = FakeFlags(**{"feature.model_aligner.enabled": False})
        mgr.trees.push_model_trees()
        (view,) = mgr.state.pushed_trees["AWS"]
        self.assertIsNot(view, node)
        self.assertEqual(
            (view.id, view.name, view.source, view.depth), ("n1", "web-01", "Source", 0)
        )
        self.assertEqual((view.description, view.connections, view.relationships), ("", [], []))
        # The fields are the node's own, not a copy of them.
        self.assertIs(view.extra_fields, node.extra_fields)

    def test_architecture_records_carry_their_runtime_bindings_and_links(self) -> None:
        nodes = [make_node("aac-db", "Ledger DB"), make_node("aac-api", "API")]
        connector = MagicMock(
            last_canonical_bindings={
                "aac-db": {"runtime": {"provider": "azure", "resourceId": "/subscriptions/1/db"}},
            }
        )
        records = canonical_records(connector, nodes)
        self.assertEqual(
            records[0]["runtime"], {"provider": "azure", "resourceId": "/subscriptions/1/db"}
        )
        self.assertNotIn("runtime", records[1])
        # A connector that keeps no bindings gives the nodes as they are.
        plain = canonical_records(object(), nodes)  # type: ignore[arg-type]
        self.assertEqual([r["id"] for r in plain], ["aac-db", "aac-api"])
        self.assertNotIn("runtime", plain[0])

    def test_the_hook_runs_right_after_unity_catalog_publishing(self):
        source = (
            Path(cli.__file__).with_name("sync").joinpath("manager.py").read_text(encoding="utf-8")
        )
        run = source[source.index("    def _run(self") : source.index("    def _record_masking")]
        self.assertRegex(
            run,
            re.compile(
                r"self\.handoff\.publish_to_unity_catalog\([^)]*\)\n\s+self\.handoff\.publish_canonical\(\)"
            ),
        )


class TestSpilledRecords(unittest.TestCase):
    def test_records_are_read_back_as_staging_would_write_them(self) -> None:
        records: List[Any] = [
            {"id": "a", "when": date(2026, 12, 1), "tags": ("x", "y"), "api_token": "s3cret"},
            {"id": "b", "text": "line one\nline two\u2028three"},
        ]
        kept = SpilledRecords(records)
        self.addCleanup(kept.close)
        self.assertEqual(len(kept), 2)
        self.assertTrue(kept)
        first, second = list(kept)
        self.assertEqual((first["when"], first["tags"]), ("2026-12-01", ["x", "y"]))
        self.assertNotIn("s3cret", json.dumps(first))
        self.assertEqual(second, records[1])
        # Read again from the start each time.
        self.assertEqual([record["id"] for record in kept], ["a", "b"])
        self.assertIn(second, kept)

    def test_no_records_is_an_empty_collection(self) -> None:
        kept = SpilledRecords([])
        self.addCleanup(kept.close)
        self.assertFalse(kept)
        self.assertEqual(list(kept), [])

    def test_closed_records_are_gone_and_cannot_be_read(self) -> None:
        kept = SpilledRecords([{"id": "a"}])
        path = Path(str(kept._path))
        kept.close()
        kept.close()
        self.assertFalse(path.exists())
        with self.assertRaisesRegex(IntegrationError, "released"):
            list(kept)

    def test_the_file_goes_with_the_object(self) -> None:
        kept = SpilledRecords([{"id": "a"}])
        path = Path(str(kept._path))
        del kept
        gc.collect()
        self.assertFalse(path.exists())

    def test_records_that_cannot_be_written_stay_in_memory(self) -> None:
        records: List[Any] = [{"id": "a"}]
        with (
            patch("tempfile.NamedTemporaryFile", side_effect=OSError("no space left")),
            self.assertLogs("ardoq_sync.sync.canonical_handoff", "WARNING"),
        ):
            self.assertIs(spilled(records, "AWS"), records)

    def test_a_failed_write_leaves_no_file(self) -> None:
        def records() -> Iterator[Any]:
            yield {"id": "a"}
            raise OSError("disk full")

        # A folder of its own: another run on the machine writes to the shared one.
        with tempfile.TemporaryDirectory() as folder, patch("tempfile.tempdir", folder):
            with self.assertRaisesRegex(OSError, "disk full"):
                SpilledRecords(records())
            self.assertEqual(list(Path(folder).iterdir()), [])

    def test_staging_streams_the_kept_records(self) -> None:
        store = FakeStore()
        stager = CanonicalStager(cast(DatabricksStore, store))
        kept = SpilledRecords([make_node("n1", "web-01"), {"id": "n2"}])
        empty = SpilledRecords([])
        self.addCleanup(kept.close)
        self.addCleanup(empty.close)
        self.assertEqual(stager.stage(RUN, {"AWS": kept, "Azure": empty}), 2)
        self.assertEqual(
            [row["id"] for row in store.files[f"{VOLUME}/canonical_stage/{RUN}/aws.jsonl"]],
            ["n1", "n2"],
        )
        self.assertEqual(store.files[f"{VOLUME}/canonical_stage/{RUN}/azure.jsonl"], [])


if __name__ == "__main__":
    unittest.main()
