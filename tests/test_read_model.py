"""The API's read model in Unity Catalog (ADR 0011): backups, evidence, run results
and environments, published without failing the operation that triggered them."""

import json
import os
import shutil
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union
from unittest.mock import MagicMock, patch

from _testsupport import ConfigSandbox, FakeFlags, as_mock

from ardoq_sync.config import Config
from ardoq_sync.masking.views import ViewMasking
from ardoq_sync.read_surface import (
    TABLE_BACKUPS,
    TABLE_ENABLED_SOURCES,
    TABLE_ENVIRONMENTS,
    TABLE_EVIDENCE,
    TABLE_RUN_RESULTS,
)
from ardoq_sync.store import read_model_tables
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.evidence import build_envelope
from ardoq_sync.store.evidence_views import EVIDENCE_VIEWS
from ardoq_sync.store.kept_files import MAX_PUBLISHED_EVIDENCE_BYTES
from ardoq_sync.store.read_model_tables import TABLE_SCORECARD_FINDINGS, TABLE_SCORECARDS
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.sync import read_model
from ardoq_sync.sync.multi_client import EnvironmentStatus
from ardoq_sync.sync.read_model import (
    BACKUP_DELETE_BATCH,
    ReadModelPublisher,
    build_read_model_publisher,
)
from ardoq_sync.utils.exceptions import APIError, IntegrationError, ValidationError

VOLUME = "/Volumes/arch/inventory/sync"
NOW = datetime(2026, 11, 2, 12, 0, tzinfo=timezone.utc)
EVIDENCE_ID = "20261102T110000000000Z_0123456789ab"


class FakeStore(DatabricksStore):
    """Records what the publisher writes; nothing touches a volume."""

    def __init__(self, base: str = VOLUME) -> None:
        self.dbfs_base_path = base
        self.written: Dict[str, List[Dict[str, Any]]] = {}
        self.removed: List[str] = []
        self.evidence: Dict[str, Union[str, Exception]] = {}
        self.since: Union[str, Optional[datetime]] = "unset"

    def write_publish_batch(
        self, run_id: str, source_name: str, rows: Iterable[Dict[str, Any]]
    ) -> str:
        self.written[source_name] = list(rows)
        return f"{self.dbfs_base_path}/publish/{run_id}/{source_name}.jsonl"

    def remove_publish_batch(self, run_id: str) -> None:
        self.removed.append(run_id)

    def list_evidence(self, since: Optional[datetime] = None) -> List[str]:
        self.since = since
        return sorted(self.evidence)

    def read_evidence(self, path: str) -> str:
        text = self.evidence[path]
        if isinstance(text, Exception):
            raise text
        return text


class FakeWarehouse(SqlWarehouseClient):
    """Answers SELECTs from ``answers`` and records every statement."""

    def __init__(
        self, answers: Optional[Dict[str, List[List[Any]]]] = None, fail_on: Optional[str] = None
    ) -> None:
        self.answers = answers or {}
        self.fail_on = fail_on
        self.statements: List[Tuple[str, Dict[str, str]]] = []

    def execute(
        self,
        statement: str,
        parameters: Optional[Mapping[str, str]] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> List[List[Any]]:
        _ = cancel_event
        self.statements.append((statement, dict(parameters or {})))
        if self.fail_on and self.fail_on in statement:
            raise APIError("warehouse unavailable")
        for prefix, rows in self.answers.items():
            if statement.startswith(prefix):
                return rows
        return []


KEY = "k" * 32


def envelope(category: str = "threat_intel", signed: bool = True, keys: Sequence[str] = ()):
    return json.dumps(
        build_envelope(
            category,
            "ArchitectureAsCode",
            {"objects": [{"key": key} for key in keys]},
            datetime(2026, 11, 2, 11, tzinfo=timezone.utc),
            KEY if signed else None,
        ),
        indent=2,
        sort_keys=True,
    )


REFRESH = "ALTER VIEW IDENTIFIER(:view) AS "
METRIC = "ALTER VIEW IDENTIFIER(:view) AS $$"


class TestReadModelPublisher(unittest.TestCase):
    def setUp(self):
        self.warehouse = FakeWarehouse()
        self.store = FakeStore()
        self.publisher = self._publisher()

    def _publisher(self):
        publisher = ReadModelPublisher(
            self.warehouse, self.store, "arch.inventory", clock=lambda: NOW, signing_keys=[KEY]
        )
        publisher._audit = MagicMock()
        return publisher

    def merges(self):
        return [(s, p) for s, p in self.warehouse.statements if s.startswith("MERGE")]

    def test_rejects_unsafe_schemas_and_non_volume_storage(self):
        for name in ("arch", "Arch.x", "a.b;drop", "a.b.c"):
            with self.subTest(name), self.assertRaises(ValidationError):
                ReadModelPublisher(self.warehouse, self.store, name)
        with self.assertRaisesRegex(ValidationError, "volume"):
            ReadModelPublisher(self.warehouse, FakeStore("/dbfs/ardoq"), "arch.inventory")

    def test_objects_are_created_once_and_views_keep_their_grants(self):
        self.publisher.publish_run_results("run-1", None, [])
        self.publisher.publish_run_results("run-2", None, [])
        statements = self.warehouse.statements
        tables = [p["table"] for s, p in statements if s.startswith("CREATE TABLE")]
        expected = (
            TABLE_BACKUPS,
            TABLE_EVIDENCE,
            TABLE_RUN_RESULTS,
            TABLE_ENVIRONMENTS,
            TABLE_ENABLED_SOURCES,
        )
        self.assertEqual(tables, [f"arch.inventory.{t}" for t in expected])
        refreshes = [
            (s, p) for s, p in statements if s.startswith(REFRESH) and not s.startswith(METRIC)
        ]
        typed = [f"`arch`.`inventory`.`{view.name}`" for view in EVIDENCE_VIEWS]
        self.assertEqual(
            [p["view"] for _, p in refreshes],
            [f"`arch`.`inventory`.`v_{t}`" for t in expected] + typed,
        )
        self.assertFalse(any("CREATE OR REPLACE" in s for s, _ in statements))
        self.assertFalse(any("published_at" in s for s, _ in refreshes))

    def test_merge_uses_explicit_column_lists_and_evolves_tables(self):
        self.warehouse.answers = {"SELECT column_name FROM": [["run_id"]]}
        self.publisher.publish_enabled_sources("run-1", ["AWS"])
        alters = [
            (s, p["table"])
            for s, p in self.warehouse.statements
            if s.startswith("ALTER TABLE IDENTIFIER(:table) ADD COLUMNS")
        ]
        self.assertEqual(
            len(alters), len(read_model_tables.TABLES) - len(read_model_tables.SCORECARD_TABLES)
        )
        merge_sql = next(s for s, p in self.merges() if p["table"].endswith(TABLE_ENABLED_SOURCES))
        self.assertNotIn("INSERT *", merge_sql)
        self.assertIn(
            "WHEN NOT MATCHED THEN INSERT (run_id, source_id, published_at) "
            "VALUES (s.run_id, s.source_id, s.published_at)",
            merge_sql,
        )

    def test_enabled_sources_are_appended_per_run_and_viewed_for_the_newest_run(self):
        sent = self.publisher.publish_enabled_sources(
            "20261102T120000Z-abcd1234", ["GitHub", "Azure", "GitHub"]
        )
        self.assertEqual(sent, 2)
        self.assertEqual(
            [(r["run_id"], r["source_id"]) for r in self.store.written[TABLE_ENABLED_SOURCES]],
            [("20261102T120000Z-abcd1234", "Azure"), ("20261102T120000Z-abcd1234", "GitHub")],
        )
        merge = next(s for s, p in self.merges() if p["table"].endswith(TABLE_ENABLED_SOURCES))
        self.assertIn("t.run_id = s.run_id AND t.source_id = s.source_id", merge)
        self.assertNotIn("WHEN MATCHED", merge)
        view = next(
            s
            for s, p in self.warehouse.statements
            if s.startswith(REFRESH) and p["view"].rstrip("`").endswith("v_enabled_sources")
        )
        self.assertIn("WHERE run_id = (SELECT max(run_id) FROM", view)

    CARD = {"application": "APM10001", "name": "APM10001 Payments", "waf_overall_score": 50}
    FINDING = {"application": "APM10001", "scorecard_rule_id": "REL-05"}

    def scorecard_statements(self):
        return [
            (s, p)
            for s, p in self.warehouse.statements
            if "architecture_scorecard" in s + p.get("table", "") + p.get("view", "")
        ]

    def test_scorecards_are_appended_per_run_and_viewed_for_the_newest_run(self):
        self.assertEqual(self.publisher.publish_scorecards("run-1", [self.CARD], [self.FINDING]), 2)
        self.assertEqual(self.store.written[TABLE_SCORECARDS][0]["run_id"], "run-1")
        self.assertEqual(self.store.written[TABLE_SCORECARD_FINDINGS][0]["run_id"], "run-1")
        merges = [p["table"].rsplit(".", 1)[1] for _, p in self.merges()]
        # The findings first: the scorecards' newest run is the one both views show.
        self.assertEqual(merges, [TABLE_SCORECARD_FINDINGS, TABLE_SCORECARDS])
        merge = next(s for s, p in self.merges() if p["table"].endswith(TABLE_SCORECARD_FINDINGS))
        self.assertIn(
            "t.run_id = s.run_id AND t.application = s.application "
            "AND t.scorecard_rule_id = s.scorecard_rule_id",
            merge,
        )
        newest = (
            "WHERE run_id = (SELECT max(run_id) FROM `arch`.`inventory`.`architecture_scorecards`)"
        )
        for name in ("v_architecture_scorecards", "v_architecture_scorecard_findings"):
            view = next(
                s
                for s, p in self.warehouse.statements
                if s.startswith(REFRESH) and p["view"].rstrip("`").endswith(name)
            )
            # Both views follow the scorecards' newest run: a run in which every
            # application passes writes no finding, and the findings of the run
            # before it are then no longer shown.
            self.assertIn(newest, view)
            self.assertEqual(
                view.endswith(newest + " AND application <> ''"),
                name == "v_architecture_scorecards",
            )

    def test_a_run_that_scored_no_application_says_so(self):
        # It read every source whole and found nothing to score: one row that
        # names no application makes it the newest run, so neither view goes on
        # showing the scorecards of applications that are gone.
        self.publisher.publish_scorecards("run-1", [self.CARD], [self.FINDING])
        self.warehouse.statements.clear()
        self.assertEqual(self.publisher.publish_scorecards("run-2", [], []), 1)
        self.assertEqual(
            [(row["run_id"], row["application"]) for row in self.store.written[TABLE_SCORECARDS]],
            [("run-2", "")],
        )
        self.assertEqual(
            [p["table"].rsplit(".", 1)[1] for _, p in self.merges()], [TABLE_SCORECARDS]
        )

    def test_scorecard_objects_are_made_only_by_a_run_that_publishes_scorecards(self):
        self.publisher.publish_run_results("run-1", None, [])
        self.publisher.publish_enabled_sources("run-1", ["AWS"])
        self.assertEqual(self.scorecard_statements(), [])
        self.publisher.publish_scorecards("run-1", [self.CARD], [])
        created = [p["table"] for s, p in self.warehouse.statements if s.startswith("CREATE TABLE")]
        self.assertEqual(
            created[-2:],
            [f"arch.inventory.{TABLE_SCORECARDS}", f"arch.inventory.{TABLE_SCORECARD_FINDINGS}"],
        )
        # Once: a second publish creates nothing more.
        self.publisher.publish_scorecards("run-2", [self.CARD], [])
        again = [p["table"] for s, p in self.warehouse.statements if s.startswith("CREATE TABLE")]
        self.assertEqual(again, created)

    def test_a_scorecard_object_that_cannot_be_made_fails_the_scorecards_alone(self):
        self.warehouse.fail_on = "scorecard_rule_id"
        self.assertEqual(self.publisher.publish_scorecards("run-1", [self.CARD], []), -1)
        self.assertEqual(self.merges(), [])
        self.assertEqual(
            self.publisher.publish_run_results("run-1", None, [{"source_id": "AWS"}]), 1
        )
        self.assertEqual(self.publisher.publish_enabled_sources("run-1", ["AWS"]), 1)
        # The objects are tried again by the next run that publishes scorecards.
        self.warehouse.fail_on = None
        self.assertEqual(self.publisher.publish_scorecards("run-2", [self.CARD], []), 1)

    def test_scorecards_are_not_published_without_their_findings(self):
        self.publisher.publish_scorecards("run-1", [self.CARD], [self.FINDING])
        self.warehouse.statements.clear()
        self.warehouse.fail_on = "MERGE"
        self.assertEqual(
            self.publisher.publish_scorecards("run-2", [self.CARD], [self.FINDING]), -1
        )
        self.assertEqual(
            [p["table"].rsplit(".", 1)[1] for _, p in self.merges()], [TABLE_SCORECARD_FINDINGS]
        )

    def test_run_results_carry_the_run_and_request(self):
        sent = self.publisher.publish_run_results(
            "run-1",
            "job_" + "1" * 32,
            [
                {
                    "source_id": "Azure",
                    "extracted": 5,
                    "upserts": 2,
                    "deletes": 1,
                    "stale": 0,
                    "breaker_tripped": False,
                },
            ],
        )
        self.assertEqual(sent, 1)
        row = self.store.written[TABLE_RUN_RESULTS][0]
        self.assertEqual(
            (row["run_id"], row["request_id"], row["published_at"]),
            ("run-1", "job_" + "1" * 32, NOW.isoformat()),
        )
        statement, parameters = self.merges()[0]
        self.assertIn("t.run_id = s.run_id AND t.source_id = s.source_id", statement)
        self.assertNotIn("run-1", statement)
        self.assertEqual(parameters["table"], "arch.inventory.sync_run_results")
        self.assertTrue(parameters["path"].startswith(VOLUME))
        self.assertEqual(len(self.store.removed), 1)

    def test_environments_publish_only_what_was_pushed_and_keep_the_last_push(self):
        pushed = EnvironmentStatus(
            4, "PROD", "primary", "prod.example.com", attempted=True, last_push_at=NOW
        )
        drifted = EnvironmentStatus(
            3, "UAT", "secondary", "uat.example.com", attempted=True, drifted=True
        )
        untouched = EnvironmentStatus(2, "QA", "secondary", "qa.example.com")
        self.assertEqual(self.publisher.publish_environments([pushed, drifted, untouched]), 2)
        rows = {row["label"]: row for row in self.store.written[TABLE_ENVIRONMENTS]}
        self.assertEqual(rows["PROD"]["drift_status"], "in_sync")
        self.assertEqual(
            (rows["UAT"]["drift_status"], rows["UAT"]["last_push_at"]), ("drifted", None)
        )
        self.assertIn("coalesce(s.last_push_at, t.last_push_at)", self.merges()[0][0])

    def test_backups_add_new_and_drop_expired(self):
        self.warehouse.answers = {
            "SELECT backup_id": [["ws1_backup_full_old"], ["ws1_backup_full_kept"]]
        }
        describe = MagicMock(
            return_value=(
                [{"workspace_key": "ws1", "backup_id": "ws1_backup_delta_new"}],
                {"ws1_backup_full_kept", "ws1_backup_delta_new"},
            )
        )
        self.assertEqual(self.publisher.publish_backups(describe), 1)
        describe.assert_called_once_with({"ws1_backup_full_old", "ws1_backup_full_kept"})
        ((statement, parameters),) = [
            (s, p) for s, p in self.warehouse.statements if s.startswith("DELETE")
        ]
        self.assertEqual(statement, "DELETE FROM IDENTIFIER(:table) WHERE backup_id IN (:id0)")
        self.assertEqual(parameters["id0"], "ws1_backup_full_old")
        self.assertEqual(self.store.written[TABLE_BACKUPS][0]["backup_id"], "ws1_backup_delta_new")

    def test_expired_backups_are_removed_in_batches_not_one_statement_each(self):
        expired = [f"ws1_backup_full_{number:04d}" for number in range(BACKUP_DELETE_BATCH + 5)]
        self.warehouse.answers = {"SELECT backup_id": [[backup_id] for backup_id in expired]}
        self.publisher.publish_backups(MagicMock(return_value=([], set())))
        deletes = [(s, p) for s, p in self.warehouse.statements if s.startswith("DELETE")]
        self.assertEqual(len(deletes), 2)
        removed = [
            value
            for _, parameters in deletes
            for name, value in parameters.items()
            if name != "table"
        ]
        self.assertEqual(sorted(removed), expired)
        for statement, parameters in deletes:
            # Values travel only as named parameters, never in the statement text.
            self.assertNotIn("ws1_backup", statement)
            self.assertEqual(statement.count(":id"), len(parameters) - 1)

    def test_evidence_is_published_as_written_from_the_newest_less_a_day(self):
        self.warehouse.answers = {"SELECT max(created_at)": [["2026-11-02T10:00:00.000Z"]]}
        path = f"{VOLUME}/evidence/threat_intel/{EVIDENCE_ID}.json"
        self.store.evidence = {
            path: envelope(),
            f"{VOLUME}/evidence/drift/bad.json": "{not json",
            f"{VOLUME}/evidence/drift/big.json": IntegrationError("too big"),
        }
        self.assertEqual(self.publisher.publish_evidence(), 1)
        self.assertEqual(self.store.since, datetime(2026, 11, 1, 10, tzinfo=timezone.utc))
        row = self.store.written[TABLE_EVIDENCE][0]
        self.assertEqual(
            (row["evidence_id"], row["category"], row["signed"]),
            (EVIDENCE_ID, "threat_intel", True),
        )
        self.assertEqual(row["content"], envelope())
        # An envelope left out was only logged: the API went on serving the one
        # before it and nothing told an operator. Each is an audit event now.
        skipped = [
            call.kwargs
            for call in as_mock(self.publisher._audit.log).call_args_list
            if call.args == ("read_model.evidence.skipped",)
        ]
        self.assertEqual(
            sorted((event["file"], event["reason"]) for event in skipped),
            [("bad.json", "JSONDecodeError"), ("big.json", "IntegrationError")],
        )

    def test_signed_means_the_hmac_verified_with_a_platform_key(self):
        cases: Tuple[Tuple[str, str, List[str], bool], ...] = (
            ("signed with the key", envelope(), [KEY], True),
            ("unsigned", envelope(signed=False), [KEY], False),
            ("signed with another key", envelope(), ["o" * 32], False),
            ("no key to verify with", envelope(), [], False),
            ("the second key verifies", envelope(), ["o" * 32, KEY], True),
        )
        for name, text, keys, signed in cases:
            with self.subTest(name):
                self.store.written = {}
                self.store.evidence = {f"{VOLUME}/evidence/threat_intel/{EVIDENCE_ID}.json": text}
                publisher = ReadModelPublisher(
                    self.warehouse,
                    self.store,
                    "arch.inventory",
                    clock=lambda: NOW,
                    signing_keys=keys,
                )
                publisher._audit = MagicMock()
                self.assertEqual(publisher.publish_evidence(), 1)
                self.assertIs(self.store.written[TABLE_EVIDENCE][0]["signed"], signed)

    def test_a_canonical_category_is_signed_only_with_the_canonical_key(self):
        other = "c" * 32
        cases: Tuple[Tuple[str, List[str], List[str], bool], ...] = (
            ("site_rotation", [KEY], [], False),
            ("site_rotation", [], [KEY], True),
            ("canonical_data_quality", [KEY], [other], False),
            ("canonical_data_quality", [other], [KEY], True),
            ("threat_intel", [other], [KEY], False),
        )
        for category, sync_keys, canonical_keys, signed in cases:
            with self.subTest(category=category, signed=signed):
                self.store.written = {}
                self.store.evidence = {
                    f"{VOLUME}/evidence/{category}/{EVIDENCE_ID}.json": envelope(category)
                }
                publisher = ReadModelPublisher(
                    self.warehouse,
                    self.store,
                    "arch.inventory",
                    clock=lambda: NOW,
                    signing_keys=sync_keys,
                    canonical_signing_keys=canonical_keys,
                )
                publisher._audit = MagicMock()
                self.assertEqual(publisher.publish_evidence(), 1)
                self.assertIs(self.store.written[TABLE_EVIDENCE][0]["signed"], signed)

    def test_the_canonical_categories_are_those_the_canonical_job_writes(self):
        from ardoq_sync.canonical.data_quality import CANONICAL_DATA_QUALITY_CATEGORY
        from ardoq_sync.canonical.site_rotation import EVIDENCE_CATEGORY

        self.assertEqual(
            read_model.CANONICAL_EVIDENCE_CATEGORIES,
            {CANONICAL_DATA_QUALITY_CATEGORY, EVIDENCE_CATEGORY},
        )

    def test_evidence_on_the_canonical_stage_is_published_too(self):
        stage = FakeStore("/Volumes/arch/inventory/stage")
        stage_id = "20261102T113000000000Z_abcdef012345"
        stage.evidence = {
            f"{stage.dbfs_base_path}/evidence/site_rotation/{stage_id}.json": envelope(
                "site_rotation"
            )
        }
        self.store.evidence = {f"{VOLUME}/evidence/threat_intel/{EVIDENCE_ID}.json": envelope()}
        publisher = ReadModelPublisher(
            self.warehouse,
            self.store,
            "arch.inventory",
            clock=lambda: NOW,
            signing_keys=[KEY],
            canonical_signing_keys=[KEY],
            evidence_stores=[stage],
        )
        publisher._audit = MagicMock()
        self.assertEqual(publisher.publish_evidence(), 2)
        rows = {row["evidence_id"]: row for row in self.store.written[TABLE_EVIDENCE]}
        self.assertEqual(set(rows), {EVIDENCE_ID, stage_id})
        self.assertEqual(rows[stage_id]["category"], "site_rotation")
        # With nothing published yet, both volumes are listed whole.
        self.assertEqual((stage.since, self.store.since), (None, None))
        # The publish file is written on the sync's own volume, which the warehouse reads.
        self.assertEqual(stage.written, {})

    def test_each_volume_is_listed_from_the_newest_of_its_own_evidence(self):
        # The stage could not be listed for days while the sync went on publishing:
        # it is read again from where it stopped, not from the sync's newest.
        newest = "SELECT max(created_at) FROM IDENTIFIER(:table) WHERE category"
        self.warehouse.answers = {
            f"{newest} IN": [["2026-10-20T00:00:00.000Z"]],
            f"{newest} NOT IN": [["2026-11-02T10:00:00.000Z"]],
        }
        stage = FakeStore("/Volumes/arch/inventory/stage")
        publisher = ReadModelPublisher(
            self.warehouse,
            self.store,
            "arch.inventory",
            clock=lambda: NOW,
            signing_keys=[KEY],
            canonical_signing_keys=[KEY],
            evidence_stores=[stage],
        )
        publisher._audit = MagicMock()
        publisher.publish_evidence()
        self.assertEqual(stage.since, datetime(2026, 10, 19, tzinfo=timezone.utc))
        self.assertEqual(self.store.since, datetime(2026, 11, 1, 10, tzinfo=timezone.utc))
        asked = [p for s, p in self.warehouse.statements if s.startswith(newest)]
        self.assertEqual(
            [sorted(v for k, v in p.items() if k != "table") for p in asked],
            [sorted(read_model.CANONICAL_EVIDENCE_CATEGORIES)] * 2,
        )
        # Without a stage, the sync's volume is listed from the newest of any category.
        self.warehouse.statements.clear()
        self.warehouse.answers = {"SELECT max(created_at)": [["2026-11-02T10:00:00.000Z"]]}
        self.publisher.publish_evidence()
        (only,) = [s for s, _ in self.warehouse.statements if s.startswith("SELECT max")]
        self.assertNotIn("WHERE", only)

    def test_evidence_whose_digest_does_not_match_is_not_published(self):
        # Evidence was published without checking its digest.
        tampered = json.loads(envelope())
        tampered["content"] = {"objects": [{"id": "forged"}]}
        self.store.evidence = {
            f"{VOLUME}/evidence/threat_intel/{EVIDENCE_ID}.json": json.dumps(tampered),
            f"{VOLUME}/evidence/threat_intel/list.json": "[]",
        }
        self.assertEqual(self.publisher.publish_evidence(), 0)
        as_mock(self.publisher._audit.log).assert_any_call(
            "read_model.evidence.skipped", file=f"{EVIDENCE_ID}.json", reason="EvidenceError"
        )
        as_mock(self.publisher._audit.log).assert_any_call(
            "read_model.evidence.skipped", file="list.json", reason="NotAnEnvelope"
        )

    def test_a_threat_envelope_whose_intel_objects_share_a_key_is_not_published(self):
        # The exposures view keeps each envelope's intel objects in a map, and a
        # key held twice would fail every read of the view.
        self.store.evidence = {
            f"{VOLUME}/evidence/threat_intel/twice.json": envelope(keys=["k1", "k2", "k1"]),
            f"{VOLUME}/evidence/threat_intel/{EVIDENCE_ID}.json": envelope(keys=["k1", "k2"]),
            f"{VOLUME}/evidence/drift/other.json": envelope("architecture_drift", keys=["a", "a"]),
        }
        self.assertEqual(self.publisher.publish_evidence(), 2)
        published = sorted(row["evidence_id"] for row in self.store.written[TABLE_EVIDENCE])
        self.assertEqual(published, sorted([EVIDENCE_ID, "other"]))
        as_mock(self.publisher._audit.log).assert_any_call(
            "read_model.evidence.skipped", file="twice.json", reason="DuplicateIntelKey"
        )

    def test_a_threat_envelope_with_a_key_that_is_not_text_is_not_published(self):
        numbered = json.loads(envelope(keys=["1"]))
        numbered["content"]["objects"].append({"key": 1})
        self.store.evidence = {
            f"{VOLUME}/evidence/threat_intel/numbered.json": json.dumps(
                build_envelope(
                    "threat_intel",
                    "ArchitectureAsCode",
                    numbered["content"],
                    datetime(2026, 11, 2, 11, tzinfo=timezone.utc),
                    "k" * 32,
                )
            ),
        }
        self.assertEqual(self.publisher.publish_evidence(), 0)
        as_mock(self.publisher._audit.log).assert_any_call(
            "read_model.evidence.skipped", file="numbered.json", reason="IntelKeyNotText"
        )

    def test_an_envelope_the_api_could_not_read_back_is_not_published(self):
        # Within the file bound, yet past the inline result once its quotes are
        # escaped: the statement that reads it would fail, for every reader.
        quoted = envelope("architecture_drift", keys=["a"])
        self.store.evidence = {
            f"{VOLUME}/evidence/drift/{EVIDENCE_ID}.json": envelope("architecture_drift"),
            f"{VOLUME}/evidence/drift/quoted.json": quoted,
        }
        with patch.object(read_model, "MAX_INLINE_EVIDENCE_BYTES", len(json.dumps(quoted)) - 1):
            self.assertEqual(self.publisher.publish_evidence(), 1)
        as_mock(self.publisher._audit.log).assert_any_call(
            "read_model.evidence.skipped", file="quoted.json", reason="ExceedsInlineResult"
        )
        self.assertLess(read_model.MAX_INLINE_EVIDENCE_BYTES, 25 * 1024 * 1024)
        self.assertGreater(len(json.dumps(quoted)), len(quoted))

    def test_the_first_evidence_publish_reads_everything(self):
        self.store.evidence = {
            f"{VOLUME}/evidence/drift/{EVIDENCE_ID}.json": envelope(
                "architecture_drift", signed=False
            )
        }
        self.publisher.publish_evidence()
        self.assertIsNone(self.store.since)
        self.assertFalse(self.store.written[TABLE_EVIDENCE][0]["signed"])

    def test_failures_are_audited_and_never_raised(self):
        self.warehouse.fail_on = "MERGE"
        sent = self.publisher.publish_run_results("run-1", None, [{"source_id": "AWS"}])
        self.assertEqual(sent, -1)
        as_mock(self.publisher._audit.log).assert_called_once_with(
            "read_model.publish.failure", table=TABLE_RUN_RESULTS, reason="APIError"
        )
        self.assertEqual(len(self.store.removed), 1)


class TestBuildReadModelPublisher(ConfigSandbox):
    def test_needs_the_flag_and_every_setting(self):
        store = FakeStore()
        self.assertIsNone(build_read_model_publisher(FakeFlags(), store))
        flags = FakeFlags(**{"feature.unity_catalog_publish.enabled": True})
        Config.DATABRICKS_HOST = None
        self.assertIsNone(build_read_model_publisher(flags, store))
        Config.DATABRICKS_HOST = "https://adb-1.2.azuredatabricks.net"
        Config.DATABRICKS_SQL_WAREHOUSE_ID = "abc123"
        Config.UNITY_CATALOG_CATALOG = "arch"
        Config.UNITY_CATALOG_SCHEMA = "inventory"
        with patch("azure.identity.DefaultAzureCredential"):
            publisher = build_read_model_publisher(flags, store)
        assert publisher is not None
        self.assertEqual(publisher.schema_name, "arch.inventory")

    def test_the_publisher_verifies_with_the_keys_evidence_is_signed_with(self):
        flags = FakeFlags(**{"feature.unity_catalog_publish.enabled": True})
        Config.DATABRICKS_HOST = "https://adb-1.2.azuredatabricks.net"
        Config.DATABRICKS_SQL_WAREHOUSE_ID = "abc123"
        Config.UNITY_CATALOG_CATALOG = "arch"
        Config.UNITY_CATALOG_SCHEMA = "inventory"
        Config.HMAC_SALT_KEY = "s" * 32
        Config.CANONICAL_EVIDENCE_SIGNING_KEY = "c" * 32
        store = FakeStore()
        with patch("azure.identity.DefaultAzureCredential"):
            publisher = build_read_model_publisher(flags, store)
        assert publisher is not None
        self.assertEqual(publisher._signing_keys, ("s" * 32,))
        self.assertEqual(publisher._canonical_keys, ("c" * 32,))
        self.assertEqual(publisher._evidence_stores, (store,))

    def test_the_publisher_masks_with_the_public_domains_the_operator_adds(self):
        flags = FakeFlags(**{"feature.unity_catalog_publish.enabled": True})
        Config.DATABRICKS_HOST = "https://adb-1.2.azuredatabricks.net"
        Config.DATABRICKS_SQL_WAREHOUSE_ID = "abc123"
        Config.UNITY_CATALOG_CATALOG = "arch"
        Config.UNITY_CATALOG_SCHEMA = "inventory"
        Config.ARDOQ_MASKING_KEY = "11" * 32
        Config.ARDOQ_MASKING_PUBLIC_DOMAINS = ("vendorfake.example",)
        Config.READ_MODEL_MASKING = ViewMasking(
            "masking-scope", "masking-key", "ardoq-sync unmasked", ("vendorfake.example",)
        )
        with patch("azure.identity.DefaultAzureCredential"):
            publisher = build_read_model_publisher(flags, FakeStore())
        assert publisher is not None and publisher._pseudonymizer is not None
        shown = publisher._pseudonymizer.text("wiki.vendorfake.example and db01.corpfake.example")
        self.assertTrue(shown.startswith("wiki.vendorfake.example and "))
        self.assertNotIn("db01.corpfake.example", shown)

    def test_the_publisher_lists_the_canonical_stage_when_it_is_elsewhere(self):
        flags = FakeFlags(**{"feature.unity_catalog_publish.enabled": True})
        Config.DATABRICKS_HOST = "https://adb-1.2.azuredatabricks.net"
        Config.DATABRICKS_SQL_WAREHOUSE_ID = "abc123"
        Config.UNITY_CATALOG_CATALOG = "arch"
        Config.UNITY_CATALOG_SCHEMA = "inventory"
        elsewhere = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, elsewhere, ignore_errors=True)

        def opened(base: str, state: str) -> DatabricksStore:
            return FakeStore(base)

        for stage, listed in ((VOLUME, [VOLUME]), (elsewhere, [VOLUME, elsewhere])):
            with self.subTest(stage=stage):
                Config.CANONICAL_STAGE_PATH = stage
                # The sync's own volume opens as a directory too, so only the path
                # keeps it from being listed twice.
                with (
                    patch("azure.identity.DefaultAzureCredential"),
                    patch("os.path.isdir", return_value=True),
                    patch.object(read_model, "DatabricksStore", opened),
                ):
                    publisher = build_read_model_publisher(flags, FakeStore())
                assert publisher is not None
                roots = [store.dbfs_base_path for store in publisher._evidence_stores]
                self.assertEqual(roots, listed)

    def test_a_stage_that_is_missing_or_cannot_be_opened_is_not_listed(self):
        # The flag aside, the stage is never created from the read path, and one the
        # sync cannot open leaves the publisher listing the sync's own evidence.
        flags = FakeFlags(**{"feature.unity_catalog_publish.enabled": True})
        Config.DATABRICKS_HOST = "https://adb-1.2.azuredatabricks.net"
        Config.DATABRICKS_SQL_WAREHOUSE_ID = "abc123"
        Config.UNITY_CATALOG_CATALOG = "arch"
        Config.UNITY_CATALOG_SCHEMA = "inventory"
        parent = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, parent, ignore_errors=True)
        missing = os.path.join(parent, "stage")
        Config.CANONICAL_STAGE_PATH = missing
        with patch("azure.identity.DefaultAzureCredential"):
            publisher = build_read_model_publisher(flags, FakeStore())
        assert publisher is not None
        self.assertEqual([s.dbfs_base_path for s in publisher._evidence_stores], [VOLUME])
        self.assertFalse(os.path.exists(missing))
        Config.CANONICAL_STAGE_PATH = parent
        refused = IntegrationError("Storage access failed.")
        with (
            patch("azure.identity.DefaultAzureCredential"),
            patch.object(read_model, "DatabricksStore", side_effect=refused),
            self.assertLogs("ardoq_sync.sync.read_model", level="WARNING") as logs,
        ):
            publisher = build_read_model_publisher(flags, FakeStore())
        assert publisher is not None
        self.assertEqual([s.dbfs_base_path for s in publisher._evidence_stores], [VOLUME])
        self.assertIn("not listed for evidence", logs.output[0])


class TestEvidenceFiles(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.base, ignore_errors=True)
        self.store = DatabricksStore(self.base, os.path.join(self.base, "state.json"))

    def test_lists_and_reads_evidence_as_written(self):
        first = self.store.write_evidence("drift", "ArchitectureAsCode", {"a": 1})
        second = self.store.write_evidence("threat_intel", "ArchitectureAsCode", {"b": 2})
        names = [os.path.basename(p) for p in (first, second)]
        self.assertEqual([os.path.basename(p) for p in self.store.list_evidence()], names)
        created = datetime.strptime(names[1].split("_")[0], "%Y%m%dT%H%M%S%fZ").replace(
            tzinfo=timezone.utc
        )
        self.assertEqual(
            [os.path.basename(p) for p in self.store.list_evidence(created)], names[1:]
        )
        with open(first, encoding="utf-8") as handle:
            self.assertEqual(self.store.read_evidence(first), handle.read())

    def test_an_envelope_at_the_limit_is_read_and_one_byte_more_is_refused(self):
        self.assertEqual(MAX_PUBLISHED_EVIDENCE_BYTES, 16 * 1024 * 1024)
        path = self.store.write_evidence("drift", "ArchitectureAsCode", {"a": 1})
        size = os.path.getsize(path)
        with patch("ardoq_sync.store.kept_files.MAX_PUBLISHED_EVIDENCE_BYTES", size):
            self.assertEqual(len(self.store.read_evidence(path).encode("utf-8")), size)
        with (
            patch("ardoq_sync.store.kept_files.MAX_PUBLISHED_EVIDENCE_BYTES", size - 1),
            self.assertRaises(IntegrationError),
        ):
            self.store.read_evidence(path)

    def test_refuses_oversized_or_outside_files(self):
        path = self.store.write_evidence("drift", "ArchitectureAsCode", {"a": 1})
        with (
            patch("ardoq_sync.store.kept_files.MAX_PUBLISHED_EVIDENCE_BYTES", 10),
            self.assertRaises(IntegrationError),
        ):
            self.store.read_evidence(path)
        with self.assertRaises(Exception):
            self.store.read_evidence("/etc/passwd")


if __name__ == "__main__":
    unittest.main()
