"""Bronze append, Silver cleansing and quarantine routing."""

import json
import unittest
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple
from unittest.mock import MagicMock, patch

from _testsupport import as_mock

from ardoq_sync.canonical.bronze_silver import (
    BRONZE_APPEND,
    BRONZE_BATCH_SEEN,
    CLEAN_KEEP_PRESENT,
    CLEAN_MERGE,
    CONFLICTING_DUPLICATE,
    CREATE_BATCH_LOG,
    CREATE_BRONZE,
    EXPOSURE_FIELDS,
    EXPOSURES_CLEAR,
    EXPOSURES_REPLACE,
    INVALID_RECORD_ID,
    MALFORMED_RECORD,
    MAX_RAW_PAYLOAD_BYTES,
    MISSING_IDENTITY,
    PAYLOAD_TOO_LARGE,
    QUARANTINE_CLEAR,
    QUARANTINE_REPLACE,
    RETENTION_DAYS,
    RETENTION_DELETE_BY_BATCH,
    RETENTION_DELETE_BY_RUN,
    RETENTION_DELETE_CLEAN,
    RETENTION_LATEST_CLEAN,
    SCHEMA_EXPECTATION_FAILED,
    BronzeSilverIngestor,
    PreparedBatch,
    prepare_exposures,
    validate_run_id,
)
from ardoq_sync.canonical.bronze_silver import prepare_batch as _prepare_batch
from ardoq_sync.canonical.layout import SOURCE_TABLE_TOKENS, CanonicalSchemas
from ardoq_sync.canonical.row_spool import RowSpool
from ardoq_sync.canonical.statements import COLUMNS_READ
from ardoq_sync.catalog_identity import catalog_content_hash
from ardoq_sync.models import ResourceNode
from ardoq_sync.read_surface import MAX_PAYLOAD_BYTES
from ardoq_sync.store.catalog_files import PUBLISH_DIRNAME
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.volume_files import OVERSIZE_FIELD
from ardoq_sync.utils.exceptions import APIError, IntegrationError, ValidationError
from ardoq_sync.utils.security import REDACTED

NOW = datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)
RUN = "20261120T120000Z-0123abcd"
VOLUME = "/Volumes/arch/inventory/sync"


_OPENED: List[PreparedBatch] = []


def prepare_batch(
    source_id: str, run_id: str, records: Iterable[object], ingested_at: datetime
) -> PreparedBatch:
    """The engine's ``prepare_batch``; its rows are removed when the module is done."""
    batch = _prepare_batch(source_id, run_id, records, ingested_at)
    _OPENED.append(batch)
    return batch


def tearDownModule() -> None:
    for batch in _OPENED:
        batch.close()
    _OPENED.clear()


def reasons(batch: Any) -> Dict[Optional[str], str]:
    return {row["raw_record_id"]: row["failure_reason"] for row in batch.quarantine}


class FakeStore(DatabricksStore):
    """Records the batch files the ingestor writes and removes."""

    def __init__(self, base: str = VOLUME) -> None:
        self.dbfs_base_path = base
        self.written: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
        self.removed: List[str] = []

    def write_publish_batch(
        self, run_id: str, source_name: str, rows: Iterable[Dict[str, Any]]
    ) -> str:
        self.written[(run_id, source_name)] = list(rows)
        return f"{self.dbfs_base_path}/{PUBLISH_DIRNAME}/{run_id}/{source_name}.jsonl"

    def remove_publish_batch(self, run_id: str) -> None:
        self.removed.append(run_id)


class TestPrepareBatch(unittest.TestCase):
    def test_bronze_keeps_every_record_as_extracted_with_its_batch(self) -> None:
        records: List[Any] = [{"id": "vm-1", "name": "web"}, "not a record", {"size": 3}]
        batch = prepare_batch("Azure", RUN, records, NOW)
        self.assertEqual(len(batch.bronze), 3)
        for row in batch.bronze:
            self.assertEqual(row["source_id"], "Azure")
            self.assertEqual(row["_ingest_batch_id"], RUN)
            self.assertEqual(row["_ingested_at"], NOW.isoformat())
            self.assertFalse(row["raw_payload_truncated"])
        self.assertEqual([r["raw_record_id"] for r in batch.bronze], ["vm-1", None, None])
        self.assertEqual(json.loads(batch.bronze[0]["raw_payload"]), records[0])
        self.assertEqual(batch.bronze[1]["raw_payload"], '"not a record"')

    def test_credentials_never_reach_bronze_quarantine_or_the_cleansed_table(self) -> None:
        records: List[Any] = [
            {"id": "db-1", "name": "ledger", "properties": {"MasterUserPassword": "hunter2"}},
            {"name": "", "api_key": "k-123"},
            [{"token": "t-456"}],
        ]
        batch = prepare_batch("AWS", RUN, records, NOW)
        written = json.dumps([list(batch.bronze), list(batch.quarantine), list(batch.clean)])
        for secret in ("hunter2", "k-123", "t-456"):
            self.assertNotIn(secret, written)
        self.assertEqual(
            json.loads(batch.clean[0]["attributes_json"])["properties"],
            {"MasterUserPassword": REDACTED},
        )
        self.assertEqual(records[0]["properties"], {"MasterUserPassword": "hunter2"})

    def test_an_entrio_item_is_known_by_its_entrio_id(self) -> None:
        batch = prepare_batch("Entrio", RUN, [{"entrioID": "c-1", "name": "Acme"}], NOW)
        self.assertEqual(batch.clean[0]["source_record_id"], "c-1")

    def test_natural_names_are_kept_before_entrio_cleansing(self):
        batch = prepare_batch(
            "Entrio",
            RUN,
            [
                {"id": "e-1", "name": "ACME  Corp.", "normalizedName": "acme corp"},
                {"id": "e-2", "normalizedName": "Globex"},
            ],
            NOW,
        )
        by_id = {row["source_record_id"]: row for row in batch.clean}
        self.assertEqual(by_id["e-1"]["natural_name"], "ACME  Corp.")
        self.assertEqual(by_id["e-1"]["cleansed_name"], "acme corp.")
        self.assertEqual(by_id["e-2"]["natural_name"], "Globex")

    def test_fields_are_typed_and_standardised(self):
        record = {
            "id": "/subscriptions/S/resourceGroups/RG/providers/Microsoft.Compute/vm1",
            "name": "  Payments\u3000API ",
            "resource_type": "Microsoft.Compute/VirtualMachines",
            "parent_id": "rg-1",
            "extra_fields": {"location": "East US"},
        }
        row = prepare_batch("Azure", RUN, [record], NOW).clean[0]
        self.assertEqual(row["source_record_id"], record["id"])
        self.assertEqual(row["natural_name"], record["name"])
        self.assertEqual(row["cleansed_name"], "payments api")
        self.assertEqual(row["entity_type"], "microsoft.compute/virtualmachines")
        self.assertEqual(row["region"], "eastus")
        self.assertEqual(row["parent_source_record_id"], "rg-1")
        self.assertIsNone(row["c4_level"])
        self.assertEqual(row["content_hash"], catalog_content_hash(record))
        self.assertEqual(json.loads(row["attributes_json"]), record)
        self.assertEqual(row["source_updated_at"], NOW.isoformat())
        self.assertEqual(row["_ingest_batch_id"], RUN)

    def test_tree_nodes_are_read_from_their_dataclass(self):
        node = ResourceNode(
            id="aac-payments",
            name="Payments",
            depth=1,
            source="ArchitectureAsCode",
            parent_id="aac-root",
            resource_type="Container",
            c4_level="Container",
        )
        row = prepare_batch("ArchitectureAsCode", RUN, [node], NOW).clean[0]
        self.assertEqual(
            (
                row["source_record_id"],
                row["natural_name"],
                row["c4_level"],
                row["entity_type"],
                row["parent_source_record_id"],
            ),
            ("aac-payments", "Payments", "Container", "container", "aac-root"),
        )

    def test_a_record_without_an_id_is_identified_by_its_name(self):
        batch = prepare_batch("Collibra", RUN, [{"name": "Customer table"}, {"id": 42}], NOW)
        self.assertEqual(
            sorted(row["source_record_id"] for row in batch.clean), ["42", "Customer table"]
        )

    def test_identical_duplicates_collapse_into_one_row(self):
        record = {"id": "repo-1", "name": "api"}
        batch = prepare_batch("GitHub", RUN, [record, dict(record)], NOW)
        self.assertEqual(len(batch.bronze), 2)
        self.assertEqual([row["source_record_id"] for row in batch.clean], ["repo-1"])
        self.assertEqual(list(batch.quarantine), [])

    def test_conflicting_duplicates_are_all_quarantined(self):
        batch = prepare_batch(
            "GitHub",
            RUN,
            [
                {"id": "repo-1", "name": "api"},
                {"id": "repo-1", "name": "api-v2"},
                {"id": "repo-2", "name": "web"},
            ],
            NOW,
        )
        self.assertEqual([row["source_record_id"] for row in batch.clean], ["repo-2"])
        self.assertEqual(
            [(row["raw_record_id"], row["failure_reason"]) for row in batch.quarantine],
            [("repo-1", CONFLICTING_DUPLICATE)] * 2,
        )
        self.assertEqual(
            {json.loads(row["raw_payload"])["name"] for row in batch.quarantine},
            {"api", "api-v2"},
        )

    def test_each_failure_is_quarantined_with_its_reason(self) -> None:
        circular: Dict[str, Any] = {"id": "loop"}
        circular["self"] = circular
        cases: List[Tuple[Any, Optional[str], str, str]] = [
            (["a", "list"], None, MALFORMED_RECORD, "not a JSON object"),
            (circular, "loop", MALFORMED_RECORD, "nested deeper than 32 levels"),
            ({"size": 1}, None, MISSING_IDENTITY, "no ID or name"),
            ({"id": "x" * 513}, "x" * 513, INVALID_RECORD_ID, "over 512"),
            ({"id": "bad\x07id"}, "bad\x07id", INVALID_RECORD_ID, "control character"),
            ({"id": "c4", "c4_level": "Galaxy"}, "c4", SCHEMA_EXPECTATION_FAILED, "c4_level"),
            ({"id": "nm", "name": {"first": "a"}}, "nm", SCHEMA_EXPECTATION_FAILED, "natural_name"),
            ({"id": "rg", "region": ["eu"]}, "rg", SCHEMA_EXPECTATION_FAILED, "region"),
        ]
        for record, record_id, reason, detail in cases:
            with self.subTest(reason=reason, detail=detail):
                batch = prepare_batch("Azure", RUN, [record], NOW)
                self.assertEqual(list(batch.clean), [])
                self.assertEqual(len(batch.quarantine), 1)
                row = batch.quarantine[0]
                self.assertEqual((row["raw_record_id"], row["failure_reason"]), (record_id, reason))
                self.assertIn(detail, row["failure_detail"])
                self.assertEqual((row["run_id"], row["source_id"]), (RUN, "Azure"))
                self.assertEqual(row["quarantined_at"], NOW.isoformat())
                self.assertTrue(row["raw_payload"])

    def test_an_oversized_record_is_quarantined_with_its_payload(self):
        record = {"id": "big", "blob": "x" * MAX_PAYLOAD_BYTES}
        batch = prepare_batch("Collibra", RUN, [record], NOW)
        self.assertEqual(list(batch.clean), [])
        row = batch.quarantine[0]
        self.assertEqual(row["failure_reason"], PAYLOAD_TOO_LARGE)
        # The payload is kept, not nulled, as the catalogue publisher does.
        self.assertEqual(json.loads(row["raw_payload"]), record)
        self.assertFalse(row["raw_payload_truncated"])

    def test_a_record_staged_as_an_oversize_marker_is_quarantined_too_large(self):
        marker = {"id": "big", "name": "Big", OVERSIZE_FIELD: 17_000_000}
        batch = prepare_batch("Collibra", RUN, [marker, {"id": "ok", "name": "Ok"}], NOW)
        self.assertEqual([row["source_record_id"] for row in batch.clean], ["ok"])
        row = batch.quarantine[0]
        self.assertEqual((row["raw_record_id"], row["failure_reason"]), ("big", PAYLOAD_TOO_LARGE))
        self.assertIn("17000000 characters when staged", row["failure_detail"])

    def test_a_payload_over_the_raw_bound_is_cut_and_marked(self):
        record = {"id": "huge", "blob": "x" * (MAX_RAW_PAYLOAD_BYTES + 10)}
        batch = prepare_batch("Collibra", RUN, [record], NOW)
        for row in (batch.bronze[0], batch.quarantine[0]):
            self.assertTrue(row["raw_payload_truncated"])
            self.assertEqual(len(row["raw_payload"].encode("utf-8")), MAX_RAW_PAYLOAD_BYTES)
        self.assertEqual(batch.quarantine[0]["failure_reason"], PAYLOAD_TOO_LARGE)

    def test_every_record_is_cleansed_or_quarantined(self) -> None:
        records: List[Any] = [
            {"id": "a"},
            {"id": "a"},
            {"id": "b", "name": "x"},
            {"id": "b", "name": "y"},
            {"id": "c", "c4_level": "Nope"},
            7,
            {"note": "anonymous"},
            {"id": "d"},
        ]
        batch = prepare_batch("Ansible", RUN, records, NOW)
        collapsed = 1  # the second {"id": "a"}
        self.assertEqual(len(batch.bronze), len(records))
        self.assertEqual(len(batch.clean) + len(batch.quarantine) + collapsed, len(records))
        self.assertEqual(
            batch.quarantined_by_reason(),
            {
                CONFLICTING_DUPLICATE: 2,
                SCHEMA_EXPECTATION_FAILED: 1,
                MALFORMED_RECORD: 1,
                MISSING_IDENTITY: 1,
            },
        )

    def test_run_ids_must_have_the_sync_form(self):
        self.assertEqual(validate_run_id(RUN), RUN)
        for bad in ("", "run-1", "20261120T120000Z-0123ABCD", RUN + "x", "'; DROP TABLE x"):
            with self.subTest(run_id=bad), self.assertRaises(ValidationError):
                validate_run_id(bad)


class TestPreparedRowsAreNotHeldInMemory(unittest.TestCase):
    def test_a_spool_refuses_a_second_reader_and_an_append_while_it_is_read(self) -> None:
        # The file has one position: either would silently drop rows.
        spool = RowSpool()
        self.addCleanup(spool.close)
        for index in range(5):
            spool.append({"n": index})
        reader = iter(spool)
        next(reader)
        with self.assertRaises(IntegrationError):
            spool.append({"n": 5})
        with self.assertRaises(IntegrationError):
            list(spool)
        self.assertEqual([row["n"] for row in reader], [1, 2, 3, 4])
        self.assertEqual(spool[-1], {"n": 4})
        spool.append({"n": 5})
        self.assertEqual(len(list(spool)), 6)

    def test_a_record_that_cannot_be_read_leaves_no_spool_open(self) -> None:
        opened: List[RowSpool] = []
        real = RowSpool.__init__

        def tracked(self: RowSpool) -> None:
            real(self)
            opened.append(self)

        def records() -> Iterator[Dict[str, Any]]:
            yield {"id": "vm-1", "name": "vm 1"}
            raise RuntimeError("the source stopped")

        with patch.object(RowSpool, "__init__", tracked), self.assertRaises(RuntimeError):
            _prepare_batch("Azure", RUN, records(), NOW)
        self.assertGreaterEqual(len(opened), 4)
        self.assertEqual([spool for spool in opened if len(spool)], [])

    def test_the_rows_of_a_large_source_stay_on_disk(self) -> None:
        import tracemalloc

        count = 20_000

        def records() -> Iterator[Dict[str, Any]]:
            for index in range(count):
                yield {"id": f"vm-{index}", "name": f"vm {index}", "notes": "x" * 400}

        tracemalloc.start()
        try:
            batch = prepare_batch("Azure", RUN, records(), NOW)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(
            (len(batch.bronze), len(batch.clean), len(batch.quarantine)), (count, count, 0)
        )
        # Held as lists the rows were over 30 MB here; an ID's hash and count are not.
        self.assertLess(peak, 12 * 1024 * 1024)
        self.assertEqual(batch.clean[count - 1]["source_record_id"], f"vm-{count - 1}")

    def test_closing_a_batch_removes_its_rows(self) -> None:
        batch = _prepare_batch("Azure", RUN, [{"id": "vm-1", "name": "vm"}], NOW)
        self.assertEqual(len(batch.clean), 1)
        batch.close()
        self.assertEqual((len(batch.bronze), list(batch.clean)), (0, []))

    def test_a_conflict_found_late_quarantines_the_copies_read_before_it(self) -> None:
        first = {"id": "repo-1", "name": "first"}
        records = [first, {"id": "repo-2", "name": "other"}, dict(first), {**first, "name": "x"}]
        batch = prepare_batch("GitHub", RUN, records, NOW)
        self.assertEqual([row["source_record_id"] for row in batch.clean], ["repo-2"])
        self.assertEqual(
            [row["failure_detail"] for row in batch.quarantine], ["3 records share this ID"] * 3
        )
        self.assertEqual(batch.quarantined_by_reason(), {"CONFLICTING_DUPLICATE": 3})


class TestIngestor(unittest.TestCase):
    def setUp(self):
        self.client = MagicMock()
        self.client.execute.return_value = []
        self.store = FakeStore()
        self.ingestor = BronzeSilverIngestor(
            self.client, self.store, "arch", CanonicalSchemas(), clock=lambda: NOW
        )
        self.ingestor._audit = MagicMock()
        self.batch_key = f"canonical-azure-{RUN}"

    def statements(self) -> List[Tuple[str, Dict[str, str]]]:
        return [
            (c.args[0], c.args[1] if len(c.args) > 1 else {})
            for c in self.client.execute.call_args_list
        ]

    def params_of(self, statement: str) -> List[Dict[str, str]]:
        return [params for text, params in self.statements() if text == statement]

    def path(self, name: str) -> str:
        return f"{VOLUME}/{PUBLISH_DIRNAME}/{self.batch_key}/{name}.jsonl"

    def records(self) -> List[Any]:
        return [{"id": "vm-1", "name": "web"}, {"id": "vm-2"}, {"size": 1}]

    def test_tables_are_quoted_names_of_the_configured_layers(self):
        tables = self.ingestor.tables("Azure")
        self.assertEqual(tables.bronze, "`arch`.`01_bronze_raw`.`azure_raw`")
        self.assertEqual(tables.clean, "`arch`.`02_silver_cleansed`.`azure_clean`")
        self.assertEqual(tables.quarantine, "`arch`.`02_silver_cleansed`.`quarantine_items`")
        custom = BronzeSilverIngestor(
            self.client,
            self.store,
            "arch",
            CanonicalSchemas(bronze="raw", silver_cleansed="clean"),
        )
        self.assertEqual(
            custom.tables("ArchitectureAsCode").bronze, "`arch`.`raw`.`architectureascode_raw`"
        )

    def test_bronze_is_appended_from_the_batch_file_it_names(self):
        result = self.ingestor.ingest("Azure", RUN, self.records())
        self.assertTrue(result.ok)
        self.assertTrue(result.bronze_appended)
        self.assertEqual(
            self.params_of(BRONZE_APPEND),
            [
                {
                    "table": "`arch`.`01_bronze_raw`.`azure_raw`",
                    "path": self.path("bronze"),
                }
            ],
        )
        # _source_file_path is the bound path, and the file holds every record.
        self.assertIn("CAST(:path AS STRING) AS _source_file_path", BRONZE_APPEND)
        rows = self.store.written[(self.batch_key, "bronze")]
        self.assertEqual([row["raw_record_id"] for row in rows], ["vm-1", "vm-2", None])
        self.assertEqual(self.store.removed, [self.batch_key])

    def test_statements_hold_no_runtime_value(self):
        self.ingestor.ingest("Azure", RUN, self.records())
        for text, params in self.statements():
            with self.subTest(statement=text[:40]):
                for value in ("Azure", "azure", RUN, "arch", "vm-1", VOLUME):
                    self.assertNotIn(value, text)
                if text == CLEAN_KEEP_PRESENT:
                    self.assertIn("IDENTIFIER(:clean)", text)
                    self.assertEqual(sorted(params), ["clean", "quarantine", "run_id", "source_id"])
                    continue
                if text == COLUMNS_READ:
                    self.assertIn("IDENTIFIER(:columns)", text)
                    self.assertEqual(sorted(params), ["columns", "schema", "table_name"])
                    continue
                self.assertIn("IDENTIFIER(:table)", text)
                self.assertIn("table", params)

    def test_a_record_whose_update_was_set_aside_stays_present(self):
        self.ingestor.ingest("Azure", RUN, self.records())
        tables = self.ingestor.tables("Azure")
        self.assertEqual(
            self.params_of(CLEAN_KEEP_PRESENT),
            [
                {
                    "clean": tables.clean,
                    "quarantine": tables.quarantine,
                    "run_id": RUN,
                    "source_id": "Azure",
                }
            ],
        )
        self.assertIn(f"failure_reason <> '{CONFLICTING_DUPLICATE}'", CLEAN_KEEP_PRESENT)

    def test_a_run_that_set_nothing_aside_stamps_no_row(self):
        self.ingestor.ingest("Azure", RUN, [{"id": "vm-1", "name": "web"}])
        self.assertEqual(self.params_of(CLEAN_KEEP_PRESENT), [])

    def test_bronze_is_appended_once_per_run(self):
        def execute(statement: str, params: Optional[Dict[str, str]] = None) -> List[List[Any]]:
            return [[1]] if statement == BRONZE_BATCH_SEEN else []

        self.client.execute.side_effect = execute
        result = self.ingestor.ingest("Azure", RUN, self.records())
        self.assertTrue(result.ok)
        self.assertFalse(result.bronze_appended)
        self.assertEqual(self.params_of(BRONZE_APPEND), [])
        # A replay still cleanses, naming the same batch path as the first attempt.
        self.assertEqual(self.params_of(CLEAN_MERGE)[0]["source_file_path"], self.path("bronze"))

    def test_quarantine_replaces_this_runs_rows_for_the_source(self):
        result = self.ingestor.ingest("Azure", RUN, self.records())
        self.assertEqual(result.quarantined, 1)
        self.assertEqual(
            self.params_of(QUARANTINE_REPLACE),
            [
                {
                    "table": "`arch`.`02_silver_cleansed`.`quarantine_items`",
                    "run_id": RUN,
                    "source_id": "Azure",
                    "path": self.path("quarantine"),
                }
            ],
        )
        rows = self.store.written[(self.batch_key, "quarantine")]
        self.assertEqual([row["failure_reason"] for row in rows], [MISSING_IDENTITY])
        self.assertEqual(self.params_of(QUARANTINE_CLEAR), [])

    def test_a_clean_run_clears_earlier_quarantine_rows_of_the_run(self):
        self.ingestor.ingest("Azure", RUN, [{"id": "vm-1"}])
        self.assertEqual(
            self.params_of(QUARANTINE_CLEAR),
            [
                {
                    "table": "`arch`.`02_silver_cleansed`.`quarantine_items`",
                    "run_id": RUN,
                    "source_id": "Azure",
                }
            ],
        )
        self.assertEqual(self.params_of(QUARANTINE_REPLACE), [])

    def test_silver_is_merged_without_letting_an_older_batch_win(self):
        result = self.ingestor.ingest("Azure", RUN, self.records())
        self.assertEqual(result.cleansed, 2)
        self.assertEqual(
            self.params_of(CLEAN_MERGE),
            [
                {
                    "table": "`arch`.`02_silver_cleansed`.`azure_clean`",
                    "path": self.path("clean"),
                    "source_file_path": self.path("bronze"),
                }
            ],
        )
        self.assertIn("WHEN MATCHED AND s._ingest_batch_id >= t._ingest_batch_id", CLEAN_MERGE)
        self.assertIn("ON t.source_record_id = s.source_record_id", CLEAN_MERGE)
        self.assertIn("THEN t.source_updated_at ELSE s.source_updated_at", CLEAN_MERGE)
        rows = self.store.written[(self.batch_key, "clean")]
        self.assertEqual([row["source_record_id"] for row in rows], ["vm-1", "vm-2"])

    def test_tables_are_created_once_per_source(self):
        self.ingestor.ingest("Azure", RUN, self.records())
        self.ingestor.ingest("Azure", "20261120T180000Z-0123abcd", self.records())
        self.ingestor.ingest("GitHub", RUN, self.records())
        created = [p["table"] for s, p in self.statements() if s.startswith("CREATE TABLE")]
        self.assertEqual(
            created,
            [
                "`arch`.`01_bronze_raw`.`azure_raw`",
                "`arch`.`02_silver_cleansed`.`azure_clean`",
                "`arch`.`02_silver_cleansed`.`quarantine_items`",
                "`arch`.`02_silver_cleansed`.`canonical_batches_clean`",
                "`arch`.`01_bronze_raw`.`github_raw`",
                "`arch`.`02_silver_cleansed`.`github_clean`",
            ],
        )
        # The table every source shares is created by the first and by no other.
        self.assertEqual(len(created), len(set(created)))
        self.assertIn("kind STRING NOT NULL", CREATE_BATCH_LOG)
        self.assertTrue(all("CREATE OR REPLACE" not in s for s, _ in self.statements()))
        self.assertIn("_source_file_path STRING NOT NULL", CREATE_BRONZE)

    def test_a_warehouse_failure_is_audited_and_never_raised(self):
        def execute(statement: str, params: Optional[Dict[str, str]] = None) -> List[List[Any]]:
            if statement == CLEAN_MERGE:
                raise APIError("SQL statement ended FAILED (X).")
            return []

        self.client.execute.side_effect = execute
        result = self.ingestor.ingest("Azure", RUN, self.records())
        self.assertFalse(result.ok)
        self.assertEqual(result.failed_stage, "silver")
        as_mock(self.ingestor._audit.log).assert_called_once_with(
            "canonical.ingest.failure",
            source="Azure",
            run_id=RUN,
            stage="silver",
            reason="APIError",
        )
        self.assertEqual(self.store.removed, [self.batch_key])

    def test_an_unknown_source_or_run_id_writes_nothing(self):
        for source, run_id, stage in (("Trello", RUN, "validate"), ("Azure", "run-1", "validate")):
            with self.subTest(source=source, run_id=run_id):
                self.client.reset_mock()
                result = self.ingestor.ingest(source, run_id, self.records())
                self.assertEqual(result.failed_stage, stage)
                self.client.execute.assert_not_called()
        self.assertEqual(self.store.written, {})
        self.assertEqual(self.store.removed, [])

    def test_success_audits_the_counts_and_the_quarantine(self):
        self.ingestor.ingest("Azure", RUN, self.records())
        audit = as_mock(self.ingestor._audit.log)
        audit.assert_any_call(
            "canonical.cleanse.quarantined",
            source="Azure",
            run_id=RUN,
            records=1,
            reasons=f"{MISSING_IDENTITY}=1",
        )
        audit.assert_called_with(
            "canonical.ingest.success",
            source="Azure",
            run_id=RUN,
            records=3,
            cleansed=2,
            quarantined=1,
            bronze_appended=True,
        )

    def test_a_source_with_no_records_writes_no_rows(self):
        result = self.ingestor.ingest("Azure", RUN, [])
        self.assertTrue(result.ok)
        self.assertEqual(self.params_of(BRONZE_APPEND), [])
        self.assertEqual(self.params_of(CLEAN_MERGE), [])
        self.assertEqual(len(self.params_of(QUARANTINE_CLEAR)), 1)

    def test_rejects_unsafe_names_and_storage_outside_a_volume(self):
        for catalog in ("arch`; DROP", "Arch", "123", ""):
            with self.subTest(catalog=catalog), self.assertRaises(ValidationError):
                BronzeSilverIngestor(self.client, self.store, catalog, CanonicalSchemas())
        with self.assertRaises(ValidationError):
            BronzeSilverIngestor(
                self.client, self.store, "arch", CanonicalSchemas(bronze="a", gold="a")
            )
        with self.assertRaisesRegex(ValidationError, "volume"):
            BronzeSilverIngestor(self.client, FakeStore("/dbfs/ardoq"), "arch", CanonicalSchemas())


class TestExposuresAndRetention(unittest.TestCase):
    """Task 1's exposure load and retention."""

    def setUp(self) -> None:
        self.client = MagicMock()
        self.client.execute.return_value = []
        self.store = FakeStore()
        self.ingestor = BronzeSilverIngestor(
            self.client, self.store, "arch", CanonicalSchemas(), clock=lambda: NOW
        )
        self.ingestor._audit = MagicMock()

    def calls(self) -> List[Tuple[str, Dict[str, str]]]:
        return [(c.args[0], c.args[1]) for c in self.client.execute.call_args_list]

    def test_unusable_exposures_are_counted_and_duplicates_collapse(self) -> None:
        exposures: List[Any] = [
            {
                "source_record_id": "vm-1",
                "provider": "GTI",
                "intel_key": "GTI:v1",
                "exploitation_state": "Wide",
                "cve_id": "CVE-1",
            },
            {"source_record_id": "vm-1", "provider": "GTI", "intel_key": "GTI:v1"},
            {"source_record_id": "vm-1", "provider": "Trello", "intel_key": "J:1"},
            {"provider": "GTI", "intel_key": "GTI:v2"},
            "not an object",
        ]
        rows, skipped = prepare_exposures("Azure", RUN, exposures)
        self.assertEqual(skipped, 3)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["source_system"], "Azure")
        self.assertEqual(rows[0]["_ingest_batch_id"], RUN)
        self.assertEqual(set(rows[0]), {"source_system", "_ingest_batch_id", *EXPOSURE_FIELDS})

    def test_a_runs_exposures_replace_the_earlier_attempt(self) -> None:
        result = self.ingestor.ingest_exposures(
            "Azure",
            RUN,
            [
                {"source_record_id": "vm-1", "provider": "Sentinel", "intel_key": "Sentinel:c1"},
            ],
        )
        self.assertTrue(result.ok)
        replaced = [p for s, p in self.calls() if s == EXPOSURES_REPLACE]
        self.assertEqual(replaced[0]["table"], "`arch`.`02_silver_cleansed`.`exposures_clean`")
        self.assertEqual(replaced[0]["run_id"], RUN)
        self.assertEqual(replaced[0]["source_system"], "Azure")
        self.assertEqual(self.store.removed, [f"canonical-exposures-azure-{RUN}"])
        self.assertTrue(
            EXPOSURES_REPLACE.startswith(
                "INSERT INTO IDENTIFIER(:table) BY NAME REPLACE WHERE _ingest_batch_id = :run_id "
            )
        )
        as_mock(self.ingestor._audit).log.assert_called_once_with(
            "canonical.exposures.success", source="Azure", run_id=RUN, exposures=1, skipped=0
        )

    def test_no_exposures_clear_the_runs_rows(self) -> None:
        self.ingestor.ingest_exposures("Azure", RUN, [])
        self.assertIn(EXPOSURES_CLEAR, [s for s, _ in self.calls()])
        self.assertNotIn(EXPOSURES_REPLACE, [s for s, _ in self.calls()])

    def test_an_exposure_failure_is_reported_not_raised(self) -> None:
        self.client.execute.side_effect = APIError("warehouse down")
        result = self.ingestor.ingest_exposures("Azure", RUN, [])
        self.assertEqual(result.failed_stage, "setup")
        self.assertEqual(self.ingestor.ingest_exposures("Trello", RUN, []).failed_stage, "validate")

    def test_retention_deletes_without_counting_and_audits_what_went(self) -> None:
        aws = "`arch`.`01_bronze_raw`.`aws_raw`"

        def answer(statement: str, params: Dict[str, str]) -> List[List[Any]]:
            if statement.startswith(("DELETE", "MERGE")):
                return [["4" if params.get("table") == aws else "0"]]
            return [["20261201T000000Z-0123abcd"]] if statement == RETENTION_LATEST_CLEAN else []

        self.client.execute.side_effect = answer
        deleted = self.ingestor.apply_retention()
        cutoff = (NOW - timedelta(days=RETENTION_DAYS)).strftime("%Y%m%dT%H%M%SZ")
        self.assertEqual(deleted, {aws: 4})
        self.assertFalse([s for s, _ in self.calls() if "count(*)" in s and "HAVING" not in s])
        expired = {p["table"] for s, p in self.calls() if s.startswith(("DELETE", "MERGE"))}
        self.assertEqual(len(expired), 2 * len(SOURCE_TABLE_TOKENS) + 3)
        self.assertIn("`arch`.`02_silver_cleansed`.`azure_clean`", expired)
        self.assertIn("`arch`.`02_silver_cleansed`.`quarantine_items`", expired)
        self.assertIn("`arch`.`02_silver_cleansed`.`canonical_batches_clean`", expired)
        self.assertIn((RETENTION_DELETE_BY_BATCH, {"table": aws, "cutoff": cutoff}), self.calls())
        as_mock(self.ingestor._audit).log.assert_called_once_with(
            "canonical.cleanse.retention", table=aws, rows=4, cutoff=cutoff
        )
        self.assertEqual(cutoff, "20261016T120000Z")

    def test_a_delete_that_answers_no_count_is_still_audited(self) -> None:
        self.client.execute.side_effect = None
        self.client.execute.return_value = []
        self.assertEqual(self.ingestor.apply_retention(), {})
        logged = as_mock(self.ingestor._audit).log.call_args_list
        # A cleansed table with no batch has nothing to expire and says so.
        self.assertEqual(len(logged), len(SOURCE_TABLE_TOKENS) + 3)
        self.assertTrue(all(call.kwargs["rows"] is None for call in logged))

    def test_one_tables_failed_retention_does_not_skip_the_rest(self) -> None:
        broken = "`arch`.`01_bronze_raw`.`aws_raw`"

        def answer(statement: str, params: Dict[str, str]) -> List[List[Any]]:
            if statement == RETENTION_DELETE_BY_BATCH and params["table"] == broken:
                raise APIError("the statement was refused")
            return [["1"]] if statement.startswith("DELETE") else []

        self.client.execute.side_effect = answer
        with self.assertLogs("ardoq_sync.canonical.bronze_silver.BronzeSilverIngestor", "ERROR"):
            deleted = self.ingestor.apply_retention()
        self.assertNotIn(broken, deleted)
        self.assertEqual(len(deleted), len(SOURCE_TABLE_TOKENS) + 2)
        as_mock(self.ingestor._audit).log.assert_any_call(
            "canonical.cleanse.retention_failure", table=broken, reason="APIError"
        )

    def test_no_retention_statement_nests_a_subquery_in_a_delete(self) -> None:
        for statement in (RETENTION_DELETE_BY_BATCH, RETENTION_DELETE_BY_RUN):
            self.assertNotIn("SELECT", statement)
        self.assertTrue(
            RETENTION_DELETE_CLEAN.startswith("MERGE INTO IDENTIFIER(:table) t USING (")
        )
        self.assertTrue(RETENTION_DELETE_CLEAN.endswith("WHEN MATCHED THEN DELETE"))


if __name__ == "__main__":
    unittest.main()


class TestRetentionKeepsWhatASourceSaysNow(unittest.TestCase):
    def test_each_source_s_newest_batch_outlives_the_cutoff(self) -> None:
        from ardoq_sync.canonical import bronze_silver as task1

        cutoff = "20261101T000000Z"
        answers: Dict[str, List[List[Any]]] = {
            task1.RETENTION_LATEST_BY_SOURCE: [
                ["AWS|20260901T000000Z-0123abcd"],
                ["Azure|20261130T000000Z-0123abcd"],
                [None],
            ],
            task1.RETENTION_DELETE_KEEPING_LATEST: [["3"]],
        }
        client = MagicMock()

        def answer(statement: str, params: Dict[str, str]) -> List[List[Any]]:
            return answers.get(statement, [])

        client.execute.side_effect = answer
        expired = task1.expire_keeping_latest(client, "`c`.`s`.`exposures_clean`", cutoff)
        self.assertEqual(expired, 3)
        statements = [call.args[0] for call in client.execute.call_args_list]
        self.assertEqual(
            statements,
            [
                task1.RETENTION_LATEST_BY_SOURCE,
                task1.RETENTION_DELETE_KEEPING_LATEST,
            ],
        )
        # Only AWS's newest batch is older than the cutoff, so only it needs keeping.
        self.assertEqual(
            client.execute.call_args.args[1],
            {
                "table": "`c`.`s`.`exposures_clean`",
                "cutoff": cutoff,
                "keep": "AWS|20260901T000000Z-0123abcd",
            },
        )
        self.assertIn(
            "NOT array_contains(split(:keep, ','), ", task1.RETENTION_DELETE_KEEPING_LATEST
        )

    def test_clean_retention_prunes_unreferenced_expired_rows_and_keeps_active_or_latest(
        self,
    ) -> None:
        from typing import cast

        from _fakewarehouse import StatefulWarehouse
        from _fakewarehouse_state import FakeVolume

        from ardoq_sync.canonical.identity_resolution import CREATE_XREF
        from ardoq_sync.store.sql_warehouse import SqlWarehouseClient

        warehouse = StatefulWarehouse()
        volume = FakeVolume()
        warehouse.volume = volume
        schemas = CanonicalSchemas()
        ingestor = BronzeSilverIngestor(
            cast(SqlWarehouseClient, warehouse),
            cast(DatabricksStore, volume),
            "arch",
            schemas,
            clock=lambda: NOW,
        )
        old_run = "20260901T000000Z-0123abcd"
        self.assertTrue(
            ingestor.ingest(
                "Azure",
                old_run,
                [{"id": "az-dead", "name": "Dead VM"}, {"id": "az-xref", "name": "Held VM"}],
            ).ok
        )
        self.assertTrue(ingestor.ingest("Azure", RUN, [{"id": "az-live", "name": "Live VM"}]).ok)
        self.assertTrue(
            ingestor.ingest("AWS", old_run, [{"id": "aws-only", "name": "Sole AWS"}]).ok
        )
        xref_table = f"`arch`.`{schemas.silver_canonical}`.`entity_xref`"
        warehouse.execute(CREATE_XREF, {"table": xref_table})
        warehouse.tables[xref_table] = [
            {
                "source_system": "Azure",
                "source_record_id": "az-xref",
                "enterprise_entity_id": "ENT-held",
                "match_rule": "SINGLETON",
                "first_seen_batch_id": old_run,
                "last_seen_batch_id": old_run,
                "retired_by_event_id": None,
                "updated_at": NOW.isoformat(),
            },
            {
                "source_system": "Azure",
                "source_record_id": "az-live",
                "enterprise_entity_id": "ENT-live",
                "match_rule": "SINGLETON",
                "first_seen_batch_id": RUN,
                "last_seen_batch_id": RUN,
                "retired_by_event_id": None,
                "updated_at": NOW.isoformat(),
            },
        ]
        deleted = ingestor.apply_retention()
        azure_clean = f"`arch`.`{schemas.silver_cleansed}`.`azure_clean`"
        aws_clean = f"`arch`.`{schemas.silver_cleansed}`.`aws_clean`"
        self.assertEqual(deleted.get(azure_clean), 1)
        self.assertNotIn(aws_clean, deleted)
        self.assertEqual(
            sorted(r["source_record_id"] for r in warehouse.tables[azure_clean]),
            ["az-live", "az-xref"],
        )
        self.assertEqual(
            [r["source_record_id"] for r in warehouse.tables[aws_clean]],
            ["aws-only"],
        )
