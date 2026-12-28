"""The records of each enterprise entity, as a Gold view (ADR 0086)."""

import unittest
from typing import List

import duckdb

from ardoq_sync.canonical.entity_records_views import (
    ENTITY_RECORDS_COLUMNS,
    VIEW_ENTITY_RECORDS_CURRENT,
    EntityRecordsViews,
    view_bodies,
)
from ardoq_sync.canonical.layout import CanonicalSchemas

XREF = '"cat"."03_silver_canonical"."entity_xref"'
LOG = '"cat"."04_gold_architecture"."gold_reconciliation_log"'


class TestTheRecordsOfAnEntity(unittest.TestCase):
    def setUp(self) -> None:
        self.db = duckdb.connect()
        self.addCleanup(self.db.close)
        self.db.execute("ATTACH ':memory:' AS cat")
        for schema in ("03_silver_canonical", "04_gold_architecture"):
            self.db.execute(f'CREATE SCHEMA cat."{schema}"')
        self.db.execute(
            f"CREATE TABLE {XREF} (enterprise_entity_id VARCHAR, source_system VARCHAR, "
            "source_record_id VARCHAR, match_rule VARCHAR, last_seen_batch_id VARCHAR)"
        )
        self.db.execute(f"CREATE TABLE {LOG} (run_id VARCHAR, reconciled_at TIMESTAMP)")

    def record(self, entity: str, source: str, record_id: str, batch: str) -> None:
        self.db.execute(
            f"INSERT INTO {XREF} VALUES (?, ?, ?, 'EXACT_NATURAL_KEY', ?)",  # noqa: S608
            [entity, source, record_id, batch],
        )

    def finished(self, *batches: str) -> None:
        for batch in batches:
            self.db.execute(
                f"INSERT INTO {LOG} VALUES (?, TIMESTAMP '2026-12-28 00:00:00')",  # noqa: S608
                [batch],
            )

    def rows(self) -> List[tuple[object, ...]]:
        body = view_bodies("cat", CanonicalSchemas())[VIEW_ENTITY_RECORDS_CURRENT]
        return self.db.execute(
            "SELECT source_system, source_record_id, batch_id, finished_batch_id "  # noqa: S608
            f"FROM ({body.replace('`', chr(34))}) ORDER BY ALL"
        ).fetchall()

    def test_a_record_its_source_no_longer_holds_is_left_out(self) -> None:
        self.record("ENT-1", "Azure", "vm-1", "b2")
        self.record("ENT-1", "Azure", "gone", "b1")
        self.record("ENT-1", "Ansible", "host-1", "b1")
        self.finished("b1", "b2")
        self.assertEqual(
            [("Ansible", "host-1", "b1", "b2"), ("Azure", "vm-1", "b2", "b2")], self.rows()
        )

    def test_a_batch_the_gold_task_did_not_finish_shows(self) -> None:
        self.record("ENT-1", "Azure", "vm-1", "b3")
        self.finished("b2")
        self.assertEqual([("Azure", "vm-1", "b3", "b2")], self.rows())

    def test_before_the_first_batch_is_finished_no_batch_is_named(self) -> None:
        self.record("ENT-1", "Azure", "vm-1", "b1")
        self.assertEqual([("Azure", "vm-1", "b1", None)], self.rows())

    def test_the_view_describes_each_column_and_owns_no_table(self) -> None:
        made = EntityRecordsViews("cat", CanonicalSchemas())
        self.assertEqual((), made.tables())
        ((relation, _, semantics),) = made.views()
        self.assertEqual(VIEW_ENTITY_RECORDS_CURRENT, relation.name)
        self.assertEqual(set(ENTITY_RECORDS_COLUMNS), {name for name, _ in semantics.columns})


if __name__ == "__main__":
    unittest.main()
