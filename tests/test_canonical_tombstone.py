"""Canonical tombstones and collapsed redirects."""

import re
import unittest
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple
from unittest.mock import MagicMock

import duckdb
import sqlglot
from _testsupport import as_mock

from ardoq_sync.canonical.bronze_silver import CREATE_BATCH_LOG
from ardoq_sync.canonical.exposure_and_assets import COUNT_ATTRIBUTES
from ardoq_sync.canonical.identity_clustering import (
    MERGE,
    Candidate,
    Resolution,
    resolve_identities,
)
from ardoq_sync.canonical.identity_resolution import CREATE_HISTORY, CREATE_XREF, event_id
from ardoq_sync.canonical.layout import (
    ACTIVE,
    CANONICAL_ATTRIBUTES,
    MERGED,
    STALE,
    CanonicalSchemas,
)
from ardoq_sync.canonical.site_rotation_views import DECLARED_ATTRIBUTES
from ardoq_sync.canonical.statements import CHANGE_DATA_FEED_CHECK, CHANGE_DATA_FEED_PROPERTY
from ardoq_sync.canonical.survivorship import CREATE_CANONICAL_ENTITY
from ardoq_sync.canonical.tombstone import (
    CREATE_MERGE_SCOPE,
    MAX_REDIRECT_HOPS,
    MERGE_EVENT_PAGE,
    MERGE_SCOPE_REFRESH,
    MERGE_SCOPE_SELECT,
    STATUS_MERGE,
    STATUS_MERGE_HELD_ONLY,
    CanonicalTombstoneSynchronizer,
    MergeRecord,
    RedirectError,
    redirects,
)
from ardoq_sync.store.databricks import PUBLISH_DIRNAME, DatabricksStore

NOW = datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)
RUN = "20261120T120000Z-0123abcd"
VOLUME = "/Volumes/arch/inventory/sync"
PRIORITIES = {"EXACT_NATURAL_KEY": 1, "EXACT_CLEANSED_NAME_TYPE": 3}
_PARAMETER = re.compile(r"(?<![\w:]):([a-z_][a-z0-9_]*)")


def merge(retired: str, surviving: str, run: str = RUN, held: Iterable[str] = ()) -> MergeRecord:
    holders = set(held)
    return MergeRecord(
        f"{run}-{retired}", retired, surviving, run, retired in holders, surviving in holders
    )


def records_of(resolutions: Iterable[Tuple[str, Resolution]], held: Set[str]) -> List[MergeRecord]:
    """The MERGE events of successive runs, as Task 3 reads them after the last run."""
    return [
        MergeRecord(
            event_id(run, e),
            e.retired_enterprise_id,
            e.surviving_enterprise_id,
            run,
            e.retired_enterprise_id in held,
            e.surviving_enterprise_id in held,
        )
        for run, resolution in resolutions
        for e in resolution.events
        if e.event_type == MERGE
    ]


class TestRedirects(unittest.TestCase):
    def test_a_retired_id_redirects_to_its_survivor(self):
        self.assertEqual(redirects([merge("ENT-b", "ENT-a", held=["ENT-a"])]), {"ENT-b": "ENT-a"})

    def test_transitive_merges_collapse_to_the_final_survivor(self):
        resolved = redirects(
            [
                merge("ENT-a", "ENT-b", "20261101T000000Z-00000001"),
                merge("ENT-b", "ENT-c", "20261102T000000Z-00000001", held=["ENT-c"]),
            ]
        )
        self.assertEqual(resolved, {"ENT-a": "ENT-c", "ENT-b": "ENT-c"})

    def test_a_long_chain_collapses_in_any_order(self):
        chain = [merge(f"ENT-{n:03d}", f"ENT-{n + 1:03d}", held=["ENT-040"]) for n in range(40)]
        resolved = redirects(reversed(chain))
        self.assertEqual(set(resolved.values()), {"ENT-040"})
        self.assertEqual(len(resolved), 40)

    def test_the_latest_merge_of_an_id_wins_and_a_restored_id_is_not_redirected(self):
        resolved = redirects(
            [
                merge("ENT-x", "ENT-a", "20261101T000000Z-00000001"),
                merge("ENT-x", "ENT-b", "20261105T000000Z-00000001", held=["ENT-a", "ENT-b"]),
                merge("ENT-y", "ENT-a", held=["ENT-a", "ENT-y"]),
            ]
        )
        self.assertEqual(resolved, {"ENT-x": "ENT-b"})

    def test_a_cycle_is_refused(self):
        for events in (
            [merge("ENT-a", "ENT-b"), merge("ENT-b", "ENT-a")],
            [merge("ENT-a", "ENT-a")],
            [merge("ENT-a", "ENT-b"), merge("ENT-b", "ENT-c"), merge("ENT-c", "ENT-a")],
        ):
            with self.subTest(events=len(events)), self.assertRaisesRegex(RedirectError, "cycle"):
                redirects(events)

    def test_a_chain_ending_at_an_id_no_record_holds_is_refused(self):
        with self.assertRaisesRegex(RedirectError, "no record holds"):
            redirects([merge("ENT-a", "ENT-b")])

    def test_a_chain_over_the_bound_is_refused(self):
        end = f"ENT-{MAX_REDIRECT_HOPS + 1:03d}"
        chain = [
            merge(f"ENT-{n:03d}", f"ENT-{n + 1:03d}", held=[end])
            for n in range(MAX_REDIRECT_HOPS + 1)
        ]
        with self.assertRaisesRegex(RedirectError, "hops"):
            redirects(chain)


class TestMergesAreTombstoned(unittest.TestCase):
    """Task 2's events, read back as Task 3 reads them."""

    def test_a_merge_keeps_the_least_id_and_tombstones_the_other(self):
        aac, azure = "ArchitectureAsCode:aac-db", "Azure:db"
        merged = resolve_identities(
            [Candidate(aac, azure, "EXACT_NATURAL_KEY")],
            [],
            {aac: "ENT-0000000000000009", azure: "ENT-0000000000000002"},
            PRIORITIES,
        )
        held = {a.enterprise_id for a in merged.assignments}
        self.assertEqual(held, {"ENT-0000000000000002"})
        self.assertEqual(
            redirects(records_of([(RUN, merged)], held)),
            {"ENT-0000000000000009": "ENT-0000000000000002"},
        )

    def test_transitive_merges_across_runs_flatten(self):
        aac, azure, ansible = "ArchitectureAsCode:aac-db", "Azure:db", "Ansible:db"
        first_run, second_run = "20261101T000000Z-00000001", "20261102T000000Z-00000001"
        # Run 1: C joins B. Run 2: the B entity joins A.
        first = resolve_identities(
            [Candidate(aac, azure, "EXACT_NATURAL_KEY")],
            [],
            {aac: "ENT-c", azure: "ENT-b", ansible: "ENT-a"},
            PRIORITIES,
        )
        crosswalk = {a.node: a.enterprise_id for a in first.assignments}
        self.assertEqual(crosswalk, {aac: "ENT-b", azure: "ENT-b", ansible: "ENT-a"})
        second = resolve_identities(
            [
                Candidate(aac, azure, "EXACT_NATURAL_KEY"),
                Candidate(ansible, azure, "EXACT_CLEANSED_NAME_TYPE"),
            ],
            [],
            crosswalk,
            PRIORITIES,
        )
        held = {a.enterprise_id for a in second.assignments}
        self.assertEqual(held, {"ENT-a"})
        resolved = redirects(records_of([(first_run, first), (second_run, second)], held))
        self.assertEqual(resolved, {"ENT-b": "ENT-a", "ENT-c": "ENT-a"})


class FakeStore(DatabricksStore):
    def __init__(self) -> None:
        self.dbfs_base_path = VOLUME
        self.written: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
        self.removed: List[str] = []

    def write_publish_batch(
        self, run_id: str, source_name: str, rows: Iterable[Dict[str, Any]]
    ) -> str:
        self.written[(run_id, source_name)] = list(rows)
        return f"{VOLUME}/{PUBLISH_DIRNAME}/{run_id}/{source_name}.jsonl"

    def remove_publish_batch(self, run_id: str) -> None:
        self.removed.append(run_id)


class FakeWarehouse:
    def __init__(self, events: Iterable[MergeRecord] = ()) -> None:
        self.calls: List[Tuple[str, Dict[str, str]]] = []
        # As the warehouse returns them: every value of a JSON_ARRAY row is text.
        self._rows = [
            [
                e.event_id,
                e.retired,
                e.surviving,
                e.run_id,
                str(e.retired_held).lower(),
                str(e.surviving_held).lower(),
            ]
            for e in events
        ]

    def execute(self, statement: str, params: Optional[Dict[str, str]] = None) -> List[List[Any]]:
        self.calls.append((statement, dict(params or {})))
        if statement == CHANGE_DATA_FEED_CHECK:
            return [[CHANGE_DATA_FEED_PROPERTY, "true"]]
        return list(self._rows) if statement == MERGE_EVENT_PAGE else []

    def statements(self) -> List[str]:
        return [statement for statement, _ in self.calls]


class TestTombstoneSynchronizer(unittest.TestCase):
    def make(self, warehouse: FakeWarehouse) -> CanonicalTombstoneSynchronizer:
        self.store = FakeStore()
        synchronizer = CanonicalTombstoneSynchronizer(
            MagicMock(), self.store, "arch", CanonicalSchemas(), clock=lambda: NOW
        )
        synchronizer._client = warehouse  # type: ignore[assignment]
        synchronizer._audit = MagicMock()
        return synchronizer

    def test_the_canonical_table_has_change_data_feed_and_every_status_column(self):
        # Task 3 and Task 4 create the one table from the one definition.
        self.assertIn("delta.enableChangeDataFeed", CREATE_CANONICAL_ENTITY)
        whole_numbers = (*COUNT_ATTRIBUTES, *DECLARED_ATTRIBUTES)
        for column in (
            "enterprise_entity_id STRING NOT NULL",
            "record_status STRING NOT NULL",
            "surviving_enterprise_id STRING",
            "_attr_provenance MAP<STRING, STRING>",
            *(
                f"{attribute} {'BIGINT' if attribute in whole_numbers else 'STRING'}"
                for attribute in CANONICAL_ATTRIBUTES
            ),
        ):
            self.assertIn(column, CREATE_CANONICAL_ENTITY)
        warehouse = FakeWarehouse()
        self.make(warehouse).sync(RUN)
        created = [s for s in warehouse.statements() if s.startswith("CREATE TABLE")]
        self.assertEqual(
            created,
            [
                CREATE_CANONICAL_ENTITY,
                CREATE_XREF,
                CREATE_HISTORY,
                CREATE_MERGE_SCOPE,
                CREATE_BATCH_LOG,
            ],
        )

    def test_merge_events_are_written_once_and_paged_from_one_table(self):
        # Each page re-read the whole crosswalk twice.
        warehouse = FakeWarehouse()
        self.make(warehouse).sync(RUN)
        statements = warehouse.statements()
        self.assertEqual(statements.count(MERGE_SCOPE_REFRESH), 1)
        self.assertLess(statements.index(MERGE_SCOPE_REFRESH), statements.index(MERGE_EVENT_PAGE))
        self.assertEqual(re.findall(r"IDENTIFIER\(:(\w+)\)", MERGE_EVENT_PAGE), ["merge_scope"])
        self.assertIn("IDENTIFIER(:xref)", MERGE_SCOPE_REFRESH)

    def test_only_the_latest_merge_of_each_retired_id_is_read(self):
        # An ID merged again in each of many runs had every one of its events read
        # into the driver, towards a bound that counts events.
        self.assertIn(
            "row_number() OVER (PARTITION BY retired_enterprise_id "
            "ORDER BY run_id DESC, event_id DESC) AS recency",
            MERGE_SCOPE_SELECT,
        )
        self.assertTrue(MERGE_SCOPE_SELECT.endswith("WHERE h.recency = 1"))
        self.assertTrue(MERGE_SCOPE_REFRESH.endswith(MERGE_SCOPE_SELECT))
        connection = duckdb.connect()
        self.addCleanup(connection.close)
        connection.execute(
            "CREATE TABLE history (event_id VARCHAR, retired_enterprise_id VARCHAR, "
            "surviving_enterprise_id VARCHAR, run_id VARCHAR, event_type VARCHAR)"
        )
        connection.execute("CREATE TABLE xref (enterprise_entity_id VARCHAR)")
        connection.execute("INSERT INTO xref VALUES ('ENT-b'), ('ENT-b'), ('ENT-c')")
        connection.execute(
            "INSERT INTO history VALUES "
            "('f1', 'ENT-x', 'ENT-a', '20261101T000000Z-00000001', 'MERGE'), "
            "('01', 'ENT-x', 'ENT-b', '20261105T000000Z-00000001', 'MERGE'), "
            "('00', 'ENT-x', 'ENT-a', '20261105T000000Z-00000001', 'MERGE'), "
            "('a1', 'ENT-y', 'ENT-c', '20261101T000000Z-00000001', 'MERGE'), "
            "('zz', 'ENT-z', 'ENT-c', '20261109T000000Z-00000001', 'MINT')"
        )
        select = MERGE_SCOPE_SELECT.replace("IDENTIFIER(:history)", "history").replace(
            "IDENTIFIER(:xref)", "xref"
        )
        rows = connection.execute(
            sqlglot.transpile(select, read="databricks", write="duckdb")[0]
        ).fetchall()
        self.assertEqual(
            sorted(rows),
            [
                ("01", "ENT-x", "ENT-b", "20261105T000000Z-00000001", False, True),
                ("a1", "ENT-y", "ENT-c", "20261101T000000Z-00000001", False, True),
            ],
        )
        # What the pages hold decides the same redirects every event did.
        self.assertEqual(
            redirects(MergeRecord(*row) for row in rows), {"ENT-x": "ENT-b", "ENT-y": "ENT-c"}
        )

    def test_canonical_rows_are_soft_deleted_never_hard_deleted(self):
        for statement in (STATUS_MERGE, STATUS_MERGE_HELD_ONLY):
            with self.subTest(statement=statement[:30]):
                self.assertNotIn("DELETE", statement)
                self.assertNotIn("NOT MATCHED BY SOURCE", statement)
                self.assertIn(f"'{STALE}' ELSE '{ACTIVE}'", statement)
        self.assertIn(f"'{MERGED}' AS record_status", STATUS_MERGE)
        # Active rows carry no survivor.
        self.assertIn("CAST(NULL AS STRING) AS surviving_enterprise_id", STATUS_MERGE)

    def test_the_status_merge_sets_only_status_columns_and_timestamps(self):
        for statement in (STATUS_MERGE, STATUS_MERGE_HELD_ONLY):
            update = statement.split("THEN UPDATE SET ", 1)[1].split(" WHEN NOT MATCHED", 1)[0]
            self.assertEqual(
                [part.split(" = ", 1)[0] for part in update.split(", ")],
                ["record_status", "surviving_enterprise_id", "updated_at"],
            )
            self.assertIn(
                "INSERT (enterprise_entity_id, record_status, surviving_enterprise_id, "
                "first_seen_at, updated_at)",
                statement,
            )
            for attribute in CANONICAL_ATTRIBUTES:
                self.assertNotIn(f"{attribute} =", statement)

    def test_merged_ids_get_their_collapsed_survivor(self):
        warehouse = FakeWarehouse(
            [
                merge("ENT-a", "ENT-b", "20261101T000000Z-00000001"),
                merge("ENT-b", "ENT-c", "20261102T000000Z-00000001", held=["ENT-c"]),
            ]
        )
        synchronizer = self.make(warehouse)
        result = synchronizer.sync(RUN)
        self.assertTrue(result.ok)
        self.assertEqual((result.redirects, result.collapsed), (2, 1))
        self.assertEqual(
            self.store.written[(f"canonical-tombstone-{RUN}", "redirects")],
            [
                {"retired_enterprise_id": "ENT-a", "surviving_enterprise_id": "ENT-c"},
                {"retired_enterprise_id": "ENT-b", "surviving_enterprise_id": "ENT-c"},
            ],
        )
        [params] = [p for s, p in warehouse.calls if s == STATUS_MERGE]
        self.assertEqual(params["stale_days"], "7")
        self.assertEqual(params["canonical"], "`arch`.`03_silver_canonical`.`canonical_entity`")
        self.assertEqual(params["updated_at"], NOW.isoformat())
        as_mock(synchronizer._audit.log).assert_called_with(
            "canonical.tombstone.success",
            run_id=RUN,
            merged=2,
            collapsed=1,
            events=2,
        )
        self.assertEqual(self.store.removed, [f"canonical-tombstone-{RUN}"])

    def test_a_redirect_is_collapsed_only_against_its_latest_merge(self):
        # Read in event ID order, as MERGE_EVENT_PAGE returns them: the earlier run's
        # event sorts last, and a later run moved ENT-x straight to ENT-b.
        earlier = MergeRecord("f" * 32, "ENT-x", "ENT-a", "20261101T000000Z-00000001", False, True)
        later = MergeRecord("0" * 32, "ENT-x", "ENT-b", "20261105T000000Z-00000001", False, True)
        result = self.make(FakeWarehouse([later, earlier])).sync(RUN)
        self.assertTrue(result.ok)
        self.assertEqual((result.merge_events, result.redirects, result.collapsed), (2, 1, 0))
        self.assertEqual(
            self.store.written[(f"canonical-tombstone-{RUN}", "redirects")],
            [{"retired_enterprise_id": "ENT-x", "surviving_enterprise_id": "ENT-b"}],
        )

    def test_with_nothing_merged_only_the_held_ids_are_maintained(self):
        warehouse = FakeWarehouse()
        self.make(warehouse).sync(RUN)
        self.assertIn(STATUS_MERGE_HELD_ONLY, warehouse.statements())
        self.assertNotIn(STATUS_MERGE, warehouse.statements())

    def test_a_cycle_fails_the_task_without_writing(self):
        warehouse = FakeWarehouse([merge("ENT-a", "ENT-b"), merge("ENT-b", "ENT-a")])
        synchronizer = self.make(warehouse)
        result = synchronizer.sync(RUN)
        self.assertEqual(result.failed_stage, "redirects")
        self.assertNotIn(STATUS_MERGE, warehouse.statements())
        self.assertNotIn(STATUS_MERGE_HELD_ONLY, warehouse.statements())
        as_mock(synchronizer._audit.log).assert_called_once_with(
            "canonical.tombstone.failure",
            run_id=RUN,
            stage="redirects",
            reason="RedirectError",
        )

    def test_each_statement_gets_exactly_the_parameters_it_names(self):
        warehouse = FakeWarehouse([merge("ENT-b", "ENT-a", held=["ENT-a"])])
        self.make(warehouse).sync(RUN)
        for statement, params in warehouse.calls:
            with self.subTest(statement=statement[:40]):
                self.assertEqual(set(params), set(_PARAMETER.findall(statement)))
                for value in (RUN, "ENT-a", "`arch`", VOLUME):
                    self.assertNotIn(value, statement)

    def test_a_canonical_table_without_its_change_feed_fails_the_task(self):
        warehouse = FakeWarehouse()
        warehouse.execute = MagicMock(return_value=[])  # type: ignore[method-assign]
        result = self.make(warehouse).sync(RUN)
        self.assertEqual(result.failed_stage, "setup")
        statements = [c.args[0] for c in warehouse.execute.call_args_list]
        self.assertEqual(statements[-1], CHANGE_DATA_FEED_CHECK)

    def test_an_invalid_run_id_writes_nothing(self):
        warehouse = FakeWarehouse()
        result = self.make(warehouse).sync("run-1")
        self.assertEqual(result.failed_stage, "validate")
        self.assertEqual(warehouse.calls, [])

    def test_statuses_are_the_documented_three(self):
        self.assertEqual((ACTIVE, MERGED, STALE), ("ACTIVE", "MERGED", "STALE"))

    def test_the_stale_rule_compares_each_record_with_its_own_sources_latest_batch(self):
        self.assertIn("max(batch_id) AS latest_batch_id", STATUS_MERGE)
        self.assertIn("IDENTIFIER(:batch_log) WHERE kind = 'records'", STATUS_MERGE)
        self.assertIn("GROUP BY source_system", STATUS_MERGE)
        self.assertIn(">= CAST(:stale_days AS INT)", STATUS_MERGE)


if __name__ == "__main__":
    unittest.main()
