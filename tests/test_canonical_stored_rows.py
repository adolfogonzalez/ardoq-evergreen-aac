"""The rows of the heavy Gold views, written once for each pass (ADR 0083)."""

import re
import unittest
from datetime import timedelta
from pathlib import Path
from typing import Any, Collection, Dict, List, Mapping, Optional, Sequence, Tuple, cast
from unittest.mock import patch

import duckdb
from _fakewarehouse import StatefulWarehouse
from _fakewarehouse_state import FakeVolume
from _masked_warehouse import KEY, MaskedWarehouse
from test_canonical_resolution_scenarios import SCHEMAS, START, azure, run_id
from test_canonical_security_findings_views import gold_tasks

from ardoq_sync.canonical.bronze_silver import CREATE_BATCH_LOG, batch_log_table
from ardoq_sync.canonical.gold_reconciliation import (
    LOG_MERGE,
    VIEW_SEMANTICS,
    WATERMARK_READ,
    view_definitions,
)
from ardoq_sync.canonical.impact_coverage_views import ImpactCoverageViews
from ardoq_sync.canonical.orchestrator import CanonicalPipelineOrchestrator
from ardoq_sync.canonical.statements import quoted
from ardoq_sync.canonical.stored_rows import (
    ROWS_OLDER,
    STORED_ROWS_NEWEST_BEGIN,
    STORED_ROWS_NEWEST_TABLE,
    STORED_ROWS_SUFFIX,
    StoredRows,
    StoredView,
    older_rows,
)
from ardoq_sync.canonical.stored_views import STORED_VIEWS
from ardoq_sync.masking.pseudonyms import Pseudonymizer
from ardoq_sync.masking.views import ViewMasking
from ardoq_sync.store.uc_semantics import (
    Relation,
    Semantics,
    UnityCatalogSemantics,
    semantics_for,
)
from ardoq_sync.utils.exceptions import APIError, StatementRefusedError, ValidationError

MASKING = ViewMasking("masking-scope", "masking-key", "data-stewards")
ROOT = Path(__file__).resolve().parents[1]
RUN, NEXT_RUN = "20261101T000000Z-aaaaaaaa", "20261102T000000Z-bbbbbbbb"
BEGAN = "2026-11-01T01:00:00+00:00"
GLOSSARY = {
    "owner_email": "Who owns it.",
    "link_status": "Whether it is linked.",
    "exposure_reason": "Why.",
    "data_age_days": "How old it is.",
}
OWNERS = Relation("arch", SCHEMAS.gold, "vw_owners")
LINKS = Relation("arch", SCHEMAS.gold, "vw_links")
SOURCE = Relation("arch", SCHEMAS.gold, "source").quoted
OWNERS_BODY = f"SELECT owner_email FROM {SOURCE}"  # noqa: S608
LINKS_BODY = (
    f"SELECT owner_email, 'Linked' AS link_status, 'It is.' AS exposure_reason, "  # noqa: S608
    f"7 AS data_age_days FROM {OWNERS.quoted}"
)
OWNERS_SEMANTICS = semantics_for("Owners.", ("owner_email",), GLOSSARY)
LINKS_SEMANTICS = semantics_for("Links.", tuple(GLOSSARY), GLOSSARY)
VIEWS = (
    StoredView("vw_owners", served=False),
    StoredView(
        "vw_links",
        older={"link_status": "'Not read'", "exposure_reason": older_rows()},
        live={"data_age_days": "8"},
    ),
)
NOW_READS = re.compile(r"current_timestamp|current_date|now\(\)|rand\(|uuid\(")


class RefusingWarehouse(StatefulWarehouse):
    """Refuses each statement that starts as ``refused`` says, and one that
    names a view that is not there as the client of a warehouse does."""

    refused: Optional[str] = None

    def execute(
        self, statement: str, params: Optional[Mapping[str, str]] = None
    ) -> List[List[Any]]:
        if self.refused is not None and statement.startswith(self.refused):
            raise APIError("warehouse refused")
        try:
            return super().execute(statement, params)
        except duckdb.CatalogException as error:
            raise StatementRefusedError("SQL statement ended FAILED (BAD_REQUEST).") from error


def written(view: str) -> str:
    return f"CREATE OR REPLACE TABLE `arch`.`{SCHEMAS.gold}`.`{view}{STORED_ROWS_SUFFIX}` "


class Small:
    """Two views, the second over the first, on a warehouse of their own."""

    def __init__(self, warehouse: StatefulWarehouse, masked: bool = False) -> None:
        self.warehouse = warehouse
        self.client = cast(Any, warehouse)
        self.stored = StoredRows(self.client, "arch", SCHEMAS, VIEWS)
        self.masking = MASKING if masked else None
        self.log = batch_log_table("arch", SCHEMAS)
        warehouse.execute(CREATE_BATCH_LOG, {"table": self.log})
        for relation, statement, _ in self.stored.tables():
            warehouse.execute(statement, {"table": relation.quoted})
        warehouse.execute(
            "CREATE TABLE IF NOT EXISTS IDENTIFIER(:table) (owner_email STRING) COMMENT 'x'",
            {"table": SOURCE},
        )
        self.own("a@example.com")

    def own(self, owner: str) -> None:
        self.warehouse.execute(
            f"INSERT INTO {SOURCE} (owner_email) SELECT :owner AS owner_email",  # noqa: S608
            {"owner": owner},
        )

    def load(self, run: str) -> None:
        self.warehouse.execute(
            f"INSERT INTO {self.log} (_ingest_batch_id, kind, source_system, row_count, "  # noqa: S608
            "_ingested_at) SELECT :run AS _ingest_batch_id, 'records' AS kind, 'aws' AS "
            "source_system, 1 AS row_count, CAST(:at AS TIMESTAMP) AS _ingested_at",
            {"run": run, "at": BEGAN},
        )

    def write(self, run: str = RUN, began: str = BEGAN) -> UnityCatalogSemantics:
        self.stored.begin(run, began)
        return self.views()

    def views(self) -> UnityCatalogSemantics:
        views = UnityCatalogSemantics(self.client, self.masking)
        self.stored.refresh(views, OWNERS, OWNERS_BODY, OWNERS_SEMANTICS)
        self.stored.refresh(views, LINKS, LINKS_BODY, LINKS_SEMANTICS)
        return views

    def links(self) -> List[Dict[str, Any]]:
        return self.warehouse.view_rows(LINKS.quoted)


class TestStoredRows(unittest.TestCase):
    def small(self, masked: bool = False) -> Small:
        warehouse = MaskedWarehouse() if masked else RefusingWarehouse()
        self.addCleanup(warehouse.close)
        return Small(warehouse, masked)

    def row(self, owner: str, status: str = "Linked", reason: str = "It is.") -> Dict[str, Any]:
        return {
            "owner_email": owner,
            "link_status": status,
            "exposure_reason": reason,
            # Worked out when it is read, never the stored 7.
            "data_age_days": 8,
        }

    def test_a_view_shows_the_rows_and_the_columns_of_its_query(self) -> None:
        small = self.small()
        small.write()
        self.assertEqual(small.links(), [self.row("a@example.com")])
        self.assertEqual(small.warehouse.relation_columns(LINKS.quoted), list(GLOSSARY))

    def test_a_later_view_is_written_from_the_rows_of_an_earlier_one(self) -> None:
        small = self.small()
        small.write()
        (statement,) = [s for s in small.warehouse.executed if s.startswith(written("vw_links"))]
        self.assertIn(f"`vw_owners{STORED_ROWS_SUFFIX}`", statement)
        self.assertNotIn(OWNERS.quoted, statement)

    def test_a_view_that_is_not_served_its_rows_answers_as_the_tables_are_now(self) -> None:
        small = self.small()
        small.write()
        small.own("b@example.com")
        self.assertEqual(len(small.warehouse.view_rows(OWNERS.quoted)), 2)
        self.assertEqual(len(small.links()), 1)
        self.assertEqual(small.warehouse.views[OWNERS.quoted], OWNERS_BODY)

    def test_the_rows_of_an_older_pass_say_which_run_they_are_of(self) -> None:
        small = self.small()
        small.write()
        older = self.row("a@example.com", "Not read", f"{ROWS_OLDER}: {RUN}")
        # The same run again: only when the pass began tells the two apart.
        small.stored.begin(RUN, "2026-11-01T02:00:00+00:00")
        self.assertEqual(small.links(), [older])
        small.views()
        self.assertEqual(small.links(), [self.row("a@example.com")])
        # A run that loaded a batch, before its pass has begun.
        small.load(RUN)
        self.assertEqual(small.links(), [self.row("a@example.com")])
        small.load(NEXT_RUN)
        self.assertEqual(small.links(), [older])
        small.write(NEXT_RUN, "2026-11-02T01:00:00+00:00")
        self.assertEqual(small.links(), [self.row("a@example.com")])

    def test_rows_that_began_after_the_newest_pass_are_older_too(self) -> None:
        # The clock was set back between the two passes of one run.
        small = self.small()
        small.write(RUN, "2026-11-01T02:00:00+00:00")
        self.assertEqual(small.links(), [self.row("a@example.com")])
        small.stored.begin(RUN, "2026-11-01T01:00:00+00:00")
        self.assertEqual(
            small.links(), [self.row("a@example.com", "Not read", f"{ROWS_OLDER}: {RUN}")]
        )

    def test_a_row_carries_the_pass_that_wrote_it_and_not_the_newest(self) -> None:
        # Another pass began while this one was still writing its rows.
        small = self.small()
        small.stored.begin(RUN, BEGAN)
        other = StoredRows(small.client, "arch", SCHEMAS, VIEWS)
        other.begin(NEXT_RUN, "2026-11-02T01:00:00+00:00")
        small.views()
        self.assertEqual(
            small.links(), [self.row("a@example.com", "Not read", f"{ROWS_OLDER}: {RUN}")]
        )

    def test_no_row_is_stored_by_a_pass_that_has_not_begun(self) -> None:
        small = self.small()
        with self.assertRaises(RuntimeError):
            small.views()
        self.assertFalse(
            [s for s in small.warehouse.executed if s.startswith("CREATE OR REPLACE TABLE")]
        )

    def test_the_pass_is_written_out_in_a_form_that_holds_no_quote(self) -> None:
        # A statement that creates a table takes no parameter.
        small = self.small()
        for run, began in ((f"{RUN}'", BEGAN), (RUN, f"{BEGAN}'")):
            with (
                self.subTest(run=run, began=began),
                self.assertRaises((ValueError, ValidationError)),
            ):
                small.stored.begin(run, began)
        small.write()
        (statement,) = [s for s in small.warehouse.executed if s.startswith(written("vw_links"))]
        self.assertIn(f"'{RUN}' AS _rows_run_id, CAST('{BEGAN}' AS TIMESTAMP)", statement)

    def test_a_pass_that_runs_again_replaces_its_rows(self) -> None:
        small = self.small()
        for _ in range(2):
            small.write()
        self.assertEqual(small.links(), [self.row("a@example.com")])
        newest = small.warehouse.execute(
            "SELECT * FROM IDENTIFIER(:table)", {"table": small.stored.newest_table}
        )
        self.assertEqual(len(newest), 1)

    def test_an_unchanged_view_is_not_refreshed_by_a_second_pass(self) -> None:
        small = self.small()
        small.write()
        before = len(small.warehouse.executed)
        small.write()
        again = small.warehouse.executed[before:]
        self.assertEqual([s for s in again if "VIEW" in s], [])
        self.assertEqual(len([s for s in again if s.startswith("CREATE OR REPLACE TABLE")]), 2)

    def test_once_one_cannot_be_written_none_after_it_is(self) -> None:
        small = self.small()
        small.write()
        small.own("b@example.com")
        warehouse = cast(RefusingWarehouse, small.warehouse)
        warehouse.refused = written("vw_owners")
        before = len(warehouse.executed)
        with self.assertLogs("ardoq_sync.canonical.stored_rows.StoredRows", "ERROR") as logs:
            small.write(NEXT_RUN, "2026-11-02T01:00:00+00:00")
        self.assertEqual(len(logs.output), 1)
        self.assertIsInstance(small.stored.failure, APIError)
        self.assertEqual(
            [s for s in warehouse.executed[before:] if s.startswith("CREATE OR REPLACE TABLE")], []
        )
        # The rows are those of the pass before, and say so.
        self.assertEqual(
            small.links(), [self.row("a@example.com", "Not read", f"{ROWS_OLDER}: {RUN}")]
        )
        warehouse.refused = None
        small.write(NEXT_RUN, "2026-11-02T01:00:00+00:00")
        self.assertIsNone(small.stored.failure)
        self.assertEqual(
            sorted(str(row["owner_email"]) for row in small.links()),
            ["a@example.com", "b@example.com"],
        )

    def test_a_view_is_not_refreshed_over_rows_that_were_never_written(self) -> None:
        small = self.small()
        warehouse = cast(RefusingWarehouse, small.warehouse)
        warehouse.refused = written("vw_owners")
        with self.assertLogs("ardoq_sync.canonical.stored_rows.StoredRows", "ERROR"):
            small.write()
        # Its table is not there: a view over it would refuse every reader.
        self.assertEqual(set(warehouse.views), {OWNERS.quoted})

    def test_a_masked_reader_is_served_masked_rows_and_is_told_when_they_are_older(self) -> None:
        small = self.small(masked=True)
        warehouse = cast(MaskedWarehouse, small.warehouse)
        small.write()
        masked = Pseudonymizer(KEY).email("a@example.com")
        self.assertNotEqual(masked, "a@example.com")
        warehouse.read_as(False)
        self.assertEqual(small.links(), [self.row(masked)])
        small.stored.begin(NEXT_RUN, "2026-11-02T01:00:00+00:00")
        self.assertEqual(small.links(), [self.row(masked, "Not read", f"{ROWS_OLDER}: {RUN}")])
        warehouse.read_as(True)
        self.assertEqual(
            small.links(), [self.row("a@example.com", "Not read", f"{ROWS_OLDER}: {RUN}")]
        )
        # The stored rows are read under the guard alone.
        body = warehouse.views[LINKS.quoted]
        rows = f"`vw_links{STORED_ROWS_SUFFIX}`"
        self.assertEqual(body.count(rows), 1)
        guarded = body[body.index(rows) :]
        self.assertRegex(guarded, r"^\S+ s\) AS unmasked WHERE is_account_group_member\('")

    def test_a_view_named_twice_or_by_what_is_no_name_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            StoredRows(cast(Any, None), "arch", SCHEMAS, (VIEWS[0], VIEWS[0]))
        with self.assertRaises(ValueError):
            StoredView("vw`x")


def reads_of_stored_rows(
    bodies: Mapping[str, str], stored: Collection[str], served: Collection[str]
) -> Dict[str, List[str]]:
    """The views not stored that read stored rows, each with the views it reads
    them through: a served one, or one not stored that reads a served one."""
    carriers = set(served)
    while True:
        found = {
            name: sorted(other for other in carriers if f"`{other}`" in body)
            for name, body in bodies.items()
            if name not in stored
        }
        grown = carriers | {name for name, read in found.items() if read}
        if grown == carriers:
            return {name: read for name, read in found.items() if read}
        carriers = grown


def derived_views(tasks: CanonicalPipelineOrchestrator) -> Dict[str, Tuple[str, Semantics]]:
    """Every view the Gold task refreshes, in its order, with its query."""
    gold = tasks._gold
    own = {
        name: (body, VIEW_SEMANTICS[name])
        for name, body in view_definitions("arch", SCHEMAS).items()
    }
    assert gold._derived is not None
    return {**own, **{r.name: (body, said) for r, body, said in gold._derived.views()}}


class TestTheDeclaredList(unittest.TestCase):
    def setUp(self) -> None:
        warehouse = StatefulWarehouse()
        self.addCleanup(warehouse.close)
        self.views = derived_views(
            gold_tasks(
                cast(Any, warehouse), cast(Any, FakeVolume()), "arch", SCHEMAS, lambda: START
            )
        )

    def test_the_views_are_named_in_the_order_they_are_refreshed(self) -> None:
        named = [stored.name for stored in STORED_VIEWS]
        self.assertEqual(named, [name for name in self.views if name in set(named)])

    def test_each_view_can_say_that_its_rows_are_older(self) -> None:
        for stored in STORED_VIEWS:
            with self.subTest(view=stored.name):
                columns = {name for name, _ in self.views[stored.name][1].columns}
                self.assertLessEqual({*stored.older, *stored.live}, columns)
                if stored.served:
                    self.assertTrue(stored.older or columns & {"batch_id", "last_seen_batch_id"})

    def test_what_a_column_says_of_older_rows_is_a_word_its_comment_explains(self) -> None:
        for stored in STORED_VIEWS:
            said = dict(self.views[stored.name][1].columns)
            for column, expression in stored.older.items():
                word = re.fullmatch(r"'(\w[\w ]*)'", expression)
                if word is not None:
                    with self.subTest(view=stored.name, column=column):
                        self.assertIn(word.group(1), said[column])

    def test_each_entry_says_exactly_these_words_of_an_older_row(self) -> None:
        older = "concat('Rows of an older run: ', r._rows_run_id)"
        technology = {
            "version_comparison": "'NOT READ'",
            "catalogue_status": "'Not read'",
        }
        self.assertEqual(
            {stored.name: dict(stored.older) for stored in STORED_VIEWS},
            {
                "vw_canonical_entity_current": {},
                "vw_fact_entity_relationships_current": {},
                "vw_data_flows_current": {},
                "vw_application_flow_coverage_current": {
                    "recorded_status": "'Not read'",
                    "observation_status": "'Not read'",
                },
                "vw_application_components_current": {"technology_catalog_status": "'Not read'"},
                "vw_application_technologies_current": technology,
                "vw_application_installed_software_current": technology,
                "vw_application_repositories_current": {
                    "link_status": "'Not read'",
                    "dependency_status": "'Not read'",
                    "dependency_status_reason": older,
                },
                "vw_application_build_coverage_current": {"build_status": "'Not read'"},
                "vw_hosting_current": {},
                "vw_internet_exposure_current": {
                    "exposure_status": "'Not read'",
                    "exposure_reason": older,
                },
                "vw_identity_privilege_current": {
                    "high_privilege": "'Not reported'",
                    "privilege_reason": older,
                },
                "vw_application_hosting_exposure_current": {
                    "hosting_status": "'Not read'",
                    "exposure_status": "'Not read'",
                },
                "vw_architecture_findings_current": {},
                "vw_architecture_finding_resources_current": {},
                "vw_architecture_evaluations_current": {
                    "evaluation_status": "'Not read'",
                    "evaluation_reason": older,
                },
                "vw_application_decisions_current": {},
                "vw_application_scorecards_current": {},
                "vw_application_scorecard_findings_current": {},
                "vw_application_product_capabilities_current": {},
                "vw_application_recovery_objectives_current": {},
                "vw_unattributed_resources_current": {"application_link": "'Not read'"},
                "vw_application_review_coverage_current": {
                    "coverage_status": "'Not read'",
                    "answered_by": "CAST(array() AS ARRAY<STRING>)",
                    "not_reported": "CAST(array() AS ARRAY<STRING>)",
                    "not_read": f"array({older})",
                },
            },
        )
        unserved = [stored.name for stored in STORED_VIEWS if not stored.served]
        self.assertEqual(
            unserved, ["vw_canonical_entity_current", "vw_fact_entity_relationships_current"]
        )

    def test_no_view_holds_stored_rows_against_the_tables_as_they_are_now(self) -> None:
        stored = {view.name for view in STORED_VIEWS}
        served = {view.name for view in STORED_VIEWS if view.served}
        bodies = {name: body for name, (body, _) in self.views.items()}
        # The pairs are counted from the stored rows alone, and name their run.
        self.assertEqual(
            reads_of_stored_rows(bodies, stored, served),
            {"vw_application_data_flows_current": ["vw_data_flows_current"]},
        )
        body, said = self.views["vw_application_data_flows_current"]
        self.assertEqual(set(re.findall(r"`(\w+)`(?!\.)", body)), {"vw_data_flows_current"})
        self.assertIn("last_seen_batch_id names the run", said.comment)

    def test_stored_rows_are_found_behind_a_view_that_is_not_stored(self) -> None:
        bodies = {"kept": "SELECT 1", "near": "FROM `kept`", "far": "FROM `near`", "own": "FROM x"}
        self.assertEqual(
            reads_of_stored_rows(bodies, {"kept"}, {"kept"}), {"near": ["kept"], "far": ["near"]}
        )

    def test_a_query_that_reads_the_clock_has_a_column_worked_out_when_read(self) -> None:
        for stored in STORED_VIEWS:
            with self.subTest(view=stored.name):
                reads = bool(NOW_READS.search(self.views[stored.name][0]))
                self.assertEqual(reads, bool(stored.live))

    def test_no_view_but_those_stored_after_it_reads_a_view_by_its_rows(self) -> None:
        for name, (body, _) in self.views.items():
            with self.subTest(view=name):
                self.assertNotIn(STORED_ROWS_SUFFIX, body)


class TestTheGoldTaskWritesTheRows(unittest.TestCase):
    """Through the whole task, with the views a deployment stores."""

    def setUp(self) -> None:
        self.warehouse = RefusingWarehouse()
        self.addCleanup(self.warehouse.close)
        self.now = START
        self.warehouse.volume = volume = FakeVolume()
        tasks = gold_tasks(
            cast(Any, self.warehouse), cast(Any, volume), "arch", SCHEMAS, lambda: self.now
        )
        self.assertTrue(tasks.publish(run_id(0), {"Azure": [azure("db-1", "db")]}, {}).ok)
        self.gold = tasks._gold

    def test_an_unchanged_second_pass_refreshes_no_view_and_writes_every_row_again(self) -> None:
        before = len(self.warehouse.executed)
        self.now = START + timedelta(hours=1)
        self.assertTrue(self.gold.reconcile(run_id(0)).ok)
        again = self.warehouse.executed[before:]
        changed = [s for s in again if s.startswith(("CREATE VIEW", "ALTER VIEW", "COMMENT ON"))]
        self.assertEqual(changed, [])
        rows = [s for s in again if s.startswith("CREATE OR REPLACE TABLE")]
        self.assertEqual(
            [re.findall(r"`(\w+)` COMMENT", s)[0] for s in rows],
            [stored.name + STORED_ROWS_SUFFIX for stored in STORED_VIEWS],
        )
        began = [i for i, s in enumerate(again) if s == STORED_ROWS_NEWEST_BEGIN]
        self.assertEqual(len(began), 1)
        merged = next(i for i, s in enumerate(again) if s.startswith("MERGE INTO"))
        self.assertLess(began[0], merged)

    def test_a_view_that_cannot_be_written_fails_the_task_and_stops_no_other_work(self) -> None:
        before = len(self.warehouse.executed)
        self.warehouse.refused = written("vw_data_flows_current")
        with (
            self.assertLogs(level="ERROR"),
            patch.object(ImpactCoverageViews, "write_late", autospec=True) as walk,
        ):
            result = self.gold.reconcile(run_id(1))
        self.assertEqual(result.failed_stage, "stored_rows")
        sent = self.warehouse.executed[before:]
        self.assertIn(LOG_MERGE, sent)
        self.assertTrue([s for s in sent if "dq_" in s or "data_quality" in s])
        # The walk reads the stored rows: it would pass older ones on as today's.
        walk.assert_not_called()

    def test_a_failure_before_the_rows_is_reported_where_it_is(self) -> None:
        # The pass before could not write a view; this one stops before it writes any.
        self.warehouse.refused = written("vw_data_flows_current")
        with self.assertLogs(level="ERROR"):
            self.assertEqual(self.gold.reconcile(run_id(1)).failed_stage, "stored_rows")
        self.warehouse.refused = WATERMARK_READ
        with self.assertLogs(level="ERROR"):
            self.assertEqual(self.gold.reconcile(run_id(1)).failed_stage, "watermark")


class TestAFirstInstall(unittest.TestCase):
    def test_a_refused_first_write_is_the_stage_the_task_failed_at(self) -> None:
        # No pass before left rows, so the view of the pairs reads one that is not there.
        warehouse = RefusingWarehouse()
        self.addCleanup(warehouse.close)
        warehouse.volume = volume = FakeVolume()
        tasks = gold_tasks(cast(Any, warehouse), cast(Any, volume), "arch", SCHEMAS, lambda: START)
        warehouse.refused = written("vw_data_flows_current")
        with self.assertLogs(level="ERROR") as logs:
            outcome = tasks.publish(run_id(0), {"Azure": [azure("db-1", "db")]}, {})
        self.assertEqual(outcome.tasks[-1].failed_stage, "stored_rows")
        self.assertIn("without stored rows and stopped at views", "\n".join(logs.output))
        self.assertNotIn(quoted("arch", SCHEMAS.gold, "vw_data_flows_current"), warehouse.views)
        warehouse.refused = None
        self.assertTrue(tasks._gold.reconcile(run_id(0)).ok)


class TestTheGrants(unittest.TestCase):
    def test_no_reader_is_granted_the_stored_rows(self) -> None:
        """The tables hold what masking hides. Only the identity that writes them
        holds SELECT on the schema they are in."""
        holders: List[Tuple[str, str]] = []
        for path in sorted((ROOT / "infra" / "terraform").glob("*.tf")):
            text = path.read_text(encoding="utf-8")
            for said in (STORED_ROWS_SUFFIX + '"', STORED_ROWS_NEWEST_TABLE):
                self.assertNotIn(said, text, path.name)
            for block in _blocks(text, "databricks_grant"):
                if re.search(r"^\s+schema\s+=", block, re.M) and re.search(
                    r'"(SELECT|ALL_PRIVILEGES|MANAGE)"', block
                ):
                    principal = re.search(r"principal\s+=\s+(\S+)", block)
                    assert principal is not None
                    holders.append((path.name, principal.group(1)))
        self.assertEqual(holders, [("databricks.tf", "local.canonical_principal")])


def _blocks(text: str, resource: str) -> Sequence[str]:
    return [part.split("\n}\n", 1)[0] for part in text.split(f'resource "{resource}"')[1:]]


if __name__ == "__main__":
    unittest.main()
