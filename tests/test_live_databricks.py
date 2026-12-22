"""Opt-in live tests of the canonical model on a real Databricks workspace.

Skipped unless ``ARDOQ_LIVE_DATABRICKS_HOST``, ``ARDOQ_LIVE_DATABRICKS_WAREHOUSE_ID``
and ``ARDOQ_LIVE_UNITY_CATALOG`` are set (``docs/testing.md``). The identity that
runs them needs ``CREATE SCHEMA`` on the catalog, the warehouse, and the right to
create a pipeline and a file under ``/Shared``.

The unit tests run the canonical statements on a DuckDB translation and the
pipeline on doubles. Here the same five tasks, built as the integration test builds
them, run its six sync runs on a real SQL warehouse over a real volume (a merge, a
chain of merges, a steward's split and the retention delete among them), and the
survivorship pipeline runs on the real pipeline runtime from a wheel of this
checkout. A second class runs the tasks with Task 5's views chained as the
canonical job chains them, over an estate with cloud security findings, and reads
every view and every metric view the job creates on the real warehouse beside the
same runs on the DuckDB model. Everything is created under a prefix of the run's
own, in schemas of its own, and dropped afterwards.
"""

import base64
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any, Callable, ClassVar, Dict, List, Mapping, Optional, Sequence, Tuple, cast

from _sqlbackends import WarehouseBackend, requires_workspace
from test_canonical_name_normalisation import NamesScenario, named_records
from test_canonical_resolution_scenarios import START, run_id
from test_canonical_security_findings_views import (
    STEPS,
    FindingsScenario,
    gold_tasks,
    step_batches,
)
from test_integration_canonical_pipeline import (
    RUNS,
    SCHEMAS,
    Clock,
    Platform,
    batches,
    exposures,
    five_tasks,
    node_id,
)

from ardoq_sync.canonical import name_normalisation as name_views
from ardoq_sync.canonical import security_findings_views as findings_views
from ardoq_sync.canonical import vmware_guest_views
from ardoq_sync.canonical.classification import SECURITY_FINDING_TYPE
from ardoq_sync.canonical.cloud_network_views import CLOUD_NETWORK_VIEWS
from ardoq_sync.canonical.data_quality import DATA_QUALITY_VIEWS
from ardoq_sync.canonical.dlt_pipeline import CATALOG_KEY, SCHEMA_KEYS
from ardoq_sync.canonical.dq_exceptions import VIEW_DQ_EXCEPTIONS
from ardoq_sync.canonical.genie_metric_views import (
    METRIC_VIEW_ESTATE_HEALTH,
    canonical_metric_views,
)
from ardoq_sync.canonical.gold_reconciliation import GOLD_VIEWS, VIEW_ENTITY_CURRENT
from ardoq_sync.canonical.identity_clustering import MERGE, SPLIT
from ardoq_sync.canonical.identity_resolution import XREF_TABLE
from ardoq_sync.canonical.identity_tables import (
    CANONICAL_ENTITY_TABLE,
    EXCLUSIONS_TABLE,
    HISTORY_TABLE,
)
from ardoq_sync.canonical.layout import EXECUTION_JOB, EXECUTION_SYNC, CanonicalSchemas
from ardoq_sync.canonical.messaging_views import MESSAGING_VIEWS
from ardoq_sync.canonical.name_quality import NAME_ANOMALY_CODES
from ardoq_sync.canonical.orchestrator import CANONICAL_TASKS, CanonicalPipelineOrchestrator
from ardoq_sync.canonical.site_rotation_views import ROTATION_VIEWS
from ardoq_sync.canonical.statements import CHANGE_DATA_FEED_CHECK, quoted
from ardoq_sync.canonical.survivorship import SNAPSHOT_TABLE
from ardoq_sync.entrio.portfolio import rows_from_view
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient

REPO_ROOT = Path(__file__).resolve().parents[1]
PIPELINE_WAIT_SECONDS = 1800
PIPELINE_SOURCE = (
    "from ardoq_sync.canonical.dlt_pipeline import register\n\nregister(spark)  # noqa: F821\n"
)
XREF_SELECT = (
    "SELECT source_system, source_record_id, enterprise_entity_id "  # noqa: S608
    "FROM IDENTIFIER(:table)"
)
NAMES_SELECT = "SELECT enterprise_entity_id, canonical_name FROM IDENTIFIER(:table)"  # noqa: S608
COUNT_SELECT = "SELECT count(*) FROM IDENTIFIER(:table)"  # noqa: S608
HISTORY_SELECT = (
    "SELECT event_type, retired_enterprise_id, surviving_enterprise_id, run_id "  # noqa: S608
    "FROM IDENTIFIER(:table)"
)
BATCHES_SELECT = "SELECT DISTINCT _ingest_batch_id FROM IDENTIFIER(:table)"  # noqa: S608
EXCLUSION_INSERT = (
    "INSERT INTO IDENTIFIER(:table) (node_id_a, node_id_b, reason, excluded_by, excluded_at) "  # noqa: S608
    "VALUES (:node_id_a, :node_id_b, :reason, :excluded_by, CAST(:excluded_at AS TIMESTAMP))"
)
# The run a steward's exclusion precedes, and the records it says differ.
SPLIT_RUN = 5
EXCLUSION = {
    "node_id_a": node_id("Collibra", "col-payments"),
    "node_id_b": node_id("Azure", "az-payments"),
    "reason": "Different products",
    "excluded_by": "steward@example.com",
    "excluded_at": RUNS[4][1].isoformat(),
}
AZURE_BRONZE = "azure_raw"
AWS_CLEAN = "aws_clean"
FINDING_ROWS_SELECT = (
    "SELECT count(*) FROM IDENTIFIER(:table) "  # noqa: S608
    f"WHERE entity_type = '{SECURITY_FINDING_TYPE}'"
)
# Every view the canonical job creates in Gold, whatever a feature flag says.
JOB_VIEWS: Tuple[str, ...] = (
    *GOLD_VIEWS,
    *ROTATION_VIEWS,
    *findings_views.SECURITY_FINDINGS_VIEWS,
    *name_views.NAME_NORMALISATION_VIEWS,
    *CLOUD_NETWORK_VIEWS,
    *MESSAGING_VIEWS,
    *vmware_guest_views.VMWARE_GUEST_VIEWS,
    *DATA_QUALITY_VIEWS,
)
EXCEPTION_COLUMNS = ("anomaly_code", "source_system", "canonical_name", "dog_tag")
NAME_FINDING_COLUMNS = (
    "anomaly_code",
    "source_system",
    "dama_dimension",
    "severity",
    "field_name",
    "canonical_name",
)
Tasks = Callable[
    [SqlWarehouseClient, DatabricksStore, str, CanonicalSchemas, Callable[[], datetime]],
    CanonicalPipelineOrchestrator,
]
Rows = List[Dict[str, Optional[str]]]

Crosswalk = Dict[Tuple[str, str], str]
Events = List[Tuple[str, str, str, str]]


class LivePlatform:
    """The five tasks on a real warehouse and volume, in schemas of this run's own:
    the warehouse back end of ``_sqlbackends``, with a schema more for the
    pipeline's datasets."""

    def __init__(self) -> None:
        self.backend = WarehouseBackend(extra_schemas=("pipeline",))
        self.prefix = self.backend.prefix
        self.catalog = self.backend.catalog
        self.schemas = self.backend.schemas
        self.pipeline_schema = self.backend.extra["pipeline"]
        self.workspace = self.backend.workspace
        self.client = self.backend.client
        self.volume = self.backend.volume
        self.clock = Clock()

    def create(self) -> None:
        self.backend.open()

    def drop(self) -> None:
        self.backend.close()

    def sync(self, run: int, job: bool = False) -> None:
        run_id, at = RUNS[run]
        self.clock.now = at
        store = cast(DatabricksStore, self.volume)

        def build() -> Any:
            execution = EXECUTION_JOB if job else EXECUTION_SYNC
            return five_tasks(self.client, store, self.catalog, self.schemas, self.clock, execution)

        outcome = build().publish(run_id, batches(run), exposures())
        assert outcome.ok, outcome
        if job:
            for task in CANONICAL_TASKS:
                assert build().run_task(task).ok, task
        assert self.volume.staged() == [], self.volume.staged()

    def run(
        self, batch: str, at: datetime, records: Mapping[str, List[object]], tasks: Tasks
    ) -> None:
        """One sync run of ``records`` through the five tasks ``tasks`` builds."""
        self.clock.now = at
        store = cast(DatabricksStore, self.volume)
        outcome = tasks(self.client, store, self.catalog, self.schemas, self.clock).publish(
            batch, records
        )
        assert outcome.ok, outcome
        assert self.volume.staged() == [], self.volume.staged()

    def table(self, schema: str, name: str) -> str:
        return quoted(self.catalog, schema, name)

    def select(self, schema: str, name: str, columns: Sequence[str]) -> Rows:
        """The rows of a table or view, by the columns named, as the warehouse
        answers them: every value text, or None."""
        listed = ", ".join(f"`{column}`" for column in columns)
        rows = self.client.execute(
            f"SELECT {listed} FROM IDENTIFIER(:table)",  # noqa: S608 - names of the package
            {"table": self.table(schema, name)},
        )
        return [
            {
                column: None if value is None else str(value)
                for column, value in zip(columns, row, strict=True)
            }
            for row in rows
        ]

    def measures(self, name: str, measures: Sequence[str]) -> Dict[str, Optional[str]]:
        """Every measure of a metric view, over all of its rows."""
        listed = ", ".join(f"MEASURE(`{measure}`)" for measure in measures)
        rows = self.client.execute(
            f"SELECT {listed} FROM IDENTIFIER(:table)",  # noqa: S608 - names of the package
            {"table": self.table(self.schemas.gold, name)},
        )
        return {
            measure: None if value is None else str(value)
            for measure, value in zip(measures, rows[0], strict=True)
        }

    def crosswalk(self) -> Crosswalk:
        rows = self.client.execute(
            XREF_SELECT, {"table": self.table(self.schemas.silver_canonical, XREF_TABLE)}
        )
        return {(str(r[0]), str(r[1])): str(r[2]) for r in rows}

    def names(self, schema: str, name: str) -> Dict[str, Optional[str]]:
        rows = self.client.execute(NAMES_SELECT, {"table": self.table(schema, name)})
        return {str(r[0]): None if r[1] is None else str(r[1]) for r in rows}

    def count(self, schema: str, name: str) -> int:
        rows = self.client.execute(COUNT_SELECT, {"table": self.table(schema, name)})
        return int(rows[0][0])

    def exclude(self) -> None:
        table = self.table(self.schemas.silver_identity, EXCLUSIONS_TABLE)
        self.client.execute(EXCLUSION_INSERT, {"table": table, **EXCLUSION})

    def history(self) -> Events:
        rows = self.client.execute(
            HISTORY_SELECT, {"table": self.table(self.schemas.silver_canonical, HISTORY_TABLE)}
        )
        return sorted((str(r[0]), str(r[1]), str(r[2]), str(r[3])) for r in rows)

    def bronze_batches(self) -> List[str]:
        rows = self.client.execute(
            BATCHES_SELECT, {"table": self.table(self.schemas.bronze, AZURE_BRONZE)}
        )
        return sorted(str(r[0]) for r in rows)


def model_names(platform: Platform) -> Dict[str, Optional[str]]:
    return {
        str(key): None if row["canonical_name"] is None else str(row["canonical_name"])
        for key, row in platform.canonical().items()
    }


def model_crosswalk(platform: Platform) -> Crosswalk:
    return {key: str(row["enterprise_entity_id"]) for key, row in platform.xref().items()}


def model_history(platform: Platform) -> Events:
    return sorted(
        (
            str(event["event_type"]),
            str(event["retired_enterprise_id"]),
            str(event["surviving_enterprise_id"]),
            str(event["run_id"]),
        )
        for event in platform.history()
    )


@requires_workspace
class LiveCanonicalModel(unittest.TestCase):
    """Six sync runs on a real warehouse, beside the same six on the DuckDB model."""

    live: ClassVar[LivePlatform]
    model: ClassVar[Platform]
    live_crosswalks: ClassVar[Dict[int, Crosswalk]]
    model_crosswalks: ClassVar[Dict[int, Crosswalk]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.live = LivePlatform()
        cls.addClassCleanup(cls.live.drop)
        cls.live.create()
        cls.model = Platform()
        cls.live_crosswalks, cls.model_crosswalks = {}, {}
        for run in RUNS:
            if run == SPLIT_RUN:
                cls.live.exclude()
                cls.model.table(SCHEMAS.silver_identity, EXCLUSIONS_TABLE).append(dict(EXCLUSION))
            # Run 2 goes as the canonical job does: each task built afresh.
            cls.live.sync(run, job=run == 2)
            cls.model.sync(run, job=run == 2)
            cls.live_crosswalks[run] = cls.live.crosswalk()
            cls.model_crosswalks[run] = model_crosswalk(cls.model)

    def test_the_warehouse_resolves_the_identities_the_model_resolves(self) -> None:
        for run in RUNS:
            with self.subTest(run=run):
                self.assertTrue(self.live_crosswalks[run])
                self.assertEqual(self.live_crosswalks[run], self.model_crosswalks[run])

    def test_an_identity_keeps_its_id_from_one_run_to_the_next(self) -> None:
        first, second = self.live_crosswalks[1], self.live_crosswalks[2]
        kept = set(first) & set(second)
        self.assertTrue(kept)
        self.assertEqual({key: first[key] for key in kept}, {key: second[key] for key in kept})

    def test_the_warehouse_records_the_merges_and_the_split_the_model_records(self) -> None:
        events = self.live.history()
        self.assertEqual(events, model_history(self.model))
        kinds = {(kind, run_id) for kind, _, _, run_id in events}
        for kind, run in ((MERGE, 3), (MERGE, 4), (SPLIT, SPLIT_RUN)):
            with self.subTest(kind=kind, run=run):
                self.assertIn((kind, RUNS[run][0]), kinds)

    def test_retention_leaves_the_warehouse_the_batches_it_leaves_the_model(self) -> None:
        kept = sorted(
            {str(row["_ingest_batch_id"]) for row in self.model.table(SCHEMAS.bronze, AZURE_BRONZE)}
        )
        self.assertEqual(kept, [RUNS[6][0]])
        self.assertEqual(self.live.bronze_batches(), kept)

    def test_the_warehouse_survives_the_names_the_model_survives(self) -> None:
        schema = self.live.schemas.silver_canonical
        self.assertEqual(self.live.names(schema, CANONICAL_ENTITY_TABLE), model_names(self.model))

    def test_the_canonical_entities_keep_a_change_data_feed(self) -> None:
        table = self.live.table(self.live.schemas.silver_canonical, CANONICAL_ENTITY_TABLE)
        rows = self.live.client.execute(CHANGE_DATA_FEED_CHECK, {"table": table})
        self.assertEqual(str(rows[0][1]).lower(), "true")

    def test_every_gold_view_answers(self) -> None:
        for view in GOLD_VIEWS:
            with self.subTest(view=view):
                self.assertGreaterEqual(self.live.count(self.live.schemas.gold, view), 0)
        self.assertEqual(
            self.live.count(self.live.schemas.gold, VIEW_ENTITY_CURRENT),
            len(self.model.view(VIEW_ENTITY_CURRENT)),
        )

    def test_the_pipeline_builds_the_snapshot_the_warehouse_builds(self) -> None:
        live = self.live
        wheel = build_wheel()
        wheel_path = live.volume.upload(
            f"{live.volume.dbfs_base_path}/wheels/{wheel.name}", wheel.read_bytes()
        )
        folder = f"/Shared/ardoq-sync-{live.prefix.replace('_', '-')}"
        source = f"{folder}/canonical_survivorship_pipeline.py"
        workspace = live.workspace
        workspace.call("POST", "/api/2.0/workspace/mkdirs", {"path": folder})
        self.addCleanup(
            workspace.call, "POST", "/api/2.0/workspace/delete", {"path": folder, "recursive": True}
        )
        workspace.call(
            "POST",
            "/api/2.0/workspace/import",
            {
                "path": source,
                "format": "AUTO",
                "overwrite": True,
                "content": base64.b64encode(PIPELINE_SOURCE.encode()).decode(),
            },
        )
        layers = live.schemas
        configuration = {
            CATALOG_KEY: live.catalog,
            SCHEMA_KEYS["bronze"]: layers.bronze,
            SCHEMA_KEYS["silver_cleansed"]: layers.silver_cleansed,
            SCHEMA_KEYS["silver_identity"]: layers.silver_identity,
            SCHEMA_KEYS["silver_canonical"]: layers.silver_canonical,
            SCHEMA_KEYS["gold"]: layers.gold,
        }
        # As the Terraform module declares it, but in development mode, so a failed
        # update is not started again, and with its datasets in a schema of their
        # own: the warehouse's snapshot holds the name in the canonical one.
        created = workspace.call(
            "POST",
            "/api/2.0/pipelines",
            {
                "name": f"ardoq-sync-{live.prefix}",
                "catalog": live.catalog,
                "schema": live.pipeline_schema,
                "serverless": True,
                "photon": True,
                "continuous": False,
                "development": True,
                "channel": "CURRENT",
                "libraries": [{"file": {"path": source}}],
                "environment": {"dependencies": [wheel_path]},
                "configuration": configuration,
            },
        )
        pipeline = f"/api/2.0/pipelines/{created['pipeline_id']}"
        self.addCleanup(workspace.call, "DELETE", pipeline)
        update = workspace.call("POST", f"{pipeline}/updates", {"full_refresh": False})
        state = workspace.wait(
            f"{pipeline}/updates/{update['update_id']}",
            update_state,
            ("COMPLETED", "FAILED", "CANCELED"),
            PIPELINE_WAIT_SECONDS,
        )
        self.assertEqual(state, "COMPLETED")
        built = live.names(live.pipeline_schema, SNAPSHOT_TABLE)
        self.assertTrue(built)
        self.assertEqual(built, live.names(layers.silver_canonical, SNAPSHOT_TABLE))


def as_answered(value: Any) -> Optional[str]:
    """A value of the DuckDB model as a SQL warehouse answers it: text, or None."""
    if value is None:
        return None
    if isinstance(value, bool):
        return str(value).lower()
    if isinstance(value, (date, datetime)):
        return value.isoformat()
    return str(value)


def ordered(rows: Rows) -> List[str]:
    return sorted(json.dumps(row, sort_keys=True) for row in rows)


def model_rows(model: FindingsScenario, view: str, columns: Sequence[str]) -> Rows:
    return [{column: as_answered(row[column]) for column in columns} for row in model.gold(view)]


class Read:
    """What one step left in the findings views, the exceptions and the estate count."""

    def __init__(self, findings: Rows, counts: Rows, exceptions: Rows, entities: str) -> None:
        self.findings = findings
        self.counts = counts
        self.exceptions = exceptions
        self.entities = entities


@requires_workspace
class LiveNameViews(unittest.TestCase):
    """The four name views on a real warehouse (ADR 0059): one sync run of
    ServiceNow records stamped from the answers Entrio's documentation shows,
    beside the same run on the DuckDB model."""

    live: ClassVar[LivePlatform]
    model: ClassVar[NamesScenario]

    @classmethod
    def setUpClass(cls) -> None:
        cls.live = LivePlatform()
        cls.addClassCleanup(cls.live.drop)
        cls.live.create()
        cls.model = NamesScenario()
        records: Dict[str, List[object]] = {"ServiceNow": list(named_records())}
        cls.live.run(run_id(0), START, records, gold_tasks)
        cls.model.sync(0, records)

    def test_each_view_holds_the_rows_the_model_holds(self) -> None:
        columns = {
            name_views.VIEW_NAMES: name_views.VIEW_NAMES_COLUMNS[1:-1],
            name_views.VIEW_PORTFOLIO: name_views.VIEW_PORTFOLIO_COLUMNS,
            name_views.VIEW_CORRECTIONS: name_views.VIEW_CORRECTIONS_COLUMNS[1:-1],
            name_views.VIEW_VENDORS: name_views.VIEW_VENDORS_COLUMNS[:-1],
        }
        gold = self.live.schemas.gold
        for view, named in columns.items():
            with self.subTest(view=view):
                live = self.live.select(gold, view, named)
                self.assertTrue(live)
                self.assertEqual(ordered(live), ordered(model_rows(self.model, view, named)))

    def test_a_vendor_s_share_is_the_share_the_model_gives(self) -> None:
        named = ("vendor_name", "application_share")
        live = {
            row["vendor_name"]: row["application_share"]
            for row in self.live.select(self.live.schemas.gold, name_views.VIEW_VENDORS, named)
        }
        for row in self.model.gold(name_views.VIEW_VENDORS):
            with self.subTest(vendor=row["vendor_name"]):
                share, got = row["application_share"], live[row["vendor_name"]]
                if share is None or got is None:
                    self.assertEqual(got, share)
                else:
                    self.assertAlmostEqual(float(got), float(share), places=6)

    def test_the_findings_on_names_are_those_the_model_reports(self) -> None:
        def on_names(rows: Rows) -> Rows:
            return [row for row in rows if row["anomaly_code"] in NAME_ANOMALY_CODES]

        live = on_names(
            self.live.select(self.live.schemas.gold, VIEW_DQ_EXCEPTIONS, NAME_FINDING_COLUMNS)
        )
        self.assertEqual({row["anomaly_code"] for row in live}, set(NAME_ANOMALY_CODES))
        self.assertEqual(
            ordered(live),
            ordered(on_names(model_rows(self.model, VIEW_DQ_EXCEPTIONS, NAME_FINDING_COLUMNS))),
        )

    def test_the_engine_reads_the_portfolio_the_warehouse_holds(self) -> None:
        rows = self.live.select(
            self.live.schemas.gold, name_views.VIEW_PORTFOLIO, name_views.VIEW_PORTFOLIO_COLUMNS
        )
        self.assertEqual(
            rows_from_view(rows), rows_from_view(self.model.gold(name_views.VIEW_PORTFOLIO))
        )


@requires_workspace
class LiveGoldViews(unittest.TestCase):
    """Every view the canonical job creates, on a real warehouse: three sync runs of
    an estate with cloud security findings (off, on, then one closed and a resource
    gone) through the tasks chained as the job chains them, beside the same three
    on the DuckDB model (ADR 0048)."""

    live: ClassVar[LivePlatform]
    model: ClassVar[FindingsScenario]
    live_reads: ClassVar[Dict[int, Read]]
    model_reads: ClassVar[Dict[int, Read]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.live = LivePlatform()
        cls.addClassCleanup(cls.live.drop)
        cls.live.create()
        cls.model = FindingsScenario()
        cls.live_reads, cls.model_reads = {}, {}
        gold = cls.live.schemas.gold
        for step in range(STEPS):
            records = step_batches(step)
            cls.live.run(run_id(step), START + timedelta(days=step), records, gold_tasks)
            cls.model.sync(step, records)
            cls.live_reads[step] = Read(
                cls.live.select(
                    gold, findings_views.VIEW_FINDINGS_CURRENT, findings_views.VIEW_FINDINGS_COLUMNS
                ),
                cls.live.select(
                    gold,
                    findings_views.VIEW_FINDING_COUNTS_CURRENT,
                    findings_views.VIEW_FINDING_COUNTS_COLUMNS,
                ),
                cls.live.select(gold, VIEW_DQ_EXCEPTIONS, EXCEPTION_COLUMNS),
                str(cls.live.measures(METRIC_VIEW_ESTATE_HEALTH, ("entities",))["entities"]),
            )
            cls.model_reads[step] = Read(
                model_rows(
                    cls.model,
                    findings_views.VIEW_FINDINGS_CURRENT,
                    findings_views.VIEW_FINDINGS_COLUMNS,
                ),
                model_rows(
                    cls.model,
                    findings_views.VIEW_FINDING_COUNTS_CURRENT,
                    findings_views.VIEW_FINDING_COUNTS_COLUMNS,
                ),
                model_rows(cls.model, VIEW_DQ_EXCEPTIONS, EXCEPTION_COLUMNS),
                str(cls.model.measures()[f"{METRIC_VIEW_ESTATE_HEALTH}.entities"]),
            )

    def test_with_the_flag_off_the_findings_views_return_no_row(self) -> None:
        self.assertEqual(self.live_reads[0].findings, [])
        self.assertEqual(self.live_reads[0].counts, [])

    def test_the_findings_views_hold_the_rows_the_model_holds(self) -> None:
        for step in range(STEPS):
            with self.subTest(step=step):
                live, model = self.live_reads[step], self.model_reads[step]
                self.assertEqual(ordered(live.findings), ordered(model.findings))
                self.assertEqual(ordered(live.counts), ordered(model.counts))
        row = next(
            r for r in self.live_reads[1].findings if r["finding_name"] == "control-0 on bucket-0"
        )
        self.assertEqual(
            {name: row[name] for name in findings_views.VIEW_FINDINGS_COLUMNS[2:-1]},
            {
                "finding_severity": "High",
                "finding_status": "Open",
                "finding_standard": None,
                "finding_control": "control-0",
                "finding_first_seen": "2026-12-01",
                "finding_last_seen": "2026-12-10",
                "finding_age_days": "17",
                "security_findings_service": "AWS Security Hub",
                "provider": "AWS",
                "resource_source_record_id": "b0",
                "resource_name": "bucket-0",
                "resource_type": "aws-s3-bucket",
                "dog_tag_apm": "APM00042",
                "dog_tag_trmp": None,
                "security_findings_status": "Reported",
            },
        )
        self.assertEqual(row["batch_id"], run_id(1))
        counted = {r["resource_name"]: r for r in self.live_reads[1].counts}
        self.assertEqual(counted["bucket-0"]["security_findings_open"], "3")
        self.assertEqual(counted["bucket-0"]["security_findings_low"], "1")
        self.assertEqual(counted["bucket-0"]["security_findings_status"], "Reported")

    def test_a_finding_that_closed_stays_cleansed_and_leaves_the_views(self) -> None:
        self.assertEqual(len(self.live_reads[1].findings), 4)
        live = self.live
        rows = live.client.execute(
            FINDING_ROWS_SELECT, {"table": live.table(live.schemas.silver_cleansed, AWS_CLEAN)}
        )
        self.assertEqual(int(rows[0][0]), 4)
        after = self.live_reads[2]
        self.assertEqual([r["finding_name"] for r in after.findings], ["control-0 on bucket-0"])
        self.assertEqual(after.findings[0]["batch_id"], run_id(2))
        counted = {r["resource_name"]: r for r in after.counts}
        self.assertNotIn("bucket-1", counted)
        self.assertEqual(counted["bucket-0"]["security_findings_open"], "1")

    def test_the_estate_health_metric_counts_no_finding(self) -> None:
        off, on = self.live_reads[0].entities, self.live_reads[1].entities
        self.assertEqual(on, off)
        self.assertGreater(int(off), 0)
        for step in range(STEPS):
            with self.subTest(step=step):
                self.assertEqual(
                    int(self.live_reads[step].entities), int(self.model_reads[step].entities)
                )

    def test_no_data_quality_exception_is_raised_on_a_finding(self) -> None:
        off, on = self.live_reads[0].exceptions, self.live_reads[1].exceptions
        self.assertTrue(off)
        self.assertEqual(ordered(on), ordered(off))
        self.assertIn("ORPHAN_APM_DOG_TAG", {r["anomaly_code"] for r in on})
        for step in range(STEPS):
            with self.subTest(step=step):
                raised = self.live_reads[step].exceptions
                self.assertEqual(ordered(raised), ordered(self.model_reads[step].exceptions))
                self.assertFalse([r for r in raised if " on bucket-" in str(r["canonical_name"])])

    def test_every_view_the_job_creates_answers_with_the_model_s_row_count(self) -> None:
        for view in JOB_VIEWS:
            with self.subTest(view=view):
                self.assertEqual(
                    self.live.count(self.live.schemas.gold, view), len(self.model.gold(view))
                )

    def test_every_measure_of_every_metric_view_answers_as_the_model_does(self) -> None:
        model = self.model.measures()
        compared = 0
        for relation, metric in canonical_metric_views(self.live.catalog, self.live.schemas):
            names = [measure.name for measure in metric.measures]
            with self.subTest(metric_view=relation.name):
                answered = self.live.measures(relation.name, names)
                self.assertEqual(sorted(answered), sorted(names))
                for name in names:
                    expected = model.get(f"{metric.name}.{name}")
                    # A measure made of other measures is evaluated on the warehouse
                    # only: the model has no metric views.
                    if f"{metric.name}.{name}" not in model:
                        continue
                    compared += 1
                    got = answered[name]
                    if expected is None or got is None:
                        self.assertEqual(got, as_answered(expected), name)
                    else:
                        self.assertAlmostEqual(float(got), float(expected), places=4, msg=name)
        self.assertGreater(compared, 20)


def update_state(answer: Dict[str, Any]) -> str:
    return str(answer["update"]["state"])


def build_wheel() -> Path:
    """The wheel of this checkout, built as a release builds it."""
    out = Path(tempfile.mkdtemp(prefix="ardoq-sync-live-wheel-"))
    subprocess.run(  # noqa: S603 - the interpreter running the tests, on this checkout
        [sys.executable, "-m", "build", "--wheel", "--outdir", str(out), str(REPO_ROOT)],
        check=True,
        capture_output=True,
    )
    wheels = sorted(out.glob("*.whl"))
    assert len(wheels) == 1, wheels
    return wheels[0]


if __name__ == "__main__":
    unittest.main()
