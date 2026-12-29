"""The Gold views of cloud security findings, run on the five tasks (ADR 0048).

The records are the ones the sync stages: a tree stamped by the findings code,
loaded by the real tasks into DuckDB, and read back through the views' own SQL.
"""

import json
import logging
import unittest
from datetime import date, datetime, timedelta
from typing import Any, Callable, Dict, List, Optional, Sequence, cast

from _testsupport import FakeFlags, make_node
from test_canonical_resolution_scenarios import SCHEMAS, START, Records, Scenario, run_id
from test_canonical_servicenow import cloud, snow

from ardoq_sync.canonical import security_findings_views as views
from ardoq_sync.canonical.application_build_views import ApplicationBuildViews
from ardoq_sync.canonical.architecture_decisions_views import ArchitectureDecisionsViews
from ardoq_sync.canonical.architecture_findings_views import ArchitectureFindingsViews
from ardoq_sync.canonical.bronze_silver import BronzeSilverIngestor
from ardoq_sync.canonical.cloud_network_views import CloudNetworkViews
from ardoq_sync.canonical.data_flow_views import DataFlowViews
from ardoq_sync.canonical.data_quality import (
    DATA_QUALITY_VIEWS,
    VIEW_DQ_QUARANTINE,
    GoldDataQuality,
)
from ardoq_sync.canonical.design_consistency_views import DesignConsistencyViews
from ardoq_sync.canonical.dq_exceptions import VIEW_DQ_EXCEPTIONS
from ardoq_sync.canonical.entity_records_views import EntityRecordsViews
from ardoq_sync.canonical.finops import FinOpsIngestor
from ardoq_sync.canonical.genie_metric_views import canonical_metric_views
from ardoq_sync.canonical.gold_reconciliation import (
    GOLD_VIEWS,
    VIEW_ENTITY_CURRENT,
    VIEW_RELATIONSHIPS_CURRENT,
    GoldReconciler,
)
from ardoq_sync.canonical.hosting_exposure_views import HostingExposureViews
from ardoq_sync.canonical.identity_resolution import IdentityResolver
from ardoq_sync.canonical.identity_tables import CANONICAL_ENTITY_TABLE
from ardoq_sync.canonical.impact_coverage_views import ImpactCoverageViews
from ardoq_sync.canonical.layout import EXECUTION_SYNC, CanonicalSchemas
from ardoq_sync.canonical.messaging_views import MessagingViews
from ardoq_sync.canonical.name_normalisation import NameNormalisationViews
from ardoq_sync.canonical.orchestrator import CanonicalPipelineOrchestrator, DerivedChain
from ardoq_sync.canonical.scorecard_capability_views import ScorecardCapabilityViews
from ardoq_sync.canonical.site_rotation import EvidenceStore, SiteRotationLedger
from ardoq_sync.canonical.statements import CreatedTables, quoted
from ardoq_sync.canonical.stored_rows import StoredRows
from ardoq_sync.canonical.stored_views import STORED_VIEWS
from ardoq_sync.canonical.survivorship import CanonicalSurvivorship
from ardoq_sync.canonical.tombstone import CanonicalTombstoneSynchronizer
from ardoq_sync.canonical.vmware_guest_views import VMwareGuestViews
from ardoq_sync.models import ResourceNode
from ardoq_sync.registries import RegistryManager
from ardoq_sync.security_findings import catalog
from ardoq_sync.security_findings.attach import with_findings
from ardoq_sync.security_findings.readers import FindingsUnavailable
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.utils.exceptions import ValidationError
from ardoq_sync.utils.flag_keys import FF_FEATURE_CLOUD_SECURITY_FINDINGS

LOG = logging.getLogger("tests.security_findings_views")
ON = FakeFlags(**{FF_FEATURE_CLOUD_SECURITY_FINDINGS: True})
DEFAULTS = RegistryManager.DEFAULT_CANONICAL_SURVIVORSHIP_REGISTRY
APPLICATION = "APM00042"


def tree(buckets: Sequence[int]) -> List[ResourceNode]:
    nodes = [
        make_node("aws-us-east-1", "AWS (us-east-1)", 0, "AWS", resource_type="AWSAccount"),
        make_node(
            "type", "AWS-S3-Bucket", 1, "AWS", parent_id="aws-us-east-1", resource_type="AWS-S3"
        ),
    ]
    nodes += [
        make_node(
            f"b{n}",
            f"bucket-{n}",
            2,
            "AWS",
            parent_id="type",
            resource_type="AWS-S3-Bucket",
            extra_fields={"identifier": f"bucket-{n}", "dog_tag_apm": APPLICATION},
        )
        for n in buckets
    ]
    return nodes


def finding(bucket: int, control: int, severity: str = "HIGH") -> Dict[str, Any]:
    return {
        "Id": f"f-{bucket}-{control}",
        "Title": "never the name",
        "GeneratorId": f"control-{control}",
        "Severity": {"Label": severity},
        "Workflow": {"Status": "NEW"},
        "RecordState": "ACTIVE",
        "FirstObservedAt": "2026-12-01T10:00:00Z",
        "UpdatedAt": "2026-12-10T10:00:00Z",
        "Resources": [{"Id": f"arn:aws:s3:::bucket-{bucket}"}],
    }


def read_tree(
    buckets: Sequence[int], records: Any, flags: Any = ON, day: int = 0
) -> List[ResourceNode]:
    """A tree as the AWS connector hands it to the run, findings and all."""

    def read(mapping: Any) -> List[object]:
        if isinstance(records, Exception):
            raise records
        return list(records)

    today = date(2026, 12, 18) + timedelta(days=day)
    return with_findings("aws", tree(buckets), flags, LOG, read, today=today)


def gold_tasks(
    client: SqlWarehouseClient,
    store: DatabricksStore,
    catalog: str,
    schemas: CanonicalSchemas,
    clock: Callable[[], datetime],
    resolver: Optional[IdentityResolver] = None,
    evidence: Optional[EvidenceStore] = None,
    signing_key: Optional[str] = None,
) -> CanonicalPipelineOrchestrator:
    """The five tasks with Task 5's views chained as the canonical job chains them
    (``canonical_orchestrator``): the rotation ledger's, the findings views, the
    name views, the network view, the messaging view and the VMware guest views,
    then data quality over them, and the metric views. On any warehouse and
    volume: the stateful model here, a real warehouse in the live suite. The
    rotation ledger records a batch only when it can sign its evidence, so it
    stays empty unless
    ``evidence`` and ``signing_key`` are given."""
    ledger = SiteRotationLedger(client, catalog, schemas, evidence, signing_key)
    # One record of the tables created, shared as the orchestrator shares its
    # own; and the cost rows read by the clock of the estate like every other
    # reading, so that two back ends that hold one estate date it alike.
    created = CreatedTables()
    return CanonicalPipelineOrchestrator(
        client,
        store,
        catalog,
        schemas,
        ingestor=BronzeSilverIngestor(client, store, catalog, schemas, clock=clock),
        resolver=resolver
        or IdentityResolver(
            client,
            store,
            catalog,
            schemas,
            RegistryManager.DEFAULT_CANONICAL_MATCH_REGISTRY,
            clock=clock,
        ),
        tombstones=CanonicalTombstoneSynchronizer(client, store, catalog, schemas, clock=clock),
        survivorship=CanonicalSurvivorship(client, catalog, schemas, DEFAULTS, clock=clock),
        gold=GoldReconciler(
            client,
            catalog,
            schemas,
            clock=clock,
            metric_views=canonical_metric_views,
            derived=DerivedChain(
                ledger,
                views.SecurityFindingsViews(catalog, schemas),
                NameNormalisationViews(catalog, schemas),
                CloudNetworkViews(catalog, schemas),
                MessagingViews(catalog, schemas),
                VMwareGuestViews(catalog, schemas),
                DataFlowViews(catalog, schemas),
                ApplicationBuildViews(catalog, schemas),
                HostingExposureViews(catalog, schemas),
                ArchitectureFindingsViews(catalog, schemas),
                ArchitectureDecisionsViews(catalog, schemas),
                ScorecardCapabilityViews(catalog, schemas),
                ImpactCoverageViews(client, catalog, schemas),
                DesignConsistencyViews(catalog, schemas),
                EntityRecordsViews(catalog, schemas),
                GoldDataQuality(client, catalog, schemas, evidence, signing_key, rotation=True),
            ),
            stored=StoredRows(client, catalog, schemas, STORED_VIEWS),
            ledger=ledger,
        ),
        execution=EXECUTION_SYNC,
        finops=FinOpsIngestor(client, store, catalog, schemas, clock=clock, created=created),
        created=created,
    )


# What the live suite and its model run, step by step: the same estate first with
# the findings off, then on, then after one finding closed and a bucket went. An
# application and a workload it runs give the rotation views something to say.
WORKLOAD_APPLICATION = "APM00007"
STEPS = 3


def step_batches(step: int) -> Dict[str, List[object]]:
    workload = cloud(
        "w1",
        "i-w1",
        dog_tag_apm=WORKLOAD_APPLICATION,
        active_state="active",
        hosting_site="eu-west-1",
    )
    application = snow(
        "app-w1",
        "BusinessApplication",
        dog_tag_apm=WORKLOAD_APPLICATION,
        csdm_class="Business Application",
        application_criticality="TIER_1",
    )
    trees = {
        0: read_tree((0, 1), WITH_A_LOW_ONE, flags=FakeFlags()),
        1: read_tree((0, 1), WITH_A_LOW_ONE),
        2: read_tree((0,), [finding(0, 0)], day=1),
    }
    return {"AWS": [*trees[step], workload], "ServiceNow": [application]}


class FindingsScenario(Scenario):
    """The five tasks, with the findings views among Task 5's derived views."""

    def sync(self, run: int, batches: Records, finops: Optional[Records] = None) -> None:
        self.now = START + timedelta(days=run)
        client = cast(SqlWarehouseClient, self.warehouse)
        store = cast(DatabricksStore, self.volume)
        self.resolver = IdentityResolver(
            client, store, "arch", SCHEMAS, self.match_registry, clock=self.clock
        )
        orchestrator = gold_tasks(client, store, "arch", SCHEMAS, self.clock, self.resolver)
        outcome = orchestrator.publish(run_id(run), batches, finops=finops)
        assert outcome.ok, outcome

    def findings(self) -> Dict[str, Dict[str, Any]]:
        name = quoted("arch", SCHEMAS.gold, views.VIEW_FINDINGS_CURRENT)
        return {r["finding_name"]: r for r in self.warehouse.view_rows(name)}

    def counts(self) -> Dict[str, Dict[str, Any]]:
        name = quoted("arch", SCHEMAS.gold, views.VIEW_FINDING_COUNTS_CURRENT)
        return {r["resource_name"]: r for r in self.warehouse.view_rows(name)}

    def gold(self, view: str) -> List[Dict[str, Any]]:
        return self.warehouse.view_rows(quoted("arch", SCHEMAS.gold, view))

    def measures(self) -> Dict[str, Any]:
        """Every plain measure of every metric view whose source this scenario
        refreshes, evaluated over that source with the view's own filter."""
        found: Dict[str, Any] = {}
        for _, metric in canonical_metric_views("arch", SCHEMAS):
            if metric.source.quoted not in self.warehouse.views:
                continue
            self.gold(metric.source.name)
            for measure in metric.measures:
                if "MEASURE(" in measure.expr.upper():
                    continue
                found[f"{metric.name}.{measure.name}"] = self.warehouse.execute(
                    f"SELECT {measure.expr} FROM {metric.source.quoted} "  # noqa: S608
                    f"WHERE {metric.filter or 'true'}"
                )[0][0]
        return found

    def statuses(self) -> Dict[str, str]:
        return {
            str(r["canonical_name"]): str(r["current_record_status"])
            for r in self.gold(VIEW_ENTITY_CURRENT)
        }

    def cleansed_findings(self) -> List[str]:
        return sorted(
            r["natural_name"]
            for r in self.table(SCHEMAS.silver_cleansed, "aws_clean")
            if r["entity_type"] == "securityfinding"
        )


# Four the sync publishes as records, and a low one it only counts.
ALL_FOUR = [finding(0, 0), finding(0, 1), finding(1, 0), finding(1, 1)]
WITH_A_LOW_ONE = [*ALL_FOUR, finding(0, 2, "LOW")]


class TestTheViewsOverOneRead(unittest.TestCase):
    scenario: FindingsScenario

    @classmethod
    def setUpClass(cls) -> None:
        cls.scenario = FindingsScenario()
        cls.scenario.sync(0, {"AWS": read_tree((0, 1), WITH_A_LOW_ONE)})

    def test_each_finding_is_a_row_with_its_fields_and_its_resource(self) -> None:
        rows = self.scenario.findings()
        self.assertEqual(len(rows), 4)
        row = rows["control-0 on bucket-0"]
        self.assertEqual(tuple(row), views.VIEW_FINDINGS_COLUMNS)
        self.assertEqual(
            {name: str(value) for name, value in row.items()},
            {
                "finding_source_record_id": row["finding_source_record_id"],
                "finding_name": "control-0 on bucket-0",
                "finding_severity": "High",
                "finding_status": "Open",
                "finding_standard": "None",
                "finding_control": "control-0",
                "finding_first_seen": "2026-12-01",
                "finding_last_seen": "2026-12-10",
                "finding_age_days": "17",
                "security_findings_service": "AWS Security Hub",
                "provider": "AWS",
                "resource_source_record_id": "b0",
                "resource_name": "bucket-0",
                "resource_type": "aws-s3-bucket",
                "dog_tag_apm": APPLICATION,
                "dog_tag_trmp": "None",
                # The resource's own status: whether this list is all of them.
                "security_findings_status": "Reported",
                "batch_id": run_id(0),
            },
        )
        self.assertEqual(row["finding_age_days"], 17)
        self.assertTrue(row["finding_source_record_id"].startswith("b0#finding-"))

    def test_each_resource_asked_about_is_a_row_with_its_counts(self) -> None:
        rows = self.scenario.counts()
        # The type folder is no resource a finding can name, and holds no count.
        self.assertEqual(sorted(rows), ["AWS (us-east-1)", "bucket-0", "bucket-1"])
        row = rows["bucket-0"]
        self.assertEqual(tuple(row), views.VIEW_FINDING_COUNTS_COLUMNS)
        self.assertEqual(
            {name: row[name] for name in views.VIEW_FINDING_COUNTS_COLUMNS},
            {
                "provider": "AWS",
                "resource_source_record_id": "b0",
                "resource_name": "bucket-0",
                "resource_type": "aws-s3-bucket",
                "dog_tag_apm": APPLICATION,
                "dog_tag_trmp": None,
                "security_findings_status": "Reported",
                "security_findings_service": "AWS Security Hub",
                "security_findings_open": 3,
                "security_findings_critical": 0,
                "security_findings_high": 2,
                "security_findings_medium": 0,
                "security_findings_low": 1,
                "security_findings_unknown": 0,
                "security_highest_severity": "High",
                "security_oldest_open_finding_days": 17,
                "security_findings_unmatched": None,
                "security_secure_score_percent": None,
                "batch_id": run_id(0),
            },
        )
        self.assertEqual(rows["AWS (us-east-1)"]["security_findings_unmatched"], 0)

    def test_the_two_views_join_on_the_resource(self) -> None:
        counts = {r["resource_source_record_id"]: r for r in self.scenario.counts().values()}
        for row in self.scenario.findings().values():
            resource = counts[row["resource_source_record_id"]]
            self.assertEqual(resource["resource_name"], row["resource_name"])
            self.assertEqual(resource["dog_tag_apm"], row["dog_tag_apm"])

    def test_a_finding_published_only_as_a_count_is_no_row(self) -> None:
        self.assertNotIn("control-2 on bucket-0", self.scenario.findings())
        self.assertEqual(self.scenario.counts()["bucket-0"]["security_findings_low"], 1)

    def test_a_finding_is_an_entity_of_its_own_and_merged_into_no_resource(self) -> None:
        entities = self.scenario.table(SCHEMAS.silver_canonical, CANONICAL_ENTITY_TABLE)
        found = [e for e in entities if str(e["entity_type"]).lower() == "securityfinding"]
        self.assertEqual(len(found), 4)
        for entity in found:
            self.assertEqual(entity["contributing_sources"], ["AWS"])
        buckets = [e for e in entities if e["canonical_name"] in ("bucket-0", "bucket-1")]
        self.assertEqual(len(buckets), 2)


class TestOnlyTheNewestWholeRead(unittest.TestCase):
    def test_a_finding_that_closed_stays_in_the_cleansed_table_and_leaves_the_views(self) -> None:
        scenario = FindingsScenario()
        scenario.sync(0, {"AWS": read_tree((0, 1), WITH_A_LOW_ONE)})
        self.assertEqual(len(scenario.findings()), 4)
        # One finding on bucket-0 closes, and bucket-1 goes with both of its own.
        scenario.sync(1, {"AWS": read_tree((0,), [finding(0, 0)], day=1)})
        self.assertEqual(len(scenario.cleansed_findings()), 4)
        rows = scenario.findings()
        self.assertEqual(sorted(rows), ["control-0 on bucket-0"])
        self.assertEqual(rows["control-0 on bucket-0"]["batch_id"], run_id(1))
        self.assertEqual(rows["control-0 on bucket-0"]["finding_age_days"], 18)
        counts = scenario.counts()
        self.assertNotIn("bucket-1", counts)
        self.assertEqual(counts["bucket-0"]["security_findings_open"], 1)
        self.assertEqual(counts["bucket-0"]["security_findings_low"], 0)
        self.assertEqual(counts["bucket-0"]["security_findings_high"], 1)

    def test_every_finding_closing_leaves_no_row_and_a_count_of_none(self) -> None:
        scenario = FindingsScenario()
        scenario.sync(0, {"AWS": read_tree((0,), [finding(0, 0)])})
        scenario.sync(1, {"AWS": read_tree((0,), [])})
        self.assertEqual(scenario.findings(), {})
        self.assertEqual(scenario.counts()["bucket-0"]["security_findings_open"], 0)
        self.assertEqual(scenario.counts()["bucket-0"]["security_findings_status"], "Reported")

    def test_a_run_that_stages_no_tree_of_the_cloud_leaves_its_last_whole_read(self) -> None:
        scenario = FindingsScenario()
        scenario.sync(0, {"AWS": read_tree((0,), [finding(0, 0)])})
        # Held back by a breaker: the sync stages nothing for the source.
        scenario.sync(1, {"Azure": [make_node("vm", "vm-1", 2, "Azure", resource_type="vm")]})
        self.assertEqual(sorted(scenario.findings()), ["control-0 on bucket-0"])
        self.assertEqual(scenario.counts()["bucket-0"]["batch_id"], run_id(0))

    def test_a_service_that_did_not_answer_shows_no_finding_and_says_not_reported(self) -> None:
        scenario = FindingsScenario()
        scenario.sync(0, {"AWS": read_tree((0,), [finding(0, 0)])})
        with self.assertLogs(LOG, "WARNING"):
            refused = read_tree((0,), FindingsUnavailable("AccessDeniedException"))
        scenario.sync(1, {"AWS": refused})
        self.assertEqual(scenario.findings(), {})
        row = scenario.counts()["bucket-0"]
        self.assertEqual(row["security_findings_status"], "Not reported")
        self.assertIsNone(row["security_findings_open"])


class TestTheFlagOff(unittest.TestCase):
    def test_the_views_are_made_and_return_no_row(self) -> None:
        scenario = FindingsScenario()
        scenario.sync(0, {"AWS": read_tree((0, 1), ALL_FOUR, flags=FakeFlags())})
        for name in views.SECURITY_FINDINGS_VIEWS:
            self.assertIn(quoted("arch", SCHEMAS.gold, name), scenario.warehouse.views)
        self.assertEqual(scenario.findings(), {})
        self.assertEqual(scenario.counts(), {})
        self.assertEqual(scenario.cleansed_findings(), [])

    def test_the_views_are_empty_before_any_cloud_is_read(self) -> None:
        scenario = FindingsScenario()
        scenario.sync(0, {"VMware": [make_node("vm", "vm-1", 2, "VMware", resource_type="vm")]})
        self.assertEqual(scenario.findings(), {})
        self.assertEqual(scenario.counts(), {})


def _sorted(rows: List[Dict[str, Any]]) -> List[str]:
    return sorted(json.dumps(row, default=str, sort_keys=True) for row in rows)


class TestTheEstateIsCountedAsBefore(unittest.TestCase):
    """The same read with the findings on and off: what an architect reads as the
    estate, its quality and its exceptions is the same either way."""

    on: FindingsScenario
    off: FindingsScenario

    @classmethod
    def setUpClass(cls) -> None:
        cls.on, cls.off = FindingsScenario(), FindingsScenario()
        # The low finding adds no record, so the resources' own content differs
        # only in the fields the findings stamp, which no existing view reads.
        cls.on.sync(0, {"AWS": read_tree((0, 1), WITH_A_LOW_ONE)})
        cls.off.sync(0, {"AWS": read_tree((0, 1), WITH_A_LOW_ONE, flags=FakeFlags())})

    def test_every_other_gold_view_and_data_quality_view_holds_the_same_rows(self) -> None:
        apart = {VIEW_ENTITY_CURRENT, VIEW_RELATIONSHIPS_CURRENT}
        for name in (*GOLD_VIEWS, *DATA_QUALITY_VIEWS):
            if name in apart:
                continue
            with self.subTest(view=name):
                self.assertEqual(_sorted(self.on.gold(name)), _sorted(self.off.gold(name)))

    def test_the_views_are_not_empty_where_the_estate_has_something_to_say(self) -> None:
        said = [name for name in DATA_QUALITY_VIEWS if name != VIEW_DQ_QUARANTINE]
        self.assertLess(len(said), len(DATA_QUALITY_VIEWS))
        for name in said:
            with self.subTest(view=name):
                self.assertTrue(self.off.gold(name))

    def test_no_exception_is_raised_on_a_finding(self) -> None:
        # Each finding copies the application tag of its bucket, and no Business
        # Application holds that tag: the buckets are reported, the findings never.
        raised = self.on.gold(VIEW_DQ_EXCEPTIONS)
        self.assertIn("ORPHAN_APM_DOG_TAG", {r["anomaly_code"] for r in raised})
        self.assertFalse([r for r in raised if " on bucket-" in str(r["canonical_name"])])

    def test_every_measure_of_every_metric_view_is_the_same(self) -> None:
        on, off = self.on.measures(), self.off.measures()
        self.assertGreater(len(on), 20)
        self.assertEqual(on, off)
        self.assertEqual(str(on["mv_estate_and_provenance_health.entities"]), "4")

    def test_the_entity_view_gains_the_findings_and_nothing_else(self) -> None:
        on, off = self.on.gold(VIEW_ENTITY_CURRENT), self.off.gold(VIEW_ENTITY_CURRENT)
        extra = [r for r in on if str(r["entity_type"]).lower() == "securityfinding"]
        self.assertEqual(len(extra), 4)
        self.assertEqual(len(on) - len(extra), len(off))
        self.assertEqual(
            sorted(r["canonical_name"] for r in on if r not in extra),
            sorted(r["canonical_name"] for r in off),
        )

    def test_the_relationship_view_gains_each_finding_under_its_resource_only(self) -> None:
        on = self.on.gold(VIEW_RELATIONSHIPS_CURRENT)
        off = self.off.gold(VIEW_RELATIONSHIPS_CURRENT)
        self.assertEqual(len(on), len(off) + 4)
        self.assertEqual({r["relationship_type"] for r in on}, {"CONTAINS"})


class TestAFindingThatClosedEndsAsAnyRecordThatWent(unittest.TestCase):
    def test_its_entity_goes_stale_with_the_resource_that_went_the_same_day(self) -> None:
        scenario = FindingsScenario()
        scenario.sync(0, {"AWS": read_tree((0, 1), ALL_FOUR)})
        closed, gone, still = "control-1 on bucket-0", "bucket-1", "control-0 on bucket-0"
        # The finding closes and bucket-1 goes in the same read.
        after = {"AWS": read_tree((0,), [finding(0, 0)], day=1)}
        scenario.sync(1, after)
        scenario.sync(6, after)
        statuses = scenario.statuses()
        self.assertEqual((statuses[closed], statuses[gone]), ("ACTIVE", "ACTIVE"))
        scenario.sync(7, after)
        statuses = scenario.statuses()
        self.assertEqual((statuses[closed], statuses[gone]), ("STALE", "STALE"))
        self.assertEqual(statuses["control-0 on bucket-1"], "STALE")
        self.assertEqual((statuses[still], statuses["bucket-0"]), ("ACTIVE", "ACTIVE"))
        self.assertEqual(sorted(scenario.findings()), [still])
        # A stale finding is counted in no measure of the estate, stale ones included.
        measures = scenario.measures()
        self.assertEqual(str(measures["mv_estate_and_provenance_health.stale_entities"]), "1")
        self.assertEqual(str(measures["mv_estate_and_provenance_health.entities"]), "4")


class TestTheDefinitions(unittest.TestCase):
    def test_every_published_field_is_a_described_column(self) -> None:
        for name in catalog.FINDING_ATTRIBUTES:
            self.assertIn(name, views.VIEW_FINDINGS_COLUMNS)
        for name in catalog.RESOURCE_ATTRIBUTES:
            self.assertIn(name, views.VIEW_FINDING_COUNTS_COLUMNS)
        described = {
            views.VIEW_FINDINGS_CURRENT: views.VIEW_FINDINGS_COLUMNS,
            views.VIEW_FINDING_COUNTS_CURRENT: views.VIEW_FINDING_COUNTS_COLUMNS,
        }
        for name, columns in described.items():
            self.assertEqual(tuple(c for c, _ in views.VIEW_SEMANTICS[name].columns), columns)

    def test_the_views_are_in_the_gold_schema_and_own_no_table(self) -> None:
        made = views.SecurityFindingsViews("arch", SCHEMAS)
        self.assertEqual(made.tables(), ())
        self.assertEqual(
            [(r.schema, r.name) for r, _, _ in made.views()],
            [(SCHEMAS.gold, name) for name in views.SECURITY_FINDINGS_VIEWS],
        )
        made.materialise()
        made.evaluate(run_id(0))

    def test_a_name_that_is_no_identifier_is_refused(self) -> None:
        with self.assertRaises(ValidationError):
            views.view_bodies("arch`; DROP", SCHEMAS)
        with self.assertRaises(ValidationError):
            views.SecurityFindingsViews("arch", CanonicalSchemas(gold="gold; --"))

    def test_the_bodies_take_no_parameter_and_read_every_cloud(self) -> None:
        for body in views.view_bodies("arch", SCHEMAS).values():
            self.assertNotIn(":", body.replace("'$.", ""))
            for token in views.FINDING_SOURCE_TOKENS:
                self.assertIn(f"`{token}_clean`", body)


if __name__ == "__main__":
    unittest.main()
