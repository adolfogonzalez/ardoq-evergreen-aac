"""FinOps in the canonical model (ADR 0023): TBM cost rows are checked and
cleansed in Task 1, with explicit quarantine reasons, and Task 5 allocates each to
the entity that owns the spend, or keeps it unallocated, follows merges, and
publishes the current view and the governed metric view."""

import unittest
from datetime import datetime, timedelta, timezone
from typing import Any, Collection, Dict, List, Optional, cast
from unittest.mock import MagicMock

from _fakewarehouse import StatefulWarehouse
from _fakewarehouse_state import FakeVolume
from test_canonical_resolution_scenarios import DEFAULTS, SCHEMAS, run_id
from test_canonical_servicenow import ServiceNowScenario, cloud, snow, system
from test_manager import StubConnector, bare_manager

from ardoq_sync.canonical import finops
from ardoq_sync.canonical.finops import (
    AMOUNT,
    FINOPS_SUFFIX,
    FinOpsIngestor,
    finops_table,
    prepare_finops,
)
from ardoq_sync.canonical.genie_metric_views import METRIC_VIEW_FINOPS, finops_metric_view
from ardoq_sync.canonical.layout import CanonicalSchemas
from ardoq_sync.canonical.orchestrator import CanonicalStager
from ardoq_sync.canonical.statements import quoted, read_files_select
from ardoq_sync.canonical.survivorship import SurvivorshipPlan
from ardoq_sync.connectors.architecture_as_code import component_node_id
from ardoq_sync.connectors.servicenow_records import finops_row
from ardoq_sync.models import ResourceNode
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.sync.canonical_handoff import (
    SpilledRecords,
    finops_rows,
    release_finops,
    spill_finops,
)
from ardoq_sync.sync.tree_copy import read_tree
from ardoq_sync.utils.exceptions import IntegrationError
from ardoq_sync.utils.timeutils import utc_now

NOW = datetime(2026, 11, 1, 6, 0, tzinfo=timezone.utc)
RUN = run_id(0)


def cost(record_id: str = "c1", **fields: Optional[str]) -> Dict[str, Optional[str]]:
    row: Dict[str, Optional[str]] = {
        "record_id": record_id,
        "fiscal_period": "2026-10",
        "currency_code": "usd",
        "actual_cost": "120.5",
        "budget_cost": "100",
        "tbm_cost_pool": "Hardware",
        "tbm_tower": "Compute",
        "tbm_sub_tower": "Servers",
    }
    row.update(fields)
    return row


def reasons(rows: List[Dict[str, Any]]) -> Dict[str, str]:
    batch = prepare_finops("ServiceNow", RUN, rows, NOW)
    return {r["raw_record_id"] or "": r["failure_reason"] for r in batch.quarantine}


class TestChecks(unittest.TestCase):
    def test_a_good_row_is_cleansed_with_its_keys(self) -> None:
        batch = prepare_finops(
            "ServiceNow",
            RUN,
            [
                cost(
                    ci_sys_id="abc",
                    cloud_resource_id="arn:aws:ec2:eu-west-1:1:instance/I-0ABC",
                    dog_tag_apm="apm00001",
                    commitment_coverage_pct="62.5",
                )
            ],
            NOW,
        )
        (row,) = batch.clean
        self.assertEqual(batch.quarantine, [])
        self.assertEqual(row["currency_code"], "USD")
        self.assertEqual((row["actual_cost"], row["budget_cost"]), ("120.5000", "100.0000"))
        self.assertEqual(row["ci_record_id"], "servicenow-abc")
        self.assertEqual(row["cloud_resource_key"], "aws|i-0abc")
        self.assertEqual(row["dog_tag_apm"], "APM00001")
        self.assertEqual(row["commitment_coverage_pct"], 62.5)
        self.assertEqual(row["_ingest_batch_id"], RUN)

    def test_amounts_stay_exact_and_are_bounded_once_rounded(self) -> None:
        # A float lost cents above 2^40, and an amount just below
        # 10^15 rounded up to it and failed the whole batch on DECIMAL(19,4).
        batch = prepare_finops(
            "ServiceNow",
            RUN,
            [
                cost("exact", actual_cost="98765432101234.5678"),
                cost("edge", actual_cost="999999999999999.99995"),
                cost("below", actual_cost="999999999999999.9999"),
            ],
            NOW,
        )
        clean = {r["cost_record_id"]: r["actual_cost"] for r in batch.clean}
        self.assertEqual(clean, {"exact": "98765432101234.5678", "below": "999999999999999.9999"})
        self.assertEqual([r["raw_record_id"] for r in batch.quarantine], ["edge"])

    def test_decimal_columns_are_read_as_text_and_cast(self) -> None:
        select = read_files_select((("actual_cost", AMOUNT), ("name", "STRING")), {})
        self.assertIn("schema => 'actual_cost STRING, name STRING'", select)
        self.assertIn(f"CAST(actual_cost AS {AMOUNT}) AS actual_cost", select)

    def test_each_failed_check_names_its_reason(self) -> None:
        found = reasons(
            [
                cost("period", fiscal_period="October"),
                cost("currency", currency_code="dollars"),
                cost("missing", actual_cost=None),
                cost("nan", budget_cost="NaN"),
                cost("huge", actual_cost="1e16"),
                cost("coverage", commitment_coverage_pct="140"),
                cost("tower", tbm_tower=None),
                cost("pool", tbm_cost_pool=None, tbm_cost_sub_pool="Servers"),
                cost("apm", dog_tag_apm="APM1"),
                cost("trmp", dog_tag_trmp="TRMPX"),
                cost("long", cost_center="x" * 300),
                {"fiscal_period": "2026-10"},
            ]
        )
        self.assertEqual(
            found,
            {
                "period": finops.INVALID_FISCAL_PERIOD,
                "currency": finops.INVALID_CURRENCY,
                "missing": finops.INVALID_AMOUNT,
                "nan": finops.INVALID_AMOUNT,
                "huge": finops.INVALID_AMOUNT,
                "coverage": finops.INVALID_COVERAGE,
                "tower": finops.INVALID_TBM_TAXONOMY,
                "pool": finops.INVALID_TBM_TAXONOMY,
                "apm": finops.INVALID_DOG_TAG,
                "trmp": finops.INVALID_DOG_TAG,
                "long": "SCHEMA_EXPECTATION_FAILED",
                "": "MISSING_IDENTITY",
            },
        )
        self.assertTrue(set(found.values()) <= set(finops.FINOPS_FAILURE_REASONS))

    def test_every_fiscal_period_form_is_accepted(self) -> None:
        for period in ("2026-01", "2026-Q4", "FY2027-P13"):
            with self.subTest(period=period):
                self.assertEqual(reasons([cost(fiscal_period=period)]), {})

    def test_duplicates_collapse_or_are_all_quarantined(self) -> None:
        same = prepare_finops("ServiceNow", RUN, [cost(), cost()], NOW)
        self.assertEqual((len(same.clean), len(same.quarantine)), (1, 0))
        found = reasons([cost(), cost(actual_cost="7")])
        self.assertEqual(found, {"c1": "CONFLICTING_DUPLICATE"})

    def test_quarantine_rows_are_the_sources_finops(self) -> None:
        batch = prepare_finops("ServiceNow", RUN, [cost(currency_code=None), "junk"], NOW)
        self.assertEqual({r["source_id"] for r in batch.quarantine}, {f"ServiceNow{FINOPS_SUFFIX}"})
        self.assertEqual(batch.quarantine[1]["failure_reason"], "MALFORMED_RECORD")

    def test_the_connector_reads_amounts_and_keys_by_their_stored_value(self) -> None:
        row = finops_row(
            {
                "sys_id": {"value": "r1", "display_value": "r1"},
                "u_actual_cost": {"value": "1234.56", "display_value": "$1,234.56"},
                "ci_sys_id": {"value": "abc", "display_value": "web-01"},
                "tbm_tower": {"value": "t1", "display_value": "Compute"},
            }
        )
        self.assertEqual(
            (row["actual_cost"], row["ci_sys_id"], row["tbm_tower"]), ("1234.56", "abc", "Compute")
        )


class TestIngest(unittest.TestCase):
    def setUp(self) -> None:
        self.volume = FakeVolume()
        self.warehouse = StatefulWarehouse(SurvivorshipPlan(DEFAULTS))
        self.warehouse.volume = self.volume
        self.now = NOW
        self.ingestor = FinOpsIngestor(
            cast(SqlWarehouseClient, self.warehouse),
            cast(DatabricksStore, self.volume),
            "arch",
            SCHEMAS,
            clock=lambda: self.now,
        )
        self.ingestor._audit = MagicMock()
        self.table = finops_table("arch", SCHEMAS)
        self.quarantine = quoted("arch", SCHEMAS.silver_cleansed, "quarantine_items")

    def test_a_replay_replaces_the_runs_rows(self) -> None:
        rows = [cost(), cost("bad", fiscal_period="x")]
        self.assertTrue(self.ingestor.ingest("ServiceNow", RUN, rows).ok)
        result = self.ingestor.ingest("ServiceNow", RUN, rows)
        self.assertTrue(result.ok)
        self.assertEqual([r["cost_record_id"] for r in self.warehouse.rows(self.table)], ["c1"])
        self.assertEqual(len(self.warehouse.rows(self.quarantine)), 1)
        self.assertEqual((result.cleansed, result.quarantined), (1, 1))
        self.assertEqual(self.volume.files, {})

    def test_an_empty_run_clears_its_rows(self) -> None:
        self.ingestor.ingest("ServiceNow", RUN, [cost()])
        self.ingestor.ingest("ServiceNow", RUN, [])
        self.assertEqual(self.warehouse.rows(self.table), [])

    def test_a_source_the_model_does_not_accept_fails_validation(self) -> None:
        with self.assertLogs("ardoq_sync.canonical.finops.FinOpsIngestor", "ERROR"):
            result = self.ingestor.ingest("Nowhere", RUN, [cost()])
        self.assertEqual(result.failed_stage, "validate")

    def test_rows_are_kept_35_days_and_a_source_s_newest_batch_longer(self) -> None:
        self.ingestor.ingest("ServiceNow", RUN, [cost()])
        self.now = NOW + timedelta(days=36)
        # The source's only batch: its costs are what it says now, however old.
        self.assertEqual(self.ingestor.apply_retention(), 0)
        self.assertEqual(len(self.warehouse.rows(self.table)), 1)
        # An older batch left beside a newer one of the same source goes.
        stale = dict(self.warehouse.rows(self.table)[0])
        stale["_ingest_batch_id"] = "20200101T000000Z-0123abcd"
        stale["cost_record_id"] = "older"
        self.warehouse.rows(self.table).append(stale)
        self.assertEqual(self.ingestor.apply_retention(), 1)
        self.assertEqual(
            [row["_ingest_batch_id"] for row in self.warehouse.rows(self.table)], [RUN]
        )


class TestStaging(unittest.TestCase):
    def test_cost_rows_are_staged_beside_the_records(self) -> None:
        volume = FakeVolume()
        stager = CanonicalStager(cast(DatabricksStore, volume))
        staged = stager.stage(RUN, {"ServiceNow": [{"id": "a"}]}, {}, {"ServiceNow": [cost()]})
        self.assertEqual(staged, 2)
        self.assertEqual(
            sorted(p.rsplit("/", 1)[1] for p in volume.staged()),
            ["servicenow-finops.jsonl", "servicenow.jsonl"],
        )

    def test_the_sync_hands_over_the_rows_each_accepted_connector_read(self) -> None:
        good, failed = CostStub("ServiceNow", [cost()]), CostStub("Collibra", [cost("c2")])
        mgr = bare_manager([good, failed, StubConnector("Entrio")])
        mgr.state.failed_sources = {"Collibra"}
        self.assertEqual(mgr.handoff._canonical_finops(), {"ServiceNow": [cost()]})

    def test_cost_rows_wait_for_staging_on_disk_once_the_tree_is_built(self) -> None:
        # As a list they stayed in memory while every other source was read.
        rows = [cost(), cost("c2")]
        connector = CostStub("ServiceNow", list(rows))
        spill_finops(connector)
        kept = connector.last_finops_records
        assert isinstance(kept, SpilledRecords)
        self.assertEqual(list(kept), rows)
        # The rollup of a tree built again reads them from the file.
        self.assertEqual(finops_rows([connector]), {"ServiceNow": kept})
        spill_finops(connector)
        self.assertIs(connector.last_finops_records, kept)
        release_finops([connector, StubConnector("AWS")])
        with self.assertRaises(IntegrationError):
            list(kept)

    def test_a_connector_with_no_cost_rows_is_left_alone(self) -> None:
        empty, none = CostStub("ServiceNow", []), StubConnector("AWS")
        for connector in (empty, none):
            spill_finops(connector)
        self.assertEqual(empty.last_finops_records, [])
        self.assertEqual(finops_rows([empty, none]), {})

    def test_the_tree_source_s_rows_are_moved_when_its_tree_is_built(self) -> None:
        connector = CostStub("ServiceNow", [cost()])
        mgr = bare_manager([connector])
        mgr.state.extracted_records["ServiceNow"] = [{"id": "a"}]
        read_tree(mgr.state, connector)
        kept = connector.last_finops_records
        self.assertIsInstance(kept, SpilledRecords)
        mgr._release_run_data()
        self.assertEqual(connector.last_finops_records, [])
        # The file went with the run: dropping the connector's name for it frees nothing.
        with self.assertRaises(IntegrationError):
            list(kept)

    def test_the_rows_are_moved_as_soon_as_the_source_is_read(self) -> None:
        # Moved only when the tree was built, they were in memory for as long as the
        # other sources took to read.
        connector = CostStub("ServiceNow", [cost(), cost("c2")])
        mgr = bare_manager([connector])
        mgr._process_connector(connector, utc_now(), None, set(), {})
        kept = connector.last_finops_records
        assert isinstance(kept, SpilledRecords)
        self.assertEqual(list(kept), [cost(), cost("c2")])
        self.assertEqual(mgr.handoff._canonical_finops(), {"ServiceNow": kept})
        mgr._release_run_data()


class CostStub(StubConnector):
    """A connector that read TBM cost rows this run, as ServiceNow does."""

    def __init__(self, name: str, rows: List[Dict[str, Optional[str]]]) -> None:
        super().__init__(name)
        self.last_finops_records: Collection[Dict[str, Optional[str]]] = rows
        self.finops_read = False

    def resource_tree_from(self, data: List[Dict[str, Any]]) -> Optional[List[ResourceNode]]:
        return []

    def release_run_data(self) -> None:
        self.last_finops_records = []


class TestAllocation(unittest.TestCase):
    def setUp(self) -> None:
        self.scenario = ServiceNowScenario()
        self.records = {
            "ServiceNow": [
                snow("app", "BusinessApplication", dog_tag_apm="APM00001"),
                snow("pg", "TechnologyProduct", dog_tag_trmp="TRMP00007"),
                snow("vm", "cmdb_ci_vm_instance"),
            ],
            "AWS": [cloud("aws-i-0abc", "i-0abc")],
        }
        self.costs = [
            cost("ci", ci_sys_id="vm", dog_tag_apm="APM00001"),
            cost("arn", cloud_resource_id="arn:aws:ec2:eu-west-1:1:instance/i-0abc"),
            cost("apm", dog_tag_apm="APM00001"),
            cost("trmp", dog_tag_trmp="TRMP00007"),
            cost("orphan", dog_tag_apm="APM09999"),
        ]
        self.scenario.sync(0, self.records, {"ServiceNow": self.costs})

    def facts(self) -> Dict[str, Dict[str, Any]]:
        table = quoted("arch", SCHEMAS.gold, finops.FINOPS_FACT_TABLE)
        return {r["cost_record_id"]: r for r in self.scenario.warehouse.rows(table)}

    def test_each_row_goes_to_the_most_specific_owner_found(self) -> None:
        entity = self.scenario.entity
        facts = self.facts()
        self.assertEqual(
            {
                record: (f["allocation_method"], f["enterprise_entity_id"])
                for record, f in facts.items()
            },
            {
                "ci": (finops.CONFIGURATION_ITEM, entity("ServiceNow", "servicenow-vm")),
                "arn": (finops.CLOUD_RESOURCE, entity("AWS", "aws-i-0abc")),
                "apm": (finops.DOG_TAG_APM, entity("ServiceNow", "servicenow-app")),
                "trmp": (finops.DOG_TAG_TRMP, entity("ServiceNow", "servicenow-pg")),
                "orphan": (finops.UNALLOCATED, None),
            },
        )
        self.assertTrue(facts["orphan"]["is_unallocated"])
        self.assertFalse(facts["apm"]["is_unallocated"])

    def test_the_view_keeps_unallocated_rows(self) -> None:
        rows = {r["cost_record_id"]: r for r in self.scenario.warehouse.view_rows(_view())}
        self.assertEqual(set(rows), {"ci", "arn", "apm", "trmp", "orphan"})
        self.assertIsNone(rows["orphan"]["enterprise_entity_id"])

    def test_ai_spend_is_allocated_by_the_methods_every_cost_row_uses(self) -> None:
        # ADR 0030: an AI system's cost needs no method of its own.
        scenario = ServiceNowScenario()
        records = {
            "ServiceNow": [
                snow("bot", "cmdb_ci_appl_ai_application"),
                snow("model", "AIProductModel", dog_tag_trmp="TRMP00031"),
            ]
        }
        costs = [
            cost("bot", ci_sys_id="bot"),
            cost("model", dog_tag_trmp="TRMP00031"),
            cost("nothing"),
        ]
        scenario.sync(0, records, {"ServiceNow": costs})
        table = quoted("arch", SCHEMAS.gold, finops.FINOPS_FACT_TABLE)
        facts = {r["cost_record_id"]: r for r in scenario.warehouse.rows(table)}
        self.assertEqual(
            {
                name: (f["allocation_method"], f["enterprise_entity_id"])
                for name, f in facts.items()
            },
            {
                "bot": (finops.CONFIGURATION_ITEM, scenario.entity("ServiceNow", "servicenow-bot")),
                "model": (finops.DOG_TAG_TRMP, scenario.entity("ServiceNow", "servicenow-model")),
                "nothing": (finops.UNALLOCATED, None),
            },
        )
        self.assertTrue(facts["nothing"]["is_unallocated"])

    def test_a_merge_moves_the_cost_to_the_survivor(self) -> None:
        app = self.scenario.entity("ServiceNow", "servicenow-app")
        self.records["ArchitectureAsCode"] = [system("orders", dog_tag_apm="APM00001")]
        self.scenario.sync(1, self.records, {"ServiceNow": self.costs})
        survivor = self.scenario.entity("ServiceNow", "servicenow-app")
        self.assertEqual(
            survivor, self.scenario.entity("ArchitectureAsCode", component_node_id("orders"))
        )
        self.assertEqual(self.facts()["apm"]["enterprise_entity_id"], survivor)
        current = {r["cost_record_id"]: r for r in self.scenario.warehouse.view_rows(_view())}
        self.assertEqual(current["apm"]["enterprise_entity_id"], survivor)
        self.assertIn(app, (survivor, self.facts()["apm"]["original_enterprise_entity_id"]))

    def test_a_split_moves_past_costs_with_the_record_they_were_allocated_through(
        self,
    ) -> None:
        # A cost no run delivers again kept the entity it had
        # before a steward split the record it was allocated through away.
        scenario = ServiceNowScenario()
        element = component_node_id("orders")
        records: Dict[str, List[Any]] = {
            "ArchitectureAsCode": [system("orders", dog_tag_apm="APM00001")]
        }
        scenario.sync(0, records)
        older = scenario.entity("ArchitectureAsCode", element)
        # The application joins the older element's entity, and its cost with it.
        records["ServiceNow"] = [snow("app", "BusinessApplication", dog_tag_apm="APM00001")]
        scenario.sync(1, records, {"ServiceNow": [cost("apm", dog_tag_apm="APM00001")]})
        self.assertEqual(scenario.entity("ServiceNow", "servicenow-app"), older)
        table = quoted("arch", SCHEMAS.gold, finops.FINOPS_FACT_TABLE)
        (fact,) = scenario.warehouse.rows(table)
        self.assertEqual(fact["enterprise_entity_id"], older)
        self.assertEqual(fact["allocated_source_record_id"], "servicenow-app")
        scenario.table(SCHEMAS.silver_identity, "entity_match_exclusions").append(
            {
                "node_id_a": f"ArchitectureAsCode:{element}",
                "node_id_b": "ServiceNow:servicenow-app",
                "reason": "Different systems",
                "excluded_by": "steward@example.com",
                "excluded_at": "2026-01-01T00:00:00+00:00",
            }
        )
        # The next batch no longer holds the cost: it is a past cost, reconciled only.
        scenario.sync(2, records, {"ServiceNow": [cost("later", dog_tag_apm="APM09999")]})
        app = scenario.entity("ServiceNow", "servicenow-app")
        self.assertEqual(scenario.entity("ArchitectureAsCode", element), older)
        self.assertNotEqual(app, older)
        fact = {r["cost_record_id"]: r for r in scenario.warehouse.rows(table)}["apm"]
        self.assertEqual(fact["batch_id"], run_id(1))
        self.assertEqual(fact["enterprise_entity_id"], app)
        self.assertEqual(fact["original_enterprise_entity_id"], older)
        current = {r["cost_record_id"]: r for r in scenario.warehouse.view_rows(_view())}
        self.assertEqual(current["apm"]["enterprise_entity_id"], app)

    def test_a_fact_written_before_the_record_was_kept_is_backfilled(self) -> None:
        table = quoted("arch", SCHEMAS.gold, finops.FINOPS_FACT_TABLE)
        for fact in self.scenario.warehouse.rows(table):
            fact.update(allocated_source_system=None, allocated_source_record_id=None)
        self.scenario.sync(1, self.records, {})
        facts = self.facts()
        self.assertEqual(facts["apm"]["allocated_source_record_id"], "servicenow-app")
        self.assertEqual(facts["ci"]["allocated_source_record_id"], "servicenow-vm")
        self.assertIsNone(facts["orphan"]["allocated_source_record_id"])

    def test_a_derived_row_is_allocated_as_any_cost_row_is(self) -> None:
        derived = [
            cost("sam-entitlement-e1", ci_sys_id="vm"),
            cost("sam-trueup-pg-USD", ci_sys_id="pg"),
            cost("ham-contract-k1"),
        ]
        self.scenario.sync(1, self.records, {"ServiceNow": [*self.costs, *derived]})
        entity = self.scenario.entity
        facts = self.facts()
        self.assertEqual(
            {
                record: (facts[record]["allocation_method"], facts[record]["enterprise_entity_id"])
                for record in ("sam-entitlement-e1", "sam-trueup-pg-USD", "ham-contract-k1")
            },
            {
                "sam-entitlement-e1": (
                    finops.CONFIGURATION_ITEM,
                    entity("ServiceNow", "servicenow-vm"),
                ),
                "sam-trueup-pg-USD": (
                    finops.CONFIGURATION_ITEM,
                    entity("ServiceNow", "servicenow-pg"),
                ),
                "ham-contract-k1": (finops.UNALLOCATED, None),
            },
        )

    def test_a_derived_row_the_newest_cost_read_no_longer_states_is_dropped(self) -> None:
        # A derived row is the position as ServiceNow holds it now: once a TBM table
        # is the record of spend, or the true-up is settled, the row must not stay
        # to be counted beside what replaced it.
        derived = [cost("sam-entitlement-e1", ci_sys_id="vm"), cost("ham-contract-k1")]
        self.scenario.sync(1, self.records, {"ServiceNow": [*self.costs, *derived]})
        self.scenario.sync(2, self.records, {"ServiceNow": [self.costs[0]]})
        facts = self.facts()
        self.assertFalse([record for record in facts if record.startswith(("sam-", "ham-"))])
        # A TBM row the newest read left out says nothing: it stays until it ages out.
        self.assertEqual(set(facts), {"ci", "arn", "apm", "trmp", "orphan"})

    def test_a_derived_row_stays_when_no_cost_read_followed(self) -> None:
        derived = [cost("sam-entitlement-e1", ci_sys_id="vm")]
        self.scenario.sync(1, self.records, {"ServiceNow": [*self.costs, *derived]})
        self.scenario.sync(2, self.records, {})
        self.assertIn("sam-entitlement-e1", self.facts())

    def test_a_row_no_run_reports_for_400_days_is_dropped(self) -> None:
        self.scenario.sync(401, self.records, {})
        self.assertEqual(self.facts(), {})


def _view() -> str:
    return quoted("arch", SCHEMAS.gold, finops.VIEW_FINOPS_CURRENT)


class TestMetricView(unittest.TestCase):
    def test_amounts_are_summed_per_currency_and_unallocated_spend_is_measured(self) -> None:
        relation, view = finops_metric_view("arch", CanonicalSchemas())
        self.assertEqual(relation.name, METRIC_VIEW_FINOPS)
        self.assertEqual(view.source.name, finops.VIEW_FINOPS_CURRENT)
        self.assertEqual(view.dimensions[0].name, "currency_code")
        measures = {m.name: m.expr for m in view.measures}
        self.assertEqual(
            measures["unallocated_spend"], "SUM(actual_cost) FILTER (WHERE is_unallocated)"
        )
        self.assertEqual(
            measures["unallocated_share"],
            "try_divide(MEASURE(unallocated_spend), MEASURE(actual_spend))",
        )
        self.assertIn("currency_code", view.comment)


if __name__ == "__main__":
    unittest.main()
