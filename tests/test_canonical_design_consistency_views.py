"""The Gold view of the designs against what runs, run on the five tasks (ADR 0065).

The records are the ones the sync stages: a design tree the comparison stamped,
loaded by the real tasks into DuckDB, and read back through the view's own SQL.
"""

import unittest
from datetime import timedelta
from typing import Any, Dict, List, Mapping, Optional, cast

from _testsupport import make_node
from test_canonical_resolution_scenarios import SCHEMAS, START, Records, Scenario, run_id

from ardoq_sync import lucid_design_attributes as design
from ardoq_sync.architecture import design_consistency as consistency
from ardoq_sync.canonical import classification
from ardoq_sync.canonical import design_consistency_views as views
from ardoq_sync.canonical.bronze_silver import BronzeSilverIngestor
from ardoq_sync.canonical.data_quality import GoldDataQuality
from ardoq_sync.canonical.genie_metric_views import canonical_metric_views
from ardoq_sync.canonical.gold_reconciliation import GoldReconciler
from ardoq_sync.canonical.identity_resolution import IdentityResolver
from ardoq_sync.canonical.layout import EXECUTION_SYNC, CanonicalSchemas
from ardoq_sync.canonical.orchestrator import CanonicalPipelineOrchestrator, DerivedChain
from ardoq_sync.canonical.site_rotation import SiteRotationLedger
from ardoq_sync.canonical.statements import quoted
from ardoq_sync.canonical.survivorship import CanonicalSurvivorship
from ardoq_sync.canonical.tombstone import CanonicalTombstoneSynchronizer
from ardoq_sync.masking.classification import load_classification
from ardoq_sync.masking.names import is_placeholder
from ardoq_sync.masking.views import FUNCTION_PREFIX, ViewMasking
from ardoq_sync.models import ResourceNode
from ardoq_sync.registries import RegistryManager
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.sync.design_workspace import NO_RUNNING_SOURCE
from ardoq_sync.utils.exceptions import ValidationError

DEFAULTS = RegistryManager.DEFAULT_CANONICAL_SURVIVORSHIP_REGISTRY


def design_tree(running: Dict[str, int], planned: str = "APM00009") -> List[ResourceNode]:
    """A design tree as the run stage hands it on: stamped, with its differences."""
    nodes = [
        make_node("doc", "Designs", 0, "Lucidchart", resource_type="LucidchartDocument"),
        make_node(
            "page", "Context", 1, "Lucidchart", parent_id="doc", resource_type="LucidchartPage"
        ),
        make_node(
            "shape",
            "Planned system",
            2,
            "Lucidchart",
            parent_id="page",
            resource_type=design.DESIGN_RESOURCE_TYPES["Context"],
            c4_level="Context",
            extra_fields={"dog_tag_apm": planned, "dog_tag_apm_all": [planned]},
        ),
    ]
    comparison = consistency.compare(nodes, consistency.RunningEstate(counts=dict(running)))
    consistency.stamp_statuses(nodes, comparison)
    return nodes + consistency.finding_nodes(comparison)


class DesignScenario(Scenario):
    """The five tasks, with the design view among Task 5's derived views."""

    def sync(self, run: int, batches: Records, finops: Optional[Records] = None) -> None:
        self.now = START + timedelta(days=run)
        client = cast(SqlWarehouseClient, self.warehouse)
        store = cast(DatabricksStore, self.volume)
        self.resolver = IdentityResolver(
            client, store, "arch", SCHEMAS, self.match_registry, clock=self.clock
        )
        ledger = SiteRotationLedger(client, "arch", SCHEMAS)
        orchestrator = CanonicalPipelineOrchestrator(
            client,
            store,
            "arch",
            SCHEMAS,
            ingestor=BronzeSilverIngestor(client, store, "arch", SCHEMAS, clock=self.clock),
            resolver=self.resolver,
            tombstones=CanonicalTombstoneSynchronizer(
                client, store, "arch", SCHEMAS, clock=self.clock
            ),
            survivorship=CanonicalSurvivorship(client, "arch", SCHEMAS, DEFAULTS, clock=self.clock),
            gold=GoldReconciler(
                client,
                "arch",
                SCHEMAS,
                clock=self.clock,
                metric_views=canonical_metric_views,
                derived=DerivedChain(
                    ledger,
                    views.DesignConsistencyViews("arch", SCHEMAS),
                    GoldDataQuality(client, "arch", SCHEMAS, rotation=True),
                ),
                ledger=ledger,
            ),
            execution=EXECUTION_SYNC,
        )
        outcome = orchestrator.publish(run_id(run), batches, finops=finops)
        assert outcome.ok, outcome

    def differences(self) -> Dict[str, Dict[str, Any]]:
        name = quoted("arch", SCHEMAS.gold, views.VIEW_DESIGN_CONSISTENCY_CURRENT)
        return {r["finding_name"]: r for r in self.warehouse.view_rows(name)}

    def comparisons(self) -> List[Dict[str, Any]]:
        name = quoted("arch", SCHEMAS.gold, views.VIEW_DESIGN_COMPARISON_CURRENT)
        return list(self.warehouse.view_rows(name))


class TestTheView(unittest.TestCase):
    def test_each_difference_of_the_newest_read_is_a_row_with_its_key(self) -> None:
        scenario = DesignScenario()
        scenario.sync(0, {"Lucidchart": design_tree({"APM00004": 2})})
        rows = scenario.differences()
        self.assertEqual(
            sorted(rows),
            ["Designed, not running: APM00009", "Running, not designed: APM00004"],
        )
        row = rows["Running, not designed: APM00004"]
        self.assertEqual(tuple(row), views.VIEW_COLUMNS)
        self.assertEqual(row[design.FINDING_KIND_FIELD], design.RUNNING_NOT_DESIGNED)
        self.assertEqual(row[design.FINDING_SUBJECT_FIELD], "APM00004")
        self.assertEqual(row[design.COMPARISON_STATUS_FIELD], design.COMPARED_WHOLE)
        self.assertEqual(row["dog_tag_apm"], "APM00004")
        self.assertIsNone(row["dog_tag_trmp"])
        self.assertEqual(row["batch_id"], run_id(0))
        self.assertIn("2 running record(s)", row[design.FINDING_DETAIL_FIELD])
        self.assertTrue(row["finding_source_record_id"].startswith("lucidchart-design-finding-"))

    def test_a_difference_that_closed_is_not_shown_after_the_next_read(self) -> None:
        scenario = DesignScenario()
        scenario.sync(0, {"Lucidchart": design_tree({"APM00004": 2})})
        scenario.sync(1, {"Lucidchart": design_tree({"APM00009": 1})})
        self.assertEqual(scenario.differences(), {})
        scenario.sync(2, {"Lucidchart": design_tree({})})
        self.assertEqual(sorted(scenario.differences()), ["Designed, not running: APM00009"])

    def test_without_a_design_read_the_view_exists_and_is_empty(self) -> None:
        scenario = DesignScenario()
        scenario.sync(0, {"Lucidchart": design_tree({"APM00009": 1})[:3]})
        self.assertEqual(scenario.differences(), {})

    def test_agreement_is_a_row_of_the_comparison_and_not_an_empty_view(self) -> None:
        scenario = DesignScenario()
        scenario.sync(0, {"Lucidchart": design_tree({"APM00009": 1})})
        self.assertEqual(scenario.differences(), {})
        (row,) = scenario.comparisons()
        self.assertEqual(tuple(row), views.COMPARISON_COLUMNS)
        self.assertEqual(row["comparison_source_record_id"], design.CONSISTENCY_NODE_ID)
        self.assertEqual(row[design.COMPARISON_STATUS_FIELD], design.COMPARED_WHOLE)
        self.assertEqual(row[design.ELEMENTS_COMPARED_FIELD], 1)
        self.assertEqual([row[name] for name in design.TOTAL_FIELDS.values()], [0, 0, 0, 0])
        self.assertEqual(row["batch_id"], run_id(0))

    def test_a_comparison_that_failed_is_a_row_that_says_so(self) -> None:
        scenario = DesignScenario()
        scenario.sync(0, {"Lucidchart": design_tree({"APM00004": 2})})
        failed = [*design_tree({})[:3], consistency.failure_node()]
        scenario.sync(1, {"Lucidchart": failed})
        self.assertEqual(scenario.differences(), {})
        (row,) = scenario.comparisons()
        self.assertEqual(row[design.COMPARISON_STATUS_FIELD], design.COMPARISON_FAILED)
        self.assertEqual(row["batch_id"], run_id(1))
        self.assertIsNone(row[design.ELEMENTS_COMPARED_FIELD])
        for name in design.TOTAL_FIELDS.values():
            self.assertIsNone(row[name])

    def test_the_totals_count_the_differences_that_are_not_listed(self) -> None:
        running = {
            f"APM{n:05d}": 1 for n in range(100, 100 + consistency.MAX_FINDINGS_PER_KIND + 7)
        }
        scenario = DesignScenario()
        scenario.sync(0, {"Lucidchart": design_tree(running)})
        (row,) = scenario.comparisons()
        self.assertEqual(row[design.TOTAL_FIELDS[design.RUNNING_NOT_DESIGNED]], len(running))
        self.assertEqual(row[design.TOTAL_FIELDS[design.DESIGNED_NOT_RUNNING]], 1)
        self.assertEqual(len(scenario.differences()), consistency.MAX_FINDINGS_PER_KIND + 1)
        self.assertIn("507 running, not designed", row["comparison_summary"])

    def test_a_read_without_a_comparison_has_no_row_of_one(self) -> None:
        scenario = DesignScenario()
        scenario.sync(0, {"Lucidchart": design_tree({"APM00009": 1})[:3]})
        self.assertEqual(scenario.comparisons(), [])

    def test_the_comparison_records_are_no_drawing_page_in_the_canonical_model(self) -> None:
        self.assertEqual(
            classification.DESIGN_CONSISTENCY_TYPES,
            (design.CONSISTENCY_TYPE.lower(), design.FINDING_TYPE.lower()),
        )
        first = classification.rules_of("lucidchart")[0]
        self.assertEqual(first.entity_class, classification.DIAGRAM_ELEMENT)
        self.assertEqual(first.types, classification.DESIGN_CONSISTENCY_TYPES)

    def test_the_view_is_made_in_gold_and_described(self) -> None:
        made = views.DesignConsistencyViews("arch", SCHEMAS)
        self.assertEqual(made.tables(), ())
        (relation, body, semantics), (comparison, record, described) = made.views()
        self.assertEqual(
            (relation.schema, relation.name), (SCHEMAS.gold, "vw_design_consistency_current")
        )
        self.assertIn("luciddesignfinding", body)
        self.assertEqual(tuple(column[0] for column in semantics.columns), views.VIEW_COLUMNS)
        self.assertEqual(
            (comparison.schema, comparison.name), (SCHEMAS.gold, "vw_design_comparison_current")
        )
        self.assertIn("luciddesignconsistency'", record)
        self.assertEqual(tuple(column[0] for column in described.columns), views.COMPARISON_COLUMNS)
        self.assertEqual(
            tuple(relation.name for relation, _, _ in made.views()),
            views.DESIGN_CONSISTENCY_VIEWS,
        )

    def test_names_that_are_no_identifier_are_refused(self) -> None:
        with self.assertRaises(ValidationError):
            views.DesignConsistencyViews("arch", CanonicalSchemas(gold="gold; --"))


_NAME, _TEXT, _PLAIN = "name", "text", "plain"
# What a reader of a masked environment is served of each column. The record ID
# of a difference is worked out from what it is about, so it is masked; the
# comparison's is one fixed ID.
VIEW_COLUMN_KINDS: Mapping[str, Mapping[str, str]] = {
    views.VIEW_DESIGN_CONSISTENCY_CURRENT: {
        "finding_source_record_id": _NAME,
        "finding_name": _TEXT,
        "design_finding_kind": _PLAIN,
        "design_finding_subject": _TEXT,
        "design_finding_counterpart": _TEXT,
        "design_finding_detail": _TEXT,
        "design_comparison_status": _PLAIN,
        "dog_tag_apm": _PLAIN,
        "dog_tag_trmp": _PLAIN,
        "batch_id": _PLAIN,
    },
    views.VIEW_DESIGN_COMPARISON_CURRENT: {
        "comparison_source_record_id": _PLAIN,
        "design_comparison_status": _PLAIN,
        "comparison_summary": _TEXT,
        "design_elements_compared": _PLAIN,
        "design_total_designed_not_running": _PLAIN,
        "design_total_running_not_designed": _PLAIN,
        "design_total_relationships_not_running": _PLAIN,
        "design_total_relationships_not_designed": _PLAIN,
        "batch_id": _PLAIN,
    },
}


class TestWhatAMaskedReaderIsServed(unittest.TestCase):
    def test_every_column_is_masked_as_its_kind(self) -> None:
        known = load_classification()
        masking = ViewMasking("scope", "key", "nobody")
        for view, columns in (
            (views.VIEW_DESIGN_CONSISTENCY_CURRENT, views.VIEW_COLUMNS),
            (views.VIEW_DESIGN_COMPARISON_CURRENT, views.COMPARISON_COLUMNS),
        ):
            kinds = VIEW_COLUMN_KINDS[view]
            self.assertEqual(tuple(kinds), columns, view)
            select = str(
                masking.masked_select(
                    "arch", "read", "SELECT 1", [(column, "string") for column in columns], known
                )
            )
            for column, kind in kinds.items():
                with self.subTest(view=view, column=column):
                    self.assertEqual(known.column_kind(column), kind)
                    if kind == _PLAIN:
                        self.assertIn(f" `{column}`", select)
                        self.assertNotIn(f"(`{column}`)", select)
                    else:
                        self.assertIn(
                            f"`{FUNCTION_PREFIX}{kind}`(`{column}`) AS `{column}`", select
                        )

    def test_the_words_for_a_status_say_something_and_stand_in_plain_fields(self) -> None:
        known = load_classification()
        for field in (
            design.RUNNING_STATUS_FIELD,
            design.COMPARISON_STATUS_FIELD,
            design.FINDING_KIND_FIELD,
        ):
            with self.subTest(field=field):
                self.assertEqual(known.attribute_kind(field), _PLAIN)
        # None is a source's word for no value: a status, a kind of difference
        # and the summary's word for a run with no running source each say what
        # was found, so masking reads them as any other value of their field.
        for word in (
            *design.RUNNING_STATUSES,
            *design.FINDING_KINDS,
            design.COMPARED_WHOLE,
            design.COMPARED_IN_PART,
            design.COMPARISON_FAILED,
            NO_RUNNING_SOURCE,
        ):
            with self.subTest(word=word):
                self.assertFalse(is_placeholder(word))


if __name__ == "__main__":
    unittest.main()
