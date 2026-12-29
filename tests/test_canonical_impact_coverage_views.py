"""The Gold views of impact and of review coverage, run on the five tasks (ADR 0077).

The records are nodes as the sources stage them, built by hand so that each
test says what it adds, loaded by the real tasks into DuckDB and read back
through the views' own SQL: what the failure of a thing reaches and how sure
that is, where a walk was cut off, and of each area of a review whether it is
answered, partly answered, found empty, not reported or not read.
"""

import dataclasses
import unittest
from dataclasses import asdict
from datetime import timedelta
from typing import (
    Any,
    Callable,
    ClassVar,
    Dict,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
    cast,
)
from unittest.mock import MagicMock, patch

import _hosting_records as records
from _flow_records import analysed, application, machine, snow
from _flow_records import estate as flow_estate
from test_canonical_data_flow_views import FlowScenario, Row, one
from test_canonical_finops import cost
from test_canonical_resolution_scenarios import SCHEMAS, START, run_id
from test_canonical_security_findings_views import gold_tasks

from ardoq_sync.canonical import (
    application_build_views,
    data_flow_views,
    hosting_exposure_sql,
    hosting_exposure_views,
    survivorship,
)
from ardoq_sync.canonical import impact_coverage_sql as sql
from ardoq_sync.canonical import impact_coverage_views as views
from ardoq_sync.canonical import impact_walk as walk
from ardoq_sync.canonical.finops import VIEW_FINOPS_CURRENT
from ardoq_sync.canonical.gold_reconciliation import (
    RECONCILIATION_LOG_TABLE,
    VIEW_ENTITY_CURRENT,
    VIEW_RELATIONSHIPS_CURRENT,
)
from ardoq_sync.canonical.hosting_exposure_views import VIEW_HOSTING_CURRENT
from ardoq_sync.canonical.identity_tables import CANONICAL_ENTITY_TABLE
from ardoq_sync.canonical.layout import DEFAULT_POLICY, SOURCE_TABLE_TOKENS
from ardoq_sync.canonical.orchestrator import (
    CANONICAL_GOLD_RECONCILE,
    TaskOutcome,
    canonical_orchestrator,
)
from ardoq_sync.canonical.settings import CanonicalSettings
from ardoq_sync.canonical.statements import quoted
from ardoq_sync.canonical.stored_rows import STORED_ROWS_NEWEST_BEGIN, STORED_ROWS_SUFFIX
from ardoq_sync.connectors.servicenow_records import (
    PLACEMENT_RELATIONSHIP_TYPES,
    relationship,
)
from ardoq_sync.data_flows.rules import STATE_REPORTED
from ardoq_sync.impact_coverage import rules as impact_rules
from ardoq_sync.impact_coverage.rules import (
    AREA_CAPABILITIES,
    AREA_COMPOSITION,
    AREA_COST,
    AREA_DATA_FLOWS,
    AREA_DECISIONS,
    AREA_DRIFT,
    AREA_EXPOSURE,
    AREA_INFRASTRUCTURE,
    AREA_OWNERSHIP,
    AREA_POLICY,
    AREA_RECOVERY,
    AREA_SCORECARD,
    AREA_TECHNOLOGY,
    BASIS_DECLARED,
    BASIS_LINEAGE,
    BASIS_OBSERVED,
    REVIEW_AREAS,
    ImpactRules,
    ImpactRulesError,
)
from ardoq_sync.masking.classification import load_classification
from ardoq_sync.masking.pseudonyms import (
    KIND_EMAIL,
    KIND_ID,
    KIND_PLAIN,
    KIND_TEXT,
    KIND_UNCLASSIFIED,
)
from ardoq_sync.models import ResourceNode
from ardoq_sync.servicenow_vocabulary import RELATIONSHIP_TYPES
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.utils.exceptions import APIError, IntegrationError, ValidationError

AFFECTED, POSSIBLY = sql.AFFECTED, sql.POSSIBLY_AFFECTED
NOT_REPORTED, NOT_READ, NONE_FOUND = sql.NOT_REPORTED, sql.NOT_READ, sql.NONE_FOUND
ANSWERED, PARTLY = sql.ANSWERED, sql.PARTLY_ANSWERED
RULES = impact_rules.load_rules()
# As a deployment whose CMDB leaves the direction of a type in doubt says it.
DOUBTING = dataclasses.replace(
    RULES, doubted=(impact_rules.DoubtedDirection("CONTAINS", ("ServiceNow",)),)
)
SOLO, BARE, PLAIN, DUAL = "APM00901", "APM00902", "APM00903", "APM00904"
GHOST = "APM77777"


class ImpactScenario(FlowScenario):
    # The newest run loaded: the walk a test writes again is of that run.
    run = 0

    def load(
        self,
        batches: Mapping[str, Sequence[object]],
        run: int = 0,
        finops: Optional[Mapping[str, List[Dict[str, Optional[str]]]]] = None,
    ) -> "ImpactScenario":
        self.run = max(self.run, run)
        self.sync(
            run,
            {source: list(nodes) for source, nodes in batches.items()},
            finops=dict(finops) if finops is not None else None,
        )
        return self

    def reached(self, failed: str) -> Dict[str, Row]:
        """What the failure of the thing of that name reaches, by name."""
        found = [
            row
            for row in self.named(views.VIEW_IMPACT_CURRENT)
            if row["failed_enterprise_entity_id"] == failed
        ]
        by_name = {str(row["affected_enterprise_entity_id"]): row for row in found}
        assert len(by_name) == len(found), found
        return by_name

    def applications(self) -> Dict[str, Row]:
        return {
            str(row["application_enterprise_entity_id"]): row
            for row in self.named(views.VIEW_APPLICATION_IMPACT_CURRENT)
        }

    def answers(self) -> Dict[Tuple[str, str], Row]:
        return {
            (str(row["application_enterprise_entity_id"]), str(row["review_area"])): row
            for row in self.named(views.VIEW_REVIEW_COVERAGE_CURRENT)
        }

    def path(self, row: Row) -> List[str]:
        known = self.names()
        return [known.get(part, part) for part in str(row["impact_path"]).split(" > ")]


def rebuilt(
    scenario: ImpactScenario, rules: ImpactRules, publishes: Optional[bool] = None
) -> ImpactScenario:
    """The scenario with the walk written and the seven views built from other rules."""
    client = cast(SqlWarehouseClient, scenario.warehouse)
    derived = views.ImpactCoverageViews(client, "arch", SCHEMAS, publishes, rules)
    for relation, body, _ in derived.views():
        scenario.warehouse.views[relation.quoted] = body
    derived.write_late(run_id(scenario.run), scenario.now.isoformat())
    # The stand-in rebuilds a view when it is read, and two views read another.
    scenario.view(views.VIEW_IMPACT_CURRENT)
    scenario.view(views.VIEW_RECOVERY_OBJECTIVES_CURRENT)
    return scenario


def began(run: int) -> str:
    """When the Gold pass of a run began, as the clock of a scenario gives it
    and as the Gold log holds it."""
    return (START + timedelta(days=run)).isoformat()


def of(run: int) -> walk.WalkPass:
    """The pass of the Gold task of a run."""
    return walk.WalkPass(run_id(run), began(run))


def every(batches: Mapping[str, Sequence[object]]) -> Dict[str, Sequence[object]]:
    """The batches with one, of no record, for each source the rules name and
    the estate leaves out: every source was read, and most hold nothing."""
    return {**{source: [] for source in sql.review_sources(RULES)}, **batches}


def stopped(things: int) -> str:
    """What a walk says that met that many possibly affected things."""
    return f"{sql.WALK_STOPPED}: {things}"


DEPENDENCY_SOURCES = sorted(RULES.dependency_sources)


def item(name: str, *relations: Tuple[str, str], **extra: Any) -> ResourceNode:
    """A CMDB item with the typed relationships it states: (other item, type)."""
    return snow(
        name,
        "cmdb_ci_service",
        name,
        cmdb_relationships=[[f"servicenow-{other}", kind] for other, kind in relations],
        **extra,
    )


def walks() -> Dict[str, List[object]]:
    """A chain that closes on itself, a diamond, and one relationship of each
    way a failure travels."""
    below = snow("c2", "cmdb_ci_service", "c2")
    below.parent_id = "servicenow-c1"
    return {
        "ServiceNow": [
            # a2 needs a1, a3 needs a2, and so on to a7; a1 needs a3 in turn.
            application(
                "a1",
                "APM00801",
                "a1",
                cmdb_relationships=[["servicenow-a3", "DEPENDS_ON"]],
                application_criticality="TIER_1",
            ),
            application(
                "a2", "APM00802", "a2", cmdb_relationships=[["servicenow-a1", "DEPENDS_ON"]]
            ),
            *(item(f"a{place}", (f"a{place - 1}", "DEPENDS_ON")) for place in range(3, 8)),
            # Two ways from b1 to b4.
            item("b1"),
            item("b2", ("b1", "DEPENDS_ON")),
            item("b3", ("b1", "DEPENDS_ON")),
            item("b4", ("b2", "DEPENDS_ON"), ("b3", "DEPENDS_ON")),
            # A connection of no direction, and what needs the thing behind it.
            item("b5", ("b4", "CONNECTS")),
            item("b6", ("b5", "DEPENDS_ON")),
            # A type the rules do not hold, one along which nothing travels, a flow.
            item("b7", ("b1", "MYSTERY")),
            item("b8", ("b1", "ConformsTo")),
            item("b9", ("b1", "Flows To")),
            # A thing and what it contains.
            item("c1"),
            below,
            # Sure by one relationship and unsure by another: sure.
            item("e1"),
            item("e2", ("e1", "DEPENDS_ON"), ("e1", "CONNECTS_TO")),
            # Unsure in one step and sure in two: sure.
            item("f1"),
            item("f2", ("f1", "DEPENDS_ON")),
            item("f3", ("f2", "DEPENDS_ON"), ("f1", "CONNECTS_TO")),
            # A connection from the sixth of the chain, and a ring of three.
            item("a8", ("a6", "CONNECTS")),
            item("h1", ("h3", "DEPENDS_ON")),
            item("h2", ("h1", "DEPENDS_ON")),
            item("h3", ("h2", "DEPENDS_ON")),
            # A thing that states it needs itself.
            item("s1", ("s1", "DEPENDS_ON")),
            # A connection one step past what needs k1.
            item("k1"),
            item("k2", ("k1", "DEPENDS_ON")),
            item("k3", ("k2", "CONNECTS")),
            # A connection to m1 and to what needs it.
            item("m1"),
            item("m2", ("m1", "DEPENDS_ON")),
            item("m3", ("m1", "CONNECTS"), ("m2", "CONNECTS")),
            # Lineage between two things.
            item("g1"),
            item("g2", ("g1", "FEEDS")),
            # A thing nothing is said of.
            application("lone", "APM00809", "lone"),
        ]
    }


class TestTheWalk(unittest.TestCase):
    """What the failure of a thing reaches, on one estate."""

    scenario: ClassVar[ImpactScenario]

    @classmethod
    def setUpClass(cls) -> None:
        cls.scenario = ImpactScenario().load(every(walks()))

    def setUp(self) -> None:
        rebuilt(self.scenario, RULES)

    def test_each_row_has_the_columns_of_its_view_in_order(self) -> None:
        for name in (views.VIEW_IMPACT_CURRENT, views.VIEW_APPLICATION_IMPACT_CURRENT):
            rows = self.scenario.view(name)
            self.assertTrue(rows, name)
            self.assertEqual(tuple(rows[0]), views.VIEW_COLUMNS[name], name)

    def test_what_needs_a_thing_is_affected_step_by_step(self) -> None:
        found = self.scenario.reached("a5")
        self.assertEqual(
            {name: row["steps"] for name, row in found.items()}, {"a6": 1, "a7": 2, "a8": 2}
        )
        row = found["a7"]
        self.assertEqual(row["impact_certainty"], AFFECTED)
        self.assertEqual(self.scenario.path(row), ["a5", "a6", "a7"])
        self.assertEqual(row["via_enterprise_entity_id"], "a6")
        self.assertEqual(row["path_relationships"], "DEPENDS_ON > DEPENDS_ON")
        self.assertEqual(row["relationship_type"], "DEPENDS_ON")
        # a8 is connected to a6: the walk met it and followed nothing from it.
        self.assertEqual({row["walk_status"] for row in found.values()}, {stopped(1)})
        self.assertEqual(
            (row["basis"], row["contributing_sources"]), (BASIS_DECLARED, ["ServiceNow"])
        )
        self.assertEqual(found["a6"]["via_enterprise_entity_id"], "a5")

    def test_a_failure_does_not_travel_against_the_direction(self) -> None:
        # a7 needs a6: nothing needs a7.
        self.assertEqual(self.scenario.reached("a7"), {})
        self.assertNotIn("a4", self.scenario.reached("a5"))

    def test_a_cycle_neither_loops_nor_repeats_a_thing(self) -> None:
        found = self.scenario.reached("a3")
        self.assertEqual(
            {name: row["steps"] for name, row in found.items()},
            {"a4": 1, "a1": 1, "a2": 2, "a5": 2, "a6": 3, "a7": 4, "a8": 4},
        )
        # The thing that fails is never among what it affects.
        for failed in ("a1", "a2", "a3"):
            self.assertNotIn(failed, self.scenario.reached(failed))
        rows = self.scenario.view(views.VIEW_IMPACT_CURRENT)
        pairs = [
            (r["failed_enterprise_entity_id"], r["affected_enterprise_entity_id"]) for r in rows
        ]
        self.assertEqual(len(pairs), len(set(pairs)))

    def test_a_walk_past_its_last_step_says_so(self) -> None:
        found = self.scenario.reached("a1")
        self.assertEqual(
            {name: row["steps"] for name, row in found.items()},
            {"a2": 1, "a3": 2, "a4": 3, "a5": 4, "a6": 5},
        )
        self.assertEqual({row["walk_status"] for row in found.values()}, {"Cut off at 5 steps"})
        # One step fewer to go, and the same walk ends where the chain does,
        # with the connection it met on the way.
        self.assertEqual(
            {row["walk_status"] for row in self.scenario.reached("a2").values()}, {stopped(1)}
        )
        self.assertEqual(self.scenario.applications()["a1"]["walk_status"], "Cut off at 5 steps")

    def test_the_depth_is_the_one_the_rules_give(self) -> None:
        rebuilt(self.scenario, dataclasses.replace(RULES, max_steps=2))
        found = self.scenario.reached("a3")
        self.assertEqual(set(found), {"a4", "a1", "a2", "a5"})
        self.assertEqual({row["walk_status"] for row in found.values()}, {"Cut off at 2 steps"})
        # A ring as long as the walk ends where it closes: nothing lies beyond.
        ring = self.scenario.reached("h1")
        self.assertEqual({name: row["steps"] for name, row in ring.items()}, {"h2": 1, "h3": 2})
        self.assertEqual({row["walk_status"] for row in ring.values()}, {sql.WALK_COMPLETE})
        self.assertEqual(
            {row["walk_status"] for row in self.scenario.reached("a6").values()}, {stopped(1)}
        )

    def test_a_walk_of_one_step_says_what_the_next_would_have_reached(self) -> None:
        rebuilt(self.scenario, dataclasses.replace(RULES, max_steps=1))
        cut = "Cut off at 1 steps"
        # f3 is connected to f1 and needs f2: a second step would reach it for sure.
        found = self.scenario.reached("f1")
        self.assertEqual(
            {name: row["impact_certainty"] for name, row in found.items()},
            {"f2": AFFECTED, "f3": POSSIBLY},
        )
        self.assertEqual({row["walk_status"] for row in found.values()}, {cut})
        # k3 is connected to k2 alone: the walk of k1 does not hold it at all.
        found = self.scenario.reached("k1")
        self.assertEqual(set(found), {"k2"})
        self.assertEqual(found["k2"]["walk_status"], cut)
        # m3 is listed as possibly affected already, and no step would say more:
        # the walk was not cut off, and it is not whole either.
        found = self.scenario.reached("m1")
        self.assertEqual(
            {name: row["impact_certainty"] for name, row in found.items()},
            {"m2": AFFECTED, "m3": POSSIBLY},
        )
        self.assertEqual({row["walk_status"] for row in found.values()}, {stopped(1)})

    def test_a_thing_that_needs_itself_is_not_among_what_it_affects(self) -> None:
        # The model keeps no relationship of a thing to itself.
        self.assertEqual(self.scenario.reached("s1"), {})
        # Were one to reach the view of relationships, the walk would not follow it.
        scenario = ImpactScenario().load({"ServiceNow": [item("s1"), item("s2")]})
        ids = {name: entity for entity, name in scenario.names().items()}
        name = quoted("arch", SCHEMAS.gold, VIEW_RELATIONSHIPS_CURRENT)
        scenario.warehouse.views[name] = " UNION ALL ".join(
            "SELECT 'DEPENDS_ON' AS relationship_type, "  # noqa: S608
            f"'{ids[source]}' AS source_enterprise_entity_id, "
            f"'{ids['s1']}' AS target_enterprise_entity_id, "
            "array('ServiceNow') AS contributing_sources, 'batch' AS last_seen_batch_id"
            for source in ("s1", "s2")
        )
        # The stand-in rebuilds a view when it is read: the walk reads this one.
        scenario.view(VIEW_RELATIONSHIPS_CURRENT)
        rebuilt(scenario, RULES)
        self.assertEqual(set(scenario.reached("s1")), {"s2"})

    def test_rules_that_name_no_lineage_and_no_observing_source_call_all_declared(self) -> None:
        self.assertEqual(self.scenario.reached("g2")["g1"]["basis"], BASIS_LINEAGE)
        rebuilt(
            self.scenario,
            dataclasses.replace(
                RULES, lineage_types=(), declared_sources=tuple(SOURCE_TABLE_TOKENS)
            ),
        )
        self.assertEqual(self.scenario.reached("g2")["g1"]["basis"], BASIS_DECLARED)
        self.assertEqual(self.scenario.reached("a1")["a2"]["basis"], BASIS_DECLARED)

    def test_a_step_that_finds_more_than_it_keeps_says_so(self) -> None:
        rebuilt(self.scenario, dataclasses.replace(RULES, max_entities_per_step=1))
        found = self.scenario.reached("b1")
        # b2 and b3 both need b1; one is kept, and the walk goes on from it.
        first = sorted(row["impact_certainty"] for row in found.values() if row["steps"] == 1)
        self.assertEqual(first, [AFFECTED, POSSIBLY])
        self.assertEqual(
            {row["walk_status"] for row in found.values()}, {"Cut off at 1 things a step"}
        )
        # A walk that found one thing a step was not cut off.
        self.assertEqual(
            {row["walk_status"] for row in self.scenario.reached("h1").values()},
            {sql.WALK_COMPLETE},
        )
        self.assertEqual(
            {row["walk_status"] for row in self.scenario.reached("a6").values()}, {stopped(1)}
        )
        rebuilt(self.scenario, dataclasses.replace(RULES, max_entities_per_step=2))
        self.assertEqual(
            {row["walk_status"] for row in self.scenario.reached("b2").values()}, {stopped(1)}
        )

    def test_a_thing_two_paths_reach_is_one_row_by_one_path(self) -> None:
        row = self.scenario.reached("b1")["b4"]
        self.assertEqual((row["steps"], row["impact_certainty"]), (2, sql.AFFECTED))
        path = self.scenario.path(row)
        self.assertIn(path, (["b1", "b2", "b4"], ["b1", "b3", "b4"]))
        self.assertEqual(row["via_enterprise_entity_id"], path[1])
        # The path kept is the one through the lower identifier, run after run.
        ids = {name: key for key, name in self.scenario.names().items()}
        self.assertEqual(ids[path[1]], min(ids["b2"], ids["b3"]))

    def test_a_connection_of_no_direction_is_possibly_affected_and_ends_the_walk(self) -> None:
        found = self.scenario.reached("b1")
        row = found["b5"]
        self.assertEqual((row["impact_certainty"], row["steps"]), (POSSIBLY, 3))
        self.assertEqual(row["relationship_type"], "CONNECTS")
        self.assertEqual(self.scenario.path(row)[-2:], ["b4", "b5"])
        # b6 needs b5, and b5 is only possibly affected: the walk does not go on.
        self.assertNotIn("b6", found)
        # Either end of the connection may be the one affected.
        self.assertEqual(self.scenario.reached("b5")["b4"]["impact_certainty"], POSSIBLY)
        self.assertEqual(self.scenario.reached("b5")["b6"]["impact_certainty"], AFFECTED)

    def test_no_connection_is_followed_from_the_last_step(self) -> None:
        # a6 is the fifth step from a1, the last, and the fourth from a2.
        self.assertNotIn("a8", self.scenario.reached("a1"))
        row = self.scenario.reached("a2")["a8"]
        self.assertEqual((row["impact_certainty"], row["steps"]), (POSSIBLY, 5))
        self.assertEqual(self.scenario.reached("a6")["a8"]["steps"], 1)

    def test_lineage_is_named_as_the_basis_of_its_types(self) -> None:
        row = self.scenario.reached("g2")["g1"]
        self.assertEqual((row["impact_certainty"], row["basis"]), (AFFECTED, BASIS_LINEAGE))
        self.assertEqual(self.scenario.reached("g1")["g2"]["impact_certainty"], POSSIBLY)

    def test_a_type_the_rules_do_not_hold_is_never_affected(self) -> None:
        self.assertNotIn("MYSTERY", RULES.direction_of)
        there = self.scenario.reached("b1")["b7"]
        back = self.scenario.reached("b7")["b1"]
        self.assertEqual(
            (there["impact_certainty"], back["impact_certainty"]), (POSSIBLY, POSSIBLY)
        )
        self.assertEqual(there["relationship_type"], "MYSTERY")

    def test_no_failure_travels_along_a_type_that_states_none(self) -> None:
        self.assertNotIn("b8", self.scenario.reached("b1"))
        self.assertEqual(self.scenario.reached("b8"), {})

    def test_a_flow_affects_what_takes_the_data_and_possibly_what_sends_it(self) -> None:
        self.assertEqual(self.scenario.reached("b9")["b1"]["impact_certainty"], AFFECTED)
        self.assertEqual(self.scenario.reached("b1")["b9"]["impact_certainty"], POSSIBLY)

    def test_what_a_thing_contains_is_affected_and_what_contains_it_possibly(self) -> None:
        self.assertEqual(self.scenario.reached("c1")["c2"]["impact_certainty"], AFFECTED)
        self.assertEqual(self.scenario.reached("c1")["c2"]["relationship_type"], "CONTAINS")
        self.assertEqual(self.scenario.reached("c2")["c1"]["impact_certainty"], POSSIBLY)

    def test_what_is_sure_by_one_way_is_never_listed_as_possible_by_another(self) -> None:
        self.assertEqual(self.scenario.reached("e1")["e2"]["impact_certainty"], AFFECTED)
        row = self.scenario.reached("f1")["f3"]
        self.assertEqual((row["impact_certainty"], row["steps"]), (AFFECTED, 2))

    def test_an_application_is_summed_once(self) -> None:
        found = self.scenario.applications()
        row = found["a2"]
        self.assertEqual(tuple(row), views.APPLICATION_IMPACT_COLUMNS)
        self.assertEqual(
            (row["impact_status"], row["directly_affected"], row["indirectly_affected"]),
            (sql.FOUND, 1, 5),
        )
        # a2 reaches a3 to a7 and a1, the one application among them.
        self.assertEqual(self.scenario.reached("a2")["a1"]["steps"], 2)
        # a8 is connected to a6, in a direction no source states.
        self.assertEqual((row["applications_affected"], row["possibly_affected"]), (1, 1))
        self.assertEqual(row["applications_possibly_affected"], 0)
        # The rating of the application affected, and of nothing else reached.
        self.assertEqual(row["criticalities_affected"], ["TIER_1"])
        self.assertEqual((row["basis"], row["application_key"]), (BASIS_DECLARED, "APM00802"))
        self.assertEqual((row["sources_read"], row["sources_not_read"]), (DEPENDENCY_SOURCES, []))
        # The walk met a8 and went no further: the summary says so with its rows.
        self.assertEqual(row["walk_status"], stopped(1))

    def test_an_application_nothing_needs_is_none_found_where_the_sources_were_read(self) -> None:
        row = self.scenario.applications()["lone"]
        self.assertEqual(row["impact_status"], NONE_FOUND)
        self.assertEqual((row["directly_affected"], row["possibly_affected"]), (0, 0))
        self.assertEqual((row["walk_status"], row["basis"]), (sql.WALK_COMPLETE, NOT_REPORTED))
        self.assertEqual(row["criticalities_affected"], [])

    def test_the_owner_and_the_rating_of_what_is_affected_are_its_own(self) -> None:
        row = self.scenario.reached("a3")["a1"]
        self.assertEqual(row["csdm_class"], "Business Application")
        self.assertIsNone(row["owner_email"])
        self.assertEqual(row["application_criticality"], "TIER_1")


class TestTheSourcesOfImpact(unittest.TestCase):
    def test_an_application_is_not_read_where_a_dependency_source_never_was(self) -> None:
        # The CMDB and a cloud are read; the design, the catalogue, the lakehouse
        # and the virtual estate never gave a batch.
        estate: Dict[str, Sequence[object]] = {
            "ServiceNow": [application("lone", "APM00809", "lone")],
            "Azure": [*records.azure_estate()[:2]],
        }
        scenario = ImpactScenario().load(estate)
        row = scenario.applications()["lone"]
        self.assertEqual(row["impact_status"], NOT_READ)
        self.assertEqual(
            (row["sources_read"], row["sources_not_read"]),
            (["ServiceNow"], ["ArchitectureAsCode", "Collibra", "Databricks", "VMware"]),
        )
        # One of the others alone is enough to leave it unread.
        for missing in (name for name in RULES.dependency_sources if name != "ServiceNow"):
            with self.subTest(missing=missing):
                scenario = ImpactScenario().load(
                    {name: nodes for name, nodes in every(estate).items() if name != missing}
                )
                row = scenario.applications()["lone"]
                self.assertEqual(
                    (row["impact_status"], row["sources_not_read"]), (NOT_READ, [missing])
                )
                # The walk went without that source: it is not called complete.
                self.assertEqual(row["walk_status"], sql.WALK_UNREAD)

    def test_an_application_is_not_read_where_a_dependency_source_was_read_before(self) -> None:
        estate = every(
            {
                "ServiceNow": [application("lone", "APM00809", "lone")],
                "Azure": [*records.azure_estate()[:2]],
            }
        )
        scenario = ImpactScenario().load(estate)
        row = scenario.applications()["lone"]
        self.assertEqual(
            (row["impact_status"], row["sources_read"], row["sources_not_read"]),
            (NONE_FOUND, DEPENDENCY_SOURCES, []),
        )
        # Everything is read again but the CMDB.
        scenario.load({name: nodes for name, nodes in estate.items() if name != "ServiceNow"}, 1)
        row = scenario.applications()["lone"]
        self.assertEqual(row["impact_status"], NOT_READ)
        self.assertEqual(
            (row["sources_read"], row["sources_not_read"]),
            ([name for name in DEPENDENCY_SOURCES if name != "ServiceNow"], ["ServiceNow"]),
        )

    def test_the_links_the_run_stated_between_two_sources_carry_a_failure(self) -> None:
        scenario = ImpactScenario().load(records.estate())
        impact = {
            (
                str(row["failed_enterprise_entity_id"]),
                str(row["affected_enterprise_entity_id"]),
            ): row
            for row in scenario.view(views.VIEW_IMPACT_CURRENT)
        }
        links = [
            (
                str(row["link_type"]),
                str(row["from_enterprise_entity_id"]),
                str(row["to_enterprise_entity_id"]),
            )
            for row in scenario.view(hosting_exposure_views.VIEW_HOSTING_LINKS_CURRENT)
            if row["to_enterprise_entity_id"] is not None
        ]
        same = [link for link in links if link[0] == "CLUSTER_IS_CLOUD_RESOURCE"]
        self.assertTrue(same)
        for _, cluster, cloud in same:
            row = impact[(cloud, cluster)]
            self.assertEqual((row["impact_certainty"], row["steps"]), (AFFECTED, 1))
            self.assertEqual(row["relationship_type"], "CLUSTER_IS_CLOUD_RESOURCE")
            self.assertEqual(impact[(cluster, cloud)]["impact_certainty"], AFFECTED)
        # A machine is one of several a cluster stands on: possibly, one way.
        machines = [link for link in links if link[0] == "CLUSTER_RUNS_ON_INSTANCE"]
        self.assertTrue(machines)
        for _, cluster, instance in machines:
            self.assertEqual(impact[(instance, cluster)]["impact_certainty"], POSSIBLY)
            self.assertNotEqual(
                impact.get((cluster, instance), {}).get("relationship_type"),
                "CLUSTER_RUNS_ON_INSTANCE",
            )
        # What is managed as code does not fail with the code.
        managed = [link for link in links if link[0] == "MANAGED_AS_CODE"]
        self.assertTrue(managed)
        self.assertNotIn("MANAGED_AS_CODE", {row["relationship_type"] for row in impact.values()})
        # A relationship a cloud states is observed.
        self.assertIn(BASIS_OBSERVED, {row["basis"] for row in impact.values()})
        self.assertIn(BASIS_DECLARED, {row["basis"] for row in impact.values()})


def review() -> Dict[str, List[object]]:
    """Four applications of the CMDB: Solo, with a design, a machine and an
    owner; Plain, with a design that states nothing; Dual, whose design states
    one objective on the application and the other on a part; and Bare, of
    which no source says anything more."""
    api = records.element("aac-api", "Solo API", "Container", parent="aac-solo")
    api.nfr_requirements = {"rtoMinutes": 60, "rpoMinutes": "5 min"}
    node = records.element("aac-node", "Solo Node", "DeploymentNode")
    node.nfr_requirements = {"rtoMinutes": 15, "rpoMinutes": 1}
    # A node no part of any application is deployed on.
    spare = records.element("aac-spare", "Spare Node", "DeploymentNode")
    spare.nfr_requirements = {"rtoMinutes": 45}
    dual = records.element("aac-dual", "Dual", "Context", dog_tag_apm=DUAL)
    dual.nfr_requirements = {"rpoMinutes": 10}
    half = records.element("aac-half", "Dual Half", "Container", parent="aac-dual")
    half.nfr_requirements = {"rtoMinutes": 20}
    return {
        "ServiceNow": [
            application("solo", SOLO, "Solo"),
            application("bare", BARE, "Bare"),
            application("plain", PLAIN, "Plain"),
            application("dual", DUAL, "Dual"),
            item("needs-solo", ("solo", "DEPENDS_ON")),
        ],
        "Azure": [
            *records.azure_estate()[:2],
            records.azure("solo-vm", "Microsoft.Compute/virtualMachines", dog_tag_apm=SOLO),
            records.azure("stray-vm", "Microsoft.Compute/virtualMachines"),
            # A machine tagged with the key of an application nothing holds.
            records.azure("ghost-vm", "Microsoft.Compute/virtualMachines", dog_tag_apm=GHOST),
        ],
        "ArchitectureAsCode": [
            records.element(
                "aac-solo", "Solo", "Context", dog_tag_apm=SOLO, owner_email="solo@example.com"
            ),
            records.deployed(api, ["aac-node"]),
            node,
            spare,
            dual,
            half,
            records.element("aac-plain", "Plain", "Context", dog_tag_apm=PLAIN),
        ],
    }


def costs() -> Dict[str, List[Dict[str, Optional[str]]]]:
    return {"ServiceNow": [cost("c1", dog_tag_apm=SOLO)]}


def statuses(scenario: ImpactScenario, name: str) -> Dict[str, str]:
    return {
        area: str(row["coverage_status"])
        for (application_name, area), row in scenario.answers().items()
        if application_name == name
    }


class TestTheCoverage(unittest.TestCase):
    """Every source read once: what each area says of two applications."""

    scenario: ClassVar[ImpactScenario]

    @classmethod
    def setUpClass(cls) -> None:
        cls.scenario = ImpactScenario().load(every(review()), finops=costs())

    def setUp(self) -> None:
        rebuilt(self.scenario, RULES)

    def test_every_reading_is_dated_by_the_clock_of_the_run_costs_among_them(self) -> None:
        # A reading dated by the clock of the machine is another on every
        # run and on every back end: two that hold the same estate would
        # then differ in the oldest reading of each area costs answer.
        rows = self.scenario.view(views.VIEW_REVIEW_COVERAGE_CURRENT)
        read = {(row["review_area"], str(row["oldest_read_at"])[:19]) for row in rows}
        self.assertEqual(read, {(area.area, START.isoformat()[:19]) for area in RULES.areas})

    def test_every_application_has_every_area_once_with_one_of_five_answers(self) -> None:
        rows = self.scenario.named(views.VIEW_REVIEW_COVERAGE_CURRENT)
        self.assertEqual(tuple(rows[0]), views.REVIEW_COVERAGE_COLUMNS)
        self.assertEqual(
            sorted((row["application_enterprise_entity_id"], row["review_area"]) for row in rows),
            sorted(
                (name, area) for name in ("Solo", "Bare", "Plain", "Dual") for area in REVIEW_AREAS
            ),
        )
        self.assertLessEqual({row["coverage_status"] for row in rows}, set(sql.COVERAGE_STATUSES))
        self.assertEqual(len(sql.COVERAGE_STATUSES), 5)

    def test_an_application_no_source_holds_more_of_is_none_found_where_all_was_read(self) -> None:
        found = statuses(self.scenario, "Bare")
        for area in (
            AREA_COMPOSITION,
            AREA_TECHNOLOGY,
            AREA_INFRASTRUCTURE,
            AREA_RECOVERY,
            AREA_COST,
        ):
            self.assertEqual(found[area], NONE_FOUND, area)
        # Read, and the application has no owner: not reported, which is not none.
        self.assertEqual(found[AREA_OWNERSHIP], NOT_REPORTED)
        # Nothing of it was assessed, and nothing observes its connections.
        self.assertEqual((found[AREA_EXPOSURE], found[AREA_DATA_FLOWS]), (NOT_READ, NOT_READ))

    def test_what_is_found_is_answered_and_what_is_left_is_named(self) -> None:
        found = self.scenario.answers()
        self.assertEqual(found[("Solo", AREA_INFRASTRUCTURE)]["coverage_status"], ANSWERED)
        self.assertEqual(found[("Solo", AREA_INFRASTRUCTURE)]["answered_by"], [sql.PART_RUNNING])
        self.assertEqual(found[("Solo", AREA_OWNERSHIP)]["coverage_status"], ANSWERED)
        self.assertEqual(found[("Solo", AREA_COST)]["coverage_status"], ANSWERED)
        self.assertEqual(found[("Solo", AREA_COST)]["answered_by"], [sql.PART_COST])
        # Cost is read from whichever source gave it, and that source is named.
        self.assertEqual(found[("Solo", AREA_COST)]["sources_read"], ["ServiceNow"])
        composition = found[("Solo", AREA_COMPOSITION)]
        self.assertEqual(composition["coverage_status"], PARTLY)
        self.assertEqual(
            (composition["answered_by"], composition["not_reported"], composition["not_read"]),
            (["components"], ["interfaces"], []),
        )
        # The design holds the application and declares no technology.
        technology = found[("Solo", AREA_TECHNOLOGY)]
        self.assertEqual(technology["coverage_status"], NOT_REPORTED)
        self.assertEqual(technology["answered_by"], [])
        self.assertIn("declared", technology["not_reported"])

    def test_a_design_that_states_no_objective_is_not_reported(self) -> None:
        row = self.scenario.answers()[("Plain", AREA_RECOVERY)]
        self.assertEqual(row["coverage_status"], NOT_REPORTED)
        self.assertEqual(row["not_reported"], [sql.PART_RECOVERY_TIME])
        # No design holds Bare, and the designs were read.
        self.assertEqual(
            self.scenario.answers()[("Bare", AREA_RECOVERY)]["coverage_status"], NONE_FOUND
        )

    def test_objectives_stated_on_an_application_and_on_a_part_answer_together(self) -> None:
        row = self.scenario.answers()[("Dual", AREA_RECOVERY)]
        self.assertEqual(row["coverage_status"], ANSWERED)
        self.assertEqual(
            (row["answered_by"], row["not_reported"]),
            ([sql.PART_RECOVERY_POINT, sql.PART_RECOVERY_TIME], []),
        )
        rows = self.scenario.named(views.VIEW_RECOVERY_OBJECTIVES_CURRENT)
        whole = one(rows, element_enterprise_entity_id="Dual")
        self.assertEqual(
            (whole["declared_on"], whole["recovery_time_minutes"], whole["recovery_point_minutes"]),
            (sql.ON_APPLICATION, None, 10),
        )

    def test_a_recovery_time_without_a_recovery_point_is_partly_answered(self) -> None:
        row = self.scenario.answers()[("Solo", AREA_RECOVERY)]
        self.assertEqual(row["coverage_status"], PARTLY)
        self.assertEqual(row["answered_by"], [sql.PART_RECOVERY_TIME])
        # The point is declared in words: said so, and never taken for absent.
        self.assertEqual(row["not_reported"], [sql.PART_RECOVERY_POINT_UNREAD])

    def test_the_objectives_are_the_declared_ones_and_a_node_s_are_what_it_provides(self) -> None:
        rows = self.scenario.named(views.VIEW_RECOVERY_OBJECTIVES_CURRENT)
        self.assertEqual(tuple(rows[0]), views.RECOVERY_OBJECTIVES_COLUMNS)
        self.assertEqual(len(rows), 5)
        part = one(rows, element_enterprise_entity_id="Solo API")
        self.assertEqual(
            (part["application_enterprise_entity_id"], part["declared_on"]), ("Solo", sql.ON_PART)
        )
        self.assertEqual(
            (
                part["recovery_statement"],
                part["recovery_time_minutes"],
                part["recovery_point_minutes"],
            ),
            (sql.REQUIRED, 60, None),
        )
        # What the file declares of the point is no whole number: shown as written.
        self.assertEqual(
            (
                part["objective_reading"],
                part["recovery_time_declared"],
                part["recovery_point_declared"],
            ),
            (sql.UNREADABLE, None, "5 min"),
        )
        self.assertEqual(
            (part["basis"], part["source_system"]), (BASIS_DECLARED, "ArchitectureAsCode")
        )
        self.assertIsNone(part["service_tier"])
        node = one(rows, element_enterprise_entity_id="Solo Node")
        self.assertEqual(
            (
                node["recovery_statement"],
                node["recovery_time_minutes"],
                node["recovery_point_minutes"],
            ),
            (sql.PROVIDED, 15, 1),
        )
        self.assertEqual(
            (node["objective_reading"], node["recovery_point_declared"]), (sql.READ, None)
        )
        # The design deploys a part of Solo on the node.
        self.assertEqual(
            (node["application_enterprise_entity_id"], node["declared_on"]), ("Solo", sql.ON_NODE)
        )
        # A node nothing is deployed on states its own, of no application.
        spare = one(rows, element_enterprise_entity_id="Spare Node")
        self.assertEqual(
            (spare["recovery_statement"], spare["recovery_time_minutes"]), (sql.PROVIDED, 45)
        )
        self.assertIsNone(spare["application_enterprise_entity_id"])
        self.assertIsNone(spare["declared_on"])

    def test_a_running_resource_without_a_key_is_listed_and_counted(self) -> None:
        rows = self.scenario.named(views.VIEW_UNATTRIBUTED_RESOURCES_CURRENT)
        self.assertEqual(tuple(rows[0]), views.UNATTRIBUTED_RESOURCES_COLUMNS)
        found = {row["resource_enterprise_entity_id"]: row for row in rows}
        self.assertEqual(set(found), {"stray-vm", "ghost-vm"})
        # A key no application holds says whose the resource is to nobody.
        self.assertEqual(found["ghost-vm"]["application_link"], sql.KEY_OF_NO_APPLICATION)
        self.assertEqual(
            {
                key: found["stray-vm"][key]
                for key in ("resource_type", "provider", "application_link", "basis")
            },
            {
                "resource_type": "microsoft.compute/virtualmachines",
                "provider": "Azure",
                "application_link": sql.NO_APPLICATION,
                "basis": BASIS_OBSERVED,
            },
        )
        azure = one(self.scenario.view(views.VIEW_REVIEW_SOURCES_CURRENT), source_system="Azure")
        self.assertEqual(
            (azure["running_resources"], azure["resources_without_application_key"]), (3, 1)
        )

    def test_each_source_says_whether_it_was_read_and_how_old_it_is(self) -> None:
        rows = self.scenario.view(views.VIEW_REVIEW_SOURCES_CURRENT)
        self.assertEqual(tuple(rows[0]), views.REVIEW_SOURCES_COLUMNS)
        self.assertEqual(
            {row["source_system"]: row["read_status"] for row in rows},
            {source: sql.READ for source in sql.review_sources(RULES)},
        )
        cmdb = one(rows, source_system="ServiceNow")
        self.assertEqual(cmdb["records_read"], 5)
        self.assertIsNone(cmdb["running_resources"])
        self.assertGreaterEqual(cmdb["data_age_days"], 0)
        self.assertEqual(str(cmdb["last_read_at"])[:10], "2026-11-01")
        row = self.scenario.answers()[("Solo", AREA_OWNERSHIP)]
        self.assertEqual(row["data_age_days"], cmdb["data_age_days"])
        self.assertEqual(str(row["oldest_read_at"])[:10], "2026-11-01")

    def test_the_publishing_is_what_the_job_was_told_and_never_assumed(self) -> None:
        said = {
            row["ardoq_publishing"]
            for row in self.scenario.view(views.VIEW_REVIEW_COVERAGE_CURRENT)
        }
        self.assertEqual(said, {NOT_REPORTED})
        for told, word in ((True, sql.PUBLISHES), (False, sql.PUBLISHES_NOWHERE)):
            rebuilt(self.scenario, RULES, told)
            rows = self.scenario.view(views.VIEW_REVIEW_COVERAGE_CURRENT)
            self.assertEqual({row["ardoq_publishing"] for row in rows}, {word})
        # The answers are the same whatever it is.
        self.assertEqual(statuses(self.scenario, "Solo")[AREA_COST], ANSWERED)

    def test_the_links_are_the_ones_the_sync_makes_in_its_order(self) -> None:
        rows = self.scenario.view(views.VIEW_CROSS_SOURCE_LINKS_CURRENT)
        self.assertEqual(tuple(rows[0]), views.CROSS_SOURCE_LINKS_COLUMNS)
        self.assertEqual([row["link_order"] for row in rows], list(range(1, len(RULES.links) + 1)))
        kubernetes = one(rows, link_kind="kubernetes")
        self.assertEqual(
            (kubernetes["curated_status"], kubernetes["held_in"], kubernetes["gap"]),
            ("Carried", hosting_exposure_views.VIEW_HOSTING_LINKS_CURRENT, None),
        )
        # The element and the component it declares are one entity where the
        # match rule that joins them is on, so the link is carried in part.
        threat = one(rows, link_kind="threat_model")
        self.assertEqual(
            (threat["curated_status"], threat["held_in"]),
            ("Partly carried", "vw_canonical_entity_current"),
        )
        self.assertIn("CROSS_WORKSPACE_LINK", threat["gap"])
        engine = one(rows, link_kind="threat_engine")
        self.assertEqual((engine["curated_status"], engine["held_in"]), ("Not carried", None))
        self.assertTrue(engine["gap"])
        self.assertEqual(one(rows, link_kind="aws_iam")["curated_status"], "Partly carried")


class TestTheUnattributedWhenTheirRowsAreOlder(unittest.TestCase):
    """What an application runs on is read from stored rows, and the resources
    from the newest batch: the two are never of two runs in one row."""

    ARN = "arn:aws:rds:eu-west-1:000000000000:db:solo-db"

    def estate(self, tied: bool) -> Dict[str, List[object]]:
        node = records.element("aac-node", "Solo Node", "DeploymentNode")
        api = records.element("aac-api", "Solo API", "Container", parent="aac-solo")
        return {
            "ServiceNow": [application("solo", SOLO, "Solo")],
            "AWS": [
                *records.aws_estate()[:2],
                records.cloud(
                    "AWS", "aws-tied", "solo-db", "AWS-RDS-DBInstance", properties={"Arn": self.ARN}
                ),
            ],
            "ArchitectureAsCode": [
                records.element("aac-solo", "Solo", "Context", dog_tag_apm=SOLO),
                records.deployed(api, ["aac-node"]) if tied else api,
                {**asdict(node), "runtime": {"provider": "aws", "resourceId": self.ARN}},
            ],
        }

    def links(self, scenario: ImpactScenario) -> List[Tuple[object, object]]:
        return [
            (row["application_link"], row["batch_id"])
            for row in scenario.view(views.VIEW_UNATTRIBUTED_RESOURCES_CURRENT)
        ]

    def test_a_linked_resource_is_never_said_to_have_no_application(self) -> None:
        hosting = f"{quoted('arch', SCHEMAS.gold, VIEW_HOSTING_CURRENT)[:-1]}{STORED_ROWS_SUFFIX}`"
        for case, refused in (
            ("the hosting rows were refused", f"CREATE OR REPLACE TABLE {hosting} "),
            ("a batch was loaded and no pass began", STORED_ROWS_NEWEST_BEGIN),
        ):
            with self.subTest(case=case):
                scenario = ImpactScenario().load(self.estate(tied=False))
                self.assertEqual(self.links(scenario), [(sql.NO_APPLICATION, run_id(0))])
                real = scenario.warehouse.execute

                def execute(
                    statement: str,
                    params: Optional[Mapping[str, str]] = None,
                    refused: str = refused,
                    real: Callable[..., List[List[Any]]] = real,
                ) -> List[List[Any]]:
                    if statement.startswith(refused):
                        raise APIError("warehouse refused")
                    return real(statement, params)

                with (
                    patch.object(scenario.warehouse, "execute", execute),
                    self.assertLogs(level="ERROR"),
                    self.assertRaises(AssertionError),
                ):
                    scenario.load(self.estate(tied=True), run=1)
                self.assertEqual(self.links(scenario), [(NOT_READ, run_id(0))])
                scenario.pass_again(run=1)
                self.assertEqual(self.links(scenario), [(sql.LINKED_WITHOUT_KEY, run_id(1))])


class TestAResourceTiedToAnApplicationWithoutAKey(unittest.TestCase):
    def test_a_resource_a_design_deploys_an_application_on_is_linked_without_a_key(self) -> None:
        # A design binds its node to a database the cloud reports with no key,
        # and deploys a part of Solo on it; another database nothing names.
        arn = "arn:aws:rds:eu-west-1:000000000000:db:solo-db"
        kind = "AWS-RDS-DBInstance"
        api = records.element("aac-api", "Solo API", "Container", parent="aac-solo")
        node = records.element("aac-node", "Solo Node", "DeploymentNode")
        scenario = ImpactScenario().load(
            {
                "ServiceNow": [application("solo", SOLO, "Solo")],
                "AWS": [
                    *records.aws_estate()[:2],
                    records.cloud("AWS", "aws-tied", "solo-db", kind, properties={"Arn": arn}),
                    records.cloud(
                        "AWS", "aws-loose", "loose-db", kind, properties={"Arn": f"{arn}-other"}
                    ),
                ],
                "ArchitectureAsCode": [
                    records.element("aac-solo", "Solo", "Context", dog_tag_apm=SOLO),
                    records.deployed(api, ["aac-node"]),
                    {**asdict(node), "runtime": {"provider": "aws", "resourceId": arn}},
                ],
            }
        )
        found = {
            row["resource_enterprise_entity_id"]: row["application_link"]
            for row in scenario.named(views.VIEW_UNATTRIBUTED_RESOURCES_CURRENT)
        }
        # The node and the database it names are one thing, under the design's name.
        self.assertEqual(
            found, {"Solo Node": sql.LINKED_WITHOUT_KEY, "loose-db": sql.NO_APPLICATION}
        )
        counted = one(scenario.view(views.VIEW_REVIEW_SOURCES_CURRENT), source_system="AWS")
        self.assertEqual(
            (counted["running_resources"], counted["resources_without_application_key"]), (2, 2)
        )


class TestTheAreasOfFlowsAndExposure(unittest.TestCase):
    """The answers of two areas on the estates of the views they are read from."""

    def test_data_flows_are_answered_by_what_is_recorded_and_what_is_observed(self) -> None:
        scenario = ImpactScenario().load(every(flow_estate()))
        found = {
            name: row for (name, area), row in scenario.answers().items() if area == AREA_DATA_FLOWS
        }
        payments, orders, ledger = (found[name] for name in ("Payments", "Orders", "Ledger"))
        self.assertEqual(payments["coverage_status"], ANSWERED)
        self.assertEqual(payments["answered_by"], [sql.PART_OBSERVED, sql.PART_RECORDED])
        # A machine nobody analysed: the flows recorded are an answer in part.
        self.assertEqual(orders["coverage_status"], PARTLY)
        self.assertEqual(
            (orders["answered_by"], orders["not_reported"], orders["not_read"]),
            ([sql.PART_RECORDED], [sql.PART_OBSERVED], []),
        )
        # No flow is recorded and no source that observes holds a machine of it.
        self.assertEqual(ledger["coverage_status"], NOT_READ)
        self.assertEqual((ledger["answered_by"], ledger["not_read"]), ([], [sql.PART_OBSERVED]))

    def test_machines_that_reported_no_connection_are_no_observed_flow(self) -> None:
        # Every machine of the application was analysed and spoke to nothing.
        scenario = ImpactScenario().load(
            {
                "ServiceNow": [application("quiet", "APM00921", "Quiet")],
                "VMware": [machine("vm-q", "quiet-01", dog_tag_apm="APM00921", **analysed([]))],
            }
        )
        flows = one(
            scenario.named(data_flow_views.VIEW_APPLICATION_FLOW_COVERAGE_CURRENT),
            application_enterprise_entity_id="Quiet",
        )
        self.assertEqual(
            (flows["observation_status"], flows["observed_connections"]),
            (sql.OBSERVATION_REPORTED, 0),
        )
        row = scenario.answers()[("Quiet", AREA_DATA_FLOWS)]
        # Nothing observed is no answer, and no source that records flows was read.
        self.assertEqual(row["coverage_status"], NOT_READ)
        self.assertEqual((row["answered_by"], row["not_reported"]), ([], []))
        self.assertEqual(
            row["not_read"],
            ["ArchitectureAsCode", "Collibra", "Databricks", sql.PART_RECORDED],
        )
        self.assertEqual(
            (row["sources_read"], row["sources_not_read"]),
            (["ServiceNow"], ["ArchitectureAsCode", "Collibra", "Databricks"]),
        )

    def test_exposure_is_answered_where_every_resource_was_assessed(self) -> None:
        kind = "Microsoft.Compute/virtualMachines"
        scenario = ImpactScenario().load(
            every(
                {
                    "ServiceNow": [
                        application("open", "APM00911", "Open"),
                        application("shut", "APM00912", "Shut"),
                    ],
                    "Azure": [
                        *records.azure_estate()[:2],
                        records.azure(
                            "open-vm",
                            kind,
                            dog_tag_apm="APM00911",
                            **records.assessed(records.EXPOSED, open_ports="443"),
                        ),
                        records.azure(
                            "shut-vm",
                            kind,
                            dog_tag_apm="APM00912",
                            **records.assessed(records.CLOSED),
                        ),
                    ],
                }
            )
        )
        found = scenario.answers()
        reached, closed = found[("Open", AREA_EXPOSURE)], found[("Shut", AREA_EXPOSURE)]
        self.assertEqual(reached["coverage_status"], ANSWERED)
        self.assertEqual(
            (reached["answered_by"], reached["not_reported"], reached["not_read"]),
            ([sql.PART_REACH], [], []),
        )
        # Assessed and found closed: nothing found, and nothing left unread.
        self.assertEqual(closed["coverage_status"], NONE_FOUND)
        self.assertEqual((closed["answered_by"], closed["not_read"]), ([], []))

    def test_exposure_is_never_answered_while_a_resource_is_not_assessed(
        self,
    ) -> None:
        scenario = ImpactScenario().load(every(records.estate()))
        found = scenario.answers()
        exposure = {name: row for (name, area), row in found.items() if area == AREA_EXPOSURE}
        # Reachable, and some of its resources nothing assessed: never answered.
        for name in ("Ledger", "Payments Platform"):
            self.assertEqual(exposure[name]["coverage_status"], PARTLY)
            self.assertEqual(
                (exposure[name]["answered_by"], exposure[name]["not_read"]),
                ([sql.PART_REACH], [sql.PART_UNASSESSED]),
            )
            self.assertEqual(exposure[name]["not_reported"], [])
        # Not read comes before not reported where both hold and nothing is found.
        self.assertEqual(exposure["Orders"]["coverage_status"], NOT_READ)
        self.assertEqual(
            (exposure["Orders"]["not_reported"], exposure["Orders"]["not_read"]),
            ([sql.PART_UNSTATED], [sql.PART_UNASSESSED]),
        )
        # An application that runs nowhere known: read, and nothing found.
        self.assertEqual(found[("Archive", AREA_INFRASTRUCTURE)]["coverage_status"], NONE_FOUND)
        # Each source of running resources counts those that carry no key.
        counted = {
            row["source_system"]: (
                row["running_resources"],
                row["resources_without_application_key"],
            )
            for row in scenario.view(views.VIEW_REVIEW_SOURCES_CURRENT)
        }
        self.assertEqual((counted["Kubernetes"], counted["Azure"]), ((7, 5), (12, 3)))
        self.assertEqual(counted["ServiceNow"], (None, None))
        self.assertEqual(exposure["Archive"]["coverage_status"], NOT_READ)
        self.assertEqual(exposure["Archive"]["not_reported"], [])
        payments = found[("Payments Platform", AREA_INFRASTRUCTURE)]
        self.assertEqual(
            (payments["coverage_status"], payments["answered_by"]), (ANSWERED, [sql.PART_RUNNING])
        )


# The sources of the small estate each area is answered from.
SWITCHED_OFF: Mapping[str, Tuple[str, ...]] = {
    AREA_COMPOSITION: ("ArchitectureAsCode",),
    AREA_TECHNOLOGY: ("Azure",),
    AREA_INFRASTRUCTURE: ("Azure",),
    AREA_EXPOSURE: ("Azure",),
    AREA_DATA_FLOWS: ("ServiceNow",),
    AREA_OWNERSHIP: ("ServiceNow",),
    AREA_RECOVERY: ("ArchitectureAsCode",),
    AREA_COST: (),
    AREA_POLICY: ("ArchitectureAsCode",),
    AREA_DRIFT: ("ArchitectureAsCode",),
    AREA_DECISIONS: ("ServiceNow",),
    AREA_SCORECARD: ("ArchitectureScorecard",),
    AREA_CAPABILITIES: ("Azure",),
}


class TestASourceSwitchedOff(unittest.TestCase):
    """A second run without one source: every area it answers is not read."""

    scenarios: ClassVar[Dict[str, ImpactScenario]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.scenarios = {}
        for source in ("ArchitectureAsCode", "ArchitectureScorecard", "Azure", "ServiceNow"):
            scenario = ImpactScenario().load(every(review()), finops=costs())
            later = {name: nodes for name, nodes in every(review()).items() if name != source}
            cls.scenarios[source] = scenario.load(later, run=1, finops=costs())
        cls.scenarios["costs"] = (
            ImpactScenario().load(every(review()), finops=costs()).load(every(review()), run=1)
        )

    def test_every_area_is_listed_with_the_source_that_is_switched_off(self) -> None:
        self.assertEqual(tuple(SWITCHED_OFF), REVIEW_AREAS)
        for area in RULES.areas:
            self.assertLessEqual(set(SWITCHED_OFF[area.area]), set(area.sources), area.area)

    def test_an_area_whose_source_is_off_is_not_read_and_never_none_found(self) -> None:
        for area, sources in SWITCHED_OFF.items():
            with self.subTest(area=area):
                scenario = self.scenarios[sources[0] if sources else "costs"]
                found = scenario.answers()
                bare, solo = found[("Bare", area)], found[("Solo", area)]
                self.assertEqual(bare["coverage_status"], NOT_READ)
                # What an older reading found is still shown, and is no whole answer.
                self.assertIn(solo["coverage_status"], (NOT_READ, PARTLY))
                for row in (bare, solo):
                    self.assertTrue(row["not_read"], row)
                    if sources:
                        self.assertEqual(row["sources_not_read"], list(sources))
                        self.assertLessEqual(set(sources), set(row["not_read"]))

    def test_none_found_is_never_said_of_an_area_with_a_source_off(self) -> None:
        for name, scenario in self.scenarios.items():
            off = {
                area.area
                for area in RULES.areas
                if name in area.sources or (name == "costs" and area.area == AREA_COST)
            }
            self.assertTrue(off, name)
            for (_, area), row in scenario.answers().items():
                if area in off:
                    self.assertNotEqual(row["coverage_status"], NONE_FOUND, (name, area))
                    self.assertNotEqual(row["coverage_status"], ANSWERED, (name, area))

    def test_the_other_areas_keep_their_answers(self) -> None:
        found = statuses(self.scenarios["ArchitectureAsCode"], "Bare")
        self.assertEqual((found[AREA_INFRASTRUCTURE], found[AREA_COST]), (NONE_FOUND, NONE_FOUND))
        self.assertEqual(statuses(self.scenarios["costs"], "Bare")[AREA_INFRASTRUCTURE], NONE_FOUND)

    def test_a_source_that_is_off_is_listed_as_not_read_with_its_last_reading(self) -> None:
        rows = self.scenarios["Azure"].view(views.VIEW_REVIEW_SOURCES_CURRENT)
        azure = one(rows, source_system="Azure")
        self.assertEqual(azure["read_status"], sql.NOT_READ)
        self.assertEqual(one(rows, source_system="ServiceNow")["read_status"], sql.READ)
        self.assertGreater(
            azure["data_age_days"], one(rows, source_system="ServiceNow")["data_age_days"]
        )
        self.assertLess(
            azure["last_read_batch_id"], one(rows, source_system="ServiceNow")["last_read_batch_id"]
        )
        # An area that rests on it and on a source read since is as old as its oldest.
        technology = self.scenarios["Azure"].answers()[("Bare", AREA_TECHNOLOGY)]
        self.assertEqual(
            (technology["sources_read"], technology["sources_not_read"]),
            (sorted(set(RULES.areas[1].sources) - {"Azure"}), ["Azure"]),
        )
        self.assertEqual(technology["data_age_days"], azure["data_age_days"])
        self.assertEqual(str(technology["oldest_read_at"]), str(azure["last_read_at"]))

    def test_the_impact_of_an_application_names_the_source_not_read_and_its_newest_batch(
        self,
    ) -> None:
        scenario = self.scenarios["ArchitectureAsCode"]
        reached = scenario.reached("Solo")
        # What the design stated was last seen a run ago and is still listed.
        self.assertLess(
            reached["Solo API"]["last_seen_batch_id"], reached["needs-solo"]["last_seen_batch_id"]
        )
        row = scenario.applications()["Solo"]
        self.assertEqual(row["last_seen_batch_id"], reached["needs-solo"]["last_seen_batch_id"])
        self.assertEqual(
            (row["impact_status"], row["sources_read"], row["sources_not_read"]),
            (
                sql.FOUND,
                [name for name in DEPENDENCY_SOURCES if name != "ArchitectureAsCode"],
                ["ArchitectureAsCode"],
            ),
        )

    def test_one_source_of_running_resources_read_and_one_not_is_not_read(self) -> None:
        first = every(
            {
                "ServiceNow": [application("bare", BARE, "Bare")],
                "Azure": [
                    *records.azure_estate()[:2],
                    records.azure("stray-vm", "Microsoft.Web/sites"),
                ],
                "AWS": records.aws_estate(),
            }
        )
        scenario = ImpactScenario().load(first)
        row = scenario.answers()[("Bare", AREA_INFRASTRUCTURE)]
        self.assertEqual((row["coverage_status"], row["not_read"]), (NONE_FOUND, []))
        scenario.load({name: nodes for name, nodes in first.items() if name != "Azure"}, run=1)
        row = scenario.answers()[("Bare", AREA_INFRASTRUCTURE)]
        self.assertEqual(row["coverage_status"], NOT_READ)
        # The area says so itself, beside the source that was not read.
        self.assertEqual(row["not_read"], ["Azure", sql.PART_RUNNING])
        self.assertEqual(
            (row["sources_read"], row["sources_not_read"]),
            (sorted(set(RULES.areas[2].sources) - {"Azure"}), ["Azure"]),
        )

    def test_a_cmdb_read_alone_is_never_none_found_of_running_resources(self) -> None:
        scenario = ImpactScenario().load({"ServiceNow": [application("bare", BARE, "Bare")]})
        found = scenario.answers()
        named = {area.area: sorted(area.sources) for area in RULES.areas}
        for area in (AREA_INFRASTRUCTURE, AREA_EXPOSURE, AREA_COST, AREA_RECOVERY):
            row = found[("Bare", area)]
            self.assertEqual(row["coverage_status"], NOT_READ, area)
            self.assertIn(sql.NO_SOURCE_READ, row["not_read"])
            # Every source of the area is named as not read; costs name none.
            self.assertEqual((row["sources_read"], row["sources_not_read"]), ([], named[area]))
            self.assertLessEqual(set(named[area]), set(row["not_read"]))
            self.assertIsNone(row["oldest_read_at"])
            self.assertIsNone(row["data_age_days"])


# Each relationship type the rules hold: what the failure of its source does to
# its target, and what the failure of its target does to its source. Written
# out here, and read through the walk: a direction that is wrong in the rules
# or in the statements fails, whichever it is.
_A, _P = sql.AFFECTED, sql.POSSIBLY_AFFECTED
EFFECTS: Mapping[str, Tuple[Optional[str], Optional[str]]] = {
    # The source needs the target.
    "DEPENDS_ON": (None, _A),
    "CONSUMES": (None, _A),
    "Uses": (None, _A),
    "RUNS_ON": (None, _A),
    "SUPPORTED_BY": (None, _A),
    "REALIZED_BY": (None, _A),
    "STANDARDIZED_ON": (None, _A),
    "GROUNDED_ON": (None, _A),
    "Located In": (None, _A),
    "Routes Through": (None, _A),
    # The source needs one of several, of which the target is one.
    "Depends On": (None, _P),
    "CLUSTER_RUNS_ON_INSTANCE": (None, _P),
    # The target is inside the source, or takes its data.
    "CONTAINS": (_A, _P),
    "Contains": (_A, _P),
    "Flows To": (_A, _P),
    "FEEDS": (_A, _P),
    "DELIVERS_TO": (_A, _P),
    # The source takes the data of the target.
    "RECEIVES_DATA_FROM": (_P, _A),
    # Each end is the other, or takes the data of the other.
    "EXCHANGES_DATA_WITH": (_A, _A),
    "CLUSTER_IS_CLOUD_RESOURCE": (_A, _A),
    # A connection, and no direction.
    "CONNECTS": (_P, _P),
    "Connects": (_P, _P),
    "CONNECTS_TO": (_P, _P),
    "CONNECTED_BY": (_P, _P),
    "REFERENCE": (_P, _P),
    "REALIZES": (_P, _P),
    "DEPLOYED_AS": (_P, _P),
    "INSTANCE_OF": (_P, _P),
    "Peers With": (_P, _P),
    "Attached To": (_P, _P),
    # A rule, a record or a finding: no failure travels along it.
    "Governed By": (None, None),
    "MANAGED_AS_CODE": (None, None),
    "ConformsTo": (None, None),
    "Affects": (None, None),
    "Targets": (None, None),
    "GOVERNS": (None, None),
    "Governs": (None, None),
}


def pairs(scenario: ImpactScenario) -> Dict[Tuple[str, str], str]:
    """How sure each row of the walk is, by the names of its two ends."""
    return {
        (
            str(row["failed_enterprise_entity_id"]),
            str(row["affected_enterprise_entity_id"]),
        ): str(row["impact_certainty"])
        for row in scenario.named(views.VIEW_IMPACT_CURRENT)
    }


class TestEachDirectionThroughTheWalk(unittest.TestCase):
    """One relationship of each type the rules hold, walked from both ends."""

    scenario: ClassVar[ImpactScenario]
    types: ClassVar[List[str]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.types = sorted(EFFECTS)
        cls.scenario = ImpactScenario().load(
            {
                "ServiceNow": [
                    node
                    for place, kind in enumerate(cls.types)
                    for node in (item(f"t{place}"), item(f"s{place}", (f"t{place}", kind)))
                ]
            }
        )

    def test_the_table_here_is_of_the_types_the_rules_hold(self) -> None:
        self.assertEqual(sorted(RULES.direction_of), self.types)

    def test_a_failure_travels_as_the_type_says_and_no_other_way(self) -> None:
        found = pairs(rebuilt(self.scenario, RULES))
        for place, kind in enumerate(self.types):
            with self.subTest(kind=kind):
                source, target = f"s{place}", f"t{place}"
                self.assertEqual(
                    (found.get((source, target)), found.get((target, source))), EFFECTS[kind]
                )

    def test_a_doubted_type_is_possibly_affected_both_ways_and_no_other_is(self) -> None:
        found = pairs(rebuilt(self.scenario, DOUBTING))
        for place, kind in enumerate(self.types):
            with self.subTest(kind=kind):
                source, target = f"s{place}", f"t{place}"
                said = (found.get((source, target)), found.get((target, source)))
                self.assertEqual(
                    said, (POSSIBLY, POSSIBLY) if kind == "CONTAINS" else EFFECTS[kind]
                )


def stated(scenario: ImpactScenario, rows: Sequence[Tuple[str, str, str, str, str]]) -> None:
    """Puts rows of (type, source, target, sources, batch) in place of the
    current relationships, as the walk reads them."""
    ids = {name: entity for entity, name in scenario.names().items()}
    name = quoted("arch", SCHEMAS.gold, VIEW_RELATIONSHIPS_CURRENT)
    scenario.warehouse.views[name] = " UNION ALL ".join(
        f"SELECT '{kind}' AS relationship_type, "  # noqa: S608
        f"'{ids[source]}' AS source_enterprise_entity_id, "
        f"'{ids[target]}' AS target_enterprise_entity_id, "
        f"array({sources}) AS contributing_sources, '{batch}' AS last_seen_batch_id"
        for kind, source, target, sources, batch in rows
    )
    # The stand-in rebuilds a view when it is read: the walk reads this one.
    scenario.view(VIEW_RELATIONSHIPS_CURRENT)


class TestARackThatFails(unittest.TestCase):
    def test_what_is_in_it_and_what_runs_on_that_are_affected(self) -> None:
        # As ServiceNow states them: (type, parent, child).
        for rack in (("In Rack::Rack contains", "web", "rack"), ("Rack::Racked in", "rack", "web")):
            with self.subTest(rack=rack[0]):
                listed: Dict[str, List[Tuple[str, str]]] = {"job": [], "rack": [], "web": []}
                for name, parent, child in (rack, ("Runs on::Runs", "job", "web")):
                    row = {"type": {"display_value": name}, "parent": parent, "child": child}
                    read = relationship(row, {**RELATIONSHIP_TYPES, **PLACEMENT_RELATIONSHIP_TYPES})
                    assert read is not None
                    source, target, kind = read
                    listed[source].append((target, kind))
                scenario = ImpactScenario().load(
                    {"ServiceNow": [item(name, *relations) for name, relations in listed.items()]}
                )
                reached = scenario.reached("rack")
                self.assertEqual(
                    {
                        name: (row["impact_certainty"], row["steps"])
                        for name, row in reached.items()
                    },
                    {"web": (AFFECTED, 1), "job": (AFFECTED, 2)},
                )
                # The rack is not known to need what is in it.
                self.assertEqual(scenario.reached("web")["rack"]["impact_certainty"], POSSIBLY)


class TestADirectionASourceLeavesInDoubt(unittest.TestCase):
    def test_no_direction_is_in_doubt_as_shipped(self) -> None:
        self.assertEqual(RULES.doubted, ())

    def test_a_relationship_another_source_states_too_is_not_in_doubt(self) -> None:
        # The CMDB lists the pair twice, as two of its types that are mapped
        # to one: it is one source still, and no more in doubt for that.
        twice = item("r1", ("r2", "CONTAINS"), ("r2", "CONTAINS"))
        scenario = ImpactScenario().load({"ServiceNow": [twice, item("r2"), item("r3")]})
        rebuilt(scenario, DOUBTING)
        self.assertEqual(scenario.reached("r1")["r2"]["impact_certainty"], POSSIBLY)
        self.assertEqual(scenario.reached("r2")["r1"]["impact_certainty"], POSSIBLY)
        # The virtual estate states the same containment: its direction is known.
        stated(scenario, [("CONTAINS", "r1", "r2", "'ServiceNow', 'VMware'", "b")])
        rebuilt(scenario, DOUBTING)
        self.assertEqual(scenario.reached("r1")["r2"]["impact_certainty"], AFFECTED)
        self.assertEqual(scenario.reached("r2")["r1"]["impact_certainty"], POSSIBLY)
        # Stated by the CMDB alone, it is in doubt again.
        stated(scenario, [("CONTAINS", "r1", "r2", "'ServiceNow'", "b")])
        rebuilt(scenario, DOUBTING)
        self.assertEqual(scenario.reached("r1")["r2"]["impact_certainty"], POSSIBLY)
        # The doubt is of the pair the typed list states, and of its type.
        stated(
            scenario,
            [
                ("CONTAINS", "r1", "r3", "'ServiceNow'", "b"),
                ("DEPENDS_ON", "r1", "r2", "'ServiceNow'", "b"),
            ],
        )
        rebuilt(scenario, DOUBTING)
        self.assertEqual(scenario.reached("r1")["r3"]["impact_certainty"], AFFECTED)
        self.assertEqual(scenario.reached("r2")["r1"]["impact_certainty"], AFFECTED)
        self.assertNotIn("r2", scenario.reached("r1"))

    def test_what_the_cmdb_states_by_its_tree_is_not_in_doubt(self) -> None:
        below = snow("c2", "cmdb_ci_service", "c2")
        below.parent_id = "servicenow-c1"
        scenario = ImpactScenario().load({"ServiceNow": [item("c1"), below]})
        rebuilt(scenario, DOUBTING)
        self.assertEqual(scenario.reached("c1")["c2"]["impact_certainty"], AFFECTED)
        self.assertEqual(scenario.reached("c2")["c1"]["impact_certainty"], POSSIBLY)

    def test_a_typed_list_that_states_another_type_of_the_pair_is_no_doubt_of_this_one(
        self,
    ) -> None:
        # The tree says that c1 contains c2, and the typed list only that c1
        # is connected to it: the list states no containment to be in doubt.
        below = snow("c2", "cmdb_ci_service", "c2")
        below.parent_id = "servicenow-c1"
        scenario = ImpactScenario().load({"ServiceNow": [item("c1", ("c2", "CONNECTS_TO")), below]})
        rebuilt(scenario, DOUBTING)
        held = {row["relationship_type"] for row in scenario.view(VIEW_RELATIONSHIPS_CURRENT)}
        self.assertLessEqual({"CONTAINS", "CONNECTS_TO"}, held)
        self.assertEqual(scenario.reached("c1")["c2"]["impact_certainty"], AFFECTED)

    def test_a_typed_list_of_an_older_batch_is_no_doubt_of_today(self) -> None:
        scenario = ImpactScenario().load(
            {"ServiceNow": [item("r1", ("r2", "CONTAINS")), item("r2")]}
        )
        rebuilt(scenario, DOUBTING)
        self.assertEqual(scenario.reached("r1")["r2"]["impact_certainty"], POSSIBLY)
        # The record that listed it is in the CMDB's batch no more, and its
        # cleansed row, of the batch before, still holds the list. The record
        # below it states the containment by the tree: no list of today
        # states it, so nothing of today leaves it in doubt.
        below = item("r2")
        below.parent_id = "servicenow-r1"
        rebuilt(scenario.load({"ServiceNow": [below]}, 1), DOUBTING)
        held = {
            str(row["source_record_id"]): row["_ingest_batch_id"]
            for row in scenario.warehouse.rows(
                quoted("arch", SCHEMAS.silver_cleansed, "servicenow_clean")
            )
        }
        self.assertEqual(held, {"servicenow-r1": run_id(0), "servicenow-r2": run_id(1)})
        self.assertEqual(scenario.reached("r1")["r2"]["impact_certainty"], AFFECTED)

    def test_a_source_is_doubted_only_over_a_typed_list_it_has(self) -> None:
        self.assertEqual(sorted(walk.TYPED_RELATIONSHIP_PATHS), ["Collibra", "ServiceNow"])
        cloud = dataclasses.replace(
            RULES, doubted=(impact_rules.DoubtedDirection("CONTAINS", ("Azure",)),)
        )
        with self.assertRaises(ImpactRulesError):
            walk.walk_statements("arch", SCHEMAS, cloud, of(0))
        # Two sources in doubt over one type: stated by both alone, still in doubt.
        both = dataclasses.replace(
            RULES,
            doubted=(impact_rules.DoubtedDirection("CONTAINS", ("ServiceNow", "Collibra")),),
        )
        scenario = ImpactScenario().load(
            every({"ServiceNow": [item("r1", ("r2", "CONTAINS")), item("r2")]})
        )
        rebuilt(scenario, both)
        self.assertEqual(scenario.reached("r1")["r2"]["impact_certainty"], POSSIBLY)
        # No doubt at all: the type is read as the table says.
        rebuilt(scenario, RULES)
        self.assertEqual(scenario.reached("r1")["r2"]["impact_certainty"], AFFECTED)


class TestTwoRelationshipsOfOnePair(unittest.TestCase):
    def test_the_one_shown_is_the_same_whatever_order_the_rows_come_in(self) -> None:
        scenario = ImpactScenario().load({"ServiceNow": [item("q1"), item("q2")]})
        rows = [
            ("DEPENDS_ON", "q2", "q1", "'VMware'", "b1"),
            ("DEPENDS_ON", "q2", "q1", "'ServiceNow'", "b1"),
            ("DEPENDS_ON", "q2", "q1", "'ServiceNow'", "b2"),
            ("CONSUMES", "q2", "q1", "'ServiceNow'", "b3"),
        ]
        shown: List[Tuple[object, ...]] = []
        for order in (rows, list(reversed(rows)), [rows[1], rows[3], rows[0], rows[2]]):
            stated(scenario, order)
            rebuilt(scenario, RULES)
            row = scenario.reached("q1")["q2"]
            shown.append(
                (
                    row["relationship_type"],
                    row["basis"],
                    row["contributing_sources"],
                    row["last_seen_batch_id"],
                )
            )
        # The first type by name; then what rests on a record before what was
        # observed, the sources in order, and the newest batch.
        self.assertEqual(shown, [("CONSUMES", BASIS_DECLARED, ["ServiceNow"], "b3")] * 3)
        for order in (rows[:3], list(reversed(rows[:3]))):
            stated(scenario, order)
            rebuilt(scenario, RULES)
            row = scenario.reached("q1")["q2"]
            self.assertEqual(
                (row["basis"], row["contributing_sources"], row["last_seen_batch_id"]),
                (BASIS_DECLARED, ["ServiceNow"], "b2"),
            )


class TestAThingAStepLeftOutStaysOut(unittest.TestCase):
    def test_a_later_step_goes_on_from_the_last_one_only(self) -> None:
        # b needs the root; c1 and c2 need b; d1 needs c1 and d2 needs c2.
        scenario = ImpactScenario().load(
            {
                "ServiceNow": [
                    item("root"),
                    item("b", ("root", "DEPENDS_ON")),
                    item("c1", ("b", "DEPENDS_ON")),
                    item("c2", ("b", "DEPENDS_ON")),
                    item("d1", ("c1", "DEPENDS_ON")),
                    item("d2", ("c2", "DEPENDS_ON")),
                ]
            }
        )
        self.assertEqual(
            {name: row["steps"] for name, row in scenario.reached("root").items()},
            {"b": 1, "c1": 2, "c2": 2, "d1": 3, "d2": 3},
        )
        rebuilt(scenario, dataclasses.replace(RULES, max_entities_per_step=1))
        found = scenario.reached("root")
        # One thing a step: the one of the two the second step left out is not
        # taken up by a later one, which goes on from what the last one kept.
        self.assertEqual(sorted(cast(int, row["steps"]) for row in found.values()), [1, 2, 3])
        kept = {cast(int, row["steps"]): name for name, row in found.items()}
        self.assertEqual(kept[1], "b")
        self.assertEqual(kept[3], kept[2].replace("c", "d"))
        self.assertEqual(
            {row["walk_status"] for row in found.values()}, {"Cut off at 1 things a step"}
        )


class _Stopping:
    """A warehouse that runs so many statements and then fails."""

    def __init__(self, inner: Any, statements: int) -> None:
        self._inner = inner
        self._left = statements

    def execute(self, statement: str, params: Optional[Mapping[str, str]] = None) -> Any:
        if self._left == 0:
            raise IntegrationError("The warehouse stopped.")
        self._left -= 1
        return self._inner.execute(statement, params)


class TestTheWalkIsWrittenStepByStep(unittest.TestCase):
    def test_a_walk_is_as_many_statements_as_its_steps_and_three(self) -> None:
        relationship = quoted("arch", SCHEMAS.gold, VIEW_RELATIONSHIPS_CURRENT)
        build = quoted("arch", SCHEMAS.gold, sql.WALK_BUILD_TABLE)
        served = quoted("arch", SCHEMAS.gold, sql.WALK_TABLE)
        longest: Set[int] = set()
        for depth in (1, 2, 5, impact_rules.MAX_STEPS):
            with self.subTest(depth=depth):
                rules = dataclasses.replace(RULES, max_steps=depth)
                statements = walk.walk_statements("arch", SCHEMAS, rules, of(0))
                self.assertEqual(len(statements), depth + 3)
                # No statement reads the relationships more than twice, however
                # deep the walk, and none names a common table expression an
                # engine may write out again wherever it is named.
                self.assertEqual(max(text.count(relationship) for text in statements), 2)
                self.assertEqual(sum(text.count(relationship) for text in statements), depth + 3)
                for text in statements:
                    self.assertNotIn("WITH ", text)
                    self.assertNotIn("RECURSIVE", text.upper())
                longest.add(max(len(text) for text in statements))
                # The working table is emptied first and the served one written last.
                self.assertTrue(statements[0].startswith(f"INSERT OVERWRITE {build} "))
                self.assertTrue(statements[-1].startswith(f"INSERT OVERWRITE {served} "))
                for text in statements[1:-1]:
                    self.assertTrue(text.startswith(f"INSERT INTO {build} "))
                    self.assertNotIn(served, text)
        # A deeper walk is more statements and no longer one.
        self.assertEqual(len(longest), 1)

    def test_the_view_reads_the_walk_and_walks_nothing(self) -> None:
        relationship = quoted("arch", SCHEMAS.gold, VIEW_RELATIONSHIPS_CURRENT)
        bodies = {
            depth: views.view_bodies("arch", SCHEMAS, dataclasses.replace(RULES, max_steps=depth))[
                views.VIEW_IMPACT_CURRENT
            ]
            for depth in (1, impact_rules.MAX_STEPS)
        }
        for body in bodies.values():
            self.assertNotIn(relationship, body)
            self.assertIn(quoted("arch", SCHEMAS.gold, sql.WALK_TABLE), body)
            self.assertNotIn(sql.WALK_BUILD_TABLE, body)
        self.assertLess(abs(len(bodies[1]) - len(bodies[impact_rules.MAX_STEPS])), 8)

    def test_a_walk_that_fails_part_of_the_way_leaves_the_one_before_it(self) -> None:
        scenario = ImpactScenario().load(
            {
                "ServiceNow": [
                    item("w1"),
                    item("w2", ("w1", "DEPENDS_ON")),
                    item("w3", ("w2", "DEPENDS_ON")),
                ]
            }
        )
        before = sorted(map(repr, scenario.view(views.VIEW_IMPACT_CURRENT)))
        self.assertEqual(set(scenario.reached("w1")), {"w2", "w3"})
        shallow = dataclasses.replace(RULES, max_steps=1)
        # Every statement of the walk and the check before the last of them.
        executed = len(walk.walk_statements("arch", SCHEMAS, shallow, of(0))) + 1
        for ran in range(executed):
            with self.subTest(ran=ran):
                client = cast(SqlWarehouseClient, _Stopping(scenario.warehouse, ran))
                with self.assertRaises(IntegrationError):
                    views.ImpactCoverageViews(client, "arch", SCHEMAS, None, shallow).write_late(
                        run_id(0), began(0)
                    )
                served = sorted(map(repr, scenario.view(views.VIEW_IMPACT_CURRENT)))
                self.assertEqual(served, before)
        # Written whole, it takes the place of the one before it.
        client = cast(SqlWarehouseClient, _Stopping(scenario.warehouse, executed))
        read = views.ImpactCoverageViews(client, "arch", SCHEMAS, None, shallow).write_late(
            run_id(0), began(0)
        )
        self.assertEqual(read, (views.VIEW_IMPACT_CURRENT, views.VIEW_APPLICATION_IMPACT_CURRENT))
        self.assertEqual(set(scenario.reached("w1")), {"w2"})

    def test_the_gold_step_writes_the_walk_with_the_rules_it_is_given(self) -> None:
        client = MagicMock()

        # The check of the working table: no row of another run, and one mark.
        def answered(statement: str) -> List[List[int]]:
            return [[0, 1]] if statement.startswith("SELECT") else []

        client.execute.side_effect = answered
        made = views.ImpactCoverageViews(client, "arch", SCHEMAS)
        # Nothing is written with the other derived tables: the walk is last.
        made.materialise()
        client.execute.assert_not_called()
        made.write_late(run_id(3), began(3))
        ran = [call.args[0] for call in client.execute.call_args_list]
        *steps, serve = walk.walk_statements("arch", SCHEMAS, RULES, of(3))
        self.assertEqual(ran, [*steps, walk.build_check("arch", SCHEMAS, of(3)), serve])
        self.assertEqual(made.late_stage, "impact_walk")


class _Meddling:
    """A warehouse client beside which another writer changes the working
    table of the walk, just before the walk is checked or, with ``at``,
    before another statement."""

    def __init__(self, inner: object, change: str, at: str = "SELECT count(") -> None:
        self._inner = cast(SqlWarehouseClient, inner)
        self._change = change
        self._at = at
        self.changed = 0

    def execute(self, statement: str, params: Optional[Mapping[str, str]] = None) -> List[Any]:
        if statement.startswith(self._at):
            self.changed += 1
            self._inner.execute(self._change)
        return self._inner.execute(statement, params)


def alpha(*needing: str) -> Dict[str, Sequence[object]]:
    """Alpha, an application, and the things that need it."""
    return every(
        {
            "ServiceNow": [
                application("a", "APM00931", "Alpha"),
                *(item(name, ("a", "DEPENDS_ON")) for name in needing),
                item("apart"),
            ]
        }
    )


def walk_rows(scenario: ImpactScenario, table: str, columns: str = "*") -> List[str]:
    """The rows of a table of the walk as the warehouse holds them, in order."""
    name = quoted("arch", SCHEMAS.gold, table)
    client = cast(SqlWarehouseClient, scenario.warehouse)
    return sorted(repr(row) for row in client.execute(f"SELECT {columns} FROM {name}"))  # noqa: S608


class TestAWalkOfAnOlderRun(unittest.TestCase):
    def failing(self, scenario: ImpactScenario, batches: Mapping[str, Sequence[object]]) -> str:
        """Loads the next run with a walk that cannot be written; returns what
        the run said of itself."""
        with patch.object(
            views.ImpactCoverageViews,
            "write_late",
            side_effect=IntegrationError("The warehouse stopped."),
        ):
            with self.assertRaises(AssertionError) as failed:
                scenario.load(batches, scenario.run + 1)
        return str(failed.exception)

    def test_a_walk_the_newest_run_did_not_write_is_never_an_answer_of_today(self) -> None:
        scenario = ImpactScenario().load(alpha())
        row = scenario.applications()["Alpha"]
        self.assertEqual(
            (row["impact_status"], row["walk_status"]), (NONE_FOUND, sql.WALK_COMPLETE)
        )
        # The next run reads that x1 needs Alpha, and its walk fails.
        said = self.failing(scenario, alpha("x1"))
        self.assertIn("impact_walk", said)
        self.assertNotIn("data_quality", said)
        needing = {
            (row["source_enterprise_entity_id"], row["relationship_type"])
            for row in scenario.named(VIEW_RELATIONSHIPS_CURRENT)
        }
        self.assertIn(("x1", "DEPENDS_ON"), needing)
        older = f"{sql.WALK_OLDER}: {run_id(0)}"
        row = scenario.applications()["Alpha"]
        self.assertEqual(
            (row["impact_status"], row["walk_status"], row["directly_affected"]),
            (NOT_READ, older, 0),
        )
        self.assertEqual(scenario.reached("Alpha"), {})
        # Everything else of the run is done and of that run.
        cmdb = one(scenario.view(views.VIEW_REVIEW_SOURCES_CURRENT), source_system="ServiceNow")
        self.assertEqual((cmdb["read_status"], cmdb["last_read_batch_id"]), (sql.READ, run_id(1)))
        self.assertEqual(scenario.answers()[("Alpha", AREA_OWNERSHIP)]["sources_not_read"], [])
        # The run after writes its walk, and the answer is of today again.
        scenario.load(alpha("x1"), 2)
        row = scenario.applications()["Alpha"]
        self.assertEqual(
            (row["impact_status"], row["walk_status"], row["directly_affected"]),
            (sql.FOUND, sql.WALK_COMPLETE, 1),
        )

    def again(
        self, scenario: ImpactScenario, days: int, fails: bool, run: Optional[int] = None
    ) -> TaskOutcome:
        """The Gold task of the job once more, that many days on and with
        nothing new loaded: it runs as of the batch it ran as of before, or
        as of the run it is told."""
        as_of = None if run is None else run_id(run)
        scenario.now = START + timedelta(days=days)
        client = cast(SqlWarehouseClient, scenario.warehouse)
        store = cast(DatabricksStore, scenario.volume)
        tasks = gold_tasks(client, store, "arch", SCHEMAS, scenario.clock, scenario.resolver)
        if not fails:
            return tasks.run_task(CANONICAL_GOLD_RECONCILE, as_of)
        with patch.object(
            views.ImpactCoverageViews,
            "write_late",
            side_effect=IntegrationError("The warehouse stopped."),
        ):
            return tasks.run_task(CANONICAL_GOLD_RECONCILE, as_of)

    def test_a_run_the_gold_task_logged_and_no_batch_names_leaves_an_older_walk(self) -> None:
        # The task told to run as of a run that loaded nothing, at the very
        # time of the pass before: only the run in its log is newer.
        scenario = ImpactScenario().load(alpha("x1"))
        failed = self.again(scenario, 0, fails=True, run=1)
        self.assertEqual(
            (failed.run_id, failed.failed_stage), (run_id(1), views.ImpactCoverageViews.late_stage)
        )
        older = f"{sql.WALK_OLDER}: {run_id(0)}"
        row = scenario.applications()["Alpha"]
        self.assertEqual((row["impact_status"], row["walk_status"]), (NOT_READ, older))

    def test_a_pass_that_loads_no_batch_and_writes_no_walk_leaves_an_older_walk(self) -> None:
        # Gold changes without a batch (an exclusion a steward makes, other
        # rules) and runs again as of the same batch, so the walk before it
        # carries the newest run of the batches and of the Gold log alike.
        # When the pass began, which the log holds, tells the two apart.
        scenario = ImpactScenario().load(alpha("x1"))
        failed = self.again(scenario, 1, fails=True)
        self.assertEqual(
            (failed.run_id, failed.failed_stage), (run_id(0), views.ImpactCoverageViews.late_stage)
        )
        client = cast(SqlWarehouseClient, scenario.warehouse)
        log = quoted("arch", SCHEMAS.gold, RECONCILIATION_LOG_TABLE)
        runs = client.execute(f"SELECT run_id FROM {log}")  # noqa: S608
        self.assertEqual([list(row) for row in runs], [[run_id(0)]])
        stamps = walk_rows(scenario, sql.WALK_TABLE, f"DISTINCT {sql.RUN_COLUMN}")
        self.assertEqual(stamps, [repr([run_id(0)])])
        older = f"{sql.WALK_OLDER}: {run_id(0)}"
        row = scenario.applications()["Alpha"]
        self.assertEqual((row["impact_status"], row["walk_status"]), (NOT_READ, older))
        found = scenario.reached("Alpha")
        self.assertEqual(set(found), {"x1"})
        self.assertEqual({row["walk_status"] for row in found.values()}, {older})
        # A pass that loads no batch and writes its walk is of today.
        self.assertTrue(self.again(scenario, 2, fails=False).ok)
        self.assertEqual(
            {row["walk_status"] for row in scenario.reached("Alpha").values()},
            {sql.WALK_COMPLETE},
        )
        row = scenario.applications()["Alpha"]
        self.assertEqual((row["impact_status"], row["walk_status"]), (sql.FOUND, sql.WALK_COMPLETE))

    def test_the_rows_of_an_older_walk_say_which_run_they_are_of(self) -> None:
        scenario = ImpactScenario().load(alpha("x1"))
        self.assertEqual(
            {row["walk_status"] for row in scenario.reached("Alpha").values()},
            {sql.WALK_COMPLETE},
        )
        # x1 needs Alpha no more, and the walk of that run fails: the rows of
        # the walk before are still served, and none says it is complete.
        self.failing(scenario, alpha())
        older = f"{sql.WALK_OLDER}: {run_id(0)}"
        found = scenario.reached("Alpha")
        self.assertEqual(set(found), {"x1"})
        self.assertEqual({row["walk_status"] for row in found.values()}, {older})
        row = scenario.applications()["Alpha"]
        self.assertEqual((row["impact_status"], row["walk_status"]), (NOT_READ, older))
        for row in scenario.view(views.VIEW_IMPACT_CURRENT):
            self.assertEqual(row["walk_status"], older)

    def test_where_no_run_wrote_a_walk_the_views_say_so(self) -> None:
        scenario = ImpactScenario()
        with patch.object(
            views.ImpactCoverageViews,
            "write_late",
            side_effect=IntegrationError("The warehouse stopped."),
        ):
            with self.assertRaises(AssertionError):
                scenario.load(alpha("x1"))
        row = scenario.applications()["Alpha"]
        self.assertEqual((row["impact_status"], row["walk_status"]), (NOT_READ, sql.WALK_MISSING))
        self.assertEqual(scenario.view(views.VIEW_IMPACT_CURRENT), [])

    def test_a_walk_that_reached_nothing_is_still_of_its_run(self) -> None:
        scenario = ImpactScenario().load(
            every({"ServiceNow": [application("a", "APM00931", "Alpha")]})
        )
        self.assertEqual(walk_rows(scenario, sql.WALK_TABLE, sql.RUN_COLUMN), [repr([run_id(0)])])
        self.assertEqual(scenario.applications()["Alpha"]["walk_status"], sql.WALK_COMPLETE)

    def test_a_working_table_another_writer_wrote_into_is_never_served(self) -> None:
        scenario = ImpactScenario().load(alpha("x1"))
        build = quoted("arch", SCHEMAS.gold, sql.WALK_BUILD_TABLE)
        before = walk_rows(scenario, sql.WALK_TABLE)
        self.assertEqual(len(before), 2)
        walked = ", ".join(walk.WALK_COLUMN_NAMES[:-2])
        stamped = ", ".join(walk.WALK_COLUMN_NAMES)
        changes = {
            # A row of another run among those of this one.
            "another run": (
                f"INSERT INTO {build} ({walked}, {sql.RUN_COLUMN}) "  # noqa: S608
                f"SELECT {walked}, '{run_id(7)}' FROM {build} WHERE root_id IS NOT NULL"
            ),
            # Rows no run is named on.
            "no run": (
                f"INSERT INTO {build} ({walked}) "  # noqa: S608
                f"SELECT {walked} FROM {build} WHERE root_id IS NOT NULL"
            ),
            # The table emptied by a writer that began after this one.
            "emptied": f"DELETE FROM {build}",  # noqa: S608
            # The mark of the pass twice: two walks of one pass at once.
            "twice": (
                f"INSERT INTO {build} ({stamped}) "  # noqa: S608
                f"SELECT {stamped} FROM {build} WHERE root_id IS NULL"
            ),
            # Rows of an earlier try of this run, whose statements still ran
            # when this one began: the run is the same, the pass is not.
            "an earlier try": (
                f"INSERT INTO {build} ({stamped}) "  # noqa: S608
                f"SELECT {walked}, {sql.RUN_COLUMN}, CAST('{began(0)}' AS TIMESTAMP) "
                f"FROM {build} WHERE root_id IS NOT NULL"
            ),
        }
        for name, change in changes.items():
            with self.subTest(change=name):
                client = cast(SqlWarehouseClient, _Meddling(scenario.warehouse, change))
                with self.assertRaises(IntegrationError):
                    made = views.ImpactCoverageViews(client, "arch", SCHEMAS)
                    made.write_late(run_id(1), began(1))
                self.assertEqual(walk_rows(scenario, sql.WALK_TABLE), before)
        # Alone, the same run writes its walk and it is served.
        client = cast(SqlWarehouseClient, scenario.warehouse)
        views.ImpactCoverageViews(client, "arch", SCHEMAS).write_late(run_id(1), began(1))
        self.assertEqual(
            set(walk_rows(scenario, sql.WALK_TABLE, sql.RUN_COLUMN)), {repr([run_id(1)])}
        )

    def test_rows_another_writer_wrote_after_the_check_are_not_served(self) -> None:
        # The check is a read before the write: a writer that comes between
        # the two is not seen by it, so the write takes this pass's rows only.
        build = quoted("arch", SCHEMAS.gold, sql.WALK_BUILD_TABLE)
        walked = ", ".join(walk.WALK_COLUMN_NAMES[:-2])
        stamped = ", ".join(walk.WALK_COLUMN_NAMES)
        late = "CAST('2026-11-09T06:00:00+00:00' AS TIMESTAMP)"
        writers = {
            "another run": f"'{run_id(7)}', {late}",
            "an earlier try of this run": f"{sql.RUN_COLUMN}, {late}",
        }
        served = f"INSERT OVERWRITE {quoted('arch', SCHEMAS.gold, sql.WALK_TABLE)}"
        for name, stamp in writers.items():
            with self.subTest(writer=name):
                scenario = ImpactScenario().load(alpha("x1"))
                change = (
                    f"INSERT INTO {build} ({stamped}) "  # noqa: S608
                    f"SELECT {walked}, {stamp} FROM {build} WHERE root_id IS NOT NULL"
                )
                meddling = _Meddling(scenario.warehouse, change, at=served)
                made = views.ImpactCoverageViews(
                    cast(SqlWarehouseClient, meddling), "arch", SCHEMAS
                )
                made.write_late(run_id(1), began(1))
                self.assertEqual(meddling.changed, 1)
                self.assertEqual(len(walk_rows(scenario, sql.WALK_BUILD_TABLE)), 3)
                stamps = f"DISTINCT {sql.RUN_COLUMN}, CAST({sql.RECONCILED_COLUMN} AS DATE)"
                self.assertEqual(
                    walk_rows(scenario, sql.WALK_TABLE, stamps),
                    [repr([run_id(1), (START + timedelta(days=1)).date().isoformat()])],
                )
                self.assertEqual(len(walk_rows(scenario, sql.WALK_TABLE)), 2)

    def test_a_walk_is_written_only_for_a_pass_that_says_when_it_began(self) -> None:
        for given in (
            "",
            "2026-11-01",
            "2026-11-01T06:00:00",
            "2026-11-01T06:00:00+01:00",
            "2026-11-01T06:00:00+00:00' OR '1'='1",
            "\u0662026-11-01T06:00:00+00:00",
        ):
            with self.subTest(given=given):
                with self.assertRaises(ValidationError):
                    walk.WalkPass(run_id(0), given)
        with self.assertRaises(ValidationError):
            walk.WalkPass("run-1", began(0))
        client = MagicMock()
        with self.assertRaises(ValidationError):
            views.ImpactCoverageViews(client, "arch", SCHEMAS).write_late(run_id(0), "today")
        client.execute.assert_not_called()
        self.assertEqual(walk.WalkPass(run_id(0), began(0)).reconciled_at, began(0))
        fraction = "2026-11-01T06:00:00.123456+00:00"
        self.assertEqual(walk.WalkPass(run_id(0), fraction).reconciled_at, fraction)


class TestAWalkSaysWhereItStopped(unittest.TestCase):
    def test_complete_is_said_only_of_a_walk_that_met_nothing_possibly_affected(self) -> None:
        scenario = ImpactScenario().load(every(walks()))
        rows = scenario.named(views.VIEW_IMPACT_CURRENT)
        possible: Dict[str, int] = {}
        for row in rows:
            failed = str(row["failed_enterprise_entity_id"])
            possible[failed] = possible.get(failed, 0) + (row["impact_certainty"] == POSSIBLY)
        said = {str(row["failed_enterprise_entity_id"]): str(row["walk_status"]) for row in rows}
        self.assertIn(sql.WALK_COMPLETE, said.values())
        cut = (sql.cut_at_steps(RULES), sql.cut_at_bound(RULES))
        for failed, status in said.items():
            with self.subTest(failed=failed):
                if status == sql.WALK_COMPLETE:
                    self.assertEqual(possible[failed], 0)
                elif status not in cut:
                    self.assertEqual(status, stopped(possible[failed]))
                    self.assertGreater(possible[failed], 0)
        # Each possibly affected thing is counted: b5, b7 and b9.
        self.assertEqual((possible["b1"], said["b1"]), (3, stopped(3)))
        # The summary of an application says the same as its rows.
        for name, row in scenario.applications().items():
            if name in said:
                self.assertEqual(row["walk_status"], said[name], name)
                self.assertEqual(row["possibly_affected"], possible[name], name)

    def test_the_comments_say_that_nothing_past_a_possibly_affected_thing_is_counted(
        self,
    ) -> None:
        for name in (views.VIEW_IMPACT_CURRENT, views.VIEW_APPLICATION_IMPACT_CURRENT):
            comments = dict(views.VIEW_SEMANTICS[name].columns)
            self.assertIn(sql.WALK_STOPPED, comments["walk_status"])
            self.assertIn("in no row and no count", comments["walk_status"])
        summary = dict(views.VIEW_SEMANTICS[views.VIEW_APPLICATION_IMPACT_CURRENT].columns)
        self.assertIn("in none of these counts", summary["possibly_affected"])
        self.assertEqual(
            walk.walk_statuses(RULES),
            (
                sql.WALK_COMPLETE,
                sql.WALK_STOPPED,
                sql.cut_at_steps(RULES),
                sql.cut_at_bound(RULES),
                sql.WALK_OLDER,
                sql.WALK_MISSING,
            ),
        )
        for name in (views.VIEW_IMPACT_CURRENT, views.VIEW_APPLICATION_IMPACT_CURRENT):
            said = dict(views.VIEW_SEMANTICS[name].columns)["walk_status"]
            for word in (sql.WALK_OLDER, sql.WALK_MISSING, sql.WALK_UNREAD):
                self.assertIn(word, said)
            self.assertNotIn("the newest run of the canonical model wrote", said)
        # Where a reader of the view sees it: a direction a source leaves in doubt.
        for rules, named in ((RULES, False), (DOUBTING, True)):
            certainty = dict(views.view_semantics(rules)[views.VIEW_IMPACT_CURRENT].columns)[
                "impact_certainty"
            ]
            for words in ("CONTAINS of ServiceNow", "both ways"):
                self.assertEqual(words in certainty, named)


class TestNothingIsAbsentWhileASourceIsNotRead(unittest.TestCase):
    """Every source the rules name, left out of a run in turn."""

    def check(self, scenario: ImpactScenario, missing: Sequence[str]) -> None:
        answers = scenario.answers()
        named = {
            area.area: sorted(set(area.sources) & set(missing))
            for area in RULES.areas
            if set(area.sources) & set(missing)
        }
        self.assertTrue(answers)
        for (application_name, area), row in answers.items():
            where = f"{application_name}, {area}"
            if area in named:
                self.assertEqual(row["sources_not_read"], named[area], where)
                self.assertLessEqual(set(named[area]), set(row["not_read"]), where)
                self.assertIn(row["coverage_status"], (NOT_READ, PARTLY), where)
                self.assertFalse(set(row["sources_read"]) & set(missing), where)
            # Whatever the area: nothing is whole, and nothing absent, with a gap.
            if row["coverage_status"] in (ANSWERED, NONE_FOUND):
                self.assertEqual((row["sources_not_read"], row["not_read"]), ([], []), where)
                self.assertTrue(row["sources_read"], where)
            if row["coverage_status"] == PARTLY:
                self.assertTrue(row["answered_by"], where)
                self.assertTrue(row["not_read"] or row["not_reported"], where)
        unread = set(RULES.dependency_sources) & set(missing)
        for name, row in scenario.applications().items():
            if row["impact_status"] == NOT_READ:
                self.assertNotEqual(row["walk_status"], sql.WALK_COMPLETE, name)
            self.assertEqual(row["sources_not_read"], sorted(unread), name)
            if unread:
                self.assertNotEqual(row["impact_status"], NONE_FOUND, name)
            if row["impact_status"] == NONE_FOUND:
                self.assertEqual(row["sources_not_read"], [], name)

    def test_a_source_that_never_gave_a_batch_is_not_read_in_every_area_that_names_it(
        self,
    ) -> None:
        estate = every(review())
        # The applications are the ones the CMDB holds: it is left in.
        for missing in (name for name in sql.review_sources(RULES) if name != "ServiceNow"):
            with self.subTest(missing=missing):
                scenario = ImpactScenario().load(
                    {name: nodes for name, nodes in estate.items() if name != missing},
                    finops=costs(),
                )
                self.check(scenario, [missing])
                # The source has a row that says so, and nothing more of it.
                row = one(scenario.view(views.VIEW_REVIEW_SOURCES_CURRENT), source_system=missing)
                self.assertEqual(row["read_status"], NOT_READ)
                for column in (
                    "last_read_at",
                    "data_age_days",
                    "records_read",
                    "last_read_batch_id",
                ):
                    self.assertIsNone(row[column], column)

    def test_every_area_was_tried_with_a_source_of_it_left_out(self) -> None:
        tried = {name for name in sql.review_sources(RULES) if name != "ServiceNow"}
        for area in RULES.areas:
            if area.kind == impact_rules.KIND_RECORDS:
                self.assertTrue(set(area.sources) & tried, area.area)

    def test_the_cmdb_read_before_and_not_today_is_not_read_in_every_area_that_names_it(
        self,
    ) -> None:
        estate = every(review())
        scenario = ImpactScenario().load(estate, finops=costs())
        self.check(scenario, [])
        scenario.load({name: nodes for name, nodes in estate.items() if name != "ServiceNow"}, 1)
        self.check(scenario, ["ServiceNow"])
        found = statuses(scenario, "Bare")
        self.assertEqual((found[AREA_OWNERSHIP], found[AREA_DATA_FLOWS]), (NOT_READ, NOT_READ))

    def test_costs_no_source_gave_are_not_read(self) -> None:
        scenario = ImpactScenario().load(every(review()))
        for name in ("Solo", "Bare"):
            row = scenario.answers()[(name, AREA_COST)]
            self.assertEqual(
                (row["coverage_status"], row["not_read"], row["sources_read"]),
                (NOT_READ, [sql.NO_SOURCE_READ], []),
            )
        # No cost was ever read, and the sources of records are read all the same:
        # each kind is held to the newest batch of its own.
        cmdb = one(scenario.view(views.VIEW_REVIEW_SOURCES_CURRENT), source_system="ServiceNow")
        self.assertEqual(cmdb["read_status"], sql.READ)

    def test_a_run_that_read_costs_alone_lists_every_source_as_not_read(self) -> None:
        scenario = ImpactScenario().load({}, finops=costs())
        rows = scenario.view(views.VIEW_REVIEW_SOURCES_CURRENT)
        self.assertEqual(
            {row["source_system"]: row["read_status"] for row in rows},
            {source: NOT_READ for source in sql.review_sources(RULES)},
        )
        self.assertEqual(scenario.view(views.VIEW_REVIEW_COVERAGE_CURRENT), [])

    def test_what_the_views_of_the_build_say_was_not_read_is_carried(self) -> None:
        # The designs are read and the repositories are not: what a repository
        # would say of Solo is not read, beside what the design says.
        estate = {name: nodes for name, nodes in every(review()).items() if name != "GitHub"}
        scenario = ImpactScenario().load(estate, finops=costs())
        build = [
            row
            for row in scenario.named(
                application_build_views.VIEW_APPLICATION_BUILD_COVERAGE_CURRENT
            )
            if row["application_enterprise_entity_id"] == "Solo"
        ]
        unread = sorted(
            {str(row["build_area"]) for row in build if row["build_status"] == NOT_READ}
        )
        self.assertTrue(unread)
        composition = scenario.answers()[("Solo", AREA_COMPOSITION)]
        technology = scenario.answers()[("Solo", AREA_TECHNOLOGY)]
        carried = set(composition["not_read"]) | set(technology["not_read"])
        self.assertLessEqual(set(unread), carried)
        self.assertEqual(composition["coverage_status"], PARTLY)
        self.assertEqual(composition["answered_by"], ["components"])


class TestWhoseARecoveryObjectiveIs(unittest.TestCase):
    def test_a_part_of_another_application_states_what_it_provides_and_no_target(self) -> None:
        # A part of Alpha is deployed on a part of Beta, which states objectives.
        alpha, beta = "APM00921", "APM00922"
        theirs = records.element("aac-bpart", "B Part", "Container", parent="aac-b")
        theirs.nfr_requirements = {"rtoMinutes": 30, "rpoMinutes": 3}
        ours = records.element("aac-apart", "A Part", "Container", parent="aac-a")
        scenario = ImpactScenario().load(
            every(
                {
                    "ServiceNow": [
                        application("a", alpha, "Alpha"),
                        application("b", beta, "Beta"),
                    ],
                    "ArchitectureAsCode": [
                        records.element("aac-a", "Alpha", "Context", dog_tag_apm=alpha),
                        records.element("aac-b", "Beta", "Context", dog_tag_apm=beta),
                        records.deployed(ours, ["aac-bpart"]),
                        theirs,
                    ],
                }
            )
        )
        rows = {
            row["application_enterprise_entity_id"]: row
            for row in scenario.named(views.VIEW_RECOVERY_OBJECTIVES_CURRENT)
        }
        self.assertEqual(sorted(rows), ["Alpha", "Beta"])
        for row in rows.values():
            self.assertEqual(row["element_enterprise_entity_id"], "B Part")
            self.assertEqual((row["recovery_time_minutes"], row["recovery_point_minutes"]), (30, 3))
        self.assertEqual(
            (rows["Beta"]["declared_on"], rows["Beta"]["recovery_statement"]),
            (sql.ON_PART, sql.REQUIRED),
        )
        # To Alpha it is what the place it runs on provides, and no target of its own.
        self.assertEqual(
            (rows["Alpha"]["declared_on"], rows["Alpha"]["recovery_statement"]),
            (sql.ON_OTHER, sql.PROVIDED),
        )
        found = scenario.answers()
        self.assertEqual(found[("Beta", AREA_RECOVERY)]["coverage_status"], ANSWERED)
        alone = found[("Alpha", AREA_RECOVERY)]
        self.assertEqual(
            (alone["coverage_status"], alone["answered_by"], alone["not_reported"]),
            (NOT_REPORTED, [], [sql.PART_RECOVERY_TIME]),
        )

    def test_a_thing_an_application_runs_on_by_its_key_states_what_it_provides(self) -> None:
        # A node of the design is the database a cloud reports with the key of
        # Solo: no part is deployed on it, and Solo runs on it all the same.
        arn = "arn:aws:rds:eu-west-1:000000000000:db:solo-db"
        node = records.element("aac-node", "Solo Node", "DeploymentNode")
        node.nfr_requirements = {"rtoMinutes": 15}
        scenario = ImpactScenario().load(
            every(
                {
                    "ServiceNow": [application("solo", SOLO, "Solo")],
                    "AWS": [
                        *records.aws_estate()[:2],
                        records.cloud(
                            "AWS",
                            "aws-tied",
                            "solo-db",
                            "AWS-RDS-DBInstance",
                            properties={"Arn": arn},
                            dog_tag_apm=SOLO,
                        ),
                    ],
                    "ArchitectureAsCode": [
                        records.element("aac-solo", "Solo", "Context", dog_tag_apm=SOLO),
                        {**asdict(node), "runtime": {"provider": "aws", "resourceId": arn}},
                    ],
                }
            )
        )
        hosting = scenario.view(hosting_exposure_views.VIEW_HOSTING_CURRENT)
        self.assertTrue(hosting)
        self.assertNotIn(
            hosting_exposure_sql.DEPLOYED_IN, {row["hosting_relation"] for row in hosting}
        )
        row = one(scenario.named(views.VIEW_RECOVERY_OBJECTIVES_CURRENT), recovery_time_minutes=15)
        self.assertEqual(
            (
                row["application_enterprise_entity_id"],
                row["declared_on"],
                row["recovery_statement"],
            ),
            ("Solo", sql.ON_NODE, sql.PROVIDED),
        )
        # What a place provides is no target the application states.
        self.assertEqual(
            scenario.answers()[("Solo", AREA_RECOVERY)]["coverage_status"], NOT_REPORTED
        )

    def test_a_part_of_an_application_that_it_also_runs_on_states_its_own_target(self) -> None:
        # The database of Solo is a part of its design, and a cloud reports it
        # with the key of Solo: Solo runs on it, and it is Solo's own part.
        arn = "arn:aws:rds:eu-west-1:000000000000:db:solo-db"
        part = records.element("aac-db", "Solo DB", "Container", parent="aac-solo")
        part.nfr_requirements = {"rtoMinutes": 15}
        scenario = ImpactScenario().load(
            every(
                {
                    "ServiceNow": [application("solo", SOLO, "Solo")],
                    "AWS": [
                        *records.aws_estate()[:2],
                        records.cloud(
                            "AWS",
                            "aws-tied",
                            "solo-db",
                            "AWS-RDS-DBInstance",
                            properties={"Arn": arn},
                            dog_tag_apm=SOLO,
                        ),
                    ],
                    "ArchitectureAsCode": [
                        records.element("aac-solo", "Solo", "Context", dog_tag_apm=SOLO),
                        {**asdict(part), "runtime": {"provider": "aws", "resourceId": arn}},
                    ],
                }
            )
        )
        # The part and the resource are one thing, which hosts Solo.
        hosted = {
            row["resource_enterprise_entity_id"]
            for row in scenario.view(hosting_exposure_views.VIEW_HOSTING_CURRENT)
        }
        rows = [
            row
            for row in scenario.view(views.VIEW_RECOVERY_OBJECTIVES_CURRENT)
            if row["recovery_time_minutes"] == 15
        ]
        self.assertEqual(len(rows), 1)
        self.assertIn(rows[0]["element_enterprise_entity_id"], hosted)
        self.assertEqual(
            (rows[0]["declared_on"], rows[0]["recovery_statement"]),
            (sql.ON_PART, sql.REQUIRED),
        )
        recovery = scenario.answers()[("Solo", AREA_RECOVERY)]
        self.assertEqual(recovery["answered_by"], [sql.PART_RECOVERY_TIME])

    def test_the_places_and_the_readings_are_the_ones_the_comments_name(self) -> None:
        comments = dict(views.VIEW_SEMANTICS[views.VIEW_RECOVERY_OBJECTIVES_CURRENT].columns)
        for word in sql.DECLARED_PLACES:
            self.assertIn(word, comments["declared_on"])
        for word in sql.OBJECTIVE_READINGS:
            self.assertIn(word, comments["objective_reading"])
        self.assertIn(str(sql.DECLARED_TEXT_LENGTH), comments["recovery_time_declared"])


class TestAnObjectiveThatIsNoWholeNumber(unittest.TestCase):
    def test_what_is_declared_in_words_is_shown_and_never_read_as_a_number(self) -> None:
        cases: Mapping[str, Tuple[Optional[int], Optional[str]]] = {
            "5 min": (None, "5 min"),
            "PT5M": (None, "PT5M"),
            "5.5": (None, "5.5"),
            "-5": (None, "-5"),
            " 7 ": (7, None),
            "007": (7, None),
            "\u0665": (None, "\u0665"),
            "9" * 12: (None, "9" * 12),
            "x" * 200: (None, "x" * sql.DECLARED_TEXT_LENGTH),
            "": (None, None),
        }
        elements: List[object] = []
        for place, text in enumerate(cases):
            element = records.element(
                f"aac-p{place}", f"Part {place}", "Container", parent="aac-solo"
            )
            element.nfr_requirements = {"rtoMinutes": 10 + place, "rpoMinutes": text}
            elements.append(element)
        scenario = ImpactScenario().load(
            every(
                {
                    "ServiceNow": [application("solo", SOLO, "Solo")],
                    "ArchitectureAsCode": [
                        records.element("aac-solo", "Solo", "Context", dog_tag_apm=SOLO),
                        *elements,
                    ],
                }
            )
        )
        rows = {
            row["recovery_time_minutes"]: row
            for row in scenario.view(views.VIEW_RECOVERY_OBJECTIVES_CURRENT)
        }
        for place, (text, (minutes, shown)) in enumerate(cases.items()):
            with self.subTest(text=text):
                row = rows[10 + place]
                self.assertEqual(
                    (row["recovery_point_minutes"], row["recovery_point_declared"]),
                    (minutes, shown),
                )
                self.assertEqual(
                    row["objective_reading"], sql.UNREADABLE if shown is not None else sql.READ
                )
                self.assertIsNone(row["recovery_time_declared"])


class TestAnObjectiveDeclaredInWordsInTheCoverage(unittest.TestCase):
    def test_each_objective_says_whether_it_is_absent_or_was_declared_and_not_read(self) -> None:
        def part(key: str, owner: str, objectives: Mapping[str, object]) -> object:
            element = records.element(f"aac-{key}", f"Part {key}", "Container", parent=owner)
            element.nfr_requirements = dict(objectives)
            return element

        scenario = ImpactScenario().load(
            every(
                {
                    "ServiceNow": [
                        application("solo", SOLO, "Solo"),
                        application("plain", PLAIN, "Plain"),
                        application("dual", DUAL, "Dual"),
                        application("bare", BARE, "Bare"),
                    ],
                    "ArchitectureAsCode": [
                        records.element("aac-solo", "Solo", "Context", dog_tag_apm=SOLO),
                        part("s1", "aac-solo", {"rtoMinutes": "an hour"}),
                        records.element("aac-plain", "Plain", "Context", dog_tag_apm=PLAIN),
                        part("p1", "aac-plain", {"rpoMinutes": "soon"}),
                        # Each objective in words, on a part of its own.
                        records.element("aac-dual", "Dual", "Context", dog_tag_apm=DUAL),
                        part("d1", "aac-dual", {"rtoMinutes": "an hour"}),
                        part("d2", "aac-dual", {"rpoMinutes": "soon"}),
                        # A time one part states in minutes and another in words.
                        records.element("aac-bare", "Bare", "Context", dog_tag_apm=BARE),
                        part("b1", "aac-bare", {"rtoMinutes": 30, "rpoMinutes": 5}),
                        part("b2", "aac-bare", {"rtoMinutes": "an hour"}),
                    ],
                }
            )
        )
        expected: Mapping[str, Tuple[str, List[str], List[str]]] = {
            "Solo": (NOT_REPORTED, [], [sql.PART_RECOVERY_POINT, sql.PART_RECOVERY_TIME_UNREAD]),
            "Plain": (NOT_REPORTED, [], [sql.PART_RECOVERY_POINT_UNREAD, sql.PART_RECOVERY_TIME]),
            "Dual": (
                NOT_REPORTED,
                [],
                [sql.PART_RECOVERY_POINT_UNREAD, sql.PART_RECOVERY_TIME_UNREAD],
            ),
            # What is stated in minutes answers, whatever else is in words.
            "Bare": (ANSWERED, [sql.PART_RECOVERY_POINT, sql.PART_RECOVERY_TIME], []),
        }
        # An objective in words alone is a row of the objectives all the same.
        stated_in_words = {
            (row["recovery_time_declared"], row["recovery_point_declared"])
            for row in scenario.view(views.VIEW_RECOVERY_OBJECTIVES_CURRENT)
            if row["recovery_time_minutes"] is None and row["recovery_point_minutes"] is None
        }
        self.assertEqual(stated_in_words, {("an hour", None), (None, "soon")})
        for name, (status, answered, unreported) in expected.items():
            with self.subTest(application=name):
                row = scenario.answers()[(name, AREA_RECOVERY)]
                self.assertEqual(
                    (
                        row["coverage_status"],
                        sorted(cast(List[str], row["answered_by"])),
                        sorted(cast(List[str], row["not_reported"])),
                    ),
                    (status, sorted(answered), sorted(unreported)),
                )


COMPONENTS = sql.COMPOSITION_BUILD_AREAS[0]


class TestWhatSeveralSourcesSayOfOnePartOfTheBuild(unittest.TestCase):
    def test_one_source_that_found_it_answers_and_one_not_read_is_named_beside_it(self) -> None:
        scenario = ImpactScenario().load(every(review()), finops=costs())
        ids = {name: entity for entity, name in scenario.names().items()}
        said: Mapping[str, Tuple[Tuple[str, str], ...]] = {
            COMPONENTS: (("ArchitectureAsCode", sql.FOUND), ("GitHub", NOT_READ)),
            "technologies": (("ArchitectureAsCode", NOT_REPORTED), ("GitHub", sql.FOUND)),
            "installed software": (("VMware", NOT_REPORTED), ("Azure", NOT_READ)),
            "libraries": (("GitHub", sql.FOUND),),
        }
        # Two repositories of the application were not read beside the ones that were.
        unread = {"libraries": "2"}
        name = quoted(
            "arch", SCHEMAS.gold, application_build_views.VIEW_APPLICATION_BUILD_COVERAGE_CURRENT
        )
        scenario.warehouse.views[name] = " UNION ALL ".join(
            f"SELECT '{ids['Bare']}' AS application_enterprise_entity_id, "  # noqa: S608
            f"'{BARE}' AS application_key, '{area}' AS build_area, "
            f"'{source}' AS source_system, '{status}' AS build_status, 0 AS facts_found, "
            f"0 AS things_read, CAST({unread.get(area, 'NULL')} AS INT) AS things_not_read, "
            "'b' AS last_read_batch_id"
            for area, rows in said.items()
            for source, status in rows
        )
        # The stand-in rebuilds a view when it is read.
        stub = scenario.view(application_build_views.VIEW_APPLICATION_BUILD_COVERAGE_CURRENT)
        self.assertEqual(len(stub), 7)
        rebuilt(scenario, RULES)
        composition = scenario.answers()[("Bare", AREA_COMPOSITION)]
        self.assertEqual(
            (composition["coverage_status"], composition["answered_by"], composition["not_read"]),
            (PARTLY, [COMPONENTS], [COMPONENTS]),
        )
        self.assertEqual(composition["not_reported"], [])
        technology = scenario.answers()[("Bare", AREA_TECHNOLOGY)]
        self.assertEqual(
            (
                technology["coverage_status"],
                technology["answered_by"],
                technology["not_read"],
                technology["not_reported"],
            ),
            (
                PARTLY,
                ["libraries", "technologies"],
                ["installed software", "libraries"],
                ["installed software"],
            ),
        )


class TestFlowsThatWerePartlyRead(unittest.TestCase):
    def test_recorded_flows_partly_read_are_a_gap_and_no_absence(self) -> None:
        scenario = ImpactScenario().load(every(review()), finops=costs())
        before = scenario.answers()[("Plain", AREA_DATA_FLOWS)]
        self.assertNotIn(sql.PART_RECORDED, before["not_read"])
        # The view of the flows says of every application that what records
        # its flows was read in part.
        name = quoted("arch", SCHEMAS.gold, data_flow_views.VIEW_APPLICATION_FLOW_COVERAGE_CURRENT)
        shown = ", ".join(
            f"'{data_flow_views.PARTLY_READ}' AS recorded_status"
            if column == "recorded_status"
            else column
            for column in data_flow_views.APPLICATION_FLOW_COVERAGE_COLUMNS
        )
        scenario.warehouse.views[name] = (
            f"SELECT {shown} FROM ({scenario.warehouse.views[name]}) _partly"  # noqa: S608
        )
        # The stand-in rebuilds a view when it is read.
        stub = scenario.view(data_flow_views.VIEW_APPLICATION_FLOW_COVERAGE_CURRENT)
        self.assertEqual({row["recorded_status"] for row in stub}, {data_flow_views.PARTLY_READ})
        rebuilt(scenario, RULES)
        after = scenario.answers()[("Plain", AREA_DATA_FLOWS)]
        self.assertIn(sql.PART_RECORDED, after["not_read"])
        self.assertIn(after["coverage_status"], (NOT_READ, PARTLY))
        self.assertNotIn(sql.PART_RECORDED, after["answered_by"])


class TestAResourceThatIsCurrentNoMore(unittest.TestCase):
    def test_a_resource_whose_entity_is_not_active_is_not_counted_as_running(self) -> None:
        scenario = ImpactScenario().load(every(review()), finops=costs())
        azure = one(scenario.view(views.VIEW_REVIEW_SOURCES_CURRENT), source_system="Azure")
        ids = {name: entity for entity, name in scenario.names().items()}
        # The entity of a machine without a key is current no more, as one
        # is that its source has not held for a week; its record is still in
        # the newest batch the source gave.
        table = quoted("arch", SCHEMAS.silver_canonical, CANONICAL_ENTITY_TABLE)
        client = cast(SqlWarehouseClient, scenario.warehouse)
        client.execute(
            f"UPDATE {table} SET record_status = 'STALE' "  # noqa: S608
            f"WHERE enterprise_entity_id = '{ids['stray-vm']}'"
        )
        after = one(scenario.view(views.VIEW_REVIEW_SOURCES_CURRENT), source_system="Azure")
        self.assertEqual(
            (after["running_resources"], after["resources_without_application_key"]),
            (
                cast(int, azure["running_resources"]) - 1,
                cast(int, azure["resources_without_application_key"]) - 1,
            ),
        )


class TestWhoOwnsAndWhatCosts(unittest.TestCase):
    def test_an_owner_no_source_reported_is_not_an_owner(self) -> None:
        # Were the model to give every thing an owner where no source does,
        # that owner would be one nobody reported.
        defaults = {**survivorship.ATTRIBUTE_DEFAULTS, "owner_email": "nobody@example.com"}
        with patch.object(survivorship, "ATTRIBUTE_DEFAULTS", defaults):
            scenario = ImpactScenario().load(every(review()), finops=costs())
        owners: Dict[object, Tuple[object, object]] = {
            row["canonical_name"]: (
                row["owner_email"],
                cast(Dict[str, object], row["_attr_provenance"] or {}).get("owner_email"),
            )
            for row in scenario.view(VIEW_ENTITY_CURRENT)
        }
        self.assertEqual(owners["Bare"], ("nobody@example.com", DEFAULT_POLICY))
        self.assertEqual(owners["Solo"][0], "solo@example.com")
        found = scenario.answers()
        bare = found[("Bare", AREA_OWNERSHIP)]
        self.assertEqual(
            (bare["coverage_status"], bare["answered_by"], bare["not_reported"]),
            (NOT_REPORTED, [], [sql.PART_OWNER]),
        )
        self.assertEqual(found[("Solo", AREA_OWNERSHIP)]["coverage_status"], ANSWERED)

    def test_a_cost_is_of_an_application_by_its_entity_or_by_its_key(self) -> None:
        scenario = ImpactScenario().load(
            every(review()),
            finops={
                "ServiceNow": [
                    # Allocated to another thing of the CMDB, under the key of Dual.
                    cost("c1", dog_tag_apm=DUAL, ci_sys_id="needs-solo"),
                    # Allocated to Plain itself, under no key.
                    cost("c2", ci_sys_id="plain"),
                    # Under a key no application holds.
                    cost("c3", dog_tag_apm=GHOST),
                ]
            },
        )
        costs_held = {row["cost_record_id"]: row for row in scenario.named(VIEW_FINOPS_CURRENT)}
        self.assertEqual(costs_held["c1"]["enterprise_entity_id"], "needs-solo")
        self.assertEqual(costs_held["c2"]["enterprise_entity_id"], "Plain")
        self.assertIsNone(costs_held["c2"]["dog_tag_apm"])
        found = scenario.answers()
        for name in ("Dual", "Plain"):
            row = found[(name, AREA_COST)]
            self.assertEqual(
                (row["coverage_status"], row["answered_by"]), (ANSWERED, [sql.PART_COST]), name
            )
        for name in ("Solo", "Bare"):
            self.assertEqual(found[(name, AREA_COST)]["coverage_status"], NONE_FOUND, name)


class TestTheAgeOfAReading(unittest.TestCase):
    def test_both_days_are_counted_in_one_time_zone(self) -> None:
        bodies = views.view_bodies("arch", SCHEMAS)
        today = "CAST(convert_timezone('UTC', current_timestamp()) AS DATE)"
        for name, read in (
            (views.VIEW_REVIEW_SOURCES_CURRENT, "CAST(convert_timezone('UTC', s.read_at) AS DATE)"),
            (
                views.VIEW_REVIEW_COVERAGE_CURRENT,
                "CAST(convert_timezone('UTC', g.oldest_read_at) AS DATE)",
            ),
        ):
            self.assertIn(f"datediff({today}, {read})", bodies[name], name)
            self.assertEqual(bodies[name].count("current_date"), 0, name)


MASKED_COLUMNS: Mapping[str, str] = {
    "application_enterprise_entity_id": KIND_ID,
    "failed_enterprise_entity_id": KIND_ID,
    "affected_enterprise_entity_id": KIND_ID,
    "via_enterprise_entity_id": KIND_ID,
    "element_enterprise_entity_id": KIND_ID,
    "resource_enterprise_entity_id": KIND_ID,
    "impact_path": KIND_ID,
    "owner_email": KIND_EMAIL,
    # What a source declared, as it wrote it: free text.
    "recovery_time_declared": KIND_TEXT,
    "recovery_point_declared": KIND_TEXT,
}


class TestTheStatements(unittest.TestCase):
    def test_every_column_is_classified_and_masked_as_its_kind(self) -> None:
        known = load_classification()
        for name, columns in views.VIEW_COLUMNS.items():
            kinds = {column: known.column_kind(column) for column in columns}
            self.assertNotIn(KIND_UNCLASSIFIED, kinds.values(), name)
            masked = {column: kind for column, kind in kinds.items() if kind != KIND_PLAIN}
            self.assertEqual(
                masked, {c: k for c, k in MASKED_COLUMNS.items() if c in columns}, name
            )

    def test_a_view_served_as_its_own_query_reads_no_view_that_masks_an_identifier(self) -> None:
        # A view with no sensitive column is its query for every reader. Were
        # it to join a view that serves masked identifiers to the real ones of
        # a table, a reader outside the unmasked group would be served nothing.
        known = load_classification()
        bodies = views.view_bodies("arch", SCHEMAS)
        unguarded = [
            name
            for name, columns in views.VIEW_COLUMNS.items()
            if all(known.column_kind(column) == KIND_PLAIN for column in columns)
        ]
        self.assertEqual(
            unguarded, [views.VIEW_REVIEW_SOURCES_CURRENT, views.VIEW_CROSS_SOURCE_LINKS_CURRENT]
        )
        for name in unguarded:
            self.assertNotIn(".`vw_", bodies[name], name)
            self.assertNotIn(".`v_", bodies[name], name)

    def test_the_views_are_the_seven_named_and_the_tables_the_two_of_the_walk(self) -> None:
        derived = views.ImpactCoverageViews(MagicMock(), "arch", SCHEMAS)
        tables = derived.tables()
        self.assertEqual(
            [(relation.schema, relation.name) for relation, _, _ in tables],
            [(SCHEMAS.gold, sql.WALK_TABLE), (SCHEMAS.gold, sql.WALK_BUILD_TABLE)],
        )
        for _, statement, semantics in tables:
            # The one form the Gold step runs once and never again in a run.
            self.assertTrue(statement.startswith("CREATE TABLE IF NOT EXISTS IDENTIFIER(:table) ("))
            self.assertEqual(
                tuple(column for column, _ in semantics.columns), walk.WALK_COLUMN_NAMES
            )
            self.assertTrue(semantics.comment and all(text for _, text in semantics.columns))
        made = derived.views()
        self.assertEqual(
            tuple(relation.name for relation, _, _ in made), views.IMPACT_COVERAGE_VIEWS
        )
        self.assertEqual(len(made), 7)
        # A view is made after the ones it reads.
        order = views.IMPACT_COVERAGE_VIEWS
        self.assertLess(
            order.index(views.VIEW_IMPACT_CURRENT),
            order.index(views.VIEW_APPLICATION_IMPACT_CURRENT),
        )
        self.assertLess(
            order.index(views.VIEW_RECOVERY_OBJECTIVES_CURRENT),
            order.index(views.VIEW_REVIEW_COVERAGE_CURRENT),
        )
        for relation, body, semantics in made:
            self.assertEqual(
                tuple(column for column, _ in semantics.columns), views.VIEW_COLUMNS[relation.name]
            )
            self.assertTrue(semantics.comment and all(text for _, text in semantics.columns))
            self.assertNotIn("RECURSIVE", body.upper())

    def test_the_job_s_word_on_publishing_reaches_the_view(self) -> None:
        for told, word in (
            (None, NOT_REPORTED),
            (True, sql.PUBLISHES),
            (False, sql.PUBLISHES_NOWHERE),
        ):
            made = dict(
                (relation.name, body)
                for relation, body, _ in views.ImpactCoverageViews(
                    MagicMock(), "arch", SCHEMAS, told
                ).views()
            )
            self.assertIn(f"'{word}' AS ardoq_publishing", made[views.VIEW_REVIEW_COVERAGE_CURRENT])

    def test_the_target_the_job_is_given_is_the_word_of_the_view_it_refreshes(self) -> None:
        given = {
            "DATABRICKS_HOST": "https://adb-1234567890123456.7.azuredatabricks.net",
            "DATABRICKS_SQL_WAREHOUSE_ID": "abcdef0123456789",
            "UNITY_CATALOG_CATALOG": "arch",
            "UNITY_CATALOG_SCHEMA": "ardoq_sync",
            "DBFS_BASE_PATH": "/Volumes/arch/inventory/sync",
        }
        for target, word in (
            ("ardoq", sql.PUBLISHES),
            ("none", sql.PUBLISHES_NOWHERE),
            (None, NOT_REPORTED),
        ):
            with self.subTest(target=target):
                stated = {**given, **({"PUBLISH_TARGET": target} if target else {})}
                orchestrator = canonical_orchestrator(
                    CanonicalSettings.from_environment(stated),
                    cast(DatabricksStore, MagicMock()),
                    client=cast(SqlWarehouseClient, MagicMock()),
                )
                reconciler = orchestrator._gold  # pyright: ignore[reportPrivateUsage]
                derived = reconciler._derived  # pyright: ignore[reportPrivateUsage]
                assert derived is not None
                bodies = {relation.name: body for relation, body, _ in derived.views()}
                self.assertIn(
                    f"'{word}' AS ardoq_publishing", bodies[views.VIEW_REVIEW_COVERAGE_CURRENT]
                )

    def test_the_comments_say_the_bounds_and_the_words_the_statements_use(self) -> None:
        semantics = views.view_semantics(
            dataclasses.replace(RULES, max_steps=3, max_entities_per_step=7)
        )
        comments = dict(semantics[views.VIEW_IMPACT_CURRENT].columns)
        self.assertIn("Cut off at 3 steps", comments["walk_status"])
        self.assertIn("Cut off at 7 things a step", comments["walk_status"])
        self.assertIn("up to 3", comments["steps"])
        self.assertIn("within 3 steps", semantics[views.VIEW_IMPACT_CURRENT].comment)
        coverage = dict(views.VIEW_SEMANTICS[views.VIEW_REVIEW_COVERAGE_CURRENT].columns)
        for word in sql.COVERAGE_STATUSES:
            self.assertIn(word, coverage["coverage_status"])
        self.assertIn("never a score", coverage["coverage_status"])
        self.assertEqual(walk.walk_statuses(RULES)[0], sql.WALK_COMPLETE)

    def test_the_words_read_from_the_other_coverage_views_are_theirs(self) -> None:
        self.assertEqual(sql.OBSERVATION_REPORTED, STATE_REPORTED)
        self.assertEqual(
            (sql.FOUND, sql.NONE_FOUND, sql.NOT_READ, sql.NOT_REPORTED),
            (
                hosting_exposure_views.FOUND,
                hosting_exposure_views.NONE_FOUND,
                hosting_exposure_views.NOT_READ,
                hosting_exposure_views.NOT_REPORTED,
            ),
        )
        self.assertEqual(data_flow_views.FOUND, sql.FOUND)
        self.assertEqual(sql.PARTLY_READ, hosting_exposure_sql.PARTLY_READ)
        # Every word the hosting of an application may say is one this module reads.
        self.assertEqual(
            set(hosting_exposure_sql.HOSTING_STATUSES),
            {sql.FOUND, sql.NONE_FOUND, sql.PARTLY_READ, sql.NOT_READ},
        )
        self.assertEqual(data_flow_views.NOT_READ, sql.NOT_READ)

    def test_a_word_that_cannot_be_quoted_and_a_name_that_is_no_name_are_refused(self) -> None:
        bad = dataclasses.replace(RULES, dependency_sources=("Service'Now",))
        with self.assertRaises(ImpactRulesError):
            views.view_bodies("arch", SCHEMAS, bad)
        unknown = dataclasses.replace(RULES, tagged_sources=("Nowhere",))
        with self.assertRaises(ImpactRulesError):
            views.view_bodies("arch", SCHEMAS, unknown)
        with self.assertRaises(ValidationError):
            views.view_bodies("arch`; DROP", SCHEMAS)
        with self.assertRaises(ImpactRulesError):
            sql.cross_source_links(RULES, ("link_kind",))


if __name__ == "__main__":
    unittest.main()
