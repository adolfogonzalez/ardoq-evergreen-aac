"""The scorecards and the product capabilities in the curated data, run on the
five tasks (ADR 0090).

The records are what the connectors state and what the sync's own scoring makes
of them. The real tasks load them and the views' own SQL reads them back: the
scorecard of each application, each rule it fails, what its products are set up
to do on every cloud, and of each application whether any of it was read.
"""

import unittest
from typing import Any, ClassVar, Dict, List, Mapping, Sequence, Tuple

import _hosting_records as hosting
import _scorecard_records as records
from _flow_records import application
from _scorecard_records import ALPHA, BETA, DELTA, GAMMA, KEYS, SCORES
from test_canonical_data_flow_views import Row, one
from test_canonical_hosting_exposure_views import HostingScenario

from ardoq_sync.architecture.scorecard_fields import SCORE_FIELDS
from ardoq_sync.canonical import impact_coverage_sql as coverage_sql
from ardoq_sync.canonical import scorecard_capability_sql as sql
from ardoq_sync.canonical import scorecard_capability_views as views
from ardoq_sync.canonical.classification import SCORECARD_TYPES, STATEMENT_TOKENS
from ardoq_sync.canonical.data_quality import (
    VIEW_DQ_DIMENSIONS,
    VIEW_DQ_SCORECARD,
    data_quality_dimensions_refresh,
)
from ardoq_sync.canonical.dq_exceptions import VIEW_DQ_EXCEPTIONS
from ardoq_sync.canonical.gold_reconciliation import (
    VIEW_ENTITY_CURRENT,
    VIEW_RELATIONSHIPS_CURRENT,
)
from ardoq_sync.canonical.hosting_exposure_views import VIEW_HOSTING_CURRENT
from ardoq_sync.canonical.impact_coverage_views import VIEW_REVIEW_COVERAGE_CURRENT
from ardoq_sync.canonical.layout import CanonicalSchemas
from ardoq_sync.impact_coverage.rules import AREA_CAPABILITIES, AREA_SCORECARD
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.exceptions import ValidationError

# The status of an area, and what answered it, was not reported and not read.
Answer = Tuple[str, List[str], List[str], List[str]]


class ScorecardScenario(HostingScenario):
    def load(self, batches: Mapping[str, Sequence[object]], run: int = 0) -> "ScorecardScenario":
        super().load(batches, run)
        return self

    def cards(self) -> Dict[str, Row]:
        """The scorecards by the key they were made for."""
        self.view(VIEW_ENTITY_CURRENT)
        rows = self.named(sql.VIEW_APPLICATION_SCORECARDS_CURRENT)
        found = {str(row["application_key"]): row for row in rows}
        assert len(found) == len(rows), rows
        return found

    def failed(self) -> Dict[Tuple[str, str], Row]:
        self.view(VIEW_ENTITY_CURRENT)
        rows = self.named(sql.VIEW_APPLICATION_SCORECARD_FINDINGS_CURRENT)
        found = {(str(row["application_key"]), str(row["rule_id"])): row for row in rows}
        assert len(found) == len(rows), rows
        return found

    def capabilities(self) -> List[Row]:
        # The stand-in rebuilds a view when it is read: those this one reads first.
        for name in (VIEW_RELATIONSHIPS_CURRENT, VIEW_HOSTING_CURRENT):
            self.view(name)
        return self.named(sql.VIEW_APPLICATION_PRODUCT_CAPABILITIES_CURRENT)

    def answers(self, area: str) -> Dict[str, Answer]:
        self.cards()
        self.capabilities()
        return {
            str(row["application_enterprise_entity_id"]): (
                row["coverage_status"],
                row["answered_by"],
                row["not_reported"],
                row["not_read"],
            )
            for row in self.named(VIEW_REVIEW_COVERAGE_CURRENT)
            if row["review_area"] == area
        }


class TestTheEstate(unittest.TestCase):
    """One estate with a product of every cloud, read through each view."""

    scenario: ClassVar[ScorecardScenario]
    cards: ClassVar[Dict[str, Row]]
    failed: ClassVar[Dict[Tuple[str, str], Row]]
    rows: ClassVar[List[Row]]
    tree: ClassVar[Dict[str, ResourceNode]]

    @classmethod
    def setUpClass(cls) -> None:
        estate = records.estate()
        cls.tree = {node.id: node for node in estate[SCORES]}
        cls.scenario = ScorecardScenario().load(estate)
        cls.cards = cls.scenario.cards()
        cls.failed = cls.scenario.failed()
        cls.rows = cls.scenario.capabilities()

    def test_each_row_has_the_columns_of_its_view_in_order(self) -> None:
        for name, rows in (
            (sql.VIEW_APPLICATION_SCORECARDS_CURRENT, list(self.cards.values())),
            (sql.VIEW_APPLICATION_SCORECARD_FINDINGS_CURRENT, list(self.failed.values())),
            (sql.VIEW_APPLICATION_PRODUCT_CAPABILITIES_CURRENT, self.rows),
        ):
            with self.subTest(view=name):
                self.assertTrue(rows)
                self.assertEqual({tuple(row) for row in rows}, {views.VIEW_COLUMNS[name]})

    def test_a_scorecard_is_shown_as_it_was_scored(self) -> None:
        for key, row in self.cards.items():
            made = self.tree[f"scorecard-{key.lower()}"].extra_fields
            for name in SCORE_FIELDS:
                with self.subTest(key=key, score=name):
                    # An empty score stays empty: it is not assessed, never zero.
                    self.assertEqual(row[name], made.get(name))
            self.assertEqual(row["waf_pillars_not_assessed"], made["waf_pillars_not_assessed"])
            self.assertEqual(
                (row["rules_passed"], row["rules_failed"], row["rules_not_assessed"]),
                tuple(
                    made[f"scorecard_rules_{word}"] for word in ("passed", "failed", "not_assessed")
                ),
            )
            self.assertEqual(row["scored_at"], records.SCORED_AT)
            self.assertEqual((row["basis"], row["source_system"]), ("computed", SCORES))

    def test_a_scorecard_is_tied_by_its_key_alone(self) -> None:
        self.assertEqual(
            {
                key: (row["application_enterprise_entity_id"], row["scorecard_tie"])
                for key, row in self.cards.items()
            },
            {
                KEYS[ALPHA]: (ALPHA, sql.TIED),
                KEYS[BETA]: (BETA, sql.TIED),
                KEYS[GAMMA]: (GAMMA, sql.TIED),
                records.STRAY_KEY: (None, sql.UNTIED),
            },
        )

    def test_each_rule_failed_is_a_row_with_what_would_change_it(self) -> None:
        made = {
            (str(node.parent_id).removeprefix("scorecard-").upper(), node.name)
            for node in self.tree.values()
            if node.resource_type == "ScorecardFinding"
        }
        self.assertEqual({(key, row["rule_title"]) for (key, _), row in self.failed.items()}, made)
        versions = self.failed[(KEYS[ALPHA], "REL-02")]
        self.assertEqual(versions["application_enterprise_entity_id"], ALPHA)
        self.assertEqual(versions["rule_title"], "REL-02 Object versions are kept")
        # Two of four buckets on three clouds; the one that was not read is no failure.
        self.assertEqual((versions["failing_resources"], versions["assessed_resources"]), (2, 4))
        self.assertEqual(versions["failing_sample"], "alpha-logs, alpha-archive")
        self.assertEqual(versions["waf_pillar"], "Reliability")
        self.assertEqual(versions["nist_objectives"], ["Prepare", "Reconstitute"])
        self.assertTrue(versions["remediation"])

    def capability(self, provider: str, kind: str, name: Any) -> Row:
        return one(self.rows, provider=provider, resource_type=kind.lower(), capability=name)

    def test_a_capability_is_counted_on_every_cloud(self) -> None:
        states = {
            (row["provider"], row["capability"]): row["capability_state"]
            for row in self.rows
            if row["application_enterprise_entity_id"] == ALPHA
        }
        for wanted, state in {
            ("AWS", "versioning"): sql.PARTLY_IN_USE,
            ("AWS", "replication"): sql.NOT_IN_USE,
            ("Azure", "https-only"): sql.IN_USE,
            ("GCP", "versioning"): sql.IN_USE,
            ("OCI", "versioning"): sql.NOT_IN_USE,
            ("VMware", "cpu-hot-add"): sql.IN_USE,
        }.items():
            with self.subTest(wanted=wanted):
                self.assertEqual(states[wanted], state)
        partly = self.capability("AWS", records.BUCKET, "versioning")
        self.assertEqual(
            (
                partly["resources_in_use"],
                partly["resources_not_in_use"],
                partly["resources_not_looked_for"],
                partly["resources_without"],
                partly["application_key"],
                partly["basis"],
            ),
            (1, 1, 0, "alpha-logs", KEYS[ALPHA], "observed"),
        )

    def test_what_nobody_looked_for_is_never_said_to_be_missing(self) -> None:
        for provider, kind in (
            ("AWS", records.BUCKET),
            ("AWS", records.QUEUE),
            ("Azure", records.MACHINE),
        ):
            with self.subTest(kind=kind):
                row = self.capability(provider, kind, None)
                self.assertEqual(row["capability_state"], sql.NOT_LOOKED_FOR)
                self.assertEqual((row["resources_in_use"], row["resources_not_in_use"]), (0, 0))
                self.assertEqual(row["resources_not_looked_for"], 1)
                self.assertIsNone(row["resources_without"])

    def test_a_resource_of_no_application_is_in_no_row(self) -> None:
        self.assertEqual(
            {row["application_enterprise_entity_id"] for row in self.rows}, {ALPHA, BETA}
        )

    def test_the_coverage_says_what_was_scored_and_what_was_not(self) -> None:
        answers = self.scenario.answers(AREA_SCORECARD)
        self.assertEqual(
            answers[DELTA],
            (coverage_sql.NOT_REPORTED, [], [coverage_sql.PART_SCORED_RESOURCE], []),
        )
        status, answered, unreported, unread = answers[ALPHA]
        self.assertEqual((answered, unread), ([coverage_sql.PART_SCORECARD], []))
        card = self.cards[KEYS[ALPHA]]
        left = [*card["waf_pillars_not_assessed"], *card["nist_objectives_not_assessed"]]
        self.assertEqual(unreported, [coverage_sql.PART_NOT_JUDGED] if left else [])
        self.assertEqual(status, "Partly answered" if left else "Answered")

    def test_the_coverage_says_whether_the_capabilities_were_looked_for(self) -> None:
        answers = self.scenario.answers(AREA_CAPABILITIES)
        found, left = [coverage_sql.PART_CAPABILITIES], [coverage_sql.PART_NOT_LOOKED_FOR]
        self.assertEqual(answers[ALPHA], ("Partly answered", found, left, []))
        self.assertEqual(answers[BETA], (coverage_sql.NOT_REPORTED, [], left, []))
        self.assertEqual(answers[GAMMA], (coverage_sql.NONE_FOUND, [], [], []))

    def test_a_scorecard_is_related_to_nothing_and_merged_with_nothing(self) -> None:
        held = [
            row
            for row in self.scenario.view(VIEW_ENTITY_CURRENT)
            if row["entity_type"] in SCORECARD_TYPES
        ]
        self.assertEqual(len(held), len(self.tree))
        ids = {row["enterprise_entity_id"] for row in held}
        self.assertEqual({tuple(row["contributing_sources"]) for row in held}, {(SCORES,)})
        # What holds the key of an application is never its scorecard.
        self.assertEqual({row["dog_tag_apm"] for row in held}, {None})
        for row in self.scenario.view(VIEW_RELATIONSHIPS_CURRENT):
            self.assertNotIn(row["source_enterprise_entity_id"], ids)
            self.assertNotIn(row["target_enterprise_entity_id"], ids)


class TestTheEstateBesideIt(unittest.TestCase):
    def test_the_quality_of_the_other_sources_is_scored_as_without_it(self) -> None:
        """A scorecard is no record of the estate, so it is no source of quality."""
        estate = records.estate()
        found: List[Dict[str, List[str]]] = []
        for trees in (estate, {name: estate[name] for name in estate if name != SCORES}):
            scenario = ScorecardScenario().load(trees)
            found.append(
                {
                    view: sorted(str(sorted(row.items(), key=str)) for row in scenario.named(view))
                    for view in (VIEW_DQ_DIMENSIONS, VIEW_DQ_SCORECARD, VIEW_DQ_EXCEPTIONS)
                }
            )
        for view, rows in found[0].items():
            self.assertTrue(rows, view)
            self.assertEqual(rows, found[1][view], view)
        # Nor is its table read for one.
        statement = data_quality_dimensions_refresh("main", CanonicalSchemas())
        self.assertIn("azure", statement)
        for token in STATEMENT_TOKENS:
            self.assertNotIn(token, statement)

    def test_a_scorecard_no_rule_was_judged_for_answers_nothing(self) -> None:
        estate = records.estate()
        for node in estate[SCORES]:
            if node.extra_fields.get("dog_tag_apm") == KEYS[ALPHA]:
                node.extra_fields.update(scorecard_rules_passed=0, scorecard_rules_failed=0)
        status, answered, unreported, unread = (
            ScorecardScenario().load(estate).answers(AREA_SCORECARD)[ALPHA]
        )
        self.assertEqual((status, answered, unread), (coverage_sql.NOT_REPORTED, [], []))
        self.assertEqual(unreported, [coverage_sql.PART_NOT_JUDGED])

    def test_an_application_a_design_deploys_is_not_said_to_have_nothing(self) -> None:
        """The design says where it runs; nobody looked at how that is set up."""
        payments = application("pay", hosting.PAYMENTS, "Payments Platform")
        scenario = ScorecardScenario().load(
            {"ServiceNow": [payments], "ArchitectureAsCode": hosting.design()}
        )
        row = one(scenario.capabilities(), capability=None)
        self.assertEqual(
            (row["provider"], row["capability_state"]), ("Not reported", sql.NOT_LOOKED_FOR)
        )
        (answer,) = {
            answer[0]
            for name, answer in scenario.answers(AREA_CAPABILITIES).items()
            if name == row["application_enterprise_entity_id"]
        }
        self.assertIn(answer, (coverage_sql.NOT_REPORTED, coverage_sql.NOT_READ))


class TestARunThatDidNotScore(unittest.TestCase):
    def test_without_the_scoring_the_area_is_not_read(self) -> None:
        estate = {name: nodes for name, nodes in records.estate().items() if name != SCORES}
        scenario = ScorecardScenario().load(estate)
        self.assertEqual(scenario.cards(), {})
        for name, answer in scenario.answers(AREA_SCORECARD).items():
            with self.subTest(application=name):
                # What no scoring looked at is not read; nothing is said of its keys.
                self.assertEqual(answer[:3], (coverage_sql.NOT_READ, [], []))

    def test_an_older_scorecard_is_shown_and_said_to_be_older(self) -> None:
        first = records.estate()
        scenario = ScorecardScenario().load(first)
        batch = scenario.cards()[KEYS[ALPHA]]["batch_id"]
        scenario.load({name: nodes for name, nodes in first.items() if name != SCORES}, run=1)
        self.assertEqual(scenario.cards()[KEYS[ALPHA]]["batch_id"], batch)
        self.assertEqual(scenario.answers(AREA_SCORECARD)[ALPHA][0], "Partly answered")

    def test_a_rule_that_passes_again_leaves_the_findings(self) -> None:
        scenario = ScorecardScenario().load(records.estate())
        self.assertIn((KEYS[ALPHA], "REL-02"), scenario.failed())
        clouds = records.clouds()
        trees = {"ServiceNow": records.cmdb(), "GCP": clouds["GCP"]}
        scenario.load({**trees, SCORES: records.scored(trees)}, run=1)
        self.assertNotIn((KEYS[ALPHA], "REL-02"), scenario.failed())
        self.assertEqual(set(scenario.cards()), set(KEYS.values()))


class TestTheViewsAsASet(unittest.TestCase):
    def test_it_owns_no_table_and_describes_every_column(self) -> None:
        made = views.ScorecardCapabilityViews("arch", CanonicalSchemas())
        self.assertEqual(made.tables(), ())
        self.assertEqual(
            tuple(relation.name for relation, _, _ in made.views()),
            views.SCORECARD_CAPABILITY_VIEWS,
        )
        for relation, body, semantics in made.views():
            with self.subTest(view=relation.name):
                self.assertEqual(
                    tuple(name for name, _ in semantics.columns), views.VIEW_COLUMNS[relation.name]
                )
                self.assertTrue(body.startswith("WITH "))

    def test_a_name_that_is_no_identifier_is_refused(self) -> None:
        with self.assertRaises(ValidationError):
            views.view_bodies("arch; DROP", CanonicalSchemas())


if __name__ == "__main__":
    unittest.main()
