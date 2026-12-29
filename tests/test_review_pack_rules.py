"""The rules of the review pack (ADR 0078): what the loader refuses, and the
shipped file held to what the canonical model declares of the views it names:
their columns, the views only an exposure reader is granted, and the status
words a question is asked of."""

import json
import unittest
from importlib import resources
from typing import Any, Callable, Dict, List, Sequence, Tuple

from ardoq_sync import architecture_decisions, architecture_findings
from ardoq_sync.api.service.review_pack import INTEL_ATTRIBUTES, LIVE_RECORD, RECORD_SECTION
from ardoq_sync.application_build import libraries
from ardoq_sync.application_build.rules import BASIS_DECLARED
from ardoq_sync.canonical import (
    application_build_sql,
    application_build_views,
    architecture_decisions_sql,
    architecture_decisions_views,
    architecture_findings_sql,
    architecture_findings_views,
    data_flow_views,
    design_consistency_views,
    dq_exceptions,
    gold_reconciliation,
    hosting_exposure_views,
    impact_coverage_sql,
    impact_coverage_views,
    scorecard_capability_sql,
    scorecard_capability_views,
    security_findings_views,
)
from ardoq_sync.canonical.exposure_and_assets import VR_ANOMALY_CODES
from ardoq_sync.canonical.layout import ACTIVE
from ardoq_sync.canonical.relationships import CONTAINS
from ardoq_sync.data_flows import rules as flow_rules
from ardoq_sync.impact_coverage.rules import REVIEW_AREAS
from ardoq_sync.impact_coverage.rules import load_rules as load_impact_rules
from ardoq_sync.lucid_design_attributes import (
    COMPARED_IN_PART,
    COMPARED_WHOLE,
    COMPARISON_FAILED,
    COMPARISON_STATUSES,
)
from ardoq_sync.review_pack import rules as pack_rules
from ardoq_sync.review_pack.rules import (
    APPLICATION_ID_COLUMN,
    APPLICATION_SET,
    COUNT,
    FOUND_ON,
    LIST_NOT_EMPTY,
    MATCH_ALL,
    MATCH_ENTITY,
    MATCH_IDS,
    MATCH_KEY,
    NO_ROW,
    RULES_FILE,
    SUBJECT,
    WORD_EQUALS,
    WORD_STARTS,
    ReviewPackRulesError,
    load_rules,
    parse_rules,
)
from ardoq_sync.security_findings import catalog as security_catalog

DATA_QUALITY_VIEW = "vw_data_quality_exceptions"
ENTITY_VIEW = "vw_canonical_entity_current"
SECURITY_FINDINGS_VIEW = "vw_security_findings_current"
RELATIONSHIPS_VIEW = gold_reconciliation.VIEW_RELATIONSHIPS_CURRENT
EXPOSURES_VIEW = gold_reconciliation.VIEW_EXPOSURES_CURRENT
# The views a reader of the shared grant is not given: each holds an address,
# an account, an identity, what is installed where or what lacks a protection.
EXPOSURE_ONLY_VIEWS = frozenset(
    {
        *data_flow_views.DATA_FLOW_DETAIL_VIEWS,
        *application_build_views.APPLICATION_BUILD_DETAIL_VIEWS,
        *hosting_exposure_views.HOSTING_EXPOSURE_DETAIL_VIEWS,
        *architecture_findings_views.ARCHITECTURE_FINDINGS_DETAIL_VIEWS,
        *scorecard_capability_views.SCORECARD_CAPABILITY_DETAIL_VIEWS,
        SECURITY_FINDINGS_VIEW,
        EXPOSURES_VIEW,
    }
)
# The statuses of a review area that leave something unanswered.
GAP_STATUSES = ("Not reported", "Not read", "Partly answered")


def _names(columns: Sequence[Any]) -> Tuple[str, ...]:
    return tuple(column if isinstance(column, str) else column[0] for column in columns)


def declared_columns() -> Dict[str, Tuple[str, ...]]:
    """Every column the canonical model declares of each view the pack may read."""
    declared: Dict[str, Tuple[str, ...]] = {}
    for module in (
        impact_coverage_views,
        hosting_exposure_views,
        application_build_views,
        data_flow_views,
        architecture_findings_views,
        scorecard_capability_views,
    ):
        for view, columns in module.VIEW_COLUMNS.items():
            declared[view] = _names(columns)
    declared[architecture_decisions_sql.VIEW_APPLICATION_DECISIONS_CURRENT] = (
        architecture_decisions_views.DECISIONS_COLUMNS
    )
    for view in (ENTITY_VIEW, RELATIONSHIPS_VIEW, EXPOSURES_VIEW):
        declared[view] = _names(gold_reconciliation.VIEW_COLUMNS[view])
    declared[DATA_QUALITY_VIEW] = _names(dq_exceptions.EXCEPTION_COLUMNS)
    declared[design_consistency_views.VIEW_DESIGN_CONSISTENCY_CURRENT] = _names(
        design_consistency_views.VIEW_COLUMNS
    )
    declared[design_consistency_views.VIEW_DESIGN_COMPARISON_CURRENT] = _names(
        design_consistency_views.COMPARISON_COLUMNS
    )
    declared[SECURITY_FINDINGS_VIEW] = _names(
        security_findings_views.VIEW_SEMANTICS[SECURITY_FINDINGS_VIEW].columns
    )
    return declared


def shipped() -> Dict[str, Any]:
    """The shipped file as a document a test may change."""
    path = resources.files("ardoq_sync.review_pack").joinpath(RULES_FILE)
    document: Dict[str, Any] = json.loads(path.read_text("utf-8"))
    return document


def changed(change: Callable[[Dict[str, Any]], None]) -> str:
    document = shipped()
    change(document)
    return json.dumps(document)


def section_of(document: Dict[str, Any], name: str) -> Dict[str, Any]:
    for section in document["sections"]:
        if section["section"] == name:
            found: Dict[str, Any] = section
            return found
    raise KeyError(name)


class TestShippedRules(unittest.TestCase):
    def setUp(self) -> None:
        self.rules = load_rules()
        self.declared = declared_columns()

    def test_the_file_is_read_whole_and_the_same_each_time(self) -> None:
        self.assertIs(load_rules(), self.rules)
        self.assertEqual(parse_rules(json.dumps(shipped())), self.rules)

    def test_the_bounds_are_the_ones_the_contract_states(self) -> None:
        self.assertEqual(
            (self.rules.default_rows, self.rules.max_rows, self.rules.max_applications),
            (50, 200, 5),
        )

    def test_the_parts_are_the_parts_of_a_review_in_order(self) -> None:
        self.assertEqual(
            [part.part for part in self.rules.parts],
            ["summary", "composition", "infrastructure", "data_flows", "impact", "findings"],
        )

    def test_a_live_record_is_looked_for_in_the_words_of_the_canonical_model(self) -> None:
        """The pack looks for a live record of the key where no review is stored."""
        section = pack_rules.load_rules().section(RECORD_SECTION)
        self.assertEqual((section.view, LIVE_RECORD), (ENTITY_VIEW, ACTIVE))
        self.assertLessEqual(
            {"dog_tag_apm", "csdm_class", "current_record_status"},
            set(section.columns),
        )

    def test_every_view_is_one_the_canonical_model_declares(self) -> None:
        for view in self.rules.views():
            with self.subTest(view=view):
                self.assertIn(view, self.declared)

    def test_a_section_reads_columns_its_view_declares_in_the_views_order(self) -> None:
        for section in self.rules.sections:
            with self.subTest(section=section.section):
                of_view = self.declared[section.view]
                self.assertLessEqual(set(section.columns), set(of_view))
                kept = tuple(name for name in of_view if name in section.columns)
                self.assertEqual(section.columns, kept)

    def test_a_section_of_the_newer_views_reads_every_column(self) -> None:
        # A subset is kept only of the older views, whose other columns hold
        # nothing of a review; a new column of a newer view must be placed in
        # the file or this fails.
        subset = {ENTITY_VIEW, DATA_QUALITY_VIEW, RELATIONSHIPS_VIEW}
        for section in self.rules.sections:
            if section.view in subset:
                continue
            with self.subTest(section=section.section):
                self.assertEqual(section.columns, self.declared[section.view])

    def test_the_first_section_finds_the_application_by_its_key(self) -> None:
        first = self.rules.sections[0]
        self.assertEqual(first.view, impact_coverage_views.VIEW_REVIEW_COVERAGE_CURRENT)
        self.assertEqual((first.match, first.match_column), (MATCH_KEY, "application_key"))
        self.assertIn(APPLICATION_ID_COLUMN, first.columns)
        self.assertFalse(first.restricted)

    def test_a_section_is_restricted_exactly_where_its_view_is_an_exposure_readers(self) -> None:
        for section in self.rules.sections:
            with self.subTest(section=section.section):
                of_vulnerabilities = (
                    section.view == DATA_QUALITY_VIEW
                    and section.where is not None
                    and section.where.op == pack_rules.WHERE_IN
                )
                of_intelligence = bool(set(section.columns) & set(INTEL_ATTRIBUTES))
                self.assertEqual(
                    section.restricted,
                    section.view in EXPOSURE_ONLY_VIEWS or of_vulnerabilities or of_intelligence,
                )

    def test_only_a_restricted_section_reads_an_intelligence_attribute(self) -> None:
        reading = {
            section.section
            for section in self.rules.sections
            if set(section.columns) & set(INTEL_ATTRIBUTES)
        }
        self.assertEqual(reading, {"risk_scores", "threat_exposures"})
        for name in reading:
            self.assertTrue(self.rules.section(name).restricted, name)
        scores = self.rules.section("risk_scores")
        self.assertTrue(scores.restricted)
        self.assertLessEqual(set(INTEL_ATTRIBUTES), set(scores.columns))

    def test_the_vulnerability_findings_are_split_from_the_others_by_the_codes(self) -> None:
        by_key = self.rules.section("data_quality_findings")
        by_id = self.rules.section("entity_findings")
        restricted = self.rules.section("vulnerability_findings")
        for section in (by_key, by_id, restricted):
            assert section.where is not None
            self.assertEqual(section.view, DATA_QUALITY_VIEW)
            self.assertEqual(section.where.column, "anomaly_code")
            self.assertEqual(section.where.values, tuple(VR_ANOMALY_CODES))
        assert by_key.where is not None and by_id.where is not None
        assert restricted.where is not None
        self.assertEqual(by_key.where.op, pack_rules.WHERE_NOT_IN)
        self.assertEqual(by_id.where.op, pack_rules.WHERE_NOT_IN)
        self.assertEqual(restricted.where.op, pack_rules.WHERE_IN)
        self.assertFalse(by_key.restricted or by_id.restricted)

    def test_a_vulnerability_finding_is_found_by_the_entity_it_is_on(self) -> None:
        # The checks that raise the two codes write no key, only the entity.
        restricted = self.rules.section("vulnerability_findings")
        self.assertEqual(
            (restricted.match, restricted.match_column), (MATCH_IDS, "enterprise_entity_id")
        )
        self.assertEqual(restricted.match_of, (APPLICATION_SET, "elements", "resources"))
        self.assertTrue(restricted.found_on)

    def test_only_a_section_of_the_whole_estate_is_matched_by_nothing(self) -> None:
        self.assertEqual(
            {section.section for section in self.rules.sections if section.match == MATCH_ALL},
            # The risks are read of the whole estate first, and their ties after.
            # The evaluations of the two engines are of the whole estate, and
            # so is a finding or a decision that is tied to no application.
            {
                "sources",
                "design_comparison",
                "risks_of_estate",
                "architecture_evaluations",
                "untied_findings",
                "untied_decisions",
            },
        )

    def test_every_section_says_when_its_rows_were_read_or_is_dated_by_another(self) -> None:
        undated = {section.section for section in self.rules.sections if section.read_in is None}
        # The entity view dates each attribute in its provenance map, and its
        # scores are the entity's own; the flow coverage is dated by the
        # sources section it stands beside.
        self.assertEqual(
            undated,
            {
                "application",
                "flow_coverage",
                "risks_of_estate",
                "declared_risks",
                "risk_scores",
                "threat_model",
            },
        )

    def test_every_section_that_is_shown_says_what_no_row_means(self) -> None:
        for section in self.rules.sections:
            with self.subTest(section=section.section):
                self.assertEqual(bool(section.empty_means), not section.hidden)
                if section.absence is not None:
                    # The text names the status the pointer names.
                    self.assertIn(section.absence[1], section.empty_means)
                    self.assertIn(section.absence[0], section.empty_means)

    def test_the_sets_of_ids_are_columns_of_ids_of_earlier_sections(self) -> None:
        self.assertEqual(
            [(held.name, held.section, held.column) for held in self.rules.id_sets],
            [
                ("elements", "components", "element_enterprise_entity_id"),
                ("resources", "hosting", "resource_enterprise_entity_id"),
                ("estate_risks", "risks_of_estate", "enterprise_entity_id"),
                ("risks", "risk_links", "source_enterprise_entity_id"),
                ("contained", "contained_by_elements", "target_enterprise_entity_id"),
                ("threats", "threat_model", "enterprise_entity_id"),
            ],
        )
        words = [self.rules.set_word(held.name) for held in self.rules.id_sets]
        self.assertEqual(len(set(words)), len(words))
        for held in self.rules.id_sets:
            with self.subTest(ids=held.name):
                # Where the whole set can be read names the view and the
                # column the pack drew it from.
                source = self.rules.section(held.section)
                self.assertIn(f"the column {held.column} of the view {source.view}", held.whole_in)
        self.assertEqual(self.rules.set_word(APPLICATION_SET), "application")
        for held in self.rules.id_sets:
            # A column of IDs: nothing is ever found by a name.
            self.assertTrue(held.column.endswith("enterprise_entity_id"), held.column)

    def test_a_section_found_by_ids_matches_a_column_of_ids(self) -> None:
        for section in self.rules.sections:
            if section.match not in (MATCH_IDS, MATCH_ENTITY):
                continue
            with self.subTest(section=section.section):
                self.assertTrue(section.match_column.endswith("enterprise_entity_id"))
                if section.also is not None:
                    self.assertTrue(section.also[0].endswith("enterprise_entity_id"))

    def test_only_the_reads_of_relationships_for_their_ids_are_hidden(self) -> None:
        hidden = [section for section in self.rules.sections if section.hidden]
        self.assertEqual(
            [section.section for section in hidden],
            ["risks_of_estate", "contained_by_elements"],
        )
        self.assertEqual([section.view for section in hidden], [ENTITY_VIEW, RELATIONSHIPS_VIEW])
        self.assertFalse([section.section for section in hidden if section.restricted])

    def test_a_risk_is_an_entity_of_that_type_tied_by_a_relationship(self) -> None:
        # The risks are found first, by their type, and then their ties: a
        # read of everything tied to an element would be cut on things that
        # are no risk.
        estate = self.rules.section("risks_of_estate")
        assert estate.where is not None
        self.assertEqual((estate.view, estate.match, estate.hidden), (ENTITY_VIEW, MATCH_ALL, True))
        self.assertEqual(
            (estate.where.column, estate.where.op, estate.where.values),
            ("entity_type", pack_rules.WHERE_IN, ("risk",)),
        )
        links = self.rules.section("risk_links")
        self.assertEqual(links.view, RELATIONSHIPS_VIEW)
        self.assertEqual(links.match_of, (APPLICATION_SET, "elements"))
        self.assertEqual(links.also, ("source_enterprise_entity_id", ("estate_risks",)))
        # No type of relationship is named: the engine writes the tie with the
        # type it was set to.
        self.assertIsNone(links.where)
        # The sources of those ties are risks already, so the section of the
        # risks is found by their IDs alone.
        risks = self.rules.section("declared_risks")
        self.assertEqual((risks.view, risks.match_of), (ENTITY_VIEW, ("risks",)))
        self.assertIsNone(risks.where)
        for section in (links, risks):
            self.assertIn("searched_by", section.empty_means)
        # No section reads the relationships of an element by their target alone.
        for section in self.rules.sections:
            if section.view == RELATIONSHIPS_VIEW and section.also is None:
                self.assertEqual(section.match_column, "source_enterprise_entity_id")

    def test_a_threat_is_an_entity_a_design_element_contains(self) -> None:
        contained = self.rules.section("contained_by_elements")
        assert contained.where is not None
        self.assertEqual(
            (contained.match_column, contained.match_of),
            (
                "source_enterprise_entity_id",
                ("elements",),
            ),
        )
        self.assertEqual(
            (contained.where.column, contained.where.op, contained.where.values),
            ("relationship_type", pack_rules.WHERE_IN, (CONTAINS,)),
        )
        threats = self.rules.section("threat_model")
        assert threats.where is not None
        self.assertEqual((threats.view, threats.match_of), (ENTITY_VIEW, ("contained",)))
        # The types are those the connector stages, as the model folds them.
        self.assertEqual(
            threats.where.values,
            tuple(kind.lower() for kind in ("IriusRiskThreat", "IriusRiskCountermeasure")),
        )
        self.assertFalse(threats.restricted)
        self.assertFalse(set(threats.columns) & set(INTEL_ATTRIBUTES))
        links = self.rules.section("threat_model_links")
        self.assertEqual(
            (links.view, links.match_of, links.also),
            (RELATIONSHIPS_VIEW, ("elements",), ("target_enterprise_entity_id", ("threats",))),
        )

    def test_the_scores_are_read_for_every_id_a_vulnerability_finding_is(self) -> None:
        scores = self.rules.section("risk_scores")
        self.assertEqual(scores.match_of, (APPLICATION_SET, "elements", "resources", "risks"))
        self.assertTrue(scores.restricted)
        self.assertLessEqual(
            set(self.rules.section("vulnerability_findings").match_of), set(scores.match_of)
        )

    def test_no_section_reads_a_column_named_as_the_field_the_pack_adds(self) -> None:
        for section in self.rules.sections:
            self.assertNotIn(FOUND_ON, section.columns, section.section)

    def test_a_list_or_a_map_is_one_the_view_holds_as_such(self) -> None:
        for section in self.rules.sections:
            for name in sorted(section.lists | section.maps | section.times | section.dates):
                with self.subTest(section=section.section, column=name):
                    self.assertIn(name, self.declared[section.view])


class TestQuestionWords(unittest.TestCase):
    """A question is asked of a word the views write, and of every word that
    leaves a review area unanswered."""

    def setUp(self) -> None:
        self.rules = load_rules()

    def words(self, section: str, column: str) -> List[str]:
        return [
            rule.word
            for rule in self.rules.questions
            if (rule.section, rule.column) == (section, column)
        ]

    def rule(self, section: str, status: str) -> pack_rules.QuestionRule:
        (found,) = [
            rule
            for rule in self.rules.questions
            if (rule.section, rule.status) == (section, status)
        ]
        return found

    def test_every_gap_of_a_review_area_is_asked_and_no_answer_is(self) -> None:
        asked = self.words("review_coverage", "coverage_status")
        self.assertEqual(sorted(asked), sorted(GAP_STATUSES))
        self.assertLessEqual(set(asked), set(impact_coverage_sql.COVERAGE_STATUSES))
        self.assertEqual(
            set(impact_coverage_sql.COVERAGE_STATUSES) - set(asked),
            {impact_coverage_sql.ANSWERED, impact_coverage_sql.NONE_FOUND},
        )

    def test_the_three_gaps_are_asked_in_different_words(self) -> None:
        asks = {
            rule.word: rule.ask
            for rule in self.rules.questions
            if rule.section == "review_coverage"
        }
        self.assertEqual(len(set(asks.values())), 3)
        self.assertIn("No source that was read reports", asks[impact_coverage_sql.NOT_REPORTED])
        self.assertIn("was not read in the newest run", asks[impact_coverage_sql.NOT_READ])
        self.assertIn("cannot be told to be of this", asks[impact_coverage_sql.NOT_READ])
        self.assertIn("only a part", asks[impact_coverage_sql.PARTLY_ANSWERED])

    def test_a_question_names_only_the_review_areas(self) -> None:
        for rule in self.rules.questions:
            with self.subTest(rule=(rule.section, rule.status)):
                if rule.subject is None:
                    self.assertNotIn(SUBJECT, rule.ask)
                else:
                    self.assertEqual(rule.subject, "review_area")
                    self.assertEqual(rule.subjects, tuple(REVIEW_AREAS))

    def test_the_words_of_the_policy_and_drift_findings_are_the_views(self) -> None:
        # Every status a finding can have is asked of, each engine by its own.
        self.assertEqual(
            self.words("policy_findings", "finding_status"),
            [architecture_findings.OPEN, architecture_findings.WAIVED],
        )
        self.assertEqual(
            self.words("drift_findings", "finding_status"),
            [
                architecture_findings.OPEN,
                architecture_findings.NOT_COMPARED,
                architecture_findings.NOT_OBSERVABLE,
            ],
        )
        asked = {*self.words("policy_findings", "finding_status")}
        asked |= {*self.words("drift_findings", "finding_status")}
        self.assertEqual(asked, set(architecture_findings.FINDING_STATUSES))
        self.assertEqual(
            self.words("architecture_evaluations", "evaluation_status"),
            [architecture_findings_sql.NOT_READ],
        )
        self.assertIn(
            architecture_findings_sql.NOT_READ, architecture_findings_sql.EVALUATION_WORDS
        )
        self.assertEqual(
            self.words("untied_findings", "finding_tie"), [architecture_findings_sql.UNTIED]
        )
        self.assertIn(architecture_findings_sql.UNTIED, architecture_findings_sql.TIES)

    def test_a_section_of_findings_reads_one_engine_or_the_untied_of_both(self) -> None:
        split = {
            name: (found.where.column, found.where.op, found.where.values)
            for name in ("policy_findings", "drift_findings", "untied_findings")
            if (found := self.rules.section(name)).where is not None
        }
        self.assertEqual(
            split,
            {
                "policy_findings": (
                    "finding_engine",
                    pack_rules.WHERE_IN,
                    (architecture_findings.ENGINE_POLICY,),
                ),
                "drift_findings": (
                    "finding_engine",
                    pack_rules.WHERE_IN,
                    (architecture_findings.ENGINE_DRIFT,),
                ),
                "untied_findings": (
                    "finding_tie",
                    pack_rules.WHERE_IN,
                    (architecture_findings_sql.UNTIED,),
                ),
            },
        )
        # The two that are of one application are found by its own entity IDs,
        # in the column the view ties a finding by; no section finds one by a name.
        for name in ("policy_findings", "drift_findings", "finding_resources"):
            found = self.rules.section(name)
            self.assertEqual(
                (found.match, found.match_column), (MATCH_ENTITY, APPLICATION_ID_COLUMN), name
            )
        self.assertEqual(
            set(architecture_findings.ENGINES),
            {architecture_findings.ENGINE_POLICY, architecture_findings.ENGINE_DRIFT},
        )

    def test_the_words_of_the_decisions_are_the_views(self) -> None:
        self.assertEqual(
            self.words("decisions", "decision_state"), [architecture_decisions.NOT_REPORTED]
        )
        untied = architecture_decisions_sql.UNTIED
        self.assertEqual(self.words("untied_decisions", "decision_tie"), [untied])
        self.assertIn(untied, architecture_decisions_sql.DECISION_TIES)
        where = self.rules.section("untied_decisions").where
        assert where is not None
        self.assertEqual(
            (where.column, where.op, where.values),
            ("decision_tie", pack_rules.WHERE_IN, (untied,)),
        )
        found = self.rules.section("decisions")
        self.assertIsNone(found.where)
        self.assertEqual((found.match, found.match_column), (MATCH_ENTITY, APPLICATION_ID_COLUMN))

    def test_the_words_of_the_scorecard_and_the_capabilities_are_the_views(self) -> None:
        self.assertEqual(
            self.words("product_capabilities", "capability_state"),
            [scorecard_capability_sql.PARTLY_IN_USE, scorecard_capability_sql.NOT_LOOKED_FOR],
        )
        # A state every resource shares is an answer and no question.
        self.assertEqual(
            set(scorecard_capability_sql.CAPABILITY_STATES),
            {
                scorecard_capability_sql.IN_USE,
                scorecard_capability_sql.NOT_IN_USE,
                *self.words("product_capabilities", "capability_state"),
            },
        )
        # A pack holds the rows of the application, and each of those is tied.
        self.assertEqual(
            self.words("scorecard_findings", "scorecard_tie"), [scorecard_capability_sql.TIED]
        )
        # The question starts with the word, so a scorecard tied to several asks it too.
        (tie,) = [
            rule
            for rule in self.rules.questions
            if (rule.section, rule.column) == ("scorecard_findings", "scorecard_tie")
        ]
        self.assertEqual(tie.match, WORD_STARTS)
        self.assertEqual(
            [
                word
                for word in scorecard_capability_sql.SCORECARD_TIES
                if word.startswith(scorecard_capability_sql.TIED)
            ],
            [scorecard_capability_sql.TIED, scorecard_capability_sql.TIED_TO_SEVERAL],
        )
        for name in ("scorecard", "scorecard_findings", "product_capabilities"):
            found = self.rules.section(name)
            self.assertIsNone(found.where, name)
            self.assertEqual(
                (found.match, found.match_column), (MATCH_ENTITY, APPLICATION_ID_COLUMN), name
            )

    def test_the_impact_words_are_the_views(self) -> None:
        self.assertEqual(
            self.words("impact_summary", "impact_status"), [impact_coverage_sql.NOT_READ]
        )
        self.assertIn(impact_coverage_sql.NOT_READ, impact_coverage_sql.IMPACT_STATUSES)
        impact = load_impact_rules()
        starts = {
            rule.word: rule.match
            for rule in self.rules.questions
            if (rule.section, rule.column) == ("impact_summary", "walk_status")
        }
        self.assertEqual(set(starts.values()), {WORD_STARTS})
        self.assertIn(impact_coverage_sql.WALK_STOPPED, starts)
        (cut,) = set(starts) - {impact_coverage_sql.WALK_STOPPED}
        for written in (
            impact_coverage_sql.cut_at_steps(impact),
            impact_coverage_sql.cut_at_bound(impact),
        ):
            self.assertTrue(written.startswith(cut), written)

    def test_the_other_words_are_the_views(self) -> None:
        self.assertEqual(
            self.words("technologies", "version_comparison"),
            [
                application_build_sql.DIFFERS,
                application_build_sql.DECLARED_ONLY,
                application_build_sql.DISCOVERED_ONLY,
            ],
        )
        self.assertEqual(
            self.words("technologies", "catalogue_status"),
            [application_build_sql.UNCATALOGUED, application_build_sql.NOT_TOLD],
        )
        self.assertEqual(
            self.words("flows_out", "evidence_grade"), [flow_rules.DECLARED_CONNECTION]
        )
        self.assertEqual(
            self.words("repositories", "link_status"),
            [application_build_sql.NOT_FOUND, application_build_sql.NOT_DECLARED],
        )
        self.assertLessEqual(
            {application_build_sql.NOT_FOUND, application_build_sql.NOT_DECLARED},
            set(application_build_sql.LINK_STATUSES),
        )
        self.assertEqual(
            self.words("recovery_objectives", "objective_reading"),
            [impact_coverage_sql.UNREADABLE],
        )
        self.assertIn(impact_coverage_sql.UNREADABLE, impact_coverage_sql.OBJECTIVE_READINGS)
        self.assertEqual(
            self.words("design_comparison", "design_comparison_status"),
            [COMPARED_IN_PART, COMPARISON_FAILED],
        )
        self.assertEqual(
            set(COMPARISON_STATUSES) - {COMPARED_IN_PART, COMPARISON_FAILED}, {COMPARED_WHOLE}
        )

    def test_a_gap_many_rows_state_is_asked_once_with_their_number(self) -> None:
        counted = {(rule.section, rule.status) for rule in self.rules.questions if rule.counted}
        self.assertEqual(
            counted,
            {
                ("technologies", application_build_sql.DECLARED_ONLY),
                ("technologies", application_build_sql.DISCOVERED_ONLY),
                ("technologies", application_build_sql.UNCATALOGUED),
                ("technologies", application_build_sql.NOT_TOLD),
                ("flows_out", flow_rules.DECLARED_CONNECTION),
                ("repositories", application_build_sql.NOT_DECLARED),
                ("repositories", libraries.PARTLY_READ),
                ("repositories", libraries.NOT_AVAILABLE),
                ("repositories", libraries.NOT_PERMITTED),
                ("security_findings", security_catalog.PARTLY_REPORTED),
                ("security_findings", security_catalog.NOT_ENABLED),
                ("policy_findings", architecture_findings.OPEN),
                ("policy_findings", architecture_findings.WAIVED),
                ("drift_findings", architecture_findings.OPEN),
                ("drift_findings", architecture_findings.NOT_COMPARED),
                ("drift_findings", architecture_findings.NOT_OBSERVABLE),
                ("untied_findings", architecture_findings_sql.UNTIED),
                ("decisions", architecture_decisions.NOT_REPORTED),
                ("untied_decisions", architecture_decisions_sql.UNTIED),
                ("scorecard_findings", scorecard_capability_sql.TIED),
                ("product_capabilities", scorecard_capability_sql.PARTLY_IN_USE),
                ("product_capabilities", scorecard_capability_sql.NOT_LOOKED_FOR),
            },
        )
        # Every word the findings view writes that is no full count is asked
        # of, but the one a resource with no finding row holds.
        self.assertEqual(
            (security_catalog.REPORTED, security_catalog.STATUS_FIELD),
            ("Reported", "security_findings_status"),
        )
        self.assertEqual(
            self.words("security_findings", security_catalog.STATUS_FIELD),
            [security_catalog.PARTLY_REPORTED, security_catalog.NOT_ENABLED],
        )
        for rule in self.rules.questions:
            with self.subTest(rule=(rule.section, rule.status)):
                self.assertEqual(COUNT in rule.ask, rule.counted)
                if rule.counted:
                    # It can count only the rows a pack returned, and says so.
                    self.assertIn("rows returned", rule.ask)

    def test_a_library_of_a_library_is_left_out_of_what_no_design_declares(self) -> None:
        """A repository has hundreds of them, and no design declares one."""
        for status in (
            application_build_sql.DISCOVERED_ONLY,
            application_build_sql.UNCATALOGUED,
            application_build_sql.NOT_TOLD,
        ):
            with self.subTest(status=status):
                rule = self.rule("technologies", status)
                self.assertEqual(rule.unless, ("library_relationship", libraries.TRANSITIVE))
                row = {str(rule.column): status}
                self.assertFalse(rule.fits({**row, "library_relationship": "Transitive"}))
                for asked in ("Direct", "Direct or not placed", None):
                    self.assertTrue(rule.fits({**row, "library_relationship": asked}))

    def test_sources_not_read_are_asked_of_an_impact_that_was_found(self) -> None:
        rule = self.rule("impact_summary", LIST_NOT_EMPTY)
        self.assertEqual((rule.column, rule.word), ("sources_not_read", ""))
        self.assertEqual(rule.when, ("impact_status", impact_coverage_sql.FOUND))
        found = {"impact_status": "Found", "sources_not_read": ["VMware"]}
        self.assertTrue(rule.fits(found))
        self.assertFalse(rule.fits({**found, "sources_not_read": []}))
        self.assertFalse(rule.fits({**found, "sources_not_read": None}))
        self.assertFalse(rule.fits({**found, "sources_not_read": "VMware"}))
        # Asked already, in other words, of an impact that was not read.
        self.assertFalse(rule.fits({**found, "impact_status": "Not read"}))

    def test_a_comparison_that_never_ran_is_asked_of_the_section_with_no_row(self) -> None:
        rule = self.rule("design_comparison", NO_ROW)
        self.assertEqual((rule.column, rule.word, rule.counted), (None, "", False))
        # It is asked of the section, and fits no row.
        self.assertFalse(rule.fits({"design_comparison_status": COMPARED_WHOLE}))
        self.assertFalse(rule.fits({}))

    def test_a_question_of_the_whole_estate_does_not_say_it_is_of_the_application(self) -> None:
        for rule in self.rules.questions:
            if rule.section != "design_comparison":
                continue
            with self.subTest(rule=rule.status):
                # The one mention of the application is the question itself.
                self.assertEqual(rule.ask.count("this application"), 1)
                self.assertIn("of this application current", rule.ask)
                self.assertTrue("estate" in rule.ask or "any application" in rule.ask)

    def test_a_difference_of_versions_is_asked_of_its_declared_row_alone(self) -> None:
        rule = self.rule("technologies", application_build_sql.DIFFERS)
        self.assertEqual(rule.when, ("basis", BASIS_DECLARED))
        row = {"version_comparison": "DIFFERS", "basis": "declared"}
        self.assertTrue(rule.fits(row))
        self.assertFalse(rule.fits({**row, "basis": "observed"}))
        self.assertFalse(rule.fits({**row, "version_comparison": "SAME"}))

    def test_a_word_is_held_whole_unless_the_rule_says_starts_with(self) -> None:
        by_word = {rule.word: rule for rule in self.rules.questions if rule.word}
        not_read = by_word[impact_coverage_sql.NOT_REPORTED]
        self.assertEqual(not_read.match, WORD_EQUALS)
        self.assertFalse(not_read.fits({"coverage_status": "Not reported at all"}))
        self.assertFalse(not_read.fits({"coverage_status": None}))
        self.assertFalse(not_read.fits({}))
        self.assertFalse(not_read.fits({"coverage_status": 7}))
        cut = by_word["Cut off at"]
        self.assertTrue(cut.fits({"walk_status": "Cut off at 6 steps"}))
        self.assertFalse(cut.fits({"walk_status": "Was Cut off at 6 steps"}))


class TestRefusals(unittest.TestCase):
    def refused(self, text: str, saying: str) -> None:
        with self.assertRaises(ReviewPackRulesError) as raised:
            parse_rules(text)
        self.assertIn(saying, str(raised.exception))

    def test_text_that_is_no_object_is_refused(self) -> None:
        self.refused("{", "not JSON")
        self.refused("[]", "not an object")
        self.refused(" " * (pack_rules.MAX_RULES_BYTES + 1), "larger than")

    def test_an_unknown_or_a_missing_key_is_refused_by_name(self) -> None:
        self.refused(changed(lambda d: d.update(score=1)), "unknown key(s) score")
        self.refused(changed(lambda d: d.pop("questions")), "lacks questions")
        self.refused(
            changed(lambda d: section_of(d, "sources").update(verdict="x")),
            "unknown key(s) verdict",
        )

    def test_a_bound_outside_its_range_is_refused(self) -> None:
        self.refused(changed(lambda d: d.update(maxRows=0)), "maxRows")
        self.refused(changed(lambda d: d.update(maxRows=pack_rules.MAX_ROWS + 1)), "maxRows")
        self.refused(changed(lambda d: d.update(defaultRows=201)), "defaultRows")
        self.refused(changed(lambda d: d.update(defaultRows=True)), "defaultRows")
        self.refused(changed(lambda d: d.update(maxApplications=0)), "maxApplications")

    def test_a_name_that_could_end_a_statement_is_refused(self) -> None:
        def viewed(name: object) -> str:
            return changed(lambda d: section_of(d, "sources").update(view=name))

        for name in ("a; DROP TABLE b", "a b", "A", "a'", "", 7, None):
            with self.subTest(name=name):
                self.refused(viewed(name), "not written as the rules allow")
        self.refused(
            changed(lambda d: section_of(d, "sources").update(columns=["source_system", "x)--"])),
            "not written as the rules allow",
        )
        self.refused(
            changed(
                lambda d: section_of(d, "data_quality_findings")["where"].update(values=["a'b"])
            ),
            "not written as the rules allow",
        )

    def test_a_section_that_does_not_hold_together_is_refused(self) -> None:
        def sources(**changes: Any) -> str:
            return changed(lambda d: section_of(d, "sources").update(changes))

        self.refused(sources(part="verdict"), "no part of the file")
        self.refused(sources(sort=["nothing"]), "sorted by columns it reads")
        self.refused(sources(sort=[]), "sorted by columns it reads")
        self.refused(sources(sort=["source_system", "source_system"]), "names a value twice")
        self.refused(sources(emptyMeans=None), "emptyMeans")
        self.refused(sources(hidden="no"), "true or false")
        self.refused(sources(foundOn=True), "says what a row was found on only where")
        self.refused(sources(hidden=True), "is hidden, so it is not restricted")
        # A hidden section that says nothing of its absence is still not restricted.
        self.refused(
            changed(lambda d: section_of(d, "contained_by_elements").update(restricted=True)),
            "is hidden, so it is not restricted",
        )
        self.refused(sources(lists=["nothing"]), "name a column it does not read")
        self.refused(sources(basis="nothing"), "no column the section reads")
        self.refused(sources(restricted="no"), "true or false")
        self.refused(sources(match={"by": "name"}), "matched by one of")
        self.refused(sources(match={"by": "all", "column": "source_system"}), "match column")
        self.refused(sources(match={"by": "key"}), "match column")
        self.refused(sources(columns=[]), "reads no column")
        self.refused(sources(section="review_coverage"), "names a section twice")
        self.refused(
            sources(where={"column": "source_system", "op": "like", "values": ["a"]}),
            "The condition of",
        )

    def test_a_column_of_two_kinds_is_refused(self) -> None:
        def both(document: Dict[str, Any]) -> None:
            section = section_of(document, "review_coverage")
            section["numbers"] = [*section.get("numbers", []), section["lists"][0]]

        self.refused(changed(both), "of two kinds")

    def test_a_section_is_not_sorted_by_a_list_or_a_map(self) -> None:
        def by(section: str, column: str) -> str:
            return changed(lambda d: section_of(d, section).update(sort=[column]))

        self.assertIn("contributing_sources", load_rules().section("application").lists)
        self.refused(by("application", "contributing_sources"), "sorted by columns it reads")
        self.assertIn("_attr_provenance", load_rules().section("application").maps)
        self.refused(by("application", "_attr_provenance"), "sorted by columns it reads")

    def test_the_first_section_must_find_the_application(self) -> None:
        self.refused(
            changed(lambda d: section_of(d, "review_coverage").update(restricted=True)),
            "The first section finds the application",
        )
        self.refused(
            changed(lambda d: d["sections"].reverse()), "The first section finds the application"
        )

        def by_entity(document: Dict[str, Any]) -> None:
            section_of(document, "review_coverage").update(
                match={"by": "entity", "column": APPLICATION_ID_COLUMN}
            )

        self.refused(changed(by_entity), "The first section finds the application")

        def without_the_id(document: Dict[str, Any]) -> None:
            first = section_of(document, "review_coverage")
            first["columns"] = [c for c in first["columns"] if c != APPLICATION_ID_COLUMN]
            first["sort"] = ["review_area"]

        self.refused(changed(without_the_id), "The first section finds the application")

        def hidden(document: Dict[str, Any]) -> None:
            first = section_of(document, "review_coverage")
            first["hidden"] = True
            first.pop("emptyMeans")

        self.refused(changed(hidden), "The first section finds the application")

    def test_a_set_of_ids_that_does_not_hold_together_is_refused(self) -> None:
        def first_set(**changes: Any) -> str:
            return changed(lambda d: d["idSets"][0].update(changes))

        self.refused(first_set(section="nothing"), "names no column of one value")
        self.refused(first_set(column="nothing"), "names no column of one value")
        self.refused(first_set(column="contributing_sources"), "names no column of one value")
        self.refused(first_set(set=APPLICATION_SET), "names each set once")
        self.refused(first_set(set="resources"), "names each set once")
        self.refused(first_set(score=1), "unknown key(s) score")
        self.refused(first_set(word="it's"), "not written as the rules allow")
        # Where the whole set is read is a sentence of the file, and every set has one.
        self.refused(first_set(wholeIn="the view's column"), "Where a set of IDs is read whole")
        self.refused(first_set(wholeIn=None), "Where a set of IDs is read whole")
        self.refused(changed(lambda d: d.update(idSets={})), "idSets is a list")
        self.refused(changed(lambda d: d.update(idSets=["elements"])), "no object")
        # A set is given by a section read before any section found by it.
        self.refused(
            first_set(section="risk_links", column="relationship_id"), "no earlier section"
        )

    def test_a_match_by_ids_that_does_not_hold_together_is_refused(self) -> None:
        def findings(**match: Any) -> str:
            return changed(
                lambda d: section_of(d, "entity_findings").update(
                    match={"by": "ids", "column": "enterprise_entity_id", **match}
                )
            )

        self.refused(findings(), "The sets of the section entity_findings")
        self.refused(findings(of=[]), "name at least one set of IDs")
        self.refused(findings(of=["nothing"]), "no earlier section")
        self.refused(findings(of=["risks"]), "no earlier section")
        both: Dict[str, Any] = {"of": ["application"]}
        self.refused(findings(**both, **{"and": "elements"}), "second match")
        self.refused(findings(**both, **{"and": {"of": ["elements"]}}), "names a column")
        self.refused(
            findings(**both, **{"and": {"column": "enterprise_entity_id", "of": []}}),
            "name at least one set of IDs",
        )
        self.refused(
            changed(
                lambda d: section_of(d, "sources").update(
                    match={"by": "all", "of": ["application"]}
                )
            ),
            "is not matched by ids",
        )

    def test_a_hidden_section_is_not_found_by_what_a_restricted_one_gives(self) -> None:
        def by_resources(document: Dict[str, Any]) -> None:
            section_of(document, "contained_by_elements")["match"]["of"] = ["resources"]

        self.refused(changed(by_resources), "restricted section")

    def test_a_part_with_no_section_is_refused(self) -> None:
        self.refused(
            changed(lambda d: d["parts"].append({"part": "verdict", "title": "Verdict"})),
            "No section is of the part(s) verdict",
        )

    def test_an_absence_is_said_by_a_section_every_caller_reads(self) -> None:
        self.refused(
            changed(
                lambda d: section_of(d, "components").update(
                    absence={"section": "hosting", "column": "basis"}
                )
            ),
            "names no column of a section its reader reads",
        )
        self.refused(
            changed(
                lambda d: section_of(d, "components").update(
                    absence={"section": "build_coverage", "column": "nothing"}
                )
            ),
            "names no column of a section its reader reads",
        )
        self.refused(
            changed(
                lambda d: section_of(d, "components").update(
                    absence={"section": "contained_by_elements", "column": "relationship_id"}
                )
            ),
            "names no column of a section its reader reads",
        )
        # A restricted section may be read with another restricted one.
        parse_rules(
            changed(
                lambda d: section_of(d, "vulnerability_findings").update(
                    absence={"section": "risk_scores", "column": "vr_open_vit_count"}
                )
            )
        )

    def test_a_question_that_does_not_hold_together_is_refused(self) -> None:
        def first(**changes: Any) -> str:
            return changed(lambda d: d["questions"][0].update(changes))

        self.refused(first(section="nothing"), "names no section")
        self.refused(first(section="contained_by_elements"), "names no section")
        self.refused(first(column="nothing"), "no column the section reads")
        self.refused(first(match="like"), "matched by one of")
        self.refused(first(subjects=[]), "or none of the three")
        self.refused(first(ask="What is it?"), "or none of the three")
        self.refused(first(ask="What is the {subject} of {application_key}?"), "holds a brace")
        self.refused(first(ask="What is\nit?"), "not written as the rules allow")
        self.refused(first(word="Not 'reported'"), "not written as the rules allow")
        self.refused(first(when={"column": "nothing", "word": "x"}), "no column the section reads")
        self.refused(first(when={"word": "x"}), "names a column")
        self.refused(first(when={"column": "review_area", "is": "x"}), "unknown key(s) is")
        self.refused(first(unless={"column": "nothing", "word": "x"}), "The unless column")
        self.refused(first(verdict="approve"), "unknown key(s) verdict")

    def test_a_question_of_a_list_or_of_no_row_holds_together_or_is_refused(self) -> None:
        def question(section: str, status: str, **changes: Any) -> str:
            def change(document: Dict[str, Any]) -> None:
                for item in document["questions"]:
                    said = item.get("word") or item.get("match")
                    if (item["section"], said) == (section, status):
                        item.update(changes)
                        for name in [n for n, value in changes.items() if value is None]:
                            item.pop(name)
                        return
                raise KeyError(status)

            return changed(change)

        of_list = "names a word of a column of text, or a list and no word"
        self.refused(question("impact_summary", LIST_NOT_EMPTY, word="Found"), of_list)
        self.refused(question("impact_summary", LIST_NOT_EMPTY, column="walk_status"), of_list)
        self.refused(question("impact_summary", "Not read", word=None), of_list)
        self.refused(question("impact_summary", "Not read", column="sources_read"), of_list)
        no_row = "unless it is matched by no row"
        self.refused(
            question("design_comparison", NO_ROW, column="design_comparison_status"), no_row
        )
        self.refused(question("impact_summary", "Not read", column=None), no_row)
        self.refused(
            question(
                "design_comparison",
                NO_ROW,
                when={"column": "design_comparison_status", "word": "x"},
            ),
            "has no condition",
        )
        self.refused(
            question(
                "design_comparison",
                NO_ROW,
                unless={"column": "design_comparison_status", "word": "x"},
            ),
            "has no condition",
        )
        counted = "is counted and holds {count}"
        self.refused(question("impact_summary", "Not read", counted=True), counted)
        self.refused(question("impact_summary", "Not read", counted="yes"), counted)
        self.refused(question("technologies", "uncatalogued", counted=None), counted)
        self.refused(
            question("design_comparison", NO_ROW, counted=True, ask="Of them {count} are none."),
            counted,
        )
        self.refused(
            question("review_coverage", "Not read", counted=True, ask="{subject} in {count}?"),
            "not written as the rules allow",
        )
        self.refused(
            question("review_coverage", "Not read", counted=True, ask="The {subject} of {count}?"),
            counted,
        )

    def test_one_word_of_one_column_has_one_question(self) -> None:
        self.refused(
            changed(lambda d: d["questions"].append(dict(d["questions"][0]))),
            "names one word of one column twice",
        )

    def test_an_entry_of_what_the_pack_leaves_out_is_two_sentences(self) -> None:
        self.refused(changed(lambda d: d["notInPack"][0].update(score=3)), "unknown key(s) score")
        self.refused(changed(lambda d: d.update(notInPack=[])), "notInPack is a list of 1 to")


if __name__ == "__main__":
    unittest.main()
