"""The Gold view of architecture decisions, run on the five tasks (ADR 0084).

The records are what the two sources stage: decisions of ServiceNow as its
connector keeps them, and decision files of a design turned into records by the
run's own code. The real tasks load them into DuckDB and the view's own SQL
reads them back: each decision with the applications it is tied to by
identifiers and how, the ones tied to none with the reason, and of each
application whether its decisions were read at all.
"""

import unittest
from dataclasses import asdict
from typing import Any, ClassVar, Dict, List, Mapping, Optional, Sequence, Tuple

import _hosting_records as hosting
from _decision_records import ASKED, REFUSED, File, decision
from _flow_records import application, snow
from test_canonical_data_flow_views import Row, one
from test_canonical_hosting_exposure_views import HostingScenario
from test_canonical_resolution_scenarios import run_id

from ardoq_sync import architecture_decisions as words
from ardoq_sync.architecture.design_decisions import design_records
from ardoq_sync.canonical import architecture_decisions_sql as sql
from ardoq_sync.canonical import architecture_decisions_views as views
from ardoq_sync.canonical import impact_coverage_sql as coverage_sql
from ardoq_sync.canonical.application_build_views import VIEW_APPLICATION_COMPONENTS_CURRENT
from ardoq_sync.canonical.classification import ARCHITECTURE_DECISION as DECISION_CLASS
from ardoq_sync.canonical.gold_reconciliation import (
    VIEW_ENTITY_CURRENT,
    VIEW_RELATIONSHIPS_CURRENT,
)
from ardoq_sync.canonical.hosting_exposure_views import VIEW_HOSTING_CURRENT
from ardoq_sync.canonical.impact_coverage_views import (
    VIEW_IMPACT_CURRENT,
    VIEW_REVIEW_COVERAGE_CURRENT,
)
from ardoq_sync.canonical.layout import CanonicalSchemas
from ardoq_sync.csdm import (
    ARCHITECTURE_DECISION_TYPE,
    BUSINESS_APPLICATION,
    BUSINESS_CAPABILITY,
    BUSINESS_CAPABILITY_CLASS,
    TECHNOLOGY_PRODUCT_MODEL,
    TECHNOLOGY_PRODUCT_TYPE,
)
from ardoq_sync.impact_coverage.rules import AREA_DECISIONS
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.exceptions import ValidationError

SNOW, DESIGN = "ServiceNow", words.DESIGN_SOURCE
ALPHA, BETA, GAMMA, DELTA = "Alpha", "Beta", "Gamma", "Delta"
KEYS: Mapping[str, str] = {
    ALPHA: "APM00861",
    BETA: "APM00862",
    GAMMA: "APM00863",
    DELTA: "APM00864",
}

# The status of the area, and what answered it, was not reported and not read.
Answer = Tuple[str, List[str], List[str], List[str]]


def cmdb(said: Mapping[str, Any]) -> List[ResourceNode]:
    """Alpha realises a capability and uses a product, and Beta uses the
    product; Gamma has a server, runs on Alpha and is what a kit is used by; no
    decision is about Delta, which Alpha depends on."""
    return [
        application(
            "alpha",
            KEYS[ALPHA],
            ALPHA,
            cmdb_relationships=[
                ["servicenow-cap", "REALIZES"],
                ["servicenow-prod", "USES"],
                ["servicenow-delta", "DEPENDS_ON"],
            ],
            **said,
        ),
        application(
            "beta", KEYS[BETA], BETA, cmdb_relationships=[["servicenow-prod", "USES"]], **said
        ),
        application(
            "gamma",
            KEYS[GAMMA],
            GAMMA,
            cmdb_relationships=[["servicenow-srv", "RUNS_ON"], ["servicenow-alpha", "RUNS_ON"]],
            **said,
        ),
        application("delta", KEYS[DELTA], DELTA, **said),
        snow("cap", BUSINESS_CAPABILITY_CLASS, "Take payments"),
        snow("prod", TECHNOLOGY_PRODUCT_TYPE, "Event bus"),
        snow(
            "kit",
            TECHNOLOGY_PRODUCT_TYPE,
            "Web kit",
            cmdb_relationships=[["servicenow-gamma", "SUPPORTS"]],
        ),
        snow("srv", "cmdb_ci_server", "gamma-server-01"),
        snow("lone", "cmdb_ci_server", "lone-server-01"),
    ]


def decisions() -> List[ResourceNode]:
    return [
        decision(
            "d-app",
            "Keep one ledger",
            "alpha",
            **{
                words.NEWER_VERSION_FIELD: "4.0",
                words.NEWER_STATE_FIELD: "Draft",
                words.DOCUMENT_STATE_FIELD: "Active",
                words.CATEGORY_FIELD: "Architecture Decision",
                words.ADDRESS_FIELD: "https://cmdb.example.com/decision?id=d-app",
                words.CHANGED_AT_FIELD: "2026-11-20 09:30:00",
                "owner_email": "pat@example.com",
            },
        ),
        decision("d-cap", "Take payments in one place", "cap"),
        decision("d-prod", "Use one event bus", "prod"),
        # Its application, the capability it realises and the product it uses.
        decision("d-all", "Govern it all", "prod", "cap", "alpha"),
        decision("d-srv", "Patch the server monthly", "srv"),
        decision("d-lone", "Retire the lone server", "lone"),
        decision("d-kit", "Use one web kit", "kit"),
        # Its source states no state at all.
        decision("d-none", "Write decisions down", **{words.STATE_FIELD: None}),
        # What it governs was read and is not in the model, as a record that
        # was quarantined is not.
        decision("d-lost", "Govern what was turned away", "turned-away"),
        decision(
            "d-gone",
            "Govern what was not read",
            **{
                words.TARGETS_NOT_FOUND_FIELD: 2,
                words.TARGETS_NOT_FOUND_LIST_FIELD: ["cmdb_ci_db x1", "cmdb_ci_db x2"],
            },
        ),
        # A decision about a decision reaches nothing through it.
        decision("d-meta", "Review each ledger decision yearly", "d-app"),
    ]


def design() -> List[object]:
    """The design of Beta: the system that is the application and a part of
    it, a part of no application, and its decisions."""

    def part(element_id: str, name: str, level: str, **extra: Any) -> Dict[str, Any]:
        parent = extra.pop("parent", None)
        prefix = words.RECORD_ID_PREFIX
        return asdict(
            hosting.element(
                f"{prefix}{element_id}",
                name,
                level,
                f"{prefix}{parent}" if parent else None,
                **extra,
            )
        )

    return [
        part("beta", BETA, "Context", dog_tag_apm=KEYS[BETA]),
        part("beta-api", "Beta API", "Container", parent="beta"),
        part("stray", "Stray Worker", "Container"),
        *design_records(
            [
                File("0001", "Describe Beta as code", ("beta",)),
                File("0002", "Expose one API", ("beta-api",), path="09-decisions/0002-b.md"),
                File("0003", "Keep the stray worker", ("stray",), status=None),
                File("0004", "Write short documents"),
                # The part it is about was turned away by the checks.
                File("0005", "Split the lost worker", ("lost",)),
            ]
        ),
    ]


class DecisionScenario(HostingScenario):
    def load(self, batches: Mapping[str, Sequence[object]], run: int = 0) -> "DecisionScenario":
        super().load(batches, run)
        return self

    def decisions(self) -> List[Row]:
        # The stand-in rebuilds a view when it is read: those the tie reads first.
        for name in (
            VIEW_RELATIONSHIPS_CURRENT,
            VIEW_APPLICATION_COMPONENTS_CURRENT,
            VIEW_HOSTING_CURRENT,
        ):
            self.view(name)
        return self.named(sql.VIEW_APPLICATION_DECISIONS_CURRENT)

    def tied(self) -> Dict[Tuple[str, Optional[str]], Row]:
        """Each row by the title and the application; none is there twice."""
        rows = self.decisions()
        found = {
            (str(row["decision_title"]), row["application_enterprise_entity_id"]): row
            for row in rows
        }
        assert len(found) == len(rows), rows
        return found

    def answers(self) -> Dict[str, Row]:
        self.decisions()
        return {
            str(row["application_enterprise_entity_id"]): row
            for row in self.named(VIEW_REVIEW_COVERAGE_CURRENT)
            if row["review_area"] == AREA_DECISIONS
        }


def answer(row: Row) -> Answer:
    return row["coverage_status"], row["answered_by"], row["not_reported"], row["not_read"]


class TestTheView(unittest.TestCase):
    """One estate with a decision of every kind."""

    scenario: ClassVar[DecisionScenario]
    rows: ClassVar[List[Row]]
    tied: ClassVar[Dict[Tuple[str, Optional[str]], Row]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.scenario = DecisionScenario().load(
            {SNOW: [*cmdb(ASKED), *decisions()], DESIGN: design()}
        )
        cls.rows = cls.scenario.decisions()
        cls.tied = cls.scenario.tied()

    def ties_of(self, title: str) -> Dict[Optional[str], Tuple[Any, Any]]:
        return {
            app: (row["decision_tie"], row["governed_enterprise_entity_id"])
            for (named, app), row in self.tied.items()
            if named == title
        }

    def test_each_row_has_the_columns_of_the_view_in_order(self) -> None:
        self.assertEqual(tuple(self.rows[0]), views.DECISIONS_COLUMNS)

    def test_a_decision_of_the_application_holds_what_its_source_states(self) -> None:
        row = self.tied[("Keep one ledger", ALPHA)]
        # The entity of a decision has no name of its own to read its ID by here.
        self.assertTrue(row["decision_enterprise_entity_id"])
        self.assertEqual(
            {**row, "decision_enterprise_entity_id": "the decision"},
            {
                "application_enterprise_entity_id": ALPHA,
                "application_key": KEYS[ALPHA],
                "decision_tie": sql.GOVERNS_APPLICATION,
                "governed_enterprise_entity_id": ALPHA,
                "governed_class": BUSINESS_APPLICATION,
                "governed_name": None,
                "untied_reason": None,
                "decision_enterprise_entity_id": "the decision",
                "decision_number": None,
                "decision_title": "Keep one ledger",
                "decision_state": "Approved",
                "decision_version": "3.0",
                "newer_version": "4.0",
                "newer_version_state": "Draft",
                "document_state": "Active",
                "decision_category": "Architecture Decision",
                "owner_email": "pat@example.com",
                "decision_address": "https://cmdb.example.com/decision?id=d-app",
                "decision_file": None,
                "changed_at": "2026-11-20 09:30:00",
                "targets_not_found": None,
                "targets_not_found_list": None,
                "basis": "declared",
                "source_system": SNOW,
                "batch_id": run_id(0),
            },
        )
        self.assertEqual(set(self.ties_of("Keep one ledger")), {ALPHA})

    def test_a_decision_on_an_application_is_none_on_one_it_is_related_to(self) -> None:
        """Alpha depends on Delta and Gamma runs on Alpha."""
        self.assertEqual(set(self.ties_of("Keep one ledger")), {ALPHA})
        self.assertFalse([app for _, app in self.tied if app == DELTA])

    def test_the_thing_governed_may_be_either_end_of_the_relationship(self) -> None:
        self.assertEqual(self.ties_of("Use one web kit"), {GAMMA: (sql.GOVERNS_RELATED, "Web kit")})

    def test_a_decision_on_a_shared_thing_is_a_row_for_each_application_and_names_it(self) -> None:
        self.assertEqual(
            self.ties_of("Use one event bus"),
            {
                ALPHA: (sql.GOVERNS_RELATED, "Event bus"),
                BETA: (sql.GOVERNS_RELATED, "Event bus"),
            },
        )
        product = self.tied[("Use one event bus", ALPHA)]
        self.assertEqual(
            (product["governed_class"], product["governed_name"]),
            (TECHNOLOGY_PRODUCT_MODEL, "Event bus"),
        )
        capability = self.tied[("Take payments in one place", ALPHA)]
        self.assertEqual(
            (capability["decision_tie"], capability["governed_class"], capability["governed_name"]),
            (sql.GOVERNS_RELATED, BUSINESS_CAPABILITY, "Take payments"),
        )
        self.assertEqual(set(self.ties_of("Take payments in one place")), {ALPHA})

    def test_an_application_reached_in_more_than_one_way_has_one_row_of_the_nearest(self) -> None:
        self.assertEqual(
            self.ties_of("Govern it all"),
            {
                ALPHA: (sql.GOVERNS_APPLICATION, ALPHA),
                BETA: (sql.GOVERNS_RELATED, "Event bus"),
            },
        )

    def test_a_decision_on_what_an_application_runs_on_governs_a_part_and_names_no_server(
        self,
    ) -> None:
        self.assertEqual(
            self.ties_of("Patch the server monthly"),
            {GAMMA: (sql.GOVERNS_PART, "gamma-server-01")},
        )
        self.assertIsNone(self.tied[("Patch the server monthly", GAMMA)]["governed_name"])

    def test_a_decision_of_a_design_is_tied_through_the_elements_it_names(self) -> None:
        whole = self.tied[("Describe Beta as code", BETA)]
        self.assertEqual(whole["decision_tie"], sql.GOVERNS_APPLICATION)
        part = self.tied[("Expose one API", BETA)]
        self.assertEqual(
            (part["decision_tie"], part["governed_enterprise_entity_id"]),
            (sql.GOVERNS_PART, "Beta API"),
        )
        self.assertEqual(
            {
                name: part[name]
                for name in (
                    "decision_number",
                    "decision_state",
                    "decision_version",
                    "decision_address",
                    "decision_file",
                    "source_system",
                )
            },
            {
                "decision_number": "0002",
                "decision_state": "accepted",
                "decision_version": None,
                "decision_address": None,
                "decision_file": "09-decisions/0002-b.md",
                "source_system": DESIGN,
            },
        )

    def test_a_decision_tied_to_nothing_is_kept_with_the_reason(self) -> None:
        self.assertEqual(
            {
                str(row["decision_title"]): row["untied_reason"]
                for row in self.rows
                if row["decision_tie"] == sql.UNTIED
            },
            {
                "Retire the lone server": sql.UNTIED_NO_APPLICATION,
                "Write decisions down": sql.UNTIED_NAMES_NOTHING,
                "Govern what was not read": sql.UNTIED_NOT_FOUND,
                "Govern what was turned away": sql.UNTIED_NOT_FOUND,
                "Review each ledger decision yearly": sql.UNTIED_NO_APPLICATION,
                "Keep the stray worker": sql.UNTIED_NO_APPLICATION,
                "Write short documents": sql.UNTIED_NAMES_NOTHING,
                "Split the lost worker": sql.UNTIED_NOT_FOUND,
            },
        )
        for row in self.rows:
            untied = row["decision_tie"] == sql.UNTIED
            self.assertEqual(row["application_enterprise_entity_id"] is None, untied, row)
            self.assertEqual(row["application_key"] is None, untied, row)
            self.assertEqual(row["governed_enterprise_entity_id"] is None, untied, row)
            self.assertEqual(row["untied_reason"] is None, not untied, row)

    def test_what_was_not_found_is_counted_and_named(self) -> None:
        row = one(self.rows, decision_title="Govern what was not read")
        self.assertEqual(
            (row["targets_not_found"], list(row["targets_not_found_list"])),
            (2, ["cmdb_ci_db x1", "cmdb_ci_db x2"]),
        )

    def test_a_state_no_source_gave_is_not_reported_and_never_approved(self) -> None:
        for title in ("Write decisions down", "Keep the stray worker"):
            self.assertEqual(
                one(self.rows, decision_title=title)["decision_state"], words.NOT_REPORTED
            )

    def test_a_decision_is_no_part_of_the_estate_and_no_failure_reaches_it(self) -> None:
        held = {
            str(row["entity_type"]): row
            for row in self.scenario.view(VIEW_ENTITY_CURRENT)
            if "decision" in str(row["entity_type"]).lower()
        }
        self.assertEqual(
            set(held), {ARCHITECTURE_DECISION_TYPE.lower(), words.DESIGN_DECISION_TYPE.lower()}
        )
        ids = {str(row["decision_enterprise_entity_id"]) for row in self.rows}
        self.assertTrue(ids)
        for row in self.scenario.view(VIEW_IMPACT_CURRENT):
            for column in ("failed_enterprise_entity_id", "affected_enterprise_entity_id"):
                self.assertNotIn(str(row[column]), ids)
        self.assertNotEqual(DECISION_CLASS, BUSINESS_APPLICATION)


class TestTheCoverage(unittest.TestCase):
    """What is said of the decisions of an application, and never None found
    where nobody looked."""

    def answers(
        self, *nodes: object, said: Mapping[str, Any], designed: bool = True
    ) -> Dict[str, Answer]:
        batches: Dict[str, Sequence[object]] = {SNOW: [*cmdb(said), *nodes]}
        if designed:
            batches[DESIGN] = design()
        found = DecisionScenario().load(batches).answers()
        return {name: answer(row) for name, row in found.items() if name in KEYS}

    def test_read_whole_it_is_answered_where_one_is_found_and_none_found_elsewhere(self) -> None:
        found = self.answers(*decisions(), said=ASKED)
        answered: Answer = (coverage_sql.ANSWERED, [coverage_sql.PART_DECISIONS], [], [])
        none: Answer = (coverage_sql.NONE_FOUND, [], [], [])
        self.assertEqual(found, {ALPHA: answered, BETA: answered, GAMMA: answered, DELTA: none})

    def test_servicenow_not_read_is_never_none_found(self) -> None:
        part = coverage_sql.PART_SERVICENOW_DECISIONS
        unread: Answer = (coverage_sql.NOT_READ, [], [], [part])
        partly: Answer = (coverage_sql.PARTLY_ANSWERED, [coverage_sql.PART_DECISIONS], [], [part])
        # Refused, and with the feature off, when no record says anything of it.
        for said in (REFUSED, {}):
            with self.subTest(said=said):
                self.assertEqual(
                    self.answers(said=said),
                    {ALPHA: unread, BETA: partly, GAMMA: unread, DELTA: unread},
                )

    def test_only_an_application_says_that_the_decisions_were_read(self) -> None:
        said: Dict[str, Any] = dict(ASKED)
        stray = snow("odd", "cmdb_ci_server", "odd-server-01", **said)
        found = self.answers(stray, said=REFUSED)
        self.assertEqual(found[DELTA][0], coverage_sql.NOT_READ)

    def test_a_design_not_read_is_named(self) -> None:
        found = self.answers(*decisions(), said=ASKED, designed=False)
        self.assertEqual(found[DELTA][0], coverage_sql.NOT_READ)
        self.assertIn(DESIGN, found[DELTA][3])
        self.assertEqual(found[ALPHA][0], coverage_sql.PARTLY_ANSWERED)

    def test_an_application_only_a_design_holds_is_not_reported(self) -> None:
        # ServiceNow relates a decision to its own record of an application.
        alone = asdict(
            hosting.element(
                f"{words.RECORD_ID_PREFIX}echo", "Echo", "Context", dog_tag_apm="APM00869"
            )
        )
        unreported: Answer = (
            coverage_sql.NOT_REPORTED,
            [],
            [coverage_sql.PART_SERVICENOW_RECORD],
            [],
        )
        # Decisions nobody read say nothing of whether ServiceNow holds it.
        unread: Answer = (
            coverage_sql.NOT_READ,
            [],
            [],
            [coverage_sql.PART_SERVICENOW_DECISIONS],
        )
        for said, expected in ((ASKED, unreported), (REFUSED, unread)):
            scenario = DecisionScenario().load({SNOW: cmdb(said), DESIGN: [*design(), alone]})
            with self.subTest(said=said):
                self.assertEqual(answer(scenario.answers()["Echo"]), expected)


class TestTheRecordsOfADesign(unittest.TestCase):
    def test_one_without_a_title_is_called_by_its_number(self) -> None:
        (record,) = design_records([File("0009", None)])
        self.assertEqual(record["name"], "Decision 0009")


class TestTheNewestBatch(unittest.TestCase):
    def test_a_decision_no_longer_read_is_in_no_row_and_none_is_found(self) -> None:
        first: Dict[str, Sequence[object]] = {
            SNOW: [*cmdb(ASKED), *decisions()],
            DESIGN: design(),
        }
        scenario = DecisionScenario().load(first)
        self.assertTrue(scenario.decisions())
        later: Dict[str, Sequence[object]] = {SNOW: cmdb(ASKED), DESIGN: design()[:3]}
        scenario.load(later, run=1)
        self.assertEqual(scenario.decisions(), [])
        self.assertEqual(
            {row["coverage_status"] for row in scenario.answers().values()},
            {coverage_sql.NONE_FOUND},
        )


class TestTheViewsAsASet(unittest.TestCase):
    def test_it_owns_no_table_and_describes_every_column(self) -> None:
        made = views.ArchitectureDecisionsViews("arch", CanonicalSchemas())
        self.assertEqual(made.tables(), ())
        ((relation, body, semantics),) = made.views()
        self.assertEqual(relation.name, sql.VIEW_APPLICATION_DECISIONS_CURRENT)
        self.assertEqual(tuple(name for name, _ in semantics.columns), views.DECISIONS_COLUMNS)
        self.assertTrue(body.startswith("WITH "))

    def test_a_name_that_is_no_identifier_is_refused(self) -> None:
        with self.assertRaises(ValidationError):
            views.view_bodies("arch; DROP", CanonicalSchemas())


if __name__ == "__main__":
    unittest.main()
