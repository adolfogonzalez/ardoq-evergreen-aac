"""The bounds of the review pack (ADR 0078): a section found by more IDs than
one statement binds is read in several, put back in its order and cut after;
how many statements a pack can make; what a set of IDs that was cut says, and
that it advises a higher limit only where one would read more; the seconds a
pack is given; and the rows found by the IDs of a threat model and of the
resources an application runs on."""

import asyncio
import json
import math
import unittest
from importlib import resources
from typing import Any, Callable, Dict, List, Optional, Tuple
from unittest.mock import patch

from test_review_pack import (
    OTHER_APPLICATION,
    RULES,
    SEEDED_PART,
    SEEDED_RISK,
    PackCase,
    Rows,
    coverage,
    sections_of,
)

from ardoq_sync.api.core.querying import MAX_IN_VALUES, Op, Query
from ardoq_sync.api.service import review_pack
from ardoq_sync.api.service.review_pack import (
    IDS_A_STATEMENT,
    IDS_COMPLETE,
    IDS_CUT,
    STATE_WITHHELD,
    STATEMENTS_A_SECTION,
    ReviewPackTimedOut,
    build_pack,
    checked_rules,
    checked_seconds,
    column_map,
    most_statements,
    most_statements_of,
    section_queries,
)
from ardoq_sync.api.service.review_pack_seed import SEEDED_APPLICATION, SEEDED_KEY
from ardoq_sync.api.service.unity_catalog_data import UnityCatalogRepository
from ardoq_sync.review_pack.rules import (
    FOUND_ON,
    RULES_FILE,
    ReviewPackRules,
    ReviewPackRulesError,
    parse_rules,
)

SEEDED_THREAT = "ENT-threat-0401"


def rules_with(change: Callable[[Dict[str, Any]], None]) -> ReviewPackRules:
    """The shipped rules after ``change`` was made to the document."""
    text = resources.files("ardoq_sync.review_pack").joinpath(RULES_FILE).read_text("utf-8")
    document = json.loads(text)
    change(document)
    return parse_rules(json.dumps(document))


def parts(count: int) -> List[Dict[str, Any]]:
    return [
        {
            "application_enterprise_entity_id": SEEDED_APPLICATION,
            "element_enterprise_entity_id": f"ENT-part-{place:04d}",
            "containment_depth": 1,
        }
        for place in range(count)
    ]


def finding(entity: str, code: Optional[str], number: int) -> Dict[str, Any]:
    return {
        "exception_id": f"DQX-{number:04d}",
        "anomaly_code": code,
        "enterprise_entity_id": entity,
        "source_system": "ServiceNow",
    }


def ids_of(count: int) -> Any:
    """One application and design elements, ``count`` IDs between them."""
    return review_pack._Ids(
        {"application": ["ENT-a"], "elements": [f"ENT-e{n:04d}" for n in range(count - 1)]}
    )


def listed(query: Query, field: str) -> Tuple[str, ...]:
    (found,) = [f.value for f in query.filters if f.field == field and f.op == Op.IN]
    return tuple(found)


class TestStatementsOfManyIds(unittest.TestCase):
    def test_one_statement_binds_what_the_api_lets_a_caller_name(self) -> None:
        self.assertEqual((IDS_A_STATEMENT, MAX_IN_VALUES), (100, 100))

    def test_a_hundred_ids_are_one_statement_and_one_more_is_two(self) -> None:
        section = RULES.section("entity_findings")
        (whole,) = section_queries(section, SEEDED_KEY, ids_of(100), 50)
        self.assertEqual(len(listed(whole, "enterprise_entity_id")), 100)
        first, second = section_queries(section, SEEDED_KEY, ids_of(101), 50)
        self.assertEqual(
            (len(listed(first, "enterprise_entity_id")), listed(second, "enterprise_entity_id")),
            (100, ("ENT-e0099",)),
        )
        for query in (first, second):
            # Each is the section's own read but for the IDs: its fixed
            # condition, its order and the limit.
            self.assertEqual(
                [(f.field, f.op) for f in query.filters],
                [("enterprise_entity_id", Op.IN), ("anomaly_code", Op.NIN)],
            )
            self.assertEqual([key.field for key in query.sort], list(section.sort))
            self.assertEqual(query.limit, 50)

    def test_the_most_ids_the_rules_allow_stay_within_the_bound(self) -> None:
        full = review_pack._Ids(
            {
                "application": [f"ENT-a{n}" for n in range(RULES.max_applications)],
                **{
                    held.name: [f"ENT-{held.name}-{n:04d}" for n in range(RULES.max_rows)]
                    for held in RULES.id_sets
                },
            }
        )
        most = 0
        for section in RULES.sections:
            with self.subTest(section=section.section):
                queries = section_queries(section, SEEDED_KEY, full, RULES.max_rows)
                self.assertEqual(len(queries), most_statements_of(section, RULES))
                self.assertLessEqual(len(queries), STATEMENTS_A_SECTION)
                most = max(most, len(queries))
                repository = UnityCatalogRepository(
                    lambda sql, parameters: [], f"arch.gold.{section.view}", column_map(section)
                )
                for query in queries:
                    for held in query.filters:
                        if held.op == Op.IN:
                            self.assertLessEqual(len(held.value), IDS_A_STATEMENT)
                    sql, parameters = repository.build(query)
                    # The view, the IDs of two columns and a fixed condition at most.
                    self.assertLessEqual(len(parameters), 1 + 2 * IDS_A_STATEMENT + 2)
                    self.assertNotIn("ENT-", sql)
                if section.match == "ids":
                    wanted = set(full.of(section.match_of))
                    named = [v for q in queries for v in listed(q, section.match_column)]
                    self.assertEqual(set(named), wanted)
                    if section.also is None:
                        # Between them the statements name each ID once.
                        self.assertEqual(len(named), len(wanted))
        self.assertEqual(most, 7)
        self.assertEqual(STATEMENTS_A_SECTION, 8)

    def test_a_section_found_by_two_columns_reads_every_pair_of_lists_once(self) -> None:
        section = RULES.section("risk_links")
        ids = review_pack._Ids(
            {
                "application": ["ENT-a"],
                "elements": [f"ENT-e{n:04d}" for n in range(200)],
                "estate_risks": [f"ENT-r{n:04d}" for n in range(150)],
            }
        )
        queries = section_queries(section, SEEDED_KEY, ids, 50)
        pairs = [
            (
                listed(query, "target_enterprise_entity_id"),
                listed(query, "source_enterprise_entity_id"),
            )
            for query in queries
        ]
        self.assertEqual(len(pairs), 3 * 2)
        self.assertEqual(len(set(pairs)), 6)
        self.assertEqual({len(targets) for targets, _ in pairs}, {100, 1})
        self.assertEqual({len(sources) for _, sources in pairs}, {100, 50})

    def test_how_many_statements_a_pack_can_make_is_what_the_rules_say(self) -> None:
        by_section = {
            section.section: most_statements_of(section, RULES)
            for section in RULES.sections
            if most_statements_of(section, RULES) > 1
        }
        self.assertEqual(
            by_section,
            {
                "entity_findings": 5,
                "vulnerability_findings": 5,
                "risk_links": 6,
                "declared_risks": 2,
                "risk_scores": 7,
                "contained_by_elements": 2,
                "threat_model": 2,
                "threat_model_links": 4,
                "threat_exposures": 5,
            },
        )
        self.assertEqual(most_statements(RULES, True), 70)
        self.assertEqual(most_statements(RULES, False), 45)
        self.assertEqual(
            most_statements(RULES, True) - most_statements(RULES, False),
            sum(most_statements_of(s, RULES) for s in RULES.sections if s.restricted),
        )
        for count in (100, 101, 200, 201):
            self.assertEqual(len(review_pack._pieces(["x"] * count)), math.ceil(count / 100))

    def test_rules_that_could_need_more_statements_are_refused_before_a_read(self) -> None:
        def widen(document: Dict[str, Any]) -> None:
            last = document["sections"][-1]
            last["match"]["of"] += ["estate_risks", "risks", "contained", "threats"]

        wide = rules_with(widen)
        self.assertEqual(most_statements_of(wide.sections[-1], wide), 13)
        with self.assertRaises(ReviewPackRulesError) as raised:
            checked_rules(wide)
        self.assertIn(wide.sections[-1].section, str(raised.exception))
        rows = Rows()
        with self.assertRaises(ValueError):
            asyncio.run(build_pack(rows.reader, SEEDED_KEY, True, rules=wide))
        self.assertEqual(rows.asked, [])
        self.assertIs(checked_rules(RULES), RULES)

        def one_more(document: Dict[str, Any]) -> None:
            # Four sets of 200 and the applications are 805 IDs: nine
            # statements, one more than a section is read in.
            last = document["sections"][-1]
            last["match"]["of"] = ["application", "elements", "resources", "risks", "contained"]

        nine = rules_with(one_more)
        self.assertEqual(most_statements_of(nine.sections[-1], nine), 9)
        with self.assertRaises(ReviewPackRulesError):
            checked_rules(nine)


class TestRowsOfManyStatements(PackCase):
    def findings(self, count: int) -> List[Dict[str, Any]]:
        """Findings whose IDs fall as their elements' rise, so that the rows
        of a later statement come before those of an earlier one under one
        code, and the first column of the order alone does not place them."""
        codes = ("STALE_RECORD", "MISSING_OWNER")
        return [
            finding(f"ENT-part-{count - 1 - n:04d}", codes[n % 2], 4000 + n) for n in range(count)
        ]

    async def test_the_rows_of_two_statements_come_in_the_sections_order(self) -> None:
        rows = Rows()
        rows.rows["components"] = parts(150)
        rows.rows["entity_findings"] = [
            *self.findings(150),
            finding("ENT-part-0149", None, 1),
            finding("ENT-of-another-application", "MISSING_OWNER", 2),
        ]
        pack = await self.pack(rows, limit=RULES.max_rows)
        asked = [query for name, query in rows.asked if name == "entity_findings"]
        # The application, 150 elements and the seeded resource: 152 IDs.
        self.assertEqual([len(listed(q, "enterprise_entity_id")) for q in asked], [100, 52])
        section = sections_of(pack)["entity_findings"]
        self.assertEqual((section["returned"], section["has_more"]), (151, False))
        served = [(row["anomaly_code"], row["exception_id"]) for row in section["rows"]]
        coded = sorted(pair for pair in served if pair[0] is not None)
        # By code and then ID, across both statements, and a null after every value.
        self.assertEqual(served, [*coded, (None, "DQX-0001")])
        self.assertEqual(len(coded), 150)
        self.assertNotIn("DQX-0002", str(pack))
        for row in section["rows"]:
            self.assertEqual(row[FOUND_ON], "design element")
        self.assertEqual(pack["cut"], [])

    async def test_the_limit_is_applied_after_the_rows_are_put_together(self) -> None:
        rows = Rows()
        rows.rows["components"] = parts(120)
        held = self.findings(120)
        rows.rows["entity_findings"] = held
        pack = await self.pack(rows, limit=120)
        asked = [query for name, query in rows.asked if name == "entity_findings"]
        # 121 IDs, the application's among them: two statements, each to the limit.
        self.assertEqual([q.limit for q in asked], [120, 120])
        whole = sections_of(pack)["entity_findings"]
        self.assertEqual((whole["returned"], whole["has_more"]), (120, False))
        rows.rows["entity_findings"] = [*held, finding(SEEDED_APPLICATION, "AAA_FIRST", 9)]
        cut = sections_of(await self.pack(rows, limit=120))["entity_findings"]
        self.assertEqual((cut["returned"], cut["has_more"]), (120, True))
        wanted = sorted((row["anomaly_code"], row["exception_id"]) for row in held)
        self.assertEqual(
            [(row["anomaly_code"], row["exception_id"]) for row in cut["rows"]],
            [("AAA_FIRST", "DQX-0009"), *wanted[:119]],
        )

    async def test_one_statement_keeps_the_order_the_view_gave(self) -> None:
        class Backwards:
            async def fetch(self, query: Query) -> List[Dict[str, Any]]:
                if query.filters and query.filters[0].field == "application_key":
                    return [coverage(SEEDED_APPLICATION, SEEDED_KEY, "cost", "Answered")]
                if query.filters and query.filters[0].field == "enterprise_entity_id":
                    return [
                        finding(SEEDED_APPLICATION, "B", 2),
                        finding(SEEDED_APPLICATION, "A", 1),
                    ]
                return []

        pack = await build_pack(lambda section: Backwards(), SEEDED_KEY, False)
        served = sections_of(pack)["entity_findings"]["rows"]
        self.assertEqual([row["anomaly_code"] for row in served], ["B", "A"])

    async def test_every_statement_takes_a_place_of_the_few_that_run_at_once(self) -> None:
        running, most, asked = 0, 0, 0

        class Slow:
            def __init__(self, section: str) -> None:
                self.section = section

            async def fetch(self, query: Query) -> List[Dict[str, Any]]:
                nonlocal running, most, asked
                running += 1
                asked += 1
                most = max(most, running)
                await asyncio.sleep(0)
                await asyncio.sleep(0)
                running -= 1
                if self.section == "review_coverage":
                    return [coverage(SEEDED_APPLICATION, SEEDED_KEY, "cost", "Answered")]
                if self.section in ("components", "hosting"):
                    column = "element" if self.section == "components" else "resource"
                    return [
                        {
                            "application_enterprise_entity_id": SEEDED_APPLICATION,
                            f"{column}_enterprise_entity_id": f"ENT-{column}-{n:04d}",
                        }
                        for n in range(RULES.max_rows)
                    ]
                return []

        await build_pack(lambda section: Slow(section), SEEDED_KEY, True, RULES.max_rows)
        self.assertGreater(asked, len(RULES.sections))
        self.assertEqual(most, review_pack.STATEMENTS_AT_ONCE)


class TestWhatACutSetSays(PackCase):
    def risks(self, rows: Rows, count: int, before: bool) -> None:
        """``count`` more risks of the estate, tied to nothing of the
        application, whose IDs sort before the seeded risk's or after it."""
        risk = rows.rows["risks_of_estate"][0]
        mark = "0" if before else "z"
        rows.rows["risks_of_estate"] = [
            dict(risk),
            *({**risk, "enterprise_entity_id": f"ENT-{mark}-risk-{n:04d}"} for n in range(count)),
        ]

    async def test_more_risks_than_the_bound_are_cut_as_risks_and_said_so(self) -> None:
        rows = Rows()
        self.risks(rows, RULES.max_rows + 5, before=False)
        pack = await self.pack(rows)
        cut = {entry["section"]: entry for entry in pack["cut"]}
        self.assertEqual(
            cut["risk_links"]["rest"],
            "The section was searched by 200 IDs of the set estate_risks (risk of the "
            "estate), and more may belong to the set than the pack read: nothing was searched "
            "for on the rest, and no row here says nothing of them. No limit of rows a section "
            "makes the pack read more of them. Every ID of the set is in the column "
            "enterprise_entity_id of the view vw_canonical_entity_current, in the rows of the "
            "entity_type risk; read the view vw_fact_entity_relationships_current by its "
            "column source_enterprise_entity_id for the rest.",
        )
        # The declared risks are a part because the risks of the estate were,
        # and a section found by them names the column it holds them in.
        declared = cut["declared_risks"]["rest"]
        self.assertIn("IDs of the set risks (declared risk)", declared)
        self.assertIn("No limit of rows a section makes the pack read more of them.", declared)
        self.assertIn("by its column enterprise_entity_id for the rest", declared)
        self.assertNotIn("Ask again", json.dumps(pack["cut"]))
        self.assertNotIn("risks_of_estate", json.dumps(pack))
        sections = sections_of(pack)
        self.assertEqual(sections["declared_risks"]["empty_means"].count("searched_by"), 1)
        # The seeded risk is among the two hundred read, so it is found.
        self.assertEqual(
            [row["enterprise_entity_id"] for row in sections["declared_risks"]["rows"]],
            [SEEDED_RISK],
        )
        # Every statement of the ties binds risks alone as sources.
        sources = [
            listed(query, "source_enterprise_entity_id")
            for name, query in rows.asked
            if name == "risk_links"
        ]
        self.assertEqual([len(held) for held in sources], [100, 100])
        self.assertEqual(sum(SEEDED_RISK in held for held in sources), 1)

    async def test_a_risk_past_the_bound_is_not_found_and_the_cut_is_on_risks(self) -> None:
        rows = Rows()
        self.risks(rows, RULES.max_rows, before=True)
        pack = await self.pack(rows)
        sections = sections_of(pack)
        self.assertEqual(sections["risk_links"]["rows"], [])
        self.assertEqual(sections["declared_risks"]["rows"], [])
        by_set = {entry["ids"]: entry for entry in sections["risk_links"]["searched_by"]}
        self.assertEqual(
            (by_set["estate_risks"]["state"], by_set["estate_risks"]["count"]),
            (IDS_CUT, RULES.max_rows),
        )
        self.assertEqual(by_set["estate_risks"]["found_on"], "risk of the estate")
        self.assertEqual(
            [entry["section"] for entry in pack["cut"]],
            ["risk_links", "declared_risks", "risk_scores"],
        )
        # One risk fewer and the set is whole: the seeded risk is found.
        self.risks(rows, RULES.max_rows - 1, before=True)
        whole = await self.pack(rows)
        self.assertEqual(whole["cut"], [])
        self.assertEqual(
            [r["enterprise_entity_id"] for r in sections_of(whole)["declared_risks"]["rows"]],
            [SEEDED_RISK],
        )

    async def test_a_set_cut_by_the_callers_limit_advises_a_higher_one_down_the_chain(self) -> None:
        rows = Rows()
        rows.rows["components"] = parts(60)
        pack = await self.pack(rows)
        cut = {entry["section"]: entry["rest"] for entry in pack["cut"]}
        advice = "Ask again with a limit of up to 200 rows a section to search by more of them."
        self.assertIn(advice, cut["entity_findings"])
        # The ties of the risks were found by a part of the elements, and the
        # risks by those: a higher limit reads more of each.
        for name in ("declared_risks", "risk_links", "threat_model", "threat_model_links"):
            with self.subTest(section=name):
                self.assertIn(advice, cut[name])
                self.assertNotIn("No limit of rows", cut[name])
        by_set = {entry["ids"]: entry for entry in sections_of(pack)["risk_links"]["searched_by"]}
        self.assertEqual(
            [(name, by_set[name]["state"]) for name in ("application", "elements", "estate_risks")],
            [("application", IDS_COMPLETE), ("elements", IDS_CUT), ("estate_risks", IDS_COMPLETE)],
        )
        self.assertEqual(cut["risk_links"].count("The section was searched by"), 1)
        (risks,) = sections_of(pack)["declared_risks"]["searched_by"]
        self.assertEqual((risks["ids"], risks["state"]), ("risks", IDS_CUT))

    async def test_at_the_highest_limit_nothing_advises_a_higher_one(self) -> None:
        rows = Rows()
        rows.rows["components"] = parts(RULES.max_rows + 1)
        pack = await self.pack(rows, limit=RULES.max_rows)
        cut = {entry["section"]: entry["rest"] for entry in pack["cut"]}
        self.assertEqual(
            cut["components"],
            "More rows match than were returned. 200 rows a section is the most the pack "
            "reads: read the rows whose application_enterprise_entity_id names what the "
            "section is found by of the view vw_application_components_current. A question "
            "is asked only of a row that was returned.",
        )
        self.assertIn("No limit of rows a section makes the pack read more", cut["entity_findings"])
        self.assertNotIn("Ask again", json.dumps(pack["cut"]))
        # One row fewer than the bound, and a higher limit is advised again.
        below = await self.pack(rows, limit=RULES.max_rows - 1)
        rest = {entry["section"]: entry["rest"] for entry in below["cut"]}
        self.assertIn(
            "Ask again with a limit of up to 200 rows a section; past", rest["components"]
        )
        self.assertIn("Ask again with a limit of up to 200", rest["entity_findings"])

    async def test_an_id_that_is_no_text_or_empty_is_in_no_set(self) -> None:
        rows = Rows()
        rows.rows["components"] = [
            *parts(2),
            {**parts(1)[0], "element_enterprise_entity_id": ""},
            {**parts(1)[0], "element_enterprise_entity_id": None},
        ]
        rows.rows["entity_findings"] = [finding("", "MISSING_OWNER", 1)]
        pack = await self.pack(rows)
        findings = sections_of(pack)["entity_findings"]
        by_set = {entry["ids"]: entry["count"] for entry in findings["searched_by"]}
        self.assertEqual(by_set["elements"], 2)
        self.assertEqual(findings["rows"], [])
        for name, query in rows.asked:
            for held in query.filters:
                if held.op == Op.IN:
                    self.assertNotIn("", held.value, name)


class TestTheSecondsOfAPack(PackCase):
    async def test_no_time_and_no_end_are_refused_before_a_read(self) -> None:
        for seconds in (0, 0.0, -1, float("nan"), float("inf"), True):
            rows = Rows()
            with self.subTest(seconds=seconds), self.assertRaises(ValueError):
                await build_pack(rows.reader, SEEDED_KEY, True, seconds=seconds)
            self.assertEqual(rows.asked, [])
        self.assertEqual(checked_seconds(0.001), 0.001)
        self.assertEqual(checked_seconds(300), 300)

    async def test_the_seconds_given_are_the_bound(self) -> None:
        # No clock is waited on: the bound is the value the pack hands the
        # event loop, and the first read that never answers brings its end.
        given: List[Optional[float]] = []
        deadlines: List[asyncio.Timeout] = []
        started: List[str] = []
        cancelled: List[str] = []

        def kept(seconds: Optional[float]) -> asyncio.Timeout:
            given.append(seconds)
            deadlines.append(asyncio.Timeout(None))
            return deadlines[-1]

        class Reads:
            def __init__(self, section: str, answers: bool) -> None:
                self.section = section
                self.answers = answers

            async def fetch(self, query: Query) -> List[Dict[str, Any]]:
                if self.section == "review_coverage":
                    return [coverage(SEEDED_APPLICATION, SEEDED_KEY, "cost", "Answered")]
                if self.answers:
                    return []
                started.append(self.section)
                deadlines[-1].reschedule(asyncio.get_running_loop().time())
                try:
                    await asyncio.Event().wait()
                except asyncio.CancelledError:
                    cancelled.append(self.section)
                    raise
                return []

        with patch.object(asyncio, "timeout", kept):
            with self.assertRaises(ReviewPackTimedOut):
                await build_pack(
                    lambda section: Reads(section, False), SEEDED_KEY, False, seconds=0.02
                )
            self.assertEqual(given, [0.02])
            self.assertTrue(started)
            self.assertEqual(sorted(cancelled), sorted(started))
            # Reads that answer give a pack, whatever the bound.
            pack = await build_pack(
                lambda section: Reads(section, True), SEEDED_KEY, False, seconds=30
            )
        self.assertEqual(given, [0.02, 30])
        self.assertEqual(pack["applications"], [SEEDED_APPLICATION])


class TestQuestionsAndHiddenSections(PackCase):
    def test_a_question_of_no_row_names_no_subject_of_a_row(self) -> None:
        rule = next(rule for rule in RULES.questions if rule.subject is not None)
        asked = review_pack._asked(rule, None, 0)
        self.assertIn(review_pack.UNNAMED_SUBJECT, asked)
        self.assertNotIn("{", asked)

    async def test_a_hidden_section_found_by_the_key_is_named_in_no_notice(self) -> None:
        def hide(document: Dict[str, Any]) -> None:
            keyed = next(
                dict(section)
                for section in document["sections"]
                if section["section"] == "design_differences"
            )
            keyed.pop("emptyMeans")
            keyed.pop("absence", None)
            document["sections"].append({**keyed, "section": "read_for_nothing", "hidden": True})

        rules = rules_with(hide)
        many = [f"ENT-shared-{place:02d}" for place in range(rules.max_applications + 1)]
        rows = Rows(
            {"review_coverage": [coverage(e, SEEDED_KEY, "cost", "Answered") for e in many]}
        )
        pack = await build_pack(rows.reader, SEEDED_KEY, True, rules=rules)
        self.assertIn("read_for_nothing", rows.sections_read())
        notice = pack["cut"][0]["rest"]
        self.assertIn("design_differences", notice)
        self.assertNotIn("read_for_nothing", json.dumps(pack))

    async def test_a_resource_whose_findings_are_not_whole_is_asked_of_once(self) -> None:
        rows = Rows()

        def held(number: int, status: str) -> Dict[str, Any]:
            return {
                "dog_tag_apm": SEEDED_KEY,
                "finding_severity": "High",
                "finding_source_record_id": f"finding-{number}",
                "security_findings_status": status,
            }

        rows.rows["security_findings"] = [
            held(1, "Reported"),
            held(2, "Partly reported"),
            held(3, "Service not enabled"),
            held(4, "Partly reported"),
            held(5, "Not reported"),
        ]
        pack = await self.pack(rows)
        asked = [
            (question["status"], question["rows"], question["row"])
            for question in pack["questions"]
            if question["section"] == "security_findings"
        ]
        self.assertEqual(asked, [("Partly reported", 2, 2), ("Service not enabled", 1, 3)])
        texts = [q["question"] for q in pack["questions"] if q["section"] == "security_findings"]
        self.assertTrue(texts[0].startswith("Of the security finding rows returned, 2 are on"))
        self.assertIn("1 are on a resource whose cloud said", texts[1])
        without = await self.pack(rows, restricted=False)
        self.assertEqual(
            [q for q in without["questions"] if q["section"] == "security_findings"], []
        )


class TestFoundByResourcesAndThreatModels(PackCase):
    def scored(self, entity: str, kind: str) -> Dict[str, Any]:
        return {"enterprise_entity_id": entity, "entity_type": kind, "vr_open_vit_count": 3}

    async def test_the_scores_are_read_for_the_ids_the_vulnerability_findings_are(self) -> None:
        self.assertEqual(
            set(RULES.section("vulnerability_findings").match_of)
            - set(RULES.section("risk_scores").match_of),
            set(),
        )
        self.assertIn(
            "which the section risk_scores shows for the same IDs",
            RULES.section("vulnerability_findings").empty_means,
        )
        rows = Rows()
        resource = "ENT-a-running-server"
        rows.rows["hosting"] = [
            {
                "application_enterprise_entity_id": SEEDED_APPLICATION,
                "resource_enterprise_entity_id": resource,
            }
        ]
        rows.rows["risk_scores"] = [
            self.scored(resource, "server"),
            self.scored(SEEDED_PART, "service"),
            self.scored("ENT-of-nothing-here", "server"),
        ]
        pack = await self.pack(rows)
        scores = sections_of(pack)["risk_scores"]
        self.assertEqual(
            {row["enterprise_entity_id"]: row[FOUND_ON] for row in scores["rows"]},
            {resource: "running resource", SEEDED_PART: "design element"},
        )
        self.assertEqual(
            [entry["ids"] for entry in scores["searched_by"]],
            ["application", "elements", "resources", "risks"],
        )
        # Without the scope neither the resources nor their scores are read.
        without = Rows(rows.rows)
        pack = await self.pack(without, restricted=False)
        self.assertEqual(sections_of(pack)["risk_scores"]["state"], STATE_WITHHELD)
        self.assertNotIn("risk_scores", without.sections_read())
        self.assertNotIn(resource, json.dumps(pack))

    async def test_the_threats_of_an_element_are_found_by_what_it_contains(self) -> None:
        rows = Rows()
        link = rows.rows["contained_by_elements"][0]
        threat = rows.rows["threat_model"][0]
        measure, part, elsewhere = "ENT-measure-0402", "ENT-a-part-of-the-element", "ENT-threat-x"
        links = [
            dict(link),
            {**link, "relationship_id": "REL-0402", "target_enterprise_entity_id": measure},
            {**link, "relationship_id": "REL-0403", "target_enterprise_entity_id": part},
            {
                **link,
                "relationship_id": "REL-0404",
                "source_enterprise_entity_id": OTHER_APPLICATION,
                "target_enterprise_entity_id": elsewhere,
            },
            {**link, "relationship_id": "REL-0405", "relationship_type": "Connects"},
        ]
        rows.rows["contained_by_elements"] = [dict(row) for row in links]
        rows.rows["threat_model_links"] = [dict(row) for row in links]
        rows.rows["threat_model"] = [
            dict(threat),
            {**threat, "enterprise_entity_id": measure, "entity_type": "iriusriskcountermeasure"},
            {**threat, "enterprise_entity_id": part, "entity_type": "database"},
            {**threat, "enterprise_entity_id": elsewhere},
        ]
        for restricted in (True, False):
            with self.subTest(restricted=restricted):
                sections = sections_of(await self.pack(Rows(rows.rows), restricted=restricted))
                self.assertEqual(
                    [
                        (row["enterprise_entity_id"], row["entity_type"])
                        for row in sections["threat_model"]["rows"]
                    ],
                    [(measure, "iriusriskcountermeasure"), (SEEDED_THREAT, "iriusriskthreat")],
                )
                self.assertEqual(
                    [row["relationship_id"] for row in sections["threat_model_links"]["rows"]],
                    ["REL-0402", "REL-0401"],
                )
                (searched,) = sections["threat_model"]["searched_by"]
                self.assertEqual(
                    (searched["ids"], searched["count"], searched["from_section"]),
                    ("contained", 3, None),
                )
                by_set = {
                    entry["ids"]: (entry["count"], entry["from_section"])
                    for entry in sections["threat_model_links"]["searched_by"]
                }
                self.assertEqual(
                    by_set, {"elements": (1, "components"), "threats": (2, "threat_model")}
                )

    async def test_a_threat_model_tied_to_no_element_is_said_not_to_be_in_the_pack(self) -> None:
        rows = Rows()
        rows.rows["contained_by_elements"] = []
        pack = await self.pack(rows)
        section = sections_of(pack)["threat_model"]
        self.assertEqual((section["rows"], section["has_more"]), ([], False))
        self.assertIn("CROSS_WORKSPACE_LINK", section["empty_means"])
        self.assertIn("no finding of no threat", section["empty_means"])
        stated = [entry for entry in pack["not_in_pack"] if "IriusRisk" in entry["what"]]
        self.assertEqual(len(stated), 1)
        for entry in pack["not_in_pack"]:
            # Nothing of the pack tells a reader to find a thing by its name.
            self.assertNotIn("name", entry["read_with"].replace("names", ""))
            self.assertNotIn("search_canonical_entities", entry["read_with"])


if __name__ == "__main__":
    unittest.main()
