"""The review pack of the reference application (ADR 0078), built from the Gold
views of the offline review (ADR 0071) through the API's own warehouse reader:

- the pack of ``APM00042`` holds the rows of the views, column for column, and
  every row the expected file of the offline review looks for in a view the
  pack reads;
- building it runs one statement a section and sends Ardoq nothing, and no
  module of the engine knows the pack exists, so what the engine sends is what
  ``data/review_ardoq_requests.json`` records with the pack or without it;
- a deployment that publishes nowhere gives the same pack;
- a reader outside the unmasked group is served the masked rows, with the
  application still found in every view by its masked ID;
- what is found by the IDs of the application, of its design elements and of
  its running resources is checked against rows this module picks from the
  views itself, and a vulnerability finding and a threat exposure are read
  from the views a run of the pipeline wrote them to;
- the risk of the design is found whichever type the engine writes its tie
  with, and the threats of an IriusRisk component are found where the
  pipeline made the component one entity with a design element, and not where
  it did not.
"""

import asyncio
import collections
import dataclasses
import functools
import json
import re
import unittest
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple, cast
from unittest.mock import patch

from _fakewarehouse_state import Row
from _flow_records import application
from _masked_warehouse import MaskedWarehouse
from _review_answers import Curated, load_expected
from _review_run import CATALOG, ReviewRun, run_review
from test_canonical_exposure_and_assets import AssetScenario, estate
from test_canonical_impact_coverage_views import ImpactScenario
from test_canonical_resolution_scenarios import CROSS_WORKSPACE_LINK
from test_canonical_resolution_scenarios import SCHEMAS as ASSET_SCHEMAS
from test_masked_view_rows import (
    CATALOG as MASKED_CATALOG,
)
from test_masked_view_rows import (
    MASKING,
    SCHEMAS,
    SEED_SCHEMA,
    published,
    seed,
)
from test_offline_review import the_run

from ardoq_sync.api.core.querying import InMemoryRepository, Repository
from ardoq_sync.api.core.serving_tables import LAYER_GOLD, served_tables
from ardoq_sync.api.service.review_pack import (
    ApplicationNotFound,
    ReviewNotWritten,
    build_pack,
    most_statements,
)
from ardoq_sync.api.service.unity_catalog_data import UnityCatalogData
from ardoq_sync.architecture_findings import ENGINES
from ardoq_sync.canonical.architecture_decisions_sql import UNTIED as TIED_TO_NONE
from ardoq_sync.canonical.architecture_decisions_sql import VIEW_APPLICATION_DECISIONS_CURRENT
from ardoq_sync.canonical.architecture_findings_sql import (
    UNTIED,
    VIEW_ARCHITECTURE_FINDINGS_CURRENT,
)
from ardoq_sync.canonical.impact_coverage_sql import PUBLISHES_NOWHERE
from ardoq_sync.canonical.relationships import CONTAINS
from ardoq_sync.canonical.stored_rows import StoredRows
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.masking.classification import load_classification
from ardoq_sync.masking.pseudonyms import KIND_PLAIN
from ardoq_sync.models import ResourceNode
from ardoq_sync.publish_target import TARGET_NONE
from ardoq_sync.registries import RegistryManager
from ardoq_sync.review_pack.rules import (
    MATCH_ALL,
    MATCH_IDS,
    MATCH_KEY,
    WHERE_IN,
    Section,
    load_rules,
)
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.store.uc_semantics import Relation, Semantics, UnityCatalogSemantics
from ardoq_sync.utils.exceptions import APIError

RULES = load_rules()
EXPECTED = load_expected()
KEY = EXPECTED.application_key
PACKAGE = Path(__file__).resolve().parent.parent / "src" / "ardoq_sync"
# The parts of the package on the API's side of the trust boundary, and the
# rules both sides may read.
API_SIDE = ("api", "mcp", "review_pack")
# What differs between two runs of one estate: when each was read.
RUN_COLUMNS = frozenset(
    {
        "batch_id",
        "run_id",
        "exception_id",
        "last_seen_batch_id",
        "last_read_batch_id",
        "code_host_batch_id",
        "first_seen_at",
        "last_read_at",
        "oldest_read_at",
        # A run writes and signs its own evidence of the policies: the
        # envelope of each holds when, so its ID and its hash are the run's.
        "evaluated_at",
        "evidence_id",
        "evidence_sha256",
    }
)
SEEDED_APPLICATION = "ENT-0123456789abcdef"
ENTITIES = "vw_canonical_entity_current"
RELATIONSHIPS = "vw_fact_entity_relationships_current"
FINDINGS = "vw_data_quality_exceptions"
EXPOSURES = "vw_fact_entity_exposures_current"
DECISIONS = VIEW_APPLICATION_DECISIONS_CURRENT
ARCHITECTURE_FINDINGS = VIEW_ARCHITECTURE_FINDINGS_CURRENT
# The two findings of vulnerable items; every other finding is of the data.
VULNERABILITY = frozenset({"OVERDUE_CRITICAL_VULNERABILITY", "EXPIRED_VULNERABILITY_DEFERRAL"})
# The types the IriusRisk connector gives a threat and a countermeasure, as the model folds them.
THREAT_TYPES = frozenset({"iriusriskthreat", "iriusriskcountermeasure"})
# A reference type no default of the engine is.
OTHER_TIE = "Is Tied To"
ON_APPLICATION, ON_ELEMENT, ON_RESOURCE, ON_RISK = (
    "application",
    "design element",
    "running resource",
    "declared risk",
)


def reader_of(run: ReviewRun) -> UnityCatalogData:
    client = cast(SqlWarehouseClient, run.warehouse)
    return UnityCatalogData(client, f"{CATALOG}.read_model", f"{CATALOG}.{run.schemas.gold}")


def pack_of(run: ReviewRun, key: str = KEY, restricted: bool = True) -> Dict[str, Any]:
    return asyncio.run(build_pack(reader_of(run).review_section, key, restricted))


@functools.cache
def the_pack() -> Dict[str, Any]:
    return pack_of(the_run())


@functools.cache
def the_run_that_publishes_nowhere() -> ReviewRun:
    return run_review(publish_target=TARGET_NONE)


def _tied_otherwise(settings: EngineSettings) -> EngineSettings:
    return dataclasses.replace(settings, ardoq_reference_type_connects=OTHER_TIE)


@functools.cache
def the_run_with_another_reference_type() -> ReviewRun:
    return run_review(publish_target=TARGET_NONE, configure=_tied_otherwise)


def sections_of(pack: Mapping[str, Any]) -> Dict[str, Dict[str, Any]]:
    return {section["section"]: section for part in pack["parts"] for section in part["sections"]}


def _moment(value: object) -> object:
    """A time of a view as the API serves one: in UTC, to the millisecond."""
    if value is None:
        return None
    moment = value if isinstance(value, datetime) else datetime.fromisoformat(str(value))
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    moment = moment.astimezone(timezone.utc)
    return moment.replace(microsecond=moment.microsecond // 1000 * 1000).isoformat()


class FoundByIds:
    """The rows of the reference application that a pack finds by IDs, picked
    here from the views and from no rule of the pack: the application is the
    entity that carries the key under the name the expected file gives it, its
    design elements are what the components view lists for the key, its
    running resources what the hosting view lists for it, a declared risk is
    an entity of type risk with a relationship of any type onto one of the
    first two, and a threat is a threat or a countermeasure of
    IriusRisk that a design element contains. Each row is kept with what it
    was found on."""

    def __init__(self, run: ReviewRun) -> None:
        entities = run.gold(ENTITIES)
        self.application = {
            str(row["enterprise_entity_id"])
            for row in entities
            if row["dog_tag_apm"] == KEY and row["canonical_name"] == EXPECTED.application_name
        }
        self.elements = {
            str(row["element_enterprise_entity_id"])
            for row in run.gold("vw_application_components_current")
            if row["application_key"] == KEY
        }
        self.resources = {
            str(row["resource_enterprise_entity_id"])
            for row in run.gold("vw_hosting_current")
            if row["application_enterprise_entity_id"] in self.application
        }
        designed = self.application | self.elements
        self.estate_risks = {
            str(row["enterprise_entity_id"]) for row in entities if row["entity_type"] == "risk"
        }
        # Everything tied to the application or to an element, a risk or not.
        self.tied = {
            str(row["source_enterprise_entity_id"])
            for row in run.gold(RELATIONSHIPS)
            if row["target_enterprise_entity_id"] in designed
        }
        connects = [
            row
            for row in run.gold(RELATIONSHIPS)
            if row["target_enterprise_entity_id"] in designed
            and row["source_enterprise_entity_id"] in self.estate_risks
        ]
        tied_risks = {row["source_enterprise_entity_id"] for row in connects}
        risks = [row for row in entities if row["enterprise_entity_id"] in tied_risks]
        self.risks = {str(row["enterprise_entity_id"]) for row in risks}
        contains = [
            row
            for row in run.gold(RELATIONSHIPS)
            if row["relationship_type"] == CONTAINS
            and row["source_enterprise_entity_id"] in self.elements
        ]
        self.contained = {row["target_enterprise_entity_id"] for row in contains}
        threats = [
            row
            for row in entities
            if row["entity_type"] in THREAT_TYPES and row["enterprise_entity_id"] in self.contained
        ]
        self.threats = {str(row["enterprise_entity_id"]) for row in threats}
        findings = [
            (row, self.on(row["enterprise_entity_id"], with_resources=True))
            for row in run.gold(FINDINGS)
        ]
        self.rows: Dict[str, List[Tuple[Row, Optional[str]]]] = {
            "entity_findings": [
                (row, on)
                for row, on in findings
                if on is not None and row["anomaly_code"] not in VULNERABILITY
            ],
            "vulnerability_findings": [
                (row, on)
                for row, on in findings
                if on is not None and row["anomaly_code"] in VULNERABILITY
            ],
            "declared_risks": [(row, None) for row in risks],
            "risk_links": [
                (row, self.on(row["target_enterprise_entity_id"]))
                for row in connects
                if row["source_enterprise_entity_id"] in self.risks
            ],
            "risk_scores": [
                (row, self.scored_on(row["enterprise_entity_id"]))
                for row in entities
                if self.scored_on(row["enterprise_entity_id"]) is not None
            ],
            "threat_model": [(row, None) for row in threats],
            "threat_model_links": [
                (row, None)
                for row in contains
                if row["target_enterprise_entity_id"] in self.threats
            ],
            "threat_exposures": [
                (row, self.on(row["enterprise_entity_id"], with_resources=True))
                for row in run.gold(EXPOSURES)
                if self.on(row["enterprise_entity_id"], with_resources=True) is not None
            ],
        }

    def on(self, entity: object, with_resources: bool = False) -> Optional[str]:
        if entity in self.application:
            return ON_APPLICATION
        if entity in self.elements:
            return ON_ELEMENT
        if with_resources:
            return ON_RESOURCE if entity in self.resources else None
        return ON_RISK if entity in self.risks else None

    def scored_on(self, entity: object) -> Optional[str]:
        """What a score was found on: the scores are read for the resources
        too, and after them for the risks."""
        found = self.on(entity, with_resources=True)
        return found if found is not None else self.on(entity)

    def sections_not_read(self) -> Set[str]:
        """The sections found only by a set of IDs that holds none."""
        empty = {
            name
            for name, held in (
                ("estate_risks", self.estate_risks),
                ("risks", self.risks),
                ("contained", self.contained),
                ("threats", self.threats),
            )
            if not held
        }
        return {
            section.section
            for section in RULES.sections
            if section.match == MATCH_IDS
            and (
                set(section.match_of) <= empty
                or (section.also is not None and set(section.also[1]) <= empty)
            )
        }


@functools.cache
def found_by_ids() -> FoundByIds:
    return FoundByIds(the_run())


def as_served(section: Section, row: Row, found_on: Optional[str] = None) -> Dict[str, Any]:
    """A row of a view with the columns of ``section``, as the pack gives it."""
    served: Dict[str, Any] = {} if found_on is None else {"found_on": found_on}
    for name in section.columns:
        value: object = row.get(name)
        if name in section.times:
            value = _moment(value)
        elif name in section.dates and isinstance(value, (date, datetime)):
            value = str(value)
        served[name] = value
    return served


def of_application(section: Section, rows: Sequence[Row], entities: Sequence[str]) -> List[Row]:
    """The rows of a section's view that are the application's, by the rules."""
    found: List[Row] = []
    for row in rows:
        if section.match == MATCH_KEY and row.get(section.match_column) != KEY:
            continue
        if section.match not in (MATCH_KEY, MATCH_ALL) and (
            row.get(section.match_column) not in entities
        ):
            continue
        if section.where is not None:
            holds = row.get(section.where.column) in section.where.values
            if holds != (section.where.op == WHERE_IN):
                continue
        found.append(row)
    return found


def in_any_order(rows: Sequence[Mapping[str, Any]]) -> List[str]:
    return sorted(json.dumps(row, sort_keys=True, default=str) for row in rows)


class TestThePackEqualsTheViews(unittest.TestCase):
    def test_the_key_finds_the_reference_application(self) -> None:
        pack = the_pack()
        self.assertEqual(pack["application_key"], "APM00042")
        (entity,) = pack["applications"]
        (record,) = sections_of(pack)["application"]["rows"]
        self.assertEqual(record["enterprise_entity_id"], entity)
        self.assertEqual(record["canonical_name"], EXPECTED.application_name)
        self.assertEqual(record["dog_tag_apm"], KEY)

    def test_every_section_holds_the_rows_of_its_view_for_the_application(self) -> None:
        run, pack = the_run(), the_pack()
        sections = sections_of(pack)
        with_rows = 0
        for section in RULES.sections:
            with self.subTest(section=section.section):
                if section.hidden:
                    self.assertNotIn(section.section, sections)
                    continue
                if section.match == MATCH_IDS:
                    wanted = [
                        as_served(section, row, on)
                        for row, on in found_by_ids().rows[section.section]
                    ]
                else:
                    wanted = [
                        as_served(section, row)
                        for row in of_application(
                            section, run.gold(section.view), pack["applications"]
                        )
                    ]
                served = sections[section.section]["rows"]
                self.assertEqual(in_any_order(served), in_any_order(wanted))
                self.assertFalse(sections[section.section]["has_more"])
                with_rows += bool(served)
        # The reference estate answers something of every part but the findings.
        self.assertGreaterEqual(with_rows, 22)
        self.assertEqual(pack["cut"], [])
        self.assertEqual(pack["withheld"], [])

    def test_the_findings_of_its_elements_and_resources_are_found_by_their_ids(self) -> None:
        found, sections = found_by_ids(), sections_of(the_pack())
        self.assertEqual(
            (len(found.application), len(found.elements) > 3, len(found.resources) > 6),
            (1, True, True),
        )
        # No finding of the estate carries the key, so the key finds none; the
        # IDs find one on the application, four on what the design declares
        # for it and seven on what runs for it.
        self.assertEqual(sections["data_quality_findings"]["rows"], [])
        served = sections["entity_findings"]["rows"]
        self.assertEqual(
            collections.Counter(row["found_on"] for row in served),
            {ON_APPLICATION: 1, ON_ELEMENT: 4, ON_RESOURCE: 7},
        )
        self.assertEqual(
            sorted(row["exception_id"] for row in served),
            sorted(row["exception_id"] for row, _ in found.rows["entity_findings"]),
        )
        self.assertEqual(
            [
                (stated["ids"], stated["state"], stated["count"])
                for stated in sections["entity_findings"]["searched_by"]
            ],
            [
                ("application", "complete", 1),
                ("elements", "complete", len(found.elements)),
                ("resources", "complete", len(found.resources)),
            ],
        )
        # A finding of another entity of the estate is in no section.
        others = {
            row["exception_id"]
            for row in the_run().gold(FINDINGS)
            if found.on(row["enterprise_entity_id"], with_resources=True) is None
        }
        self.assertGreater(len(others), 20)
        self.assertFalse(others & {row["exception_id"] for row in served})

    def test_a_reader_without_the_scope_is_given_the_findings_it_may_be(self) -> None:
        found = found_by_ids()
        section = sections_of(pack_of(the_run(), restricted=False))["entity_findings"]
        # The running resources come from a view the reader may not read, so
        # the findings on them are left out and the section says so.
        self.assertEqual(
            collections.Counter(row["found_on"] for row in section["rows"]),
            {ON_APPLICATION: 1, ON_ELEMENT: 4},
        )
        self.assertEqual(
            [(stated["ids"], stated["state"]) for stated in section["searched_by"]],
            [("application", "complete"), ("elements", "complete"), ("resources", "withheld")],
        )
        self.assertFalse(
            {row["enterprise_entity_id"] for row in section["rows"]}
            & (found.resources - found.elements - found.application)
        )

    def test_the_risk_the_design_declares_is_found_with_what_it_is_tied_to(self) -> None:
        found, sections = found_by_ids(), sections_of(the_pack())
        (risk,) = sections["declared_risks"]["rows"]
        self.assertEqual(risk["canonical_name"], "RISK-0301")
        self.assertEqual({risk["enterprise_entity_id"]}, found.risks)
        (link,) = sections["risk_links"]["rows"]
        self.assertEqual(link["source_enterprise_entity_id"], risk["enterprise_entity_id"])
        self.assertIn(link["target_enterprise_entity_id"], found.elements)
        self.assertEqual(link["found_on"], ON_ELEMENT)
        scores = {row["enterprise_entity_id"]: row for row in sections["risk_scores"]["rows"]}
        self.assertEqual(
            set(scores),
            (found.application | found.elements | found.resources | found.risks)
            & {str(row["enterprise_entity_id"]) for row in the_run().gold(ENTITIES)},
        )
        self.assertTrue(found.resources & set(scores))
        self.assertEqual(scores[risk["enterprise_entity_id"]]["found_on"], ON_RISK)
        # The other risk of the estate's register is tied to nothing of the
        # application, and neither is any other entity of type risk.
        other_risks = {
            row["enterprise_entity_id"]
            for row in the_run().gold(ENTITIES)
            if row["entity_type"].startswith("risk")
        } - found.risks
        self.assertTrue(other_risks)
        self.assertFalse(other_risks & set(scores))

    def test_the_rows_come_in_the_order_the_rules_give(self) -> None:
        sections = sections_of(the_pack())
        for section in RULES.sections:
            if section.hidden:
                continue
            with self.subTest(section=section.section):
                keys = [
                    tuple((row[name] is None, row[name]) for name in section.sort)
                    for row in sections[section.section]["rows"]
                ]
                self.assertEqual(keys, sorted(keys))

    def test_the_statuses_are_the_views_own(self) -> None:
        run, sections = the_run(), sections_of(the_pack())
        of_view = {
            row["review_area"]: row["coverage_status"]
            for row in run.gold("vw_application_review_coverage_current")
            if row["application_key"] == KEY
        }
        served = {
            row["review_area"]: row["coverage_status"]
            for row in sections["review_coverage"]["rows"]
        }
        self.assertEqual(served, of_view)
        self.assertEqual(len(served), 13)
        # The estate holds an area in each of three states, and the pack keeps them apart.
        self.assertGreaterEqual(len(set(served.values())), 3)
        self.assertIn("Not read", served.values())

    def test_a_question_is_asked_of_each_gap_the_views_state(self) -> None:
        pack = the_pack()
        coverage = sections_of(pack)["review_coverage"]["rows"]
        gaps = [
            (place, row["coverage_status"])
            for place, row in enumerate(coverage, start=1)
            if row["coverage_status"] in ("Not reported", "Not read", "Partly answered")
        ]
        asked = [
            (question["row"], question["status"])
            for question in pack["questions"]
            if question["section"] == "review_coverage"
        ]
        self.assertTrue(gaps)
        self.assertEqual(asked, gaps)
        kinds: Set[str] = set()
        for question in pack["questions"]:
            section = sections_of(pack)[question["section"]]
            if question["row"] is None:
                # Asked because the section holds no row at all.
                kinds.add("no row")
                self.assertEqual((section["rows"], question["rows"]), ([], 0))
                continue
            held = section["rows"][question["row"] - 1][question["column"]]
            if isinstance(held, list):
                kinds.add("list")
                self.assertTrue(held)
                continue
            kinds.add("counted" if "rows returned" in question["question"] else "word")
            self.assertTrue(str(held).startswith(question["status"]))
            fitting = [
                row
                for row in section["rows"]
                if str(row[question["column"]]).startswith(question["status"])
            ]
            if "rows returned" in question["question"]:
                self.assertEqual(question["rows"], len(fitting))
                self.assertIn(f", {len(fitting)} ", question["question"])
        self.assertEqual(kinds, {"no row", "list", "counted", "word"})
        # The designs of the reference estate were never compared, by the
        # comparison of ADR 0065 or by the drift comparison of ADR 0079, the
        # impact was found with a source unread, its technologies and
        # repositories hold what only one side states, and no flow of its design
        # crosses one connection the design declares (ADR 0083). The run did not
        # score, and nobody looked for a capability (ADR 0090).
        self.assertEqual(
            collections.Counter(question["section"] for question in pack["questions"]),
            {
                "review_coverage": 9,
                "technologies": 4,
                "repositories": 2,
                "product_capabilities": 1,
                "impact_summary": 2,
                "flows_out": 1,
                "design_comparison": 1,
                "architecture_evaluations": 1,
            },
        )
        self.assertEqual(
            [question["number"] for question in pack["questions"]],
            list(range(1, len(pack["questions"]) + 1)),
        )

    def test_the_pack_holds_what_the_expected_file_looks_for_in_its_views(self) -> None:
        run, pack = the_run(), the_pack()
        whole = Curated.of(run)
        views: Dict[str, List[Row]] = {
            "vw_canonical_entity_current": run.gold("vw_canonical_entity_current")
        }
        for section in sections_of(pack).values():
            if section["view"] != "vw_canonical_entity_current":
                views.setdefault(section["view"], []).extend(section["rows"])
        of_pack = Curated(views)
        looked_for = 0
        for fact in EXPECTED.facts:
            for item in fact.find:
                view = item.get("in")
                if view is None or view not in RULES.views():
                    continue
                with self.subTest(fact=fact.id, row=item["row"]):
                    held = whole.find(item).held
                    self.assertEqual(of_pack.find(item).held, held)
                    looked_for += held
        # The technologies, interfaces, hosting, exposure, flows, recovery
        # objectives, impact and coverage rows of the file.
        self.assertGreaterEqual(looked_for, 25)


class TestWhatBuildingAPackDoes(unittest.TestCase):
    def test_it_runs_one_statement_a_section_and_sends_ardoq_nothing(self) -> None:
        self.assertEqual(len(RULES.sections), 44)
        run = the_run()
        # No set of the reference application holds more IDs than one
        # statement binds, so each section that is read is one statement; a
        # section found only by IDs that no row gave is not read.
        not_read = found_by_ids().sections_not_read()
        self.assertLessEqual(not_read, {"threat_model", "threat_model_links"})
        statements, requests, digest = (
            len(run.warehouse.executed),
            len(run.requests),
            run.request_digest(),
        )
        pack_of(run)
        ran = len(run.warehouse.executed) - statements
        self.assertEqual(ran, len(RULES.sections) - len(not_read))
        self.assertLessEqual(ran, most_statements(RULES, True))
        self.assertEqual(len(run.requests), requests)
        self.assertEqual(run.request_digest(), digest)
        for statement in run.warehouse.executed[statements:]:
            self.assertTrue(str(statement).lstrip("(' \"").startswith("SELECT"), statement)

    def test_a_reader_without_the_scope_runs_fewer_statements(self) -> None:
        run = the_run()
        before = len(run.warehouse.executed)
        pack = pack_of(run, restricted=False)
        restricted = [section for section in RULES.sections if section.restricted]
        not_read = found_by_ids().sections_not_read()
        self.assertEqual(
            len(run.warehouse.executed) - before,
            len(RULES.sections) - len(restricted) - len(not_read),
        )
        self.assertLessEqual(len(run.warehouse.executed) - before, most_statements(RULES, False))
        text = json.dumps(pack, default=str)
        for section in restricted:
            for statement in run.warehouse.executed[before:]:
                if section.view != "vw_data_quality_exceptions":
                    self.assertNotIn(f"`{section.view}`", str(statement))
        # What only the withheld views hold of the estate is not in the answer.
        for row in run.gold("vw_internet_exposure_current"):
            address = row.get("public_address")
            if isinstance(address, str) and address:
                self.assertNotIn(address, text)

    def test_a_key_no_application_carries_is_not_found(self) -> None:
        run = the_run()
        before = len(run.warehouse.executed)
        with self.assertRaises(ApplicationNotFound):
            pack_of(run, key="APM99999")
        # The coverage, and the view of the entities where it holds no row.
        self.assertEqual(len(run.warehouse.executed) - before, 2)

    def test_no_module_of_the_engine_names_the_pack(self) -> None:
        # The engine sends what it sent before: nothing on its side of the
        # boundary imports the pack or its rules, so no run can differ by it.
        named = re.compile(r"\breview_pack\b")
        naming: List[str] = []
        for path in sorted(PACKAGE.rglob("*.py")):
            relative = path.relative_to(PACKAGE)
            if relative.parts[0] in API_SIDE:
                continue
            if named.search(path.read_text(encoding="utf-8")):
                naming.append(str(relative))
        self.assertEqual(naming, [])


class TestADeploymentThatPublishesNowhere(unittest.TestCase):
    def test_the_pack_is_the_same_but_for_when_it_was_read_and_where_it_publishes(self) -> None:
        nowhere = the_run_that_publishes_nowhere()
        self.assertEqual(nowhere.requests, [])
        with_ardoq, without = sections_of(the_pack()), sections_of(pack_of(nowhere))
        self.assertEqual(list(with_ardoq), list(without))
        for name, section in with_ardoq.items():
            with self.subTest(section=name):
                kept = [
                    [
                        {
                            column: value
                            for column, value in row.items()
                            if column not in RUN_COLUMNS and column != "ardoq_publishing"
                        }
                        for row in served["rows"]
                    ]
                    for served in (section, without[name])
                ]
                self.assertEqual(kept[0], kept[1])
        publishing = {row["ardoq_publishing"] for row in without["review_coverage"]["rows"]}
        self.assertEqual(publishing, {PUBLISHES_NOWHERE})

    def test_the_questions_are_the_same(self) -> None:
        asked = [
            [(q["section"], q["column"], q["status"], q["row"], q["question"]) for q in questions]
            for questions in (
                the_pack()["questions"],
                pack_of(the_run_that_publishes_nowhere())["questions"],
            )
        ]
        self.assertEqual(asked[0], asked[1])
        self.assertTrue(asked[0])


class TestAMaskedReader(unittest.TestCase):
    """Each view of the pack seeded with sensitive values of every kind its
    columns are classified as, behind the masking of a masked deployment."""

    warehouse: MaskedWarehouse
    secrets: Dict[str, Set[str]]
    data: UnityCatalogData

    @classmethod
    def setUpClass(cls) -> None:
        cls.warehouse = published()
        client = cast(SqlWarehouseClient, cls.warehouse)
        keys = {"application_key": KEY, "dog_tag": KEY, "dog_tag_apm": KEY}
        # Every column a section is found by holds the application's ID, so
        # each set of IDs is that one ID and every section holds a row: of
        # the two rows of a view, one relationship is a tie and the other of
        # the tree, and one entity is a risk and the other a threat, as the
        # sections of declared risks and of the threat model ask.
        found_by = {
            column
            for section in RULES.sections
            if section.match in ("entity", MATCH_IDS)
            for column in (section.match_column, *((section.also[0],) if section.also else ()))
        } | {held.column for held in RULES.id_sets}
        fixed = {
            (RELATIONSHIPS, "relationship_type"): ("Connects", CONTAINS),
            (ENTITIES, "entity_type"): ("risk", "iriusriskthreat"),
            # One finding of each engine, and both tied to no application, so
            # the sections of violations, of drift and of the untied hold a row.
            (ARCHITECTURE_FINDINGS, "finding_engine"): ENGINES,
            (ARCHITECTURE_FINDINGS, "finding_tie"): (UNTIED, UNTIED),
            (DECISIONS, "decision_tie"): (TIED_TO_NONE, TIED_TO_NONE),
        }
        cls.secrets = {}
        for view in RULES.views():
            gold = f"`{MASKED_CATALOG}`.`{SCHEMAS.gold}`.`{view}`"
            columns: List[Tuple[str, str]] = cls.warehouse.described(gold)
            rows: List[List[Any]] = []
            for place in range(2):
                values: List[Any] = []
                for column, duck_type in columns:
                    value, secret = seed(column, duck_type, place)
                    if column in keys:
                        value, secret = keys[column], ()
                    elif column in found_by:
                        value, secret = SEEDED_APPLICATION, (SEEDED_APPLICATION,)
                    elif (view, column) in fixed:
                        value, secret = fixed[(view, column)][place], ()
                    elif (view, column, place) == (FINDINGS, "anomaly_code", 1):
                        value, secret = sorted(VULNERABILITY)[0], ()
                    values.append(value)
                    cls.secrets.setdefault(view, set()).update(secret)
                rows.append(values)
            table = f"`{MASKED_CATALOG}`.`{SEED_SCHEMA}`.`{view}_rows`"
            cls.warehouse.seed(table, gold, rows)
            cls.warehouse.read_as(True)
            UnityCatalogSemantics(client, MASKING).refresh_view(
                Relation(MASKED_CATALOG, SEED_SCHEMA, view),
                f"SELECT * FROM {table}",  # noqa: S608
                Semantics("Seeded.", tuple((column, "Seeded.") for column, _ in columns)),
            )
        cls.data = UnityCatalogData(
            client, f"{MASKED_CATALOG}.read_model", f"{MASKED_CATALOG}.{SEED_SCHEMA}"
        )

    def tearDown(self) -> None:
        self.warehouse.read_as(True)

    def pack(self, member: bool, restricted: bool = True) -> Dict[str, Any]:
        self.warehouse.read_as(member)
        return asyncio.run(build_pack(self.data.review_section, KEY, restricted))

    def read_columns(self, view: str) -> Set[str]:
        return {
            column
            for section in RULES.sections
            if section.view == view
            for column in section.columns
        }

    def test_the_pack_reads_views_that_were_reachable_only_by_sql(self) -> None:
        gold = {
            view.split("`")[-2]
            for view in self.warehouse.views
            if f"`{SCHEMAS.gold}`" in view and not view.endswith("__masked`")
        }
        served = {table.view for table in served_tables() if table.layer == LAYER_GOLD}
        pack = set(RULES.views())
        self.assertLessEqual(pack, gold)
        # Of the Gold views of the platform the API and the MCP tools served
        # nine; a pack reads four of those and twenty-eight that only SQL reached.
        self.assertEqual((len(gold), len(served)), (57, 9))
        self.assertEqual(pack & served, {ENTITIES, FINDINGS, RELATIONSHIPS, EXPOSURES})
        self.assertEqual(len(pack - served), 28)
        self.assertEqual(len(gold - served - pack), 20)

    def test_a_member_of_the_group_is_served_the_values_as_they_are(self) -> None:
        pack = self.pack(member=True)
        self.assertEqual(pack["applications"], [SEEDED_APPLICATION])
        text = json.dumps(pack, default=str)
        self.assertIn("192.168.", text)
        self.assertIn("jane.doe@corp.example", text)
        self.assertIn("esx-prod-07.corp.example", text)

    def test_a_reader_outside_the_group_is_served_no_sensitive_value(self) -> None:
        pack = self.pack(member=False)
        text = json.dumps(pack, default=str)
        hidden = 0
        for view, secrets in self.secrets.items():
            for secret in sorted(secrets):
                with self.subTest(view=view, secret=secret):
                    self.assertNotIn(secret, text)
                hidden += 1
        # Names, emails, addresses, host names, identifiers and costs, in every view.
        self.assertGreater(hidden, 150)
        # A plain list column is seeded with a name and a host too, and keeps
        # them: what is hidden is what the classification says is sensitive.
        for word in ("jane.doe@", "192.168.", "123456789012"):
            self.assertNotIn(word, text)

    def test_the_application_is_still_found_in_every_view_by_its_masked_id(self) -> None:
        masked, plain = self.pack(member=False), self.pack(member=True)
        (entity,) = masked["applications"]
        self.assertNotEqual(entity, SEEDED_APPLICATION)
        returned = {name: section["returned"] for name, section in sections_of(masked).items()}
        self.assertEqual(
            returned,
            {name: section["returned"] for name, section in sections_of(plain).items()},
        )
        # Every section holds a row to both readers, those found by the IDs
        # of an earlier section included: the masked ID of one view is the
        # masked ID of every other.
        self.assertEqual({name for name, count in returned.items() if not count}, set())
        self.assertEqual(len(returned), 42)
        for name, section in sections_of(masked).items():
            for stated in section.get("searched_by") or ():
                with self.subTest(section=name, ids=stated["ids"]):
                    self.assertEqual((stated["state"], stated["count"]), ("complete", 1))
        (vulnerable,) = sections_of(masked)["vulnerability_findings"]["rows"]
        self.assertEqual(vulnerable["enterprise_entity_id"], entity)
        self.assertIn(vulnerable["anomaly_code"], VULNERABILITY)

    def test_a_plain_column_is_served_as_it_is_to_both(self) -> None:
        masked, plain = sections_of(self.pack(member=False)), sections_of(self.pack(member=True))
        for name in ("review_area", "coverage_status", "application_key"):
            self.assertEqual(
                [row[name] for row in masked["review_coverage"]["rows"]],
                [row[name] for row in plain["review_coverage"]["rows"]],
            )

    def test_the_scope_and_the_masking_are_two_checks(self) -> None:
        pack = self.pack(member=False, restricted=False)
        self.assertEqual(len(pack["withheld"]), 13)
        text = json.dumps(pack, default=str)
        for secrets in self.secrets.values():
            for secret in secrets:
                self.assertNotIn(secret, text)


class TestAnApplicationTheNewestLoadAdded(unittest.TestCase):
    """Its record is in the model before the pass that stores its coverage."""

    NEW = "APM55555"

    def test_it_is_known_and_its_review_is_said_to_be_unwritten(self) -> None:
        scenario = ImpactScenario()
        old, new = (application(name, key, name) for name, key in (("Old", KEY), ("New", self.NEW)))
        scenario.load({"ServiceNow": [old]})
        client = cast(SqlWarehouseClient, scenario.warehouse)
        data = UnityCatalogData(client, "arch.read_model", f"arch.{ASSET_SCHEMAS.gold}")

        def pack(key: str) -> Dict[str, Any]:
            return asyncio.run(build_pack(data.review_section, key, True))

        with self.assertRaises(ApplicationNotFound):
            pack(self.NEW)
        with (
            patch.object(StoredRows, "begin", side_effect=APIError("refused")),
            self.assertLogs(level="ERROR"),
            self.assertRaises(AssertionError),
        ):
            scenario.load({"ServiceNow": [old, new]}, run=1)
        with self.assertRaises(ReviewNotWritten):
            pack(self.NEW)
        with self.assertRaises(ApplicationNotFound):
            pack("APM66666")
        # The one that was there has the rows of the run before, which say so.
        rows = sections_of(pack(KEY))["review_coverage"]["rows"]
        self.assertEqual({row["coverage_status"] for row in rows}, {"Not read"})
        scenario.pass_again(run=1)
        self.assertEqual(len(pack(self.NEW)["applications"]), 1)

    def test_a_masked_reader_is_answered_from_the_masked_rows_of_the_last_pass(self) -> None:
        warehouse = published()
        self.addCleanup(warehouse.close)
        client = cast(SqlWarehouseClient, warehouse)
        data = UnityCatalogData(
            client, f"{MASKED_CATALOG}.read_model", f"{MASKED_CATALOG}.{SCHEMAS.gold}"
        )
        table = f"`{MASKED_CATALOG}`.`{SCHEMAS.silver_canonical}`.`canonical_entity`"
        warehouse.execute(
            f"UPDATE {table} SET dog_tag_apm = :key, "  # noqa: S608
            "csdm_class = 'Business Application' WHERE canonical_name = 'Order Hub'",
            {"key": self.NEW},
        )
        # As in the coverage, the key is compared as it is on both sides. What
        # is not in the masked rows yet is unknown to who reads only those.
        for member, raised in ((True, ReviewNotWritten), (False, ApplicationNotFound)):
            warehouse.read_as(member)
            with self.subTest(member=member), self.assertRaises(raised):
                asyncio.run(build_pack(data.review_section, self.NEW, True))
        for column in ("application_key", "dog_tag_apm", "csdm_class", "current_record_status"):
            self.assertEqual(load_classification().column_kind(column), KIND_PLAIN, column)


def _in_memory(
    rows: Mapping[str, Sequence[Mapping[str, Any]]],
    real: UnityCatalogData,
    views: Sequence[str] = (FINDINGS, EXPOSURES),
) -> Any:
    """A reader of sections: ``rows`` for the sections it names, the real view
    for a section that reads one of ``views``, and no row for any other."""

    def reader(section: str) -> Optional[Repository]:
        if section in rows:
            return InMemoryRepository([dict(row) for row in rows[section]])
        if RULES.section(section).view in views:
            return real.review_section(section)
        return InMemoryRepository([])

    return reader


class TestRowsOfTheViewsThePipelineWrites(unittest.TestCase):
    """The reference estate holds no vulnerable item and no threat exposure,
    so these two sections are read here from the views of two runs that do:
    the findings table and the exposures view are the pipeline's own, with the
    rows it wrote, and only which entities are an application's is stated by
    the test, as its coverage, components and hosting rows."""

    APPLICATION = "ENT-00000000000000aa"

    def coverage(self) -> Dict[str, Any]:
        return {
            "application_enterprise_entity_id": self.APPLICATION,
            "application_key": KEY,
            "review_area": "composition",
            "coverage_status": "Answered",
        }

    def test_a_vulnerability_finding_is_found_by_the_id_of_what_it_is_on(self) -> None:
        scenario = AssetScenario()
        scenario.sync(0, estate())
        client = cast(SqlWarehouseClient, scenario.warehouse)
        real = UnityCatalogData(client, "arch.read_model", f"arch.{ASSET_SCHEMAS.gold}")
        of_code = {
            code: [row for row in scenario.gold(FINDINGS) if row["anomaly_code"] == code]
            for code in sorted(VULNERABILITY)
        }
        # The pipeline wrote findings of both kinds, none with a key on it.
        self.assertTrue(all(of_code.values()))
        self.assertEqual({row["dog_tag"] for rows in of_code.values() for row in rows}, {None})
        deferred, overdue = (rows[0] for rows in of_code.values())
        other = of_code["OVERDUE_CRITICAL_VULNERABILITY"][1]
        rows = {
            "review_coverage": [self.coverage()],
            "components": [
                {
                    "application_enterprise_entity_id": self.APPLICATION,
                    "element_enterprise_entity_id": overdue["enterprise_entity_id"],
                }
            ],
            "hosting": [
                {
                    "application_enterprise_entity_id": self.APPLICATION,
                    "resource_enterprise_entity_id": deferred["enterprise_entity_id"],
                }
            ],
        }
        pack = asyncio.run(build_pack(_in_memory(rows, real), KEY, True))
        served = sections_of(pack)["vulnerability_findings"]["rows"]
        self.assertEqual(
            sorted((row["exception_id"], row["anomaly_code"], row["found_on"]) for row in served),
            sorted(
                [
                    (overdue["exception_id"], "OVERDUE_CRITICAL_VULNERABILITY", ON_ELEMENT),
                    (deferred["exception_id"], "EXPIRED_VULNERABILITY_DEFERRAL", ON_RESOURCE),
                ]
            ),
        )
        self.assertNotIn(other["exception_id"], json.dumps(pack, default=str))
        for row in served:
            self.assertEqual(row["run_id"], overdue["run_id"])
            self.assertEqual(row["source_system"], "ServiceNow")
        # The findings of the data on the same two entities are in the other
        # section, and no finding is in both.
        of_data = sections_of(pack)["entity_findings"]["rows"]
        self.assertFalse(
            {row["exception_id"] for row in of_data} & {row["exception_id"] for row in served}
        )
        self.assertFalse({row["anomaly_code"] for row in of_data} & VULNERABILITY)
        # Without the scope the section is withheld and its statement not run.
        before = len(scenario.warehouse.executed)
        without = asyncio.run(build_pack(_in_memory(rows, real), KEY, False))
        self.assertEqual(
            sections_of(without)["vulnerability_findings"],
            {
                "section": "vulnerability_findings",
                "view": FINDINGS,
                "state": "withheld",
                "requires": "intel.read",
            },
        )
        self.assertIn("vulnerability_findings", [entry["section"] for entry in without["withheld"]])
        self.assertNotIn(deferred["exception_id"], json.dumps(without, default=str))
        ran = [str(statement) for statement in scenario.warehouse.executed[before:]]
        self.assertEqual(len(ran), 2)
        self.assertFalse([text for text in ran if "OVERDUE_CRITICAL_VULNERABILITY'" in text])

    def test_a_threat_exposure_is_found_by_the_id_of_what_is_exposed(self) -> None:
        warehouse = published()
        warehouse.read_as(True)
        client = cast(SqlWarehouseClient, warehouse)
        gold = f"`{MASKED_CATALOG}`.`{SCHEMAS.gold}`.`{EXPOSURES}`"
        names = [column for column, _ in warehouse.described(gold)]
        held = [
            dict(zip(names, row, strict=True))
            for row in warehouse.execute(f"SELECT * FROM {gold}")  # noqa: S608
        ]
        by_record: Dict[str, List[Dict[str, Any]]] = {}
        for row in held:
            by_record.setdefault(str(row["source_record_id"]), []).append(row)
        payments, ledger = by_record["az-payments"], by_record["az-ledger"]
        # The view holds every exposure recorded, of each of the two runs.
        self.assertEqual((len(payments), len(ledger)), (4, 2))
        self.assertGreater(len(held), 6)
        real = UnityCatalogData(
            client, f"{MASKED_CATALOG}.read_model", f"{MASKED_CATALOG}.{SCHEMAS.gold}"
        )
        rows = {
            "review_coverage": [self.coverage()],
            "components": [
                {
                    "application_enterprise_entity_id": self.APPLICATION,
                    "element_enterprise_entity_id": payments[0]["enterprise_entity_id"],
                }
            ],
            "hosting": [
                {
                    "application_enterprise_entity_id": self.APPLICATION,
                    "resource_enterprise_entity_id": ledger[0]["enterprise_entity_id"],
                }
            ],
        }
        pack = asyncio.run(build_pack(_in_memory(rows, real), KEY, True))
        section = sections_of(pack)["threat_exposures"]
        self.assertEqual(
            sorted(
                (row["exposure_fact_id"], row["exploitation_state"], row["found_on"])
                for row in section["rows"]
            ),
            sorted(
                [
                    *(
                        (row["exposure_fact_id"], row["exploitation_state"], ON_ELEMENT)
                        for row in payments
                    ),
                    *((row["exposure_fact_id"], "Suspected", ON_RESOURCE) for row in ledger),
                ]
            ),
        )
        self.assertEqual(
            {row["exploitation_state"] for row in section["rows"]},
            {"Confirmed", "Reported", "Suspected"},
        )
        # An exposure of another entity of the estate is not in the pack.
        text = json.dumps(pack, default=str)
        shown = {row["exposure_fact_id"] for row in section["rows"]}
        for row in held:
            if row["exposure_fact_id"] not in shown:
                self.assertNotIn(str(row["exposure_fact_id"]), text)
        without = asyncio.run(build_pack(_in_memory(rows, real), KEY, False))
        self.assertEqual(sections_of(without)["threat_exposures"]["state"], "withheld")
        self.assertNotIn(str(payments[0]["exposure_fact_id"]), json.dumps(without, default=str))


class TestARiskTiedWithAnotherReferenceType(unittest.TestCase):
    """The engine writes the tie of a risk with the reference type it is set
    to (``ardoq_reference_type_connects``). A run set to another type gives
    the same risk and the same tie."""

    def test_the_run_wrote_the_tie_with_the_type_it_was_set_to(self) -> None:
        run = the_run_with_another_reference_type()
        found = FoundByIds(run)
        (risk,) = found.risks
        types = {
            row["relationship_type"]
            for row in run.gold(RELATIONSHIPS)
            if row["source_enterprise_entity_id"] == risk
        }
        self.assertEqual(types, {OTHER_TIE})
        default = {
            row["relationship_type"]
            for row in the_run().gold(RELATIONSHIPS)
            if row["source_enterprise_entity_id"] in found_by_ids().risks
        }
        self.assertEqual(default, {"Connects"})

    def test_the_risk_and_its_tie_are_in_the_pack_all_the_same(self) -> None:
        run = the_run_with_another_reference_type()
        sections = sections_of(pack_of(run))
        usual = sections_of(the_pack())
        (risk,) = sections["declared_risks"]["rows"]
        self.assertEqual(risk["canonical_name"], "RISK-0301")
        (link,) = sections["risk_links"]["rows"]
        self.assertEqual(
            (link["relationship_type"], link["source_enterprise_entity_id"], link["found_on"]),
            (OTHER_TIE, risk["enterprise_entity_id"], ON_ELEMENT),
        )
        (usual_link,) = usual["risk_links"]["rows"]
        self.assertEqual(
            link["target_enterprise_entity_id"], usual_link["target_enterprise_entity_id"]
        )
        self.assertEqual(
            [row["enterprise_entity_id"] for row in sections["declared_risks"]["rows"]],
            [row["enterprise_entity_id"] for row in usual["declared_risks"]["rows"]],
        )
        (searched,) = sections["declared_risks"]["searched_by"]
        self.assertEqual(
            (searched["ids"], searched["state"], searched["count"]), ("risks", "complete", 1)
        )
        # The ties were looked for from every risk of the estate and from
        # nothing else, and no entity that is tied and is no risk is taken
        # for one.
        found = FoundByIds(run)
        by_set = {entry["ids"]: entry for entry in sections["risk_links"]["searched_by"]}
        self.assertEqual(
            (by_set["estate_risks"]["state"], by_set["estate_risks"]["count"]),
            ("complete", len(found.estate_risks)),
        )
        self.assertGreater(len(found.tied - found.estate_risks), 0)


def _threat_model() -> Dict[str, List[Any]]:
    """A design element that declares the component of a threat model that
    models it, and the model: a project of two components, one with a threat
    and a countermeasure and one, which no design declares, with a threat."""

    def of_model(
        record: str, name: str, depth: int, kind: str, parent: Optional[str], reference: str
    ) -> ResourceNode:
        return ResourceNode(
            id=record,
            name=name,
            depth=depth,
            source="IriusRisk",
            parent_id=parent,
            resource_type=kind,
            extra_fields={"reference_id": reference},
        )

    project, declared, other = (
        "iriusrisk-project-p1",
        "iriusrisk-component-c1",
        "iriusrisk-component-c2",
    )
    return {
        "ArchitectureAsCode": [
            {
                "id": "aac-ledger",
                "name": "Ledger Database",
                "resource_type": "database",
                "threatModelComponents": [{"project": "pay", "component": "ledger-db"}],
            }
        ],
        "IriusRisk": [
            of_model(project, "Payments model", 0, "IriusRiskProject", None, "pay"),
            of_model(declared, "Ledger", 1, "IriusRiskComponent", project, "ledger-db"),
            of_model(other, "Gateway", 1, "IriusRiskComponent", project, "gateway"),
            of_model("iriusrisk-threats-t1", "Tampering", 2, "IriusRiskThreat", declared, "t1"),
            of_model(
                "iriusrisk-countermeasures-m1",
                "Sign the entries",
                2,
                "IriusRiskCountermeasure",
                declared,
                "m1",
            ),
            of_model("iriusrisk-threats-t2", "Spoofing", 2, "IriusRiskThreat", other, "t2"),
        ],
    }


class TestTheThreatModelOfADesignElement(unittest.TestCase):
    """The entity and the relationship views are the pipeline's own, of a run
    of the estate of ``_threat_model``; only which entity is an application's
    design element is stated here, as its coverage and components rows."""

    APPLICATION = "ENT-00000000000000aa"

    def pack(self, link_rule: bool, restricted: bool = False) -> Tuple[AssetScenario, Any]:
        registry = (
            RegistryManager.merged_match({CROSS_WORKSPACE_LINK: {"enabled": True}})
            if link_rule
            else None
        )
        scenario = AssetScenario(registry)
        scenario.sync(0, _threat_model())
        client = cast(SqlWarehouseClient, scenario.warehouse)
        real = UnityCatalogData(client, "arch.read_model", f"arch.{ASSET_SCHEMAS.gold}")
        rows = {
            "review_coverage": [
                {
                    "application_enterprise_entity_id": self.APPLICATION,
                    "application_key": KEY,
                    "review_area": "composition",
                    "coverage_status": "Answered",
                }
            ],
            "components": [
                {
                    "application_enterprise_entity_id": self.APPLICATION,
                    "element_enterprise_entity_id": scenario.entity(
                        "ArchitectureAsCode", "aac-ledger"
                    ),
                }
            ],
        }
        reader = _in_memory(rows, real, (ENTITIES, RELATIONSHIPS))
        return scenario, asyncio.run(build_pack(reader, KEY, restricted))

    def test_with_the_link_rule_on_the_threats_of_the_component_are_found(self) -> None:
        scenario, pack = self.pack(link_rule=True)
        element = scenario.entity("ArchitectureAsCode", "aac-ledger")
        # The pipeline made the element and the component it declares one entity.
        self.assertEqual(element, scenario.entity("IriusRisk", "iriusrisk-component-c1"))
        sections = sections_of(pack)
        self.assertEqual(
            sorted(
                (row["canonical_name"], row["entity_type"], row["contributing_sources"])
                for row in sections["threat_model"]["rows"]
            ),
            [
                ("Sign the entries", "iriusriskcountermeasure", ["IriusRisk"]),
                ("Tampering", "iriusriskthreat", ["IriusRisk"]),
            ],
        )
        threats = {row["enterprise_entity_id"] for row in sections["threat_model"]["rows"]}
        self.assertEqual(
            threats,
            {
                scenario.entity("IriusRisk", "iriusrisk-threats-t1"),
                scenario.entity("IriusRisk", "iriusrisk-countermeasures-m1"),
            },
        )
        self.assertEqual(
            {
                (
                    row["relationship_type"],
                    row["source_enterprise_entity_id"],
                    row["target_enterprise_entity_id"],
                )
                for row in sections["threat_model_links"]["rows"]
            },
            {(CONTAINS, element, threat) for threat in threats},
        )
        # The threat of the component no design declares, the project and the
        # components are of no application.
        text = json.dumps(pack, default=str)
        for record in ("iriusrisk-threats-t2", "iriusrisk-project-p1", "iriusrisk-component-c2"):
            self.assertNotIn(scenario.entity("IriusRisk", record), text)
        self.assertNotIn("Spoofing", text)
        # It is read for a caller without the scope, as the entities are, and
        # with no attribute only that scope reads.
        self.assertEqual(pack["withheld"][0]["requires"], "intel.read")
        self.assertNotIn("threat_model", [entry["section"] for entry in pack["withheld"]])

    def test_with_the_link_rule_off_no_threat_is_tied_and_the_pack_says_why(self) -> None:
        scenario, pack = self.pack(link_rule=False)
        self.assertNotEqual(
            scenario.entity("ArchitectureAsCode", "aac-ledger"),
            scenario.entity("IriusRisk", "iriusrisk-component-c1"),
        )
        sections = sections_of(pack)
        self.assertEqual(sections["threat_model"]["rows"], [])
        self.assertEqual(sections["threat_model_links"]["rows"], [])
        self.assertIn("CROSS_WORKSPACE_LINK", sections["threat_model"]["empty_means"])
        text = json.dumps(pack, default=str)
        self.assertNotIn("Tampering", text)
        self.assertNotIn(scenario.entity("IriusRisk", "iriusrisk-threats-t1"), text)
        # The rule is off unless a registry turns it on.
        defaults = RegistryManager.DEFAULT_CANONICAL_MATCH_REGISTRY
        self.assertFalse(defaults[CROSS_WORKSPACE_LINK]["enabled"])


if __name__ == "__main__":
    unittest.main()
