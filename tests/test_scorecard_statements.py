"""The statements of the views of scorecards and product capabilities over rows
written by hand (ADR 0090): what a source can leave blank, a record two sources
hold, an application that is gone or merged, and more resources than a row names.
The estates of the other tests never hold these together."""

import json
import unittest
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from _fakewarehouse import connect, flat_relation_name, for_duckdb

from ardoq_sync.architecture.scorecard_fields import NIST_NOT_ASSESSED, WAF_NOT_ASSESSED
from ardoq_sync.canonical import scorecard_capability_sql as sql
from ardoq_sync.canonical import scorecard_capability_views as views
from ardoq_sync.canonical.cleanse_tables import batch_log_table, clean_table
from ardoq_sync.canonical.gold_reconciliation import VIEW_ENTITY_CURRENT
from ardoq_sync.canonical.hosting_exposure_sql import NOT_REPORTED
from ardoq_sync.canonical.hosting_exposure_views import VIEW_HOSTING_CURRENT
from ardoq_sync.canonical.identity_resolution import XREF_TABLE
from ardoq_sync.canonical.layout import ACTIVE, SOURCE_TABLE_TOKENS, CanonicalSchemas
from ardoq_sync.canonical.statements import quoted
from ardoq_sync.csdm import BUSINESS_APPLICATION

SCHEMAS = CanonicalSchemas()
SCORES = "ArchitectureScorecard"
APPLICATION, KEY = "app-1", "APM00871"
OLD, NEW = "20261228T060000Z-a", "20261229T060000Z-b"
BUCKET = "aws-s3-bucket"
Row = Dict[str, Any]


class Tables:
    """The tables the statements read, each with only the columns they name."""

    def __init__(self) -> None:
        self.db = connect()
        clean = (
            "source_system VARCHAR, source_record_id VARCHAR, parent_source_record_id VARCHAR, "
            "natural_name VARCHAR, entity_type VARCHAR, attributes_json VARCHAR, "
            "_ingest_batch_id VARCHAR"
        )
        self.create(
            batch_log_table("arch", SCHEMAS),
            "kind VARCHAR, source_system VARCHAR, _ingest_batch_id VARCHAR",
        )
        for source in (SCORES, *sql.CAPABILITY_SOURCES):
            self.create(self.clean(source), clean)
        self.entities = quoted("arch", SCHEMAS.gold, VIEW_ENTITY_CURRENT)
        self.create(
            self.entities,
            "enterprise_entity_id VARCHAR, current_enterprise_entity_id VARCHAR, "
            "current_record_status VARCHAR, dog_tag_apm VARCHAR, csdm_class VARCHAR",
        )
        self.xref = quoted("arch", SCHEMAS.silver_canonical, XREF_TABLE)
        self.create(
            self.xref,
            "enterprise_entity_id VARCHAR, source_system VARCHAR, source_record_id VARCHAR",
        )
        self.hosting = quoted("arch", SCHEMAS.gold, VIEW_HOSTING_CURRENT)
        self.create(
            self.hosting,
            "application_enterprise_entity_id VARCHAR, resource_enterprise_entity_id VARCHAR, "
            "provider VARCHAR, resource_type VARCHAR, last_seen_batch_id VARCHAR",
        )
        self.application(APPLICATION)

    def close(self) -> None:
        self.db.close()

    @staticmethod
    def clean(source: str) -> str:
        return clean_table("arch", SCHEMAS, SOURCE_TABLE_TOKENS[source])

    def create(self, name: str, columns: str) -> None:
        self.db.execute(f'CREATE TABLE "{flat_relation_name(name)}" ({columns})')

    def add(self, name: str, *values: Optional[str]) -> None:
        marks = ", ".join("?" for _ in values)
        self.db.execute(
            f'INSERT INTO "{flat_relation_name(name)}" VALUES ({marks})',  # noqa: S608
            list(values),
        )

    def application(
        self,
        name: str,
        key: str = KEY,
        status: str = ACTIVE,
        current: Optional[str] = None,
        csdm: str = BUSINESS_APPLICATION,
    ) -> None:
        self.add(self.entities, name, current or name, status, key, csdm)

    def record(
        self,
        source: str,
        name: str,
        fields: Mapping[str, Any],
        kind: str = BUCKET,
        parent: Optional[str] = None,
        natural: Optional[str] = None,
        batch: str = NEW,
    ) -> None:
        document = json.dumps({"extra_fields": fields})
        self.add(self.clean(source), source, name, parent, natural, kind, document, batch)

    def scorecard(self, name: str = "card", key: str = KEY, **fields: Any) -> None:
        self.record(SCORES, name, {"dog_tag_apm": key, **fields}, "applicationscorecard")

    def resource(
        self,
        name: str,
        in_use: Optional[Sequence[str]] = None,
        looked_for: Optional[Sequence[str]] = ("versioning",),
        source: str = "AWS",
        natural: Optional[str] = None,
        provider: str = "AWS",
        batch: str = NEW,
        kind: str = BUCKET,
    ) -> None:
        """A resource the application runs on, with what its record states."""
        fields = {
            name: value
            for name, value in (
                ("product_capabilities", in_use),
                ("product_capabilities_looked_for", looked_for),
            )
            if value is not None
        }
        self.record(source, name, fields, kind, natural=natural, batch=batch)
        self.add(self.xref, name, source, name)
        self.add(self.hosting, APPLICATION, name, provider, kind, batch)

    def rows(self, view: str) -> List[Row]:
        body = views.view_bodies("arch", SCHEMAS)[view]
        found = self.db.execute(for_duckdb(body))
        names = [column[0] for column in found.description or ()]
        return [dict(zip(names, row, strict=True)) for row in found.fetchall()]


class StatementCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tables = Tables()
        self.addCleanup(self.tables.close)

    def cards(self) -> List[Row]:
        return self.tables.rows(sql.VIEW_APPLICATION_SCORECARDS_CURRENT)

    def failed(self) -> List[Row]:
        return self.tables.rows(sql.VIEW_APPLICATION_SCORECARD_FINDINGS_CURRENT)

    def capabilities(self) -> List[Row]:
        return self.tables.rows(sql.VIEW_APPLICATION_PRODUCT_CAPABILITIES_CURRENT)

    def only(self, rows: Sequence[Row]) -> Row:
        self.assertEqual(len(rows), 1, rows)
        return rows[0]


class TestScorecards(StatementCase):
    def test_a_blank_text_and_an_empty_list_are_no_value(self) -> None:
        self.tables.scorecard(scorecard_scored_at="  ")
        self.tables.record(
            SCORES,
            "card-rel-02",
            {"scorecard_remediation": " ", "scorecard_failing_sample": []},
            "scorecardfinding",
            parent="card",
        )
        self.assertIsNone(self.only(self.cards())["scored_at"])
        failed = self.only(self.failed())
        self.assertEqual((failed["remediation"], failed["failing_sample"]), (None, None))

    def test_only_a_record_of_the_type_is_a_scorecard(self) -> None:
        self.tables.scorecard()
        self.tables.record(SCORES, "other", {"dog_tag_apm": KEY}, "teamscorecard")
        self.tables.record(SCORES, "untyped", {"dog_tag_apm": KEY}, "")
        self.only(self.cards())

    def test_a_rule_under_no_scorecard_is_no_row(self) -> None:
        self.tables.scorecard()
        self.tables.record(SCORES, "lost", {}, "scorecardfinding", parent="another")
        self.assertEqual(self.failed(), [])

    def tie(self) -> Tuple[Any, Any]:
        row = self.only(self.cards())
        return row["application_enterprise_entity_id"], row["scorecard_tie"]

    def test_an_application_that_is_gone_or_merged_away_holds_no_scorecard(self) -> None:
        self.tables.scorecard()
        self.tables.application("app-gone", status="RETIRED")
        self.tables.application("app-merged", current=APPLICATION)
        self.tables.application("part", csdm="cmdb_ci_service")
        self.assertEqual(self.tie(), (APPLICATION, sql.TIED))

    def test_a_key_two_applications_hold_is_tied_to_several(self) -> None:
        self.tables.scorecard()
        self.tables.record(
            SCORES, "card-rel-02", {"scorecard_rule_id": "REL-02"}, "scorecardfinding", "card"
        )
        self.tables.application("app-2")
        self.tables.application("app-3", key="APM00872")
        for rows in (self.cards(), self.failed()):
            self.assertEqual(
                {(row["application_enterprise_entity_id"], row["scorecard_tie"]) for row in rows},
                {(APPLICATION, "Tied to several"), ("app-2", "Tied to several")},
            )
        self.assertEqual(sql.SCORECARD_TIES, ("Tied", "Tied to several", sql.UNTIED))

    def scored(self) -> Dict[str, Tuple[Any, ...]]:
        """What the scoring answers of each application, over the views themselves."""
        view = quoted("arch", SCHEMAS.gold, sql.VIEW_APPLICATION_SCORECARDS_CURRENT)
        body = for_duckdb(
            views.view_bodies("arch", SCHEMAS)[sql.VIEW_APPLICATION_SCORECARDS_CURRENT]
        )
        self.tables.db.execute(f'CREATE OR REPLACE VIEW "{flat_relation_name(view)}" AS {body}')
        statement = (
            "WITH applications AS (SELECT DISTINCT enterprise_entity_id AS application_id "  # noqa: S608
            f"FROM {self.tables.entities}), "
            "batches AS (SELECT kind, source_system, max(_ingest_batch_id) AS batch_id "
            f"FROM {batch_log_table('arch', SCHEMAS)} GROUP BY kind, source_system), "
            "newest AS (SELECT kind, max(batch_id) AS batch_id FROM batches GROUP BY kind) "
            "SELECT application_id, was_scored, has_scorecard, has_judged, has_unassessed "
            f"FROM ({sql.scored_applications('arch', SCHEMAS)}) _s"
        )
        return {
            row[0]: tuple(row[1:])
            for row in self.tables.db.execute(for_duckdb(statement)).fetchall()
        }

    def logged(self, source: str, batch: str, kind: str = "records") -> None:
        self.tables.add(batch_log_table("arch", SCHEMAS), kind, source, batch)

    def test_a_scorecard_no_rule_was_judged_for_is_no_answer(self) -> None:
        self.logged(SCORES, NEW)
        cases: List[Tuple[Dict[str, Any], Tuple[int, int]]] = [
            ({"scorecard_rules_passed": 1, "scorecard_rules_failed": 0}, (1, 0)),
            ({"scorecard_rules_passed": 0, "scorecard_rules_failed": 1}, (1, 0)),
            ({"scorecard_rules_passed": 0, "scorecard_rules_failed": 0}, (0, 0)),
            ({}, (0, 0)),
            ({"scorecard_rules_passed": 1, WAF_NOT_ASSESSED: ["Reliability"]}, (1, 1)),
            ({"scorecard_rules_passed": 1, NIST_NOT_ASSESSED: ["Constrain"]}, (1, 1)),
            ({"scorecard_rules_passed": 1, NIST_NOT_ASSESSED: []}, (1, 0)),
        ]
        for number, (fields, wanted) in enumerate(cases):
            name, key = f"app-n{number}", f"APM0090{number}"
            self.tables.application(name, key=key)
            self.tables.scorecard(f"card-{number}", key=key, **fields)
            with self.subTest(fields=fields):
                self.assertEqual(self.scored()[name], (1, 1, *wanted))

    def test_only_a_scoring_of_the_newest_run_says_what_it_did_not_score(self) -> None:
        for source, batch, kind, wanted in (
            ("AWS", OLD, "records", 0),
            (SCORES, OLD, "records", 1),
            # A run that did not score, and one that read costs alone.
            ("AWS", NEW, "records", 0),
            (SCORES, NEW, "finops", 0),
            (SCORES, NEW, "records", 1),
        ):
            self.logged(source, batch, kind)
            with self.subTest(source=source, batch=batch, kind=kind):
                self.assertEqual(self.scored()[APPLICATION], (wanted, 0, None, None))

    def test_a_key_only_a_former_application_held_ties_nothing(self) -> None:
        self.tables.scorecard(key="APM00872")
        self.tables.application("app-gone", key="APM00872", status="RETIRED")
        self.assertEqual(self.tie(), (None, sql.UNTIED))


class TestCapabilities(StatementCase):
    def test_a_resource_no_source_reports_was_not_looked_at(self) -> None:
        """A design that names where it runs: hosting is known, its set-up is not."""
        self.tables.add(
            self.tables.hosting, APPLICATION, "node", NOT_REPORTED, "deploymentnode", NEW
        )
        row = self.only(self.capabilities())
        self.assertEqual(
            (row["provider"], row["capability_state"], row["resources_not_looked_for"]),
            (NOT_REPORTED, "Not looked for", 1),
        )

    def test_only_what_was_looked_at_was_observed(self) -> None:
        self.tables.resource("a", [])
        self.tables.resource("b", looked_for=None)
        self.assertEqual(
            {row["capability"]: row["basis"] for row in self.capabilities()},
            {"versioning": "observed", None: NOT_REPORTED},
        )

    def test_two_resources_of_one_name_show_once_and_count_twice(self) -> None:
        for name in ("a", "b"):
            self.tables.resource(name, [], natural="logs")
        row = self.only(self.capabilities())
        self.assertEqual((row["resources_without"], row["resources_not_in_use"]), ("logs", 2))
        self.assertIn("different names", views._CAPABILITY_COMMENTS["resources_without"])

    def test_two_sources_with_one_record_id_are_two_records(self) -> None:
        self.tables.resource("shared", [])
        self.tables.record(
            "Azure",
            "shared",
            {
                "product_capabilities": ["versioning"],
                "product_capabilities_looked_for": ["versioning"],
            },
        )
        row = self.only(self.capabilities())
        self.assertEqual((row["capability_state"], row["resources_not_in_use"]), ("Not in use", 1))

    def test_one_thing_two_sources_hold_counts_once_and_in_use_where_either_says_so(self) -> None:
        self.tables.resource("vm", [], natural="b-name", batch=OLD)
        self.tables.record(
            "VMware",
            "guest",
            {
                "product_capabilities": ["versioning"],
                "product_capabilities_looked_for": ["versioning", "hot-add"],
            },
            natural="a-name",
            batch=NEW,
        )
        self.tables.add(self.tables.xref, "vm", "VMware", "guest")
        rows = {row["capability"]: row for row in self.capabilities()}
        self.assertEqual(set(rows), {"versioning", "hot-add"})
        both = rows["versioning"]
        self.assertEqual((both["resources_in_use"], both["resources_not_in_use"]), (1, 0))
        # The older of the two readings is the one the row can vouch for.
        self.assertEqual(both["batch_id"], OLD)
        self.assertEqual(rows["hot-add"]["resources_without"], "a-name")

    def test_one_thing_two_sources_name_is_named_once(self) -> None:
        self.tables.resource("vm", [], natural="b-name")
        self.tables.record(
            "VMware",
            "guest",
            {"product_capabilities": [], "product_capabilities_looked_for": ["versioning"]},
            natural="a-name",
        )
        self.tables.add(self.tables.xref, "vm", "VMware", "guest")
        self.assertEqual(self.only(self.capabilities())["resources_without"], "a-name")

    def test_a_record_that_states_no_list_in_use_uses_none_of_what_was_looked_for(self) -> None:
        self.tables.resource("a", None)
        row = self.only(self.capabilities())
        self.assertEqual((row["capability_state"], row["resources_not_in_use"]), ("Not in use", 1))

    def test_a_row_names_the_first_twenty_in_order_and_an_unnamed_one_by_its_id(self) -> None:
        for number in reversed(range(25)):
            self.tables.resource(f"r{number:02}", [], natural=f"n{number:02}" if number else None)
        row = self.only(self.capabilities())
        self.assertEqual(row["resources_not_in_use"], 25)
        names = [f"n{number:02}" for number in range(1, 21)]
        self.assertEqual(row["resources_without"], ", ".join(names))
        self.assertEqual(sql.MAX_WITHOUT, 20)

    def test_a_resource_without_a_name_is_named_by_its_id(self) -> None:
        self.tables.resource("r1", [])
        self.assertEqual(self.only(self.capabilities())["resources_without"], "r1")

    def test_the_resources_nobody_looked_at_are_counted_from_the_oldest_reading(self) -> None:
        self.tables.resource("a", looked_for=None, batch=OLD)
        self.tables.resource("b", looked_for=None, batch=NEW)
        row = self.only(self.capabilities())
        self.assertEqual((row["capability"], row["capability_state"]), (None, "Not looked for"))
        self.assertEqual((row["resources_not_looked_for"], row["batch_id"]), (2, OLD))

    def test_a_row_is_as_old_as_the_oldest_record_it_counts(self) -> None:
        self.tables.resource("a", [], batch=NEW)
        self.tables.resource("b", [], source="Azure", batch=OLD)
        row = self.only(self.capabilities())
        self.assertEqual((row["resources_not_in_use"], row["batch_id"]), (2, OLD))

    def test_a_resource_two_links_name_is_counted_once(self) -> None:
        self.tables.resource("a", [])
        self.tables.add(self.tables.hosting, APPLICATION, "a", "AWS", "zz-other-kind", OLD)
        row = self.only(self.capabilities())
        self.assertEqual((row["resource_type"], row["resources_not_in_use"]), (BUCKET, 1))


if __name__ == "__main__":
    unittest.main()
