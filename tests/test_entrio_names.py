"""Name keys, the portfolio file, the override file, the answers and the vendor
profile of the Entrio name exchange (ADR 0059)."""

import csv
import datetime as dt
import io
import json
import os
import tempfile
import unittest
from typing import Any, Dict, List

from _fake_entrio import ALERTS, CLEAN_NAMES, COMPANY, VERSIONS

from ardoq_sync.entrio import answers as book
from ardoq_sync.entrio import history, lifecycle
from ardoq_sync.entrio import vendor_profile as profiles
from ardoq_sync.entrio.names import (
    KIND_APPLICATION,
    KIND_DISCOVERY,
    KIND_PRODUCT,
    KIND_VENDOR,
    NOT_REPORTED,
    clean,
    fold,
    name_key,
)
from ardoq_sync.entrio.overrides import MAX_OVERRIDES, load_overrides, parse_overrides
from ardoq_sync.entrio.portfolio import (
    COLUMNS,
    PortfolioRow,
    PortfolioTooLarge,
    as_handed,
    build_export,
    neutralised,
    rows_from_view,
    sent_rows,
)
from ardoq_sync.entrio.settings import (
    EntrioEnrichmentSettings,
    entrio_enrichment_settings,
)
from ardoq_sync.settings_sources import EnvironmentSettings
from ardoq_sync.utils.exceptions import ConfigurationError

NOW = "2026-12-20T00:00:00Z"
LATER = "2026-12-21T00:00:00Z"
LOADRUNNER = PortfolioRow(KIND_PRODUCT, "MICRO FOCUS LLC", "LoadRunner", "12.6")
JIRA = PortfolioRow(KIND_APPLICATION, "Atlassian", "JIRA", "", "COTS")
PAYMENTS = PortfolioRow(KIND_APPLICATION, "", "Payments Hub", "", "In-House")
MICRO_FOCUS = PortfolioRow(KIND_VENDOR, "MICRO FOCUS LLC", "", of_kinds=(KIND_PRODUCT,))
PORTFOLIO = [LOADRUNNER, JIRA, PAYMENTS, MICRO_FOCUS]


class TestNames(unittest.TestCase):
    def test_spellings_that_differ_in_case_or_spacing_are_one_name(self) -> None:
        self.assertEqual(clean("  Micro   Focus\tLLC "), "Micro Focus LLC")
        self.assertEqual(fold("MICRO  focus"), "micro focus")
        self.assertEqual(
            name_key(KIND_PRODUCT, "Micro Focus", "LoadRunner"),
            name_key(KIND_PRODUCT, " MICRO  FOCUS ", "loadrunner"),
        )

    def test_a_key_is_opaque_and_differs_by_kind_and_by_name(self) -> None:
        key = name_key(KIND_PRODUCT, "Atlassian", "JIRA")
        self.assertRegex(key, r"^[0-9a-f]{32}$")
        self.assertNotEqual(key, name_key(KIND_APPLICATION, "Atlassian", "JIRA"))
        self.assertNotEqual(key, name_key(KIND_PRODUCT, "AtlassianJ", "IRA"))

    def test_what_is_not_text_is_no_name(self) -> None:
        self.assertEqual(clean(None), "")
        self.assertEqual(clean(7), "")


class TestSettings(unittest.TestCase):
    def parse(self, **values: str) -> EntrioEnrichmentSettings:
        return entrio_enrichment_settings(EnvironmentSettings(values))

    def test_unset_nothing_is_sent_asked_or_written(self) -> None:
        settings = self.parse()
        self.assertEqual((settings.transport, settings.answers), ("none", "none"))
        self.assertEqual(settings.write_back_mode, "dry_run")
        self.assertEqual(
            settings.names_sent, (KIND_VENDOR, KIND_PRODUCT, KIND_APPLICATION, KIND_DISCOVERY)
        )

    def test_a_portfolio_cannot_be_sent_by_api(self) -> None:
        with self.assertRaisesRegex(ConfigurationError, "no call that accepts a portfolio"):
            self.parse(ENTRIO_PORTFOLIO_TRANSPORT="api")

    def test_a_value_that_is_not_understood_is_refused(self) -> None:
        for key, value in (
            ("ENTRIO_PORTFOLIO_TRANSPORT", "ftp"),
            ("ENTRIO_ANSWERS", "yes"),
            ("ENTRIO_NAMES_SENT", "vendor,people"),
            ("ENTRIO_NAMES_SENT", ","),
            ("ENTRIO_NAME_OVERRIDES_PATH", "relative/file.json"),
            ("ENTRIO_NAME_OVERRIDES_PATH", "/a/../b.json"),
            ("SERVICENOW_WRITE_BACK_MODE", "force"),
            ("SERVICENOW_WRITE_BACK_STAGING_TABLE", "u_stage; drop"),
        ):
            with self.subTest(key=key, value=value):
                with self.assertRaises(ConfigurationError):
                    self.parse(**{key: value})

    def test_applying_needs_a_staging_table(self) -> None:
        with self.assertRaisesRegex(ConfigurationError, "STAGING_TABLE"):
            self.parse(SERVICENOW_WRITE_BACK_MODE="apply")
        settings = self.parse(
            SERVICENOW_WRITE_BACK_MODE="apply", SERVICENOW_WRITE_BACK_STAGING_TABLE="u_names"
        )
        self.assertEqual(settings.write_back_staging_table, "u_names")

    def test_the_kinds_sent_can_leave_applications_out(self) -> None:
        self.assertEqual(
            self.parse(ENTRIO_NAMES_SENT="Vendor, product").names_sent, (KIND_VENDOR, KIND_PRODUCT)
        )


class TestPortfolio(unittest.TestCase):
    def test_view_rows_become_one_row_a_key_in_key_order(self) -> None:
        held: List[Dict[str, Any]] = [
            {"name_kind": "product", "vendor_name": "Atlassian", "product_name": "JIRA"},
            {"name_kind": "product", "vendor_name": "ATLASSIAN", "product_name": "jira"},
            {"name_kind": "vendor", "vendor_name": "Atlassian", "product_name": ""},
            {"name_kind": "person", "vendor_name": "A Person", "product_name": ""},
            {"name_kind": "product", "vendor_name": None, "product_name": None},
        ]
        rows = rows_from_view(held)
        self.assertEqual(len(rows), 2)
        self.assertEqual([row.key for row in rows], sorted(row.key for row in rows))
        self.assertEqual(rows, rows_from_view(reversed(held)))
        # Of two spellings the first in the order of their text, not the first read.
        self.assertEqual(rows[1].vendor, "ATLASSIAN")

    def test_a_vendor_says_which_kinds_of_record_name_it(self) -> None:
        held: List[Dict[str, Any]] = [
            {"name_kind": "vendor", "vendor_name": "Atlassian", "record_kinds": "application;"},
            {"name_kind": "vendor", "vendor_name": "ATLASSIAN", "record_kinds": "Product; "},
            {"name_kind": "product", "vendor_name": "A", "product_name": "B", "record_kinds": "x;"},
        ]
        for rows in (rows_from_view(held), rows_from_view(reversed(held))):
            by_kind = {row.kind: row.of_kinds for row in rows}
            self.assertEqual(by_kind, {"vendor": ("application", "product"), "product": ()})

    def test_a_portfolio_over_the_bound_is_refused(self) -> None:
        from unittest.mock import patch

        held = [
            {"name_kind": "vendor", "vendor_name": f"v{n}", "product_name": ""} for n in range(3)
        ]
        with patch("ardoq_sync.entrio.portfolio.MAX_PORTFOLIO_ROWS", 2):
            with self.assertRaises(PortfolioTooLarge):
                rows_from_view(held)

    def test_only_the_kinds_let_out_are_sent(self) -> None:
        self.assertEqual(sent_rows(PORTFOLIO, (KIND_PRODUCT,)), [LOADRUNNER])
        self.assertEqual(
            sent_rows(PORTFOLIO, (KIND_VENDOR, KIND_PRODUCT)), [LOADRUNNER, MICRO_FOCUS]
        )

    def test_a_vendor_no_kind_of_record_is_known_to_name_does_not_leave(self) -> None:
        unnamed = PortfolioRow(KIND_VENDOR, "Atlassian", "")
        self.assertEqual(sent_rows([unnamed, MICRO_FOCUS], (KIND_VENDOR,)), [])
        every = (KIND_VENDOR, KIND_PRODUCT, KIND_APPLICATION)
        self.assertEqual(sent_rows([unnamed, MICRO_FOCUS], every), [MICRO_FOCUS])

    def test_a_vendor_leaves_only_with_a_kind_of_record_that_names_it(self) -> None:
        of_apps = PortfolioRow(KIND_VENDOR, "Atlassian", "", of_kinds=(KIND_APPLICATION,))
        of_both = PortfolioRow(
            KIND_VENDOR, "Microsoft", "", of_kinds=(KIND_APPLICATION, KIND_PRODUCT)
        )
        rows = [of_apps, of_both, LOADRUNNER, JIRA]
        self.assertEqual(
            sent_rows(rows, (KIND_VENDOR, KIND_PRODUCT, KIND_DISCOVERY)), [of_both, LOADRUNNER]
        )
        self.assertEqual(sent_rows(rows, (KIND_VENDOR,)), [])
        self.assertEqual(sent_rows(rows, (KIND_VENDOR, KIND_APPLICATION)), [of_apps, of_both, JIRA])
        self.assertEqual(sent_rows(rows, (KIND_APPLICATION, KIND_PRODUCT)), [LOADRUNNER, JIRA])

    def test_the_file_is_quoted_csv_named_by_its_hash_with_a_manifest(self) -> None:
        export = build_export(PORTFOLIO)
        lines = export.csv_text.splitlines()
        self.assertTrue(all(line.startswith('"') and line.endswith('"') for line in lines))
        read = list(csv.DictReader(io.StringIO(export.csv_text)))
        self.assertEqual(tuple(read[0]), COLUMNS)
        self.assertEqual(read[0]["originalID"], LOADRUNNER.key)
        self.assertEqual(read[2], {**read[2], "kind": "application", "sourcing": "In-House"})
        manifest = json.loads(export.manifest_text)
        self.assertEqual(manifest["sha256"], export.sha256)
        self.assertEqual(manifest["rows"], 4)
        self.assertEqual(
            manifest["rowsByKind"],
            {"vendor": 1, "product": 1, "application": 2, "discovery": 0},
        )
        self.assertIn(export.sha256[:16], export.csv_name)
        self.assertEqual(build_export(PORTFOLIO), export)

    def test_a_cell_a_spreadsheet_would_run_is_neutralised(self) -> None:
        export = build_export([PortfolioRow(KIND_VENDOR, "=cmd|' /C calc'!A0", "")])
        (read,) = list(csv.DictReader(io.StringIO(export.csv_text)))
        self.assertEqual(read["originalName"], "'=cmd|' /C calc'!A0")

    def test_a_name_entrio_gives_back_is_read_as_it_was_before_it_was_neutralised(self) -> None:
        for name in ("@RISK", "=1+1", "+plus", "-dash", "Plain", "'quoted", "'"):
            with self.subTest(name=name):
                self.assertEqual(as_handed(neutralised(name)), name)
        # Only the one apostrophe the file adds is taken away.
        self.assertEqual(as_handed("''=1"), "''=1")
        self.assertEqual(as_handed("'=1"), "=1")

    def test_a_name_that_itself_begins_with_an_apostrophe_is_still_matched(self) -> None:
        odd = PortfolioRow(KIND_PRODUCT, "Vendor", "'=odd")
        echoed = {
            "originalName": "Vendor",
            "originalProductName": "'=odd",
            "entrioCompanyName": "Vendor Inc",
            "entrioProductName": "Odd by Vendor Inc",
        }
        answers = book.resolve({}, [odd], {odd.key}, [echoed], NOW)
        self.assertEqual(answers[odd.key].status, book.MATCHED)
        self.assertEqual(answers[odd.key].candidates, 0)

    def test_a_name_that_starts_as_a_formula_is_matched_by_the_name_it_was(self) -> None:
        risk = PortfolioRow(KIND_PRODUCT, "Palisade", "@RISK", "8")
        echoed = {
            "originalName": "Palisade",
            "originalProductName": "'@RISK",
            "entrioCompanyName": "Lumivero",
            "entrioProductName": "@RISK by Lumivero",
        }
        answers = book.resolve({}, [risk], {risk.key}, [echoed], NOW)
        self.assertEqual(answers[risk.key].status, book.MATCHED)


class TestOverrides(unittest.TestCase):
    ROW = {
        "kind": "product",
        "vendor": "MICRO FOCUS LLC",
        "product": "LoadRunner",
        "normalisedVendor": "OpenText",
        "normalisedProduct": "OpenText LoadRunner",
        "reason": "Agreed with the CMDB owner",
    }

    def test_a_row_is_keyed_by_the_names_it_is_for(self) -> None:
        overrides = parse_overrides({"overrides": [self.ROW]})
        self.assertEqual(overrides[LOADRUNNER.key].normalised_product, "OpenText LoadRunner")

    def test_a_file_that_is_not_understood_is_refused_whole(self) -> None:
        bad: List[Any] = [
            [],
            {"overrides": {}},
            {"overrides": [], "other": 1},
            {"overrides": ["text"]},
            {"overrides": [{**self.ROW, "owner": "A Person"}]},
            {"overrides": [{**self.ROW, "kind": "person"}]},
            {"overrides": [{k: v for k, v in self.ROW.items() if k != "normalisedVendor"}]},
            {"overrides": [{**self.ROW, "vendor": "x" * 257}]},
            {"overrides": [{**self.ROW, "vendor": "", "product": " "}]},
            {"overrides": [{**self.ROW, "normalisedVendor": "", "normalisedProduct": ""}]},
            {"overrides": [self.ROW, {**self.ROW, "product": "LOADRUNNER"}]},
            {"overrides": [self.ROW] * (MAX_OVERRIDES + 1)},
        ]
        for document in bad:
            with self.subTest(document=str(document)[:60]):
                with self.assertRaises(ConfigurationError):
                    parse_overrides(document)

    def test_a_file_is_read_from_its_path_and_a_missing_one_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "overrides.json")
            with open(path, "w", encoding="utf-8") as handle:
                json.dump({"overrides": [self.ROW]}, handle)
            self.assertEqual(len(load_overrides(path)), 1)
            with self.assertRaises(ConfigurationError):
                load_overrides(os.path.join(folder, "absent.json"))
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("{not json")
            with self.assertRaises(ConfigurationError):
                load_overrides(path)


class TestAnswers(unittest.TestCase):
    def test_the_documented_answer_matches_each_name_by_its_two_names(self) -> None:
        answers = book.resolve({}, PORTFOLIO, set(), CLEAN_NAMES, NOW)
        loadrunner = answers[LOADRUNNER.key]
        self.assertEqual(
            (loadrunner.entrio_vendor, loadrunner.entrio_product, loadrunner.reason),
            ("OpenText", "OpenText Loadrunner by OpenText", "M&A; Equivalent Name"),
        )
        self.assertEqual(loadrunner.status, book.MATCHED)
        self.assertEqual(loadrunner.answered_at, NOW)
        self.assertEqual(answers[MICRO_FOCUS.key].entrio_vendor, "OpenText")
        self.assertEqual(answers[MICRO_FOCUS.key].reason, "M&A")
        self.assertEqual(answers[JIRA.key].entrio_product, "Atlassian Jira Software by Atlassian")

    def test_an_in_house_name_entrio_does_not_know_is_no_match_once_sent(self) -> None:
        answers = book.resolve({}, PORTFOLIO, {PAYMENTS.key}, CLEAN_NAMES, NOW)
        self.assertEqual(answers[PAYMENTS.key].status, book.NO_MATCH)
        unsent = book.resolve({}, PORTFOLIO, set(), CLEAN_NAMES, NOW)
        self.assertEqual(unsent[PAYMENTS.key].status, book.NOT_SENT)

    def test_without_an_answer_a_name_is_sent_or_not_and_what_was_known_is_kept(self) -> None:
        first = book.resolve({}, PORTFOLIO, {PAYMENTS.key, JIRA.key}, CLEAN_NAMES, NOW)
        later = book.resolve(first, PORTFOLIO, set(), None, "2026-12-21T00:00:00Z")
        self.assertEqual(later, first)
        fresh = book.resolve({}, PORTFOLIO, {JIRA.key}, None, NOW)
        self.assertEqual(fresh[JIRA.key].status, book.SENT)
        self.assertEqual(fresh[LOADRUNNER.key].status, book.NOT_SENT)

    def test_a_name_entrio_no_longer_holds_stops_being_matched(self) -> None:
        first = book.resolve({}, PORTFOLIO, {JIRA.key}, CLEAN_NAMES, NOW)
        later = book.resolve(first, PORTFOLIO, set(), [], "2026-12-21T00:00:00Z")
        self.assertEqual(later[JIRA.key].status, book.NO_MATCH)
        self.assertEqual(later[JIRA.key].entrio_product, "")
        self.assertEqual(later[LOADRUNNER.key].status, book.NOT_SENT)

    def test_a_name_that_left_the_portfolio_has_no_answer(self) -> None:
        first = book.resolve({}, PORTFOLIO, set(), CLEAN_NAMES, NOW)
        self.assertNotIn(JIRA.key, book.resolve(first, [LOADRUNNER], set(), CLEAN_NAMES, NOW))

    def test_the_same_rows_in_any_order_give_the_same_answers(self) -> None:
        clash = [{**CLEAN_NAMES[0], "entrioProductName": "Another Name"}, *CLEAN_NAMES]
        one = book.resolve({}, PORTFOLIO, set(), clash, NOW)
        two = book.resolve({}, PORTFOLIO, set(), list(reversed(clash)), NOW)
        self.assertEqual(one, two)

    def test_ids_are_given_to_matched_names_only(self) -> None:
        answers = book.resolve({}, PORTFOLIO, set(), CLEAN_NAMES, NOW)
        self.assertEqual(
            book.keys_without_id(answers, 10), sorted([LOADRUNNER.key, JIRA.key, MICRO_FOCUS.key])
        )
        self.assertEqual(len(book.keys_without_id(answers, 1)), 1)
        book.with_entrio_ids(
            answers,
            [
                {"orgId": JIRA.key, "entrioId": "E-100"},
                {"orgId": PAYMENTS.key, "entrioId": "E-9"},
                {"orgId": "unknown", "entrioId": "E-8"},
            ],
        )
        self.assertEqual(answers[JIRA.key].entrio_id, "E-100")
        self.assertEqual(answers[PAYMENTS.key].entrio_id, "")
        kept = book.resolve(answers, PORTFOLIO, set(), CLEAN_NAMES, NOW)
        self.assertEqual(kept[JIRA.key].entrio_id, "E-100")

    def test_an_answer_keeps_the_day_it_was_first_given_and_says_when_it_was_confirmed(
        self,
    ) -> None:
        first = book.resolve({}, PORTFOLIO, {PAYMENTS.key}, CLEAN_NAMES, NOW)
        later = book.resolve(first, PORTFOLIO, set(), CLEAN_NAMES, LATER)
        for key in (JIRA.key, PAYMENTS.key):
            self.assertEqual((later[key].answered_at, later[key].checked_at), (NOW, LATER))
            self.assertEqual(later[key].previous_product, "")

    def test_an_answer_that_changes_says_what_it_replaced_and_when(self) -> None:
        first = book.resolve({}, PORTFOLIO, {JIRA.key}, CLEAN_NAMES, NOW)
        renamed = [
            {**row, "entrioProductName": "Jira Cloud"}
            if row["originalProductName"] == "JIRA"
            else row
            for row in CLEAN_NAMES
        ]
        later = book.resolve(first, PORTFOLIO, set(), renamed, LATER)
        jira = later[JIRA.key]
        self.assertEqual((jira.entrio_product, jira.answered_at), ("Jira Cloud", LATER))
        self.assertEqual(
            (jira.previous_vendor, jira.previous_product),
            ("Atlassian", "Atlassian Jira Software by Atlassian"),
        )
        fields = book.AnswerBook(later, {}).fields(KIND_APPLICATION, "Atlassian", "JIRA")
        self.assertEqual(fields[book.ANSWERED_ON], "2026-12-21")
        self.assertEqual(fields[book.PREVIOUS_PRODUCT], "Atlassian Jira Software by Atlassian")
        gone = book.resolve(later, PORTFOLIO, set(), [], "2026-12-22T00:00:00Z")
        self.assertEqual(gone[JIRA.key].status, book.NO_MATCH)
        self.assertEqual(gone[JIRA.key].previous_product, "Jira Cloud")

    def test_only_the_names_asked_about_are_judged(self) -> None:
        first = book.resolve({}, PORTFOLIO, {JIRA.key, PAYMENTS.key}, CLEAN_NAMES, NOW)
        later = book.resolve(first, PORTFOLIO, set(), [], LATER, asked={JIRA.key})
        self.assertEqual(later[JIRA.key].status, book.NO_MATCH)
        self.assertEqual(later[LOADRUNNER.key], first[LOADRUNNER.key])
        self.assertEqual(later[PAYMENTS.key].checked_at, NOW)

    def test_the_names_longest_unconfirmed_are_asked_about_first(self) -> None:
        first = book.resolve({}, PORTFOLIO, {JIRA.key, PAYMENTS.key}, CLEAN_NAMES, NOW)
        later = book.resolve(first, PORTFOLIO, set(), CLEAN_NAMES, LATER, asked={JIRA.key})
        keys = [PAYMENTS.key, JIRA.key, "never-seen"]
        self.assertEqual(book.stalest_first(later, keys, 5), ["never-seen", PAYMENTS.key, JIRA.key])
        self.assertEqual(book.stalest_first(later, keys, 1), ["never-seen"])

    def test_a_stored_row_answers_only_for_its_own_names(self) -> None:
        answers = book.resolve({}, PORTFOLIO, set(), CLEAN_NAMES, NOW)
        row = answers[JIRA.key].to_row()
        self.assertEqual(book.answer_from_row(row), answers[JIRA.key])
        moved = book.answer_from_row({**row, "name_key": LOADRUNNER.key})
        assert moved is not None
        self.assertEqual(moved.key, JIRA.key)
        self.assertIsNone(book.answer_from_row({**row, "match_status": "Certain"}))
        self.assertIsNone(book.answer_from_row({"name_kind": "product"}))


class TestHistory(unittest.TestCase):
    def test_an_entry_is_written_when_what_entrio_says_changes_and_not_otherwise(self) -> None:
        first = book.resolve({}, PORTFOLIO, {PAYMENTS.key, JIRA.key}, CLEAN_NAMES, NOW)
        gained = history.changes({}, first, NOW)
        self.assertEqual(
            sorted(entry["name_key"] for entry in gained),
            sorted([LOADRUNNER.key, JIRA.key, MICRO_FOCUS.key, PAYMENTS.key]),
        )
        again = book.resolve(first, PORTFOLIO, set(), CLEAN_NAMES, LATER)
        self.assertEqual(history.changes(first, again, LATER), [])
        gone = book.resolve(again, [JIRA], set(), [], LATER)
        (entry,) = history.changes(again, gone, LATER)
        self.assertEqual(
            (entry["name_key"], entry["match_status"], entry["entrio_product_name"]),
            (JIRA.key, book.NO_MATCH, ""),
        )
        sent = book.resolve({}, PORTFOLIO, {JIRA.key}, None, NOW)
        self.assertEqual(history.changes({}, sent, NOW), [])

    def test_a_name_keeps_its_newest_entries_and_none_past_the_age_bound(self) -> None:
        def entry(at: str, product: str = "x") -> Dict[str, str]:
            return {
                "name_key": JIRA.key,
                "match_status": book.MATCHED,
                "entrio_product_name": product,
                "observed_at": at,
            }

        stored = [entry(f"2026-11-{day:02d}T00:00:00Z") for day in range(1, 9)]
        old = entry("2024-01-01T00:00:00Z")
        added = [entry(NOW, "newest")]
        kept = history.kept([*stored, old, {"observed_at": NOW}, entry("soon")], added, NOW)
        self.assertEqual(len(kept), history.HISTORY_PER_NAME)
        self.assertEqual(kept[-1]["entrio_product_name"], "newest")
        self.assertEqual(kept[0]["observed_at"], "2026-11-05T00:00:00Z")
        self.assertEqual(history.kept(kept, added, NOW), kept)


class TestLifecycle(unittest.TestCase):
    NOTES = {"1": "End of support expired", "2": "End of life expired"}

    def setUp(self) -> None:
        self.rows = lifecycle.version_rows(VERSIONS, self.NOTES)
        self.index = lifecycle.index(self.rows)

    def test_a_documented_row_is_kept_with_its_days_and_a_note_both_lists_agree_on(self) -> None:
        self.assertEqual(
            self.rows[0],
            {
                "product": "Microsoft SQL Server by Microsoft",
                "version": "11",
                lifecycle.ENTRIO_RELEASE: "2012-05-20",
                lifecycle.ENTRIO_END_OF_SUPPORT: "2017-07-11",
                lifecycle.ENTRIO_END_OF_LIFE: "2022-07-12",
                lifecycle.ENTRIO_DOMAIN: "Data Management",
                lifecycle.ENTRIO_NOTE: "End of life expired",
            },
        )
        # Note 7 means one thing in the parameter list and another in the 400 message.
        self.assertNotIn(lifecycle.ENTRIO_NOTE, self.rows[2])

    def test_a_row_says_when_it_was_read_and_is_stale_past_the_bound_of_an_answer(self) -> None:
        rows = lifecycle.version_rows(VERSIONS, self.NOTES, NOW)
        self.assertEqual({row[lifecycle.CHECKED_AT] for row in rows}, {NOW})
        held = lifecycle.index(rows)
        names, today = ("OpenText Loadrunner by OpenText",), dt.date(2026, 12, 20)
        self.assertFalse(lifecycle.is_stale_row(held, names, "12.6", today))
        bound = today + dt.timedelta(days=book.ANSWER_MAX_AGE_DAYS)
        self.assertFalse(lifecycle.is_stale_row(held, names, "12.6", bound))
        self.assertTrue(lifecycle.is_stale_row(held, names, "12.6", bound + dt.timedelta(days=1)))
        # A row kept before its reading was timed is not known to be fresh.
        self.assertTrue(lifecycle.is_stale_row(self.index, names, "12.6", today))
        self.assertFalse(lifecycle.is_stale_row(held, names, "99", today))
        stamped = lifecycle.lifecycle_fields(held, names, "12.6", {})
        self.assertNotIn(lifecycle.CHECKED_AT, stamped)
        self.assertEqual(stamped[lifecycle.ENTRIO_END_OF_LIFE], "2025-06-30")

    def test_a_date_that_is_no_day_and_a_row_without_a_product_are_left_out(self) -> None:
        rows = lifecycle.version_rows(
            [
                {"product": "X", "version": "1", "entrioEOLDate": "soon", "entrioEOSDate": 7},
                {"version": "2", "entrioEOLDate": "2030-01-01"},
                {"product": "x", "version": "1", "entrioEOLDate": "2031-01-01T00:00:00Z"},
            ],
            self.NOTES,
        )
        # Of two rows for one version the first, in the order of their text, is kept.
        self.assertEqual(
            rows,
            [{"product": "X", "version": "1"}],
        )

    def test_where_servicenow_states_no_date_the_product_takes_entrios_and_says_so(self) -> None:
        fields = lifecycle.lifecycle_fields(
            self.index, ("SQL Server", "microsoft sql server by microsoft"), "11", {}
        )
        self.assertEqual(fields[lifecycle.END_OF_LIFE], "2022-07-12")
        self.assertEqual(fields[lifecycle.END_OF_SUPPORT], "2017-07-11")
        self.assertEqual(fields[lifecycle.END_OF_LIFE_SOURCE], lifecycle.SOURCE_ENTRIO)
        self.assertEqual(fields[lifecycle.END_OF_SUPPORT_SOURCE], lifecycle.SOURCE_ENTRIO)
        self.assertNotIn(lifecycle.DATE_COMPARISON, fields)

    def test_a_date_servicenow_states_is_never_replaced(self) -> None:
        stated = {lifecycle.END_OF_LIFE: "2023-01-01", lifecycle.END_OF_SUPPORT: "2017-07-11"}
        fields = lifecycle.lifecycle_fields(
            self.index, ("Microsoft SQL Server by Microsoft",), "11", stated
        )
        self.assertNotIn(lifecycle.END_OF_LIFE, fields)
        self.assertNotIn(lifecycle.END_OF_SUPPORT, fields)
        self.assertEqual(fields[lifecycle.END_OF_LIFE_SOURCE], lifecycle.SOURCE_SERVICENOW)
        self.assertEqual(fields[lifecycle.ENTRIO_END_OF_LIFE], "2022-07-12")
        self.assertEqual(fields[lifecycle.DATE_COMPARISON], lifecycle.DIFFER)
        same = {lifecycle.END_OF_LIFE: "2022-07-12"}
        agreed = lifecycle.lifecycle_fields(
            self.index, ("Microsoft SQL Server by Microsoft",), "11", same
        )
        self.assertEqual(agreed[lifecycle.DATE_COMPARISON], lifecycle.AGREE)
        self.assertEqual(agreed[lifecycle.END_OF_SUPPORT_SOURCE], lifecycle.SOURCE_ENTRIO)
        shown = {lifecycle.END_OF_LIFE: "12/07/2022"}
        kept = lifecycle.lifecycle_fields(
            self.index, ("Microsoft SQL Server by Microsoft",), "11", shown
        )
        self.assertNotIn(lifecycle.END_OF_LIFE, kept)
        self.assertNotIn(lifecycle.DATE_COMPARISON, kept)

    def test_a_version_entrio_does_not_hold_gives_nothing(self) -> None:
        stated = {lifecycle.END_OF_LIFE: "2023-01-01"}
        for names, version in (
            (("Microsoft SQL Server by Microsoft",), "13"),
            (("Another Product",), "11"),
            ((), "11"),
        ):
            with self.subTest(names=names, version=version):
                self.assertEqual(lifecycle.lifecycle_fields(self.index, names, version, stated), {})


class TestAnswerBook(unittest.TestCase):
    def setUp(self) -> None:
        self.answers = book.resolve({}, PORTFOLIO, {PAYMENTS.key}, CLEAN_NAMES, NOW)
        book.with_entrio_ids(self.answers, [{"orgId": MICRO_FOCUS.key, "entrioId": "E-7"}])

    def test_a_matched_record_is_given_its_names_and_reason(self) -> None:
        fields = book.AnswerBook(self.answers, {}).fields(
            KIND_PRODUCT, "micro focus llc", "LOADRUNNER"
        )
        self.assertEqual(
            fields,
            {
                book.NORMALISED_VENDOR: "OpenText",
                book.NORMALISED_PRODUCT: "OpenText Loadrunner by OpenText",
                book.MATCH_STATUS: book.MATCHED,
                book.MATCH_REASON: "M&A; Equivalent Name",
                book.MATCH_SOURCE: book.SOURCE_ENTRIO,
                book.ENTRIO_ID: "E-7",
                book.ANSWERED_ON: "2026-12-20",
            },
        )

    def test_an_override_wins_over_entrio(self) -> None:
        overrides = parse_overrides({"overrides": [TestOverrides.ROW]})
        fields = book.AnswerBook(self.answers, overrides).fields(
            KIND_PRODUCT, "MICRO FOCUS LLC", "LoadRunner"
        )
        self.assertEqual(fields[book.NORMALISED_PRODUCT], "OpenText LoadRunner")
        self.assertEqual(fields[book.MATCH_SOURCE], book.SOURCE_OVERRIDE)
        self.assertEqual(fields[book.MATCH_REASON], "Agreed with the CMDB owner")

    def test_a_product_entrio_does_not_know_still_takes_its_vendor_s_name(self) -> None:
        fields = book.AnswerBook(self.answers, {}).fields(
            KIND_PRODUCT, "MICRO FOCUS LLC", "Unknown Tool"
        )
        self.assertEqual(
            fields,
            {
                book.NORMALISED_VENDOR: "OpenText",
                book.MATCH_STATUS: NOT_REPORTED,
                book.ENTRIO_ID: "E-7",
            },
        )

    def test_an_in_house_application_says_no_match_and_nothing_else(self) -> None:
        fields = book.AnswerBook(self.answers, {}).fields(KIND_APPLICATION, "", "Payments Hub")
        self.assertEqual(fields, {book.MATCH_STATUS: book.NO_MATCH, book.ANSWERED_ON: "2026-12-20"})

    def test_an_answer_entrio_has_not_confirmed_in_time_is_stale_and_keeps_its_names(
        self,
    ) -> None:
        on_the_bound = dt.date(2026, 12, 20) + dt.timedelta(days=book.ANSWER_MAX_AGE_DAYS)
        fresh = book.AnswerBook(self.answers, {}, on_the_bound).fields(
            KIND_PRODUCT, "MICRO FOCUS LLC", "LoadRunner"
        )
        self.assertEqual(fresh[book.MATCH_STATUS], book.MATCHED)
        late = on_the_bound + dt.timedelta(days=1)
        stale = book.AnswerBook(self.answers, {}, late)
        fields = stale.fields(KIND_PRODUCT, "MICRO FOCUS LLC", "LoadRunner")
        self.assertEqual(fields[book.MATCH_STATUS], book.STALE)
        self.assertEqual(fields[book.NORMALISED_VENDOR], "OpenText")
        unanswered = stale.fields(KIND_APPLICATION, "", "Payments Hub")
        self.assertEqual(unanswered[book.MATCH_STATUS], book.STALE)
        self.assertTrue(book.is_stale("", late))
        self.assertTrue(book.is_stale("yesterday", late))

    def test_more_than_one_answer_to_a_name_is_counted_and_the_first_is_shown(self) -> None:
        clash = [{**CLEAN_NAMES[0], "entrioProductName": "Another Name"}, *CLEAN_NAMES]
        answers = book.resolve({}, PORTFOLIO, set(), clash, NOW)
        self.assertEqual(answers[LOADRUNNER.key].candidates, 2)
        self.assertEqual(answers[JIRA.key].candidates, 0)
        fields = book.AnswerBook(answers, {}).fields(KIND_PRODUCT, "MICRO FOCUS LLC", "LoadRunner")
        self.assertEqual(fields[book.CANDIDATES], "2")
        self.assertEqual(fields[book.NORMALISED_PRODUCT], "Another Name")

    def test_a_record_takes_its_vendor_s_id_only_under_the_name_entrio_gave_it(self) -> None:
        held = book.AnswerBook(self.answers, {})
        self.assertEqual(held.entrio_id_of("micro focus llc", "OPENTEXT"), "E-7")
        self.assertEqual(held.entrio_id_of("MICRO FOCUS LLC", "Micro Focus"), "")
        self.assertEqual(held.entrio_id_of("MICRO FOCUS LLC", ""), "")
        self.assertEqual(held.entrio_id_of("", "OpenText"), "")
        self.assertEqual(held.entrio_id_of("Nobody", "OpenText"), "")

    def test_a_stale_answer_for_a_vendor_lends_no_name_and_no_id(self) -> None:
        late = dt.date(2026, 12, 20) + dt.timedelta(days=book.ANSWER_MAX_AGE_DAYS + 1)
        for today, lent in ((late - dt.timedelta(days=1), True), (late, False)):
            with self.subTest(today=today):
                held = book.AnswerBook(self.answers, {}, today)
                self.assertEqual(held.entrio_vendor_name("MICRO FOCUS LLC") == "OpenText", lent)
                self.assertEqual(held.vendor_name("MICRO FOCUS LLC") == "OpenText", lent)
                self.assertEqual(held.entrio_id_of("MICRO FOCUS LLC", "OpenText") == "E-7", lent)
                fields = held.fields(KIND_PRODUCT, "MICRO FOCUS LLC", "Unknown Tool")
                self.assertEqual(book.NORMALISED_VENDOR in fields, lent)
                self.assertEqual(book.ENTRIO_ID in fields, lent)

    def test_one_of_several_answers_for_a_vendor_lends_no_name_and_no_id(self) -> None:
        answers = dict(self.answers)
        answers[MICRO_FOCUS.key] = answers[MICRO_FOCUS.key]._replace(candidates=2)
        held = book.AnswerBook(answers, {})
        self.assertEqual(held.entrio_vendor_name("MICRO FOCUS LLC"), "")
        self.assertEqual(held.entrio_id_of("MICRO FOCUS LLC", "OpenText"), "")
        fields = held.fields(KIND_PRODUCT, "MICRO FOCUS LLC", "Unknown Tool")
        self.assertEqual(fields, {book.MATCH_STATUS: NOT_REPORTED})
        # The record's own answer still names the vendor it was matched to.
        own = held.fields(KIND_PRODUCT, "MICRO FOCUS LLC", "LoadRunner")
        self.assertEqual(own[book.NORMALISED_VENDOR], "OpenText")

    def test_an_override_of_the_product_alone_borrows_nothing_from_a_stale_vendor(self) -> None:
        row = {
            "kind": "product",
            "vendor": "MICRO FOCUS LLC",
            "product": "Unknown Tool",
            "normalisedVendor": "",
            "normalisedProduct": "Known Tool",
        }
        overrides = parse_overrides({"overrides": [row]})
        late = dt.date(2026, 12, 20) + dt.timedelta(days=400)
        fresh = book.AnswerBook(self.answers, overrides).fields(
            KIND_PRODUCT, "MICRO FOCUS LLC", "Unknown Tool"
        )
        self.assertEqual(
            (fresh[book.NORMALISED_VENDOR], fresh[book.ENTRIO_ID]), ("OpenText", "E-7")
        )
        stale = book.AnswerBook(self.answers, overrides, late).fields(
            KIND_PRODUCT, "MICRO FOCUS LLC", "Unknown Tool"
        )
        self.assertEqual(stale[book.NORMALISED_PRODUCT], "Known Tool")
        self.assertNotIn(book.NORMALISED_VENDOR, stale)
        self.assertNotIn(book.ENTRIO_ID, stale)

    def test_an_override_to_another_vendor_does_not_carry_entrio_s_id(self) -> None:
        def fields(vendor: str) -> Dict[str, str]:
            row = {
                "kind": "product",
                "vendor": "MICRO FOCUS LLC",
                "product": "LoadRunner",
                "normalisedVendor": vendor,
                "normalisedProduct": "LoadRunner",
            }
            return book.AnswerBook(self.answers, parse_overrides({"overrides": [row]})).fields(
                KIND_PRODUCT, "MICRO FOCUS LLC", "LoadRunner"
            )

        self.assertEqual(fields("OpenText")[book.ENTRIO_ID], "E-7")
        self.assertNotIn(book.ENTRIO_ID, fields("Micro Focus"))

    def test_an_answer_that_changes_drops_the_id_of_the_one_before(self) -> None:
        changed = [
            {**row, "entrioCompanyName": "NewCo"}
            if row["originalName"] == "MICRO FOCUS LLC"
            else row
            for row in CLEAN_NAMES
        ]
        again = book.resolve(self.answers, PORTFOLIO, set(), CLEAN_NAMES, LATER)
        self.assertEqual(again[MICRO_FOCUS.key].entrio_id, "E-7")
        after = book.resolve(self.answers, PORTFOLIO, set(), changed, LATER)
        self.assertEqual(after[MICRO_FOCUS.key].entrio_vendor, "NewCo")
        self.assertEqual(after[MICRO_FOCUS.key].entrio_id, "")
        self.assertIn(MICRO_FOCUS.key, book.keys_without_id(after, 10))

    def test_an_override_that_names_another_vendor_than_entrio_says_they_differ(self) -> None:
        def fields(vendor: str) -> Dict[str, str]:
            overrides = parse_overrides(
                {
                    "overrides": [
                        {
                            "kind": "product",
                            "vendor": "MICRO FOCUS LLC",
                            "product": "LoadRunner",
                            "normalisedVendor": vendor,
                            "normalisedProduct": "LoadRunner",
                        }
                    ]
                }
            )
            return book.AnswerBook(self.answers, overrides).fields(
                KIND_PRODUCT, "MICRO FOCUS LLC", "LoadRunner"
            )

        self.assertEqual(fields("Micro Focus")[book.VENDOR_COMPARISON], book.DIFFER)
        self.assertEqual(fields("OPENTEXT")[book.VENDOR_COMPARISON], book.AGREE)
        self.assertNotIn(book.ANSWERED_ON, fields("OpenText"))


class TestVendorProfile(unittest.TestCase):
    def test_what_is_public_is_kept_and_a_description_is_not(self) -> None:
        profile = profiles.profile_of("E-100", COMPANY)
        self.assertEqual(
            profile,
            {
                "entrio_id": "E-100",
                profiles.VENDOR_NAME: "Atlassian",
                profiles.HQ_LOCATION: "Sydney-Australia",
                profiles.WEBSITE: "https://www.atlassian.com",
                profiles.ASSET_TYPES: "Software",
                profiles.ENGAGEMENT: "Production in United States",
                profiles.CATEGORIES: "Issue Tracking; Project Management",
                profiles.HOSTING_MODELS: "Saas",
                profiles.CLOUD_PROVIDERS: "AWS",
                profiles.TAXONOMY: "Collaboration > Work Management > Issue Tracking",
            },
        )
        self.assertNotIn("never kept", json.dumps(profile))

    def test_each_solution_is_a_row_with_how_it_is_hosted_and_classed(self) -> None:
        rows = profiles.solutions_of("E-100", COMPANY)
        self.assertEqual(
            rows,
            [
                {
                    "entrio_id": "E-100",
                    profiles.SOLUTION_NAME: "Atlassian Jira Software by Atlassian",
                    profiles.PRODUCT_HOSTING: "Saas",
                    profiles.PRODUCT_CLOUD_PROVIDERS: "AWS",
                    profiles.PRODUCT_CATEGORIES: "Issue Tracking; Project Management",
                    profiles.PRODUCT_TAXONOMY: "Collaboration > Work Management > Issue Tracking",
                }
            ],
        )
        self.assertNotIn("never kept", json.dumps(rows))
        index = profiles.solution_index(rows)
        found = profiles.solution_fields(
            index, "E-100", ("Jira", "ATLASSIAN JIRA SOFTWARE BY ATLASSIAN")
        )
        self.assertEqual(found[profiles.PRODUCT_HOSTING], "Saas")
        self.assertEqual(profiles.solution_fields(index, "E-100", ("Confluence",)), {})
        self.assertEqual(profiles.solution_fields(index, "", ("Jira",)), {})

    def test_a_yes_or_no_for_hosting_is_put_into_words_and_the_rows_are_bounded(self) -> None:
        many = [
            {"name": f"Solution {number:04d}", "vendorHostedIndicator": number % 2 == 0}
            for number in range(profiles.MAX_SOLUTIONS + 5)
        ]
        rows = profiles.solutions_of("E-1", {"solutions": [*many, {"name": ""}, "x"]})
        self.assertEqual(len(rows), profiles.MAX_SOLUTIONS)
        self.assertEqual(rows[0][profiles.PRODUCT_HOSTING], profiles.VENDOR_HOSTED)
        self.assertEqual(rows[1][profiles.PRODUCT_HOSTING], profiles.NOT_VENDOR_HOSTED)

    def test_a_website_that_is_not_one_is_left_out(self) -> None:
        for url in ("javascript:alert(1)", "https://user:pw@example.com", "ftp://example.com", 7):
            with self.subTest(url=url):
                self.assertNotIn(
                    profiles.WEBSITE, profiles.profile_of("E-1", {**COMPANY, "url": url})
                )

    def test_a_record_of_another_shape_gives_what_it_can(self) -> None:
        profile = profiles.profile_of("E-1", {"name": "Acme", "solutions": "x", "assetTypes": 3})
        self.assertEqual(profile, {"entrio_id": "E-1", profiles.VENDOR_NAME: "Acme"})

    def test_the_newest_alert_of_each_company_is_its_event_without_its_text(self) -> None:
        older = {**ALERTS[0], "alertType": "Funding", "alertDate": "2026-11-01T09:00:00"}
        events = profiles.latest_events([older, *ALERTS, {"entrioId": "E-2"}])
        self.assertEqual(
            events,
            {
                "E-100": {
                    profiles.LATEST_EVENT_TYPE: "Acquisitions",
                    profiles.LATEST_EVENT_DATE: "2026-12-10",
                }
            },
        )

    def test_an_alert_whose_date_is_no_day_is_no_event(self) -> None:
        wrong = [
            {**ALERTS[0], "alertDate": date}
            for date in ("9999-99-99", "2026-13-01", "tomorrow", "", None, "2026-02-30")
        ]
        self.assertEqual(profiles.latest_events(wrong), {})
        (event,) = profiles.latest_events([*wrong, ALERTS[0]]).values()
        self.assertEqual(event[profiles.LATEST_EVENT_DATE], "2026-12-10")


if __name__ == "__main__":
    unittest.main()
