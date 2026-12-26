"""A name ServiceNow holds is sent to be cleansed cut between two words, and
what an earlier release kept under the same name cut inside one is found again
(ADR 0068): the key of an answer and of an override, Entrio's own row and ID,
the title of discovered software and a vendor, whose node IDs are made of the
name, and what the canonical model makes of a title's new ID."""

import dataclasses
import datetime as dt
import json
import logging
import os
import unittest
from types import SimpleNamespace
from typing import Any, Dict, List, Mapping, Optional, Tuple, cast
from unittest.mock import patch

import test_servicenow_names as names_tests
from _name_cut_scenarios import RenamedInPlace
from _testsupport import as_mock
from test_canonical_identity_xref import carried, ids, resolve
from test_connector_servicenow import row as model
from test_connector_servicenow import session
from test_cut_name_rename import across, parts_in, words
from test_entrio_enrichment import NOW, EnrichmentCase, Writer, record
from test_masked_client import DEV, MASKING_ON, PROD

from ardoq_sync.canonical.identity_clustering import mint_enterprise_id
from ardoq_sync.connectors import servicenow_names
from ardoq_sync.connectors.servicenow import SOURCE_NAME, ServiceNowConnector
from ardoq_sync.connectors.servicenow_names import WRITTEN_TABLE
from ardoq_sync.connectors.servicenow_records import FORMER_NAME_KEY
from ardoq_sync.entrio import history
from ardoq_sync.entrio.answers import (
    MATCHED,
    NO_MATCH,
    SENT,
    Answer,
    AnswerBook,
    former_keys,
    with_carried,
    with_entrio_ids,
)
from ardoq_sync.entrio.answers import resolve as resolve_answers
from ardoq_sync.entrio.names import (
    KIND_APPLICATION,
    KIND_DISCOVERY,
    KIND_PRODUCT,
    KIND_VENDOR,
    MAX_NAME_LENGTH,
    NAME_KIND,
    SOURCE_PRODUCT,
    SOURCE_VENDOR,
    as_held,
    clean,
    keys_of_several_names,
    name_key,
    names_before,
    override_keys_of_several_names,
    sent_name,
)
from ardoq_sync.entrio.overrides import Override, parse_overrides
from ardoq_sync.entrio.portfolio import PortfolioRow, build_export, rows_from_view
from ardoq_sync.models import ResourceNode
from ardoq_sync.servicenow_vocabulary import record_node_id
from ardoq_sync.sync.cmdb_steps import Vendors
from ardoq_sync.sync.cut_name_rename import former_names_of
from ardoq_sync.sync.entrio_enrichment import (
    AMBIGUOUS_NAME,
    ANSWERS_STREAM,
    CORRECTIONS_STREAM,
    HISTORY_STREAM,
    VENDOR_NODE_PREFIX,
    EntrioEnrichment,
    stamp_names,
    vendor_names_before,
    vendor_nodes,
)
from ardoq_sync.sync.tree_step import AddedFormerNames, TreeRun
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.text import words_within

HOST = "web01.corp.example.com"
# A name the bound falls inside a host of: as ServiceNow holds it, as a
# release before the cut between words sent it, and as it is sent now.
LONG = across(HOST, 7, MAX_NAME_LENGTH)
CUT = LONG[:MAX_NAME_LENGTH]
WHOLE_WORDS = words(MAX_NAME_LENGTH - 7).rstrip()
OTHER = across(HOST, 9, MAX_NAME_LENGTH, lead="Publisher ")
OTHER_CUT = OTHER[:MAX_NAME_LENGTH]
OTHER_WORDS = words_within(OTHER, MAX_NAME_LENGTH)
OLD_KEY = name_key(KIND_APPLICATION, "Atlassian", CUT)
NEW_KEY = name_key(KIND_APPLICATION, "Atlassian", WHOLE_WORDS)
FIRST_GIVEN = "2026-11-01T00:00:00Z"
CONFIRMED = "2026-12-01T00:00:00Z"
TODAY = NOW.strftime("%Y-%m-%dT%H:%M:%SZ")


def kept_answer(**changed: Any) -> Answer:
    """What a release before the cut between words kept for the long name."""
    held = Answer(
        OLD_KEY,
        KIND_APPLICATION,
        "Atlassian",
        CUT,
        "Atlassian",
        "Jira Software",
        "Equivalent Name",
        "E-100",
        MATCHED,
        True,
        FIRST_GIVEN,
        CONFIRMED,
    )
    return held._replace(**changed)


def entrio_row(product: str, cleansed: str = "Jira Software") -> Dict[str, Any]:
    return {
        "originalName": "Atlassian",
        "originalProductName": product,
        "entrioCompanyName": "Atlassian",
        "entrioProductName": cleansed,
        "companyLevelReason": "",
        "productLevelReason": "Equivalent Name",
    }


def view_row(kind: str, vendor: str, product: str, kinds: str = "") -> Dict[str, Any]:
    return {
        "name_kind": kind,
        "vendor_name": vendor,
        "product_name": product,
        "version": "",
        "sourcing": "",
        "record_kinds": kinds,
    }


def long_row() -> PortfolioRow:
    (found,) = rows_from_view([view_row(KIND_APPLICATION, "Atlassian", LONG)])
    return found


class TestTheNameThatIsSent(unittest.TestCase):
    def test_a_name_within_the_bound_is_sent_as_it_always_was(self) -> None:
        for name in ("JIRA", "  Micro   Focus\tLLC ", words(MAX_NAME_LENGTH).rstrip(), "", None, 7):
            with self.subTest(name=name):
                self.assertEqual(sent_name(name), clean(name))
                self.assertEqual(names_before(name, name), ("", ""))

    def test_a_longer_name_ends_between_two_words(self) -> None:
        self.assertEqual(sent_name(LONG), WHOLE_WORDS)
        self.assertEqual(parts_in(HOST, sent_name(LONG)), [])
        self.assertNotEqual(parts_in(HOST, clean(LONG)), [])
        self.assertLessEqual(len(sent_name(LONG)), MAX_NAME_LENGTH)
        # White space is collapsed before the bound is counted, as it was.
        self.assertEqual(sent_name(LONG.replace(" ", " \t ")), WHOLE_WORDS)

    def test_a_name_of_exactly_the_bound_is_whole(self) -> None:
        exact = words(MAX_NAME_LENGTH - 2) + "bb"
        self.assertEqual(len(exact), MAX_NAME_LENGTH)
        self.assertEqual(sent_name(exact), exact)
        self.assertEqual(sent_name(exact + "c"), words(MAX_NAME_LENGTH - 2).rstrip())

    def test_one_word_longer_than_the_bound_is_cut_at_it_as_before(self) -> None:
        word = "x" * (MAX_NAME_LENGTH + 40)
        self.assertEqual(sent_name(word), word[:MAX_NAME_LENGTH])
        self.assertEqual(sent_name(word), clean(word))
        self.assertEqual(names_before(word, ""), ("", ""))

    def test_a_cut_that_fell_between_two_words_changes_nothing(self) -> None:
        # The bound falls on a space, or just after one: the name kept was
        # whole words already, and its key is the one it had.
        for name in (words(MAX_NAME_LENGTH) + "tail", words(MAX_NAME_LENGTH - 1) + "b tail"):
            with self.subTest(name=name[-12:]):
                self.assertEqual(sent_name(name), clean(clean(name)))
                self.assertEqual(names_before(name, ""), ("", ""))
                self.assertEqual(
                    name_key(KIND_VENDOR, sent_name(name), ""),
                    name_key(KIND_VENDOR, clean(name), ""),
                )

    def test_the_former_names_are_given_only_where_either_differs(self) -> None:
        self.assertEqual(names_before("Atlassian", LONG), ("Atlassian", CUT))
        self.assertEqual(names_before(LONG, ""), (CUT, ""))
        self.assertEqual(names_before(LONG, OTHER), (CUT, OTHER_CUT))

    def test_a_name_as_it_is_held_is_one_line_and_unbounded(self) -> None:
        self.assertEqual(as_held(f"  {LONG}\n"), LONG)
        self.assertEqual(as_held(None), "")
        self.assertGreater(len(as_held(LONG)), MAX_NAME_LENGTH)


class TestThePortfolio(unittest.TestCase):
    def test_a_long_name_is_handed_over_in_whole_words_under_the_key_of_those(self) -> None:
        found = long_row()
        self.assertEqual((found.vendor, found.product), ("Atlassian", WHOLE_WORDS))
        self.assertEqual(found.key, NEW_KEY)
        self.assertEqual(found.before, ("Atlassian", CUT))
        self.assertEqual(found.former_key, OLD_KEY)
        text = build_export([found]).csv_text
        self.assertIn(f'"{NEW_KEY}","Atlassian","{WHOLE_WORDS}"', text)
        self.assertEqual(parts_in(HOST, text), [])

    def test_a_vendor_s_row_follows_its_name_too(self) -> None:
        (found,) = rows_from_view([view_row(KIND_VENDOR, LONG, "", "application;")])
        self.assertEqual((found.vendor, found.of_kinds), (WHOLE_WORDS, ("application",)))
        self.assertEqual(found.former_key, name_key(KIND_VENDOR, CUT, ""))

    def test_every_other_row_is_as_it_was_and_has_no_former_key(self) -> None:
        rows = rows_from_view(
            [
                view_row(KIND_PRODUCT, "MICRO FOCUS LLC", "LoadRunner"),
                view_row(KIND_APPLICATION, "", CUT),
                view_row(KIND_VENDOR, "x" * 300, "", "product;"),
            ]
        )
        self.assertEqual({found.before for found in rows}, {("", "")})
        self.assertEqual({found.former_key for found in rows}, {""})
        self.assertEqual(former_keys(rows), {})
        self.assertIn(name_key(KIND_APPLICATION, "", CUT), {found.key for found in rows})

    def test_two_names_one_in_whole_words_are_one_row_with_the_first_former_name(self) -> None:
        # They differ only inside the word the bound falls in.
        twin = LONG.replace(HOST, "web02.corp.example.com")
        rows = rows_from_view(
            [
                view_row(KIND_APPLICATION, "Atlassian", twin),
                view_row(KIND_APPLICATION, "Atlassian", LONG),
            ]
        )
        self.assertEqual([found.key for found in rows], [NEW_KEY])
        self.assertEqual(rows[0].before, ("Atlassian", CUT))


class TestTheAnswerKept(unittest.TestCase):
    """An answer kept under the key of a name cut inside a word is the name's
    own under its new key: nothing of it is lost and Entrio is not asked as
    for a new name."""

    def test_without_entrio_the_answer_is_carried_whole(self) -> None:
        previous = {OLD_KEY: kept_answer()}
        answers = resolve_answers(previous, [long_row()], set(), None, TODAY)
        self.assertEqual(
            answers,
            {NEW_KEY: kept_answer(key=NEW_KEY, product=WHOLE_WORDS)},
        )
        # A run after that reads the row under the name's own key.
        again = resolve_answers(answers, [long_row()], set(), None, TODAY)
        self.assertEqual(again, answers)

    def test_every_status_is_carried_as_it_was(self) -> None:
        for status in (NO_MATCH, SENT):
            held = kept_answer(status=status, entrio_vendor="", entrio_product="", entrio_id="")
            answers = resolve_answers({OLD_KEY: held}, [long_row()], set(), None, TODAY)
            with self.subTest(status=status):
                self.assertEqual(answers[NEW_KEY].status, status)
                self.assertTrue(answers[NEW_KEY].exported)

    def test_an_answer_under_the_name_s_own_key_wins(self) -> None:
        own = kept_answer(key=NEW_KEY, product=WHOLE_WORDS, entrio_product="Jira Cloud")
        previous = {OLD_KEY: kept_answer(), NEW_KEY: own}
        self.assertEqual(with_carried(previous, [long_row()]), previous)
        answers = resolve_answers(previous, [long_row()], set(), None, TODAY)
        self.assertEqual(answers, {NEW_KEY: own})

    def test_what_is_kept_under_another_key_is_no_ones_to_carry(self) -> None:
        other = kept_answer(key=name_key(KIND_APPLICATION, "Atlassian", "JIRA"), product="JIRA")
        known = with_carried({other.key: other}, [long_row()])
        self.assertEqual(known, {other.key: other})

    def test_entrio_s_row_under_the_former_name_still_answers(self) -> None:
        answers = resolve_answers(
            {OLD_KEY: kept_answer()}, [long_row()], {NEW_KEY}, [entrio_row(CUT)], TODAY
        )
        held = answers[NEW_KEY]
        self.assertEqual((held.status, held.entrio_product), (MATCHED, "Jira Software"))
        # The same answer again: the day it was first given and Entrio's ID stand.
        self.assertEqual((held.answered_at, held.checked_at), (FIRST_GIVEN, TODAY))
        self.assertEqual((held.entrio_id, held.previous_product), ("E-100", ""))
        self.assertEqual((held.vendor, held.product), ("Atlassian", WHOLE_WORDS))

    def test_entrio_s_row_under_the_name_as_it_is_sent_now_wins(self) -> None:
        rows = [entrio_row(CUT), entrio_row(WHOLE_WORDS, "Jira Cloud")]
        answers = resolve_answers({OLD_KEY: kept_answer()}, [long_row()], set(), rows, TODAY)
        held = answers[NEW_KEY]
        self.assertEqual(
            (held.entrio_product, held.previous_product), ("Jira Cloud", "Jira Software")
        )
        self.assertEqual(held.answered_at, TODAY)

    def test_with_no_row_under_either_name_entrio_has_none(self) -> None:
        answers = resolve_answers(
            {OLD_KEY: kept_answer()}, [long_row()], set(), [entrio_row("JIRA")], TODAY
        )
        self.assertEqual(answers[NEW_KEY].status, NO_MATCH)

    def test_a_vendor_s_answer_is_found_by_its_former_name_too(self) -> None:
        (vendor,) = rows_from_view([view_row(KIND_VENDOR, LONG, "", "application;")])
        row = {**entrio_row("x"), "originalName": CUT, "entrioCompanyName": "Acme"}
        answers = resolve_answers({}, [vendor], {vendor.key}, [row], TODAY)
        self.assertEqual(answers[vendor.key].entrio_vendor, "Acme")

    def test_entrio_s_id_under_the_former_key_is_the_name_s_until_it_has_its_own(self) -> None:
        answers = {NEW_KEY: kept_answer(key=NEW_KEY, product=WHOLE_WORDS, entrio_id="")}
        held_as = {OLD_KEY: NEW_KEY}
        with_entrio_ids(answers, [{"orgId": OLD_KEY, "entrioId": "E-7"}], held_as)
        self.assertEqual(answers[NEW_KEY].entrio_id, "E-7")
        # Its own key, once Entrio maps it, wins in either order.
        for mapped in (
            [{"orgId": OLD_KEY, "entrioId": "E-7"}, {"orgId": NEW_KEY, "entrioId": "E-9"}],
            [{"orgId": NEW_KEY, "entrioId": "E-9"}, {"orgId": OLD_KEY, "entrioId": "E-7"}],
        ):
            answers = {NEW_KEY: kept_answer(key=NEW_KEY, product=WHOLE_WORDS, entrio_id="")}
            with_entrio_ids(answers, mapped, held_as)
            self.assertEqual(answers[NEW_KEY].entrio_id, "E-9")
        # Without the former keys a row is read as it always was.
        answers = {NEW_KEY: kept_answer(key=NEW_KEY, entrio_id="")}
        with_entrio_ids(answers, [{"orgId": OLD_KEY, "entrioId": "E-7"}])
        self.assertEqual(answers[NEW_KEY].entrio_id, "")


class TestTheAnswerBook(unittest.TestCase):
    def book(self, overrides: Optional[Mapping[str, Override]] = None) -> AnswerBook:
        vendor = Answer(
            name_key(KIND_VENDOR, CUT, ""),
            KIND_VENDOR,
            CUT,
            "",
            "Acme",
            status=MATCHED,
            entrio_id="E-5",
            answered_at=FIRST_GIVEN,
            checked_at=CONFIRMED,
        )
        return AnswerBook({OLD_KEY: kept_answer(), vendor.key: vendor}, overrides or {}, NOW.date())

    def test_a_record_is_given_what_was_kept_under_its_former_names(self) -> None:
        book = self.book()
        self.assertEqual(
            book.fields(KIND_APPLICATION, "Atlassian", WHOLE_WORDS)["name_match_status"],
            "Not reported",
        )
        fields = book.fields(KIND_APPLICATION, "Atlassian", WHOLE_WORDS, ("Atlassian", CUT))
        self.assertEqual(fields["name_match_status"], MATCHED)
        self.assertEqual(fields["normalised_product_name"], "Jira Software")
        self.assertEqual(fields["entrio_id"], "E-100")
        self.assertEqual(fields["name_answered_on"], FIRST_GIVEN[:10])

    def test_a_vendor_s_name_and_id_are_lent_by_its_former_name(self) -> None:
        book = self.book()
        self.assertEqual(book.vendor_name(WHOLE_WORDS), "")
        self.assertEqual(book.vendor_name(WHOLE_WORDS, CUT), "Acme")
        self.assertEqual(book.entrio_vendor_name(WHOLE_WORDS, CUT), "Acme")
        self.assertEqual(book.entrio_id_of(WHOLE_WORDS, "Acme", CUT), "E-5")
        self.assertEqual(book.entrio_id_of(WHOLE_WORDS, "Acme"), "")
        fields = book.fields(KIND_PRODUCT, WHOLE_WORDS, "Widget", (CUT, "Widget"))
        self.assertEqual((fields["normalised_vendor_name"], fields["entrio_id"]), ("Acme", "E-5"))

    def test_an_override_written_for_the_former_name_still_wins(self) -> None:
        # The file takes no name longer than the bound, so an override for a
        # long name was written with the name as it was cut.
        document = {
            "overrides": [
                {
                    "kind": KIND_APPLICATION,
                    "vendor": "Atlassian",
                    "product": CUT,
                    "normalisedVendor": "Atlassian Pty",
                    "normalisedProduct": "Jira",
                    "reason": "By hand",
                },
                {
                    "kind": KIND_VENDOR,
                    "vendor": CUT,
                    "product": "",
                    "normalisedVendor": "Acme Corp",
                    "normalisedProduct": "",
                },
            ]
        }
        book = self.book(parse_overrides(document))
        fields = book.fields(KIND_APPLICATION, "Atlassian", WHOLE_WORDS, ("Atlassian", CUT))
        self.assertEqual(fields["name_match_source"], "Override")
        self.assertEqual(fields["normalised_product_name"], "Jira")
        self.assertEqual(book.vendor_name(WHOLE_WORDS, CUT), "Acme Corp")
        # One written for the name as it is cut now is found first.
        document["overrides"][0] = {**document["overrides"][0], "product": WHOLE_WORDS}
        document["overrides"].append(
            {
                "kind": KIND_APPLICATION,
                "vendor": "Atlassian",
                "product": CUT,
                "normalisedVendor": "Another",
                "normalisedProduct": "Another",
            }
        )
        book = self.book(parse_overrides(document))
        fields = book.fields(KIND_APPLICATION, "Atlassian", WHOLE_WORDS, ("Atlassian", CUT))
        self.assertEqual(fields["normalised_product_name"], "Jira")


VIEW = [
    ["application", "Atlassian", LONG, "", "COTS", ""],
    ["vendor", "Atlassian", "", "", "", "application;"],
]


def long_application(**more: Any) -> ResourceNode:
    fields = {
        NAME_KIND: KIND_APPLICATION,
        SOURCE_VENDOR: "Atlassian",
        SOURCE_PRODUCT: LONG,
        WRITTEN_TABLE: "cmdb_ci_business_app",
        **more,
    }
    return record("a9", "BusinessApplication", **fields)


class TestARunAfterTheUpgrade(EnrichmentCase):
    """The first runs of a release that cuts between words, over what the
    release before it kept: the record keeps its names from the first stamp
    on, the answer moves to the name's new key with its days and its ID, and
    Entrio is asked under the key it holds the name by."""

    def setUp(self) -> None:
        super().setUp()
        self.warehouse.rows = [list(row) for row in VIEW]
        self.store.save_catalog_stream([kept_answer().to_row()], ANSWERS_STREAM)
        self.entrio.clean_names = [entrio_row(CUT)]
        self.entrio.loaded = {OLD_KEY: ("Atlassian", CUT)}
        self.entrio.org_ids = {OLD_KEY: "E-100"}

    def answers(self) -> Dict[str, Dict[str, Any]]:
        return {str(row["name_key"]): row for row in self.stream(ANSWERS_STREAM)}

    def stamp(self, subject: EntrioEnrichment, **more: Any) -> Dict[str, Any]:
        subject.start_run()
        nodes = [long_application(**more)]
        self.assertEqual(subject.stamp(nodes), 1)
        return nodes[0].extra_fields

    def test_the_record_keeps_its_names_from_the_first_stamp(self) -> None:
        fields = self.stamp(self.build())
        self.assertEqual(fields["name_match_status"], MATCHED)
        self.assertEqual(fields["normalised_product_name"], "Jira Software")
        self.assertEqual(fields["entrio_id"], "E-100")
        self.assertEqual(fields["name_answered_on"], FIRST_GIVEN[:10])
        # The field holds the name as ServiceNow does, as it always did.
        self.assertEqual(fields[SOURCE_PRODUCT], LONG)

    def test_with_entrio_not_asked_the_answer_moves_to_the_new_key_whole(self) -> None:
        subject = self.build()
        self.stamp(subject)
        subject.refresh()
        answers = self.answers()
        self.assertNotIn(OLD_KEY, answers)
        self.assertEqual(answers[NEW_KEY], kept_answer(key=NEW_KEY, product=WHOLE_WORDS).to_row())
        self.assertEqual(self.entrio.calls, [])
        self.assertEqual(self.stamp(subject)["name_match_status"], MATCHED)

    def test_asked_entrio_answers_under_the_former_name_and_nothing_is_new(self) -> None:
        subject = self.build(answers="api")
        self.stamp(subject)
        subject.refresh()
        held = self.answers()[NEW_KEY]
        self.assertEqual(held["match_status"], MATCHED)
        self.assertEqual((held["answered_at"], held["checked_at"]), (FIRST_GIVEN, TODAY))
        self.assertEqual(held["entrio_id"], "E-100")
        self.assertEqual(held["original_product_name"], WHOLE_WORDS)
        # No entry says the name gained an answer: it had this one.
        entries = [row for row in self.stream(HISTORY_STREAM) if row["name_key"] == NEW_KEY]
        self.assertEqual(entries, [])
        # A run after that writes the same rows.
        before = self.stream(ANSWERS_STREAM)
        self.stamp(subject)
        subject.refresh()
        self.assertEqual(self.stream(ANSWERS_STREAM), before)

    def test_the_file_holds_the_name_in_whole_words_and_the_answer_stands(self) -> None:
        subject = self.build(transport="file", answers="api")
        self.stamp(subject)
        subject.refresh()
        csv_name = self.exports()[0]
        with open(os.path.join(self.base, "entrio_portfolio", csv_name), encoding="utf-8") as held:
            text = held.read()
        self.assertIn(f'"{NEW_KEY}","Atlassian","{WHOLE_WORDS}"', text)
        self.assertNotIn(OLD_KEY, text)
        self.assertEqual(parts_in(HOST, text), [])
        self.assertEqual(self.answers()[NEW_KEY]["match_status"], MATCHED)

    def test_an_answer_too_large_to_read_is_asked_for_under_both_keys(self) -> None:
        self.entrio.whole_answer_too_large = True
        subject = self.build(transport="file", answers="api")
        self.stamp(subject)
        with patch.object(AuditLogger, "log") as logged:
            subject.refresh()
        asked = [
            sent["json"]["originalIDs"]
            for _, path, sent in self.entrio.calls
            if path == "web_api/cleanNames" and sent.get("json")
        ]
        self.assertEqual(len(asked), 1)
        self.assertIn(NEW_KEY, asked[0])
        self.assertIn(OLD_KEY, asked[0])
        held = self.answers()[NEW_KEY]
        self.assertEqual((held["match_status"], held["answered_at"]), (MATCHED, FIRST_GIVEN))
        # The names asked about are counted once each, by the key they have now.
        audited = [
            call.kwargs["names_asked"]
            for call in as_mock(logged).call_args_list
            if call.args == ("entrio.names.refreshed",)
        ]
        self.assertEqual(audited, [len(VIEW)])

    def test_an_id_entrio_maps_to_the_former_key_is_read_for_the_name(self) -> None:
        self.store.save_catalog_stream([kept_answer(entrio_id="").to_row()], ANSWERS_STREAM)
        subject = self.build(answers="api")
        self.stamp(subject)
        subject.refresh()
        self.assertEqual(self.answers()[NEW_KEY]["entrio_id"], "E-100")
        mapped = [
            sent["json"]["orgIds"]
            for _, path, sent in self.entrio.calls
            if path == "web_api/MapIds"
        ]
        self.assertTrue(any(OLD_KEY in ids_asked and NEW_KEY in ids_asked for ids_asked in mapped))

    def test_an_override_for_the_former_name_is_the_record_s(self) -> None:
        path = os.path.join(self.base, "overrides.json")
        row = {
            "kind": KIND_APPLICATION,
            "vendor": "Atlassian",
            "product": CUT,
            "normalisedVendor": "Atlassian Pty",
            "normalisedProduct": "Jira",
        }
        with open(path, "w", encoding="utf-8") as handle:
            json.dump({"overrides": [row]}, handle)
        fields = self.stamp(self.build(overrides_path=path))
        self.assertEqual(fields["name_match_source"], "Override")
        self.assertEqual(fields["normalised_product_name"], "Jira")

    def test_an_answer_that_gives_the_former_name_back_plans_no_correction(self) -> None:
        # Entrio answered with the very text it was sent: nothing differed
        # then, and the cut between words makes no correction of it now.
        same = kept_answer(entrio_vendor="Atlassian", entrio_product=CUT)
        self.store.save_catalog_stream([same.to_row()], ANSWERS_STREAM)
        fields = self.stamp(self.build(write_back=True, write_back_mode="dry_run"))
        self.assertEqual(fields["name_match_status"], MATCHED)
        self.assertEqual(fields["name_correction"], "None")
        # An answer that differs is a correction, as it always was.
        self.store.save_catalog_stream([kept_answer().to_row()], ANSWERS_STREAM)
        fields = self.stamp(self.build(write_back=True, write_back_mode="dry_run"))
        self.assertEqual(fields["name_correction"], "Pending")
        # One that gives the name back as it is sent now is none either.
        whole = kept_answer(entrio_vendor="Atlassian", entrio_product=WHOLE_WORDS)
        self.store.save_catalog_stream([whole.to_row()], ANSWERS_STREAM)
        fields = self.stamp(self.build(write_back=True, write_back_mode="dry_run"))
        self.assertEqual(fields["name_correction"], "None")

    def test_an_answer_that_gives_the_former_vendor_back_plans_no_correction(self) -> None:
        # The vendor is the long name here, and the answer its former text.
        key = name_key(KIND_APPLICATION, CUT, "Tool")
        same = kept_answer(key=key, vendor=CUT, product="Tool", entrio_vendor=CUT)
        self.store.save_catalog_stream(
            [same._replace(entrio_product="Tool").to_row()], ANSWERS_STREAM
        )
        named = {SOURCE_VENDOR: LONG, SOURCE_PRODUCT: "Tool"}
        fields = self.stamp(self.build(write_back=True, write_back_mode="dry_run"), **named)
        self.assertEqual(fields["name_match_status"], MATCHED)
        self.assertEqual(fields["name_correction"], "None")

    def test_the_log_counts_the_names_asked_about_and_not_their_keys(self) -> None:
        self.entrio.whole_answer_too_large = True
        subject = self.build(transport="file", answers="api")
        self.stamp(subject)
        with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "INFO") as logged:
            subject.refresh()
        said = [line for line in logged.output if "too large to read" in line]
        self.assertEqual(len(said), 1)
        # Two names, one of them asked about under its former key as well.
        self.assertIn(f"{len(VIEW)} of {len(VIEW)} names are asked about", said[0])

    def test_a_root_s_answer_under_its_name_as_it_is_sent_now_is_found(self) -> None:
        vendor = Answer(
            name_key(KIND_VENDOR, WHOLE_WORDS, ""),
            KIND_VENDOR,
            WHOLE_WORDS,
            "",
            "Acme",
            status=MATCHED,
            answered_at=FIRST_GIVEN,
            checked_at=CONFIRMED,
        )
        self.store.save_catalog_stream([vendor.to_row()], ANSWERS_STREAM)
        subject = self.build()
        subject.start_run()
        root = ResourceNode(id="root", name=LONG, depth=0, source="Vendor tree")
        self.assertEqual([node.name for node in subject.cleansed_roots([root])], ["Acme"])

    def test_a_root_named_as_a_long_vendor_is_still_cleansed(self) -> None:
        vendor = Answer(
            name_key(KIND_VENDOR, CUT, ""),
            KIND_VENDOR,
            CUT,
            "",
            "Acme",
            status=MATCHED,
            answered_at=FIRST_GIVEN,
            checked_at=CONFIRMED,
        )
        self.store.save_catalog_stream([vendor.to_row()], ANSWERS_STREAM)
        subject = self.build()
        subject.start_run()
        root = ResourceNode(id="root", name=LONG, depth=0, source="Vendor tree")
        self.assertEqual([node.name for node in subject.cleansed_roots([root])], ["Acme"])


TWIN = LONG.replace(HOST, "web02.corp.example.com")
BEYOND = f"{LONG} and one more word"


def application(sys_id: str, product: str, vendor: str = "Atlassian", **more: Any) -> ResourceNode:
    fields = {
        NAME_KIND: KIND_APPLICATION,
        SOURCE_VENDOR: vendor,
        SOURCE_PRODUCT: product,
        WRITTEN_TABLE: "cmdb_ci_business_app",
        **more,
    }
    return record(sys_id, "BusinessApplication", **fields)


class TestTwoNamesThatAreOneAsSent(EnrichmentCase):
    """Two records whose different names are one text once each is cut at the
    bound share a key. What is known of that text is known of neither: they
    are given no answer, no correction is planned or sent for them, and the
    run counts them."""

    def setUp(self) -> None:
        super().setUp()
        self.warehouse.rows = [list(row) for row in VIEW]
        self.store.save_catalog_stream(
            [kept_answer(key=NEW_KEY, product=WHOLE_WORDS).to_row()], ANSWERS_STREAM
        )

    def stamped_fields(
        self, nodes: List[ResourceNode], **options: Any
    ) -> Dict[str, Dict[str, Any]]:
        subject = self.build(**options)
        subject.start_run()
        subject.stamp(nodes)
        return {str(node.extra_fields["sys_id"]): node.extra_fields for node in nodes}

    def test_the_keys_several_names_stand_behind(self) -> None:
        pair = name_key(KIND_APPLICATION, "Atlassian", WHOLE_WORDS)
        named = [
            (KIND_APPLICATION, "Atlassian", LONG),
            (KIND_APPLICATION, "Atlassian", TWIN),
            (KIND_APPLICATION, "Atlassian", "JIRA"),
        ]
        self.assertEqual(keys_of_several_names(named), {pair})
        # Case and spacing make no second name, and neither does another kind.
        same = [
            (KIND_APPLICATION, "Atlassian", LONG),
            (KIND_APPLICATION, " ATLASSIAN ", LONG.upper().replace(" ", "  ")),
            (KIND_PRODUCT, "Atlassian", TWIN),
        ]
        self.assertEqual(keys_of_several_names(same), set())
        # A vendor two names are cut to is shared whatever their products.
        vendors = [(KIND_APPLICATION, LONG, "One"), (KIND_PRODUCT, TWIN, "Two")]
        self.assertEqual(keys_of_several_names(vendors), {name_key(KIND_VENDOR, WHOLE_WORDS, "")})
        self.assertEqual(keys_of_several_names([(KIND_APPLICATION, "", "Tool")]), set())

    def test_one_long_name_alone_is_given_its_answer(self) -> None:
        fields = self.stamped_fields([application("a1", LONG), application("a2", "JIRA")])
        self.assertEqual(fields["a1"]["name_match_status"], MATCHED)
        self.assertEqual(fields["a1"]["entrio_id"], "E-100")

    def test_names_that_differ_in_the_word_the_bound_falls_in_take_no_answer(self) -> None:
        nodes = [application("a1", LONG), application("a2", TWIN), application("a3", "JIRA")]
        subject = self.build()
        subject.start_run()
        with (
            self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING") as logged,
            patch.object(AuditLogger, "log") as audited,
        ):
            self.assertEqual(subject.stamp(nodes), 3)
        for node in nodes[:2]:
            fields = node.extra_fields
            self.assertEqual(fields["name_match_status"], "Not reported")
            self.assertEqual(fields["name_match_reason"], AMBIGUOUS_NAME)
            self.assertEqual(fields["name_correction"], "None")
            for absent in ("normalised_product_name", "normalised_vendor_name", "entrio_id"):
                self.assertNotIn(absent, fields)
        self.assertNotIn("name_match_reason", nodes[2].extra_fields)
        # Counts only: no name is logged or audited.
        self.assertEqual(len(logged.output), 1)
        self.assertIn("2 records share their name", logged.output[0])
        self.assertEqual(parts_in(HOST, logged.output[0]), [])
        as_mock(audited).assert_called_once_with("entrio.names.ambiguous", records=2, names=1)

    def test_names_that_differ_beyond_the_bound_take_no_answer_either(self) -> None:
        self.assertEqual(sent_name(BEYOND), sent_name(LONG))
        with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"):
            fields = self.stamped_fields([application("a1", LONG), application("a2", BEYOND)])
        self.assertEqual(
            {found["name_match_status"] for found in fields.values()}, {"Not reported"}
        )

    def test_the_same_name_twice_is_one_name(self) -> None:
        nodes = [application("a1", LONG), application("a2", f"  {LONG.upper()}")]
        subject = self.build()
        subject.start_run()
        with patch.object(AuditLogger, "log") as audited:
            subject.stamp(nodes)
        self.assertEqual(
            [node.extra_fields["name_match_status"] for node in nodes], [MATCHED, MATCHED]
        )
        as_mock(audited).assert_not_called()

    def test_a_vendor_two_names_are_cut_to_names_neither_record_s(self) -> None:
        vendor = Answer(
            name_key(KIND_VENDOR, WHOLE_WORDS, ""),
            KIND_VENDOR,
            WHOLE_WORDS,
            "",
            "Acme",
            entrio_id="E-7",
            status=MATCHED,
            answered_at=FIRST_GIVEN,
            checked_at=CONFIRMED,
        )
        self.store.save_catalog_stream([vendor.to_row()], ANSWERS_STREAM)
        alone = self.stamped_fields([application("a1", "One", vendor=LONG)], vendors=True)
        self.assertEqual(alone["a1"]["normalised_vendor_name"], "Acme")
        self.assertEqual(alone["a1"]["entrio_id"], "E-7")
        with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"):
            fields = self.stamped_fields(
                [
                    application("a1", "One", vendor=LONG),
                    application("a2", "Two", vendor=TWIN),
                    application("a3", "JIRA"),
                ],
                vendors=True,
            )
        for sys_id in ("a1", "a2"):
            self.assertEqual(fields[sys_id]["name_match_reason"], AMBIGUOUS_NAME)
            self.assertNotIn("normalised_vendor_name", fields[sys_id])
            self.assertNotIn("entrio_id", fields[sys_id])
        self.assertNotIn("name_match_reason", fields["a3"])

    def test_an_override_for_the_text_is_given_to_neither(self) -> None:
        # One entry stands for the text, and nothing says whose it is.
        path = os.path.join(self.base, "overrides.json")
        row = {
            "kind": KIND_APPLICATION,
            "vendor": "Atlassian",
            "product": WHOLE_WORDS,
            "normalisedVendor": "Atlassian Pty",
            "normalisedProduct": "Jira",
        }
        with open(path, "w", encoding="utf-8") as handle:
            json.dump({"overrides": [row]}, handle)
        alone = self.stamped_fields([application("a1", LONG)], overrides_path=path)
        self.assertEqual(alone["a1"]["name_match_source"], "Override")
        with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"):
            fields = self.stamped_fields(
                [application("a1", LONG), application("a2", TWIN)], overrides_path=path
            )
        for found in fields.values():
            self.assertEqual(found["name_match_reason"], AMBIGUOUS_NAME)
            self.assertNotIn("name_match_source", found)
            self.assertNotIn("normalised_product_name", found)

    def test_nothing_is_planned_or_sent_for_them(self) -> None:
        options: Dict[str, Any] = {
            "write_back_mode": "apply",
            "write_back_staging_table": "u_names",
        }
        for twins, sent in ((False, ["a1"]), (True, [])):
            with self.subTest(twins=twins):
                subject = self.build(write_back=True, **options)
                subject.start_run()
                nodes = [application("a1", LONG)]
                if twins:
                    nodes.append(application("a2", TWIN))
                if twins:
                    with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"):
                        subject.stamp(nodes)
                else:
                    subject.stamp(nodes)
                writer = Writer()
                subject.refresh(cast(Any, writer))
                self.assertEqual([sys_id for _, _, sys_id, _ in writer.sent], sent)
                self.assertEqual(
                    [row["record_sys_id"] for row in self.stream(CORRECTIONS_STREAM)], sent
                )

    def test_a_product_takes_no_date_by_a_name_that_is_another_s_too(self) -> None:
        self.entrio.versions = [
            {
                "product": WHOLE_WORDS,
                "version": "1",
                "entrioReleaseDate": "2020-01-01",
                "entrioEOSDate": "2030-01-01",
                "entrioEOLDate": "2031-01-01",
            }
        ]

        def product(sys_id: str, name: str) -> ResourceNode:
            fields = {
                NAME_KIND: KIND_PRODUCT,
                SOURCE_VENDOR: "Atlassian",
                SOURCE_PRODUCT: name,
                "source_product_version": "1",
            }
            return record(sys_id, "TechnologyProduct", **fields)

        subject = self.build(answers="api")
        subject.start_run()
        subject.refresh()
        subject.start_run()
        alone = [product("p1", LONG)]
        subject.stamp(alone)
        self.assertEqual(alone[0].extra_fields["entrio_end_of_life_date"], "2031-01-01")
        twins = [product("p1", LONG), product("p2", TWIN)]
        with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"):
            subject.stamp(twins)
        for node in twins:
            self.assertNotIn("entrio_end_of_life_date", node.extra_fields)

    def test_the_refresh_keeps_no_answer_under_the_text(self) -> None:
        # The view of this run may not hold the second name yet: the records
        # stamped say the key is shared too. The text was handed over and
        # that much is kept; the answer is not.
        subject = self.build()
        subject.start_run()
        with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"):
            subject.stamp([application("a1", LONG), application("a2", TWIN)])
        subject.refresh()
        (kept,) = [row for row in self.stream(ANSWERS_STREAM) if row["name_key"] == NEW_KEY]
        self.assertEqual(kept["match_status"], "Sent")
        self.assertEqual(kept["entrio_product_name"], "")
        self.assertEqual(kept["entrio_id"], "")
        subject.start_run()
        nodes = [application("a1", LONG)]
        subject.stamp(nodes)
        self.assertEqual(nodes[0].extra_fields["name_match_status"], "Sent")
        self.assertNotIn("normalised_product_name", nodes[0].extra_fields)

    def test_a_text_the_view_alone_holds_two_names_for_keeps_no_answer(self) -> None:
        # No record of the second name was stamped in this run.
        self.warehouse.rows.append(["application", "Atlassian", TWIN, "", "COTS", ""])
        subject = self.build()
        subject.start_run()
        subject.stamp([application("a1", LONG)])
        subject.refresh()
        (kept,) = [row for row in self.stream(ANSWERS_STREAM) if row["name_key"] == NEW_KEY]
        self.assertEqual(kept["match_status"], "Sent")

    def test_a_row_several_names_are_cut_to_is_shared(self) -> None:
        def rows(*products: str) -> List[PortfolioRow]:
            return rows_from_view(
                view_row(KIND_APPLICATION, "Atlassian", name) for name in products
            )

        self.assertEqual(
            {row.product: row.shared for row in rows(LONG, TWIN, "JIRA")},
            {"JIRA": False, WHOLE_WORDS: True},
        )
        self.assertEqual([row.shared for row in rows(LONG, BEYOND)], [True])
        # Case and spacing make no second name.
        self.assertEqual([row.shared for row in rows(LONG, f"  {LONG.upper()}")], [False])
        cased = rows_from_view(
            view_row(KIND_APPLICATION, vendor, LONG) for vendor in ("Atlassian", "ATLASSIAN")
        )
        self.assertEqual({row.shared for row in cased}, {False})
        vendors = rows_from_view(view_row(KIND_VENDOR, name, "") for name in (LONG, TWIN, "Acme"))
        self.assertEqual(
            {row.vendor: row.shared for row in vendors}, {"Acme": False, WHOLE_WORDS: True}
        )

    def test_nothing_is_kept_or_carried_for_a_shared_row(self) -> None:
        (shared,) = rows_from_view(
            view_row(KIND_APPLICATION, "Atlassian", name) for name in (LONG, TWIN)
        )
        self.assertEqual(shared.former_key, OLD_KEY)
        former = {OLD_KEY: kept_answer()}
        self.assertEqual(with_carried(former, [shared]), former)
        self.assertEqual(
            set(with_carried(former, [shared._replace(shared=False)])), {OLD_KEY, NEW_KEY}
        )
        mine = {NEW_KEY: kept_answer(key=NEW_KEY, product=WHOLE_WORDS)}
        for previous, rows in ((former, None), (mine, None), (mine, [entrio_row(WHOLE_WORDS)])):
            with self.subTest(previous=sorted(previous), asked=rows is not None):
                answers = resolve_answers(previous, [shared], set(), rows, TODAY)
                self.assertEqual(
                    answers,
                    {
                        NEW_KEY: Answer(
                            NEW_KEY,
                            KIND_APPLICATION,
                            "Atlassian",
                            WHOLE_WORDS,
                            status="Sent",
                            exported=True,
                        )
                    },
                )
        # An answer the key held is dropped, and the history says when.
        dropped = resolve_answers(mine, [shared], set(), None, TODAY)
        (entry,) = history.changes(mine, dropped, TODAY)
        self.assertEqual(
            (entry["name_key"], entry["match_status"], entry["entrio_product_name"]),
            (NEW_KEY, "Sent", ""),
        )
        # One never handed over says so.
        fresh = resolve_answers({}, [shared], set(), None, TODAY)
        self.assertEqual((fresh[NEW_KEY].status, fresh[NEW_KEY].exported), ("Not sent", False))
        handed = resolve_answers({}, [shared], {NEW_KEY}, None, TODAY)
        self.assertEqual((handed[NEW_KEY].status, handed[NEW_KEY].exported), ("Sent", True))


TWIN_CUT = TWIN[:MAX_NAME_LENGTH]
TWIN_KEY = name_key(KIND_APPLICATION, "Atlassian", TWIN_CUT)
APPLY: Dict[str, Any] = {
    "answers": "api",
    "write_back_mode": "apply",
    "write_back_staging_table": "u_names",
}


class TestTheNameLeftWhenTheOtherGoes(EnrichmentCase):
    """Two names a release before the cut between words kept apart, each with
    its answer, are one text now. Whichever goes first, the record left is
    never given, and ServiceNow is never sent, the answer of the one that
    went, and the history says nothing of a change from one to the other."""

    def setUp(self) -> None:
        super().setUp()
        self.store.save_catalog_stream(
            [
                kept_answer().to_row(),
                kept_answer(
                    key=TWIN_KEY, product=TWIN_CUT, entrio_product="Confluence", entrio_id="E-200"
                ).to_row(),
            ],
            ANSWERS_STREAM,
        )
        self.entrio.clean_names = [entrio_row(CUT), entrio_row(TWIN_CUT, "Confluence")]
        self.entrio.loaded = {OLD_KEY: ("Atlassian", CUT), TWIN_KEY: ("Atlassian", TWIN_CUT)}
        self.entrio.org_ids = {OLD_KEY: "E-100", TWIN_KEY: "E-200"}
        self.writer = Writer()

    def run_over(self, subject: EntrioEnrichment, held: Dict[str, str]) -> Dict[str, Any]:
        """One run over the records ``held`` by ID, and the fields of the first."""
        self.warehouse.rows = [
            ["application", "Atlassian", name, "", "COTS", ""] for name in held.values()
        ]
        self.now += dt.timedelta(days=1)
        subject.start_run()
        nodes = [application(sys_id, name) for sys_id, name in held.items()]
        if len(nodes) > 1:
            with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"):
                subject.stamp(nodes)
        else:
            subject.stamp(nodes)
        subject.refresh(cast(Any, self.writer))
        return nodes[0].extra_fields

    def left_alone(self, left: str, cleansed: str, entrio_id: str, other: str) -> None:
        both = {"a1": LONG, "a2": TWIN}
        subject = self.build(write_back=True, **APPLY)
        self.run_over(subject, both)
        self.run_over(subject, both)
        self.assertEqual(self.writer.sent, [])
        alone = {left: both[left]}
        # The first run alone: nothing is known of the name yet.
        fields = self.run_over(subject, alone)
        self.assertEqual(fields["name_match_status"], "Sent")
        self.assertNotIn("normalised_product_name", fields)
        self.assertNotIn("entrio_id", fields)
        self.assertEqual(fields["name_correction"], "None")
        self.assertEqual(self.writer.sent, [])
        # From the next on it has Entrio's answer to its own name.
        for _ in range(2):
            fields = self.run_over(subject, alone)
            self.assertEqual(fields["name_match_status"], MATCHED)
            self.assertEqual(fields["normalised_product_name"], cleansed)
            self.assertEqual(fields["entrio_id"], entrio_id)
        sent = [(sys_id, values) for _, _, sys_id, values in self.writer.sent]
        self.assertEqual([sys_id for sys_id, _ in sent], [left])
        self.assertIn(cleansed, sent[0][1].values())
        self.assertNotIn(other, sent[0][1].values())
        entries = [row for row in self.stream(HISTORY_STREAM) if row["name_key"] == NEW_KEY]
        self.assertEqual([row["entrio_product_name"] for row in entries], [cleansed])
        self.assertEqual(
            [row for row in self.stream(ANSWERS_STREAM) if row["previous_product_name"]], []
        )

    def test_the_second_is_left_when_the_first_goes(self) -> None:
        self.left_alone("a2", "Confluence", "E-200", "Jira Software")

    def test_the_first_is_left_when_the_second_goes(self) -> None:
        self.left_alone("a1", "Jira Software", "E-100", "Confluence")


def override_row(product: str, normalised: str, kind: str = KIND_APPLICATION) -> Dict[str, str]:
    return {
        "kind": kind,
        "vendor": "Atlassian",
        "product": product,
        "normalisedVendor": "Atlassian Pty",
        "normalisedProduct": normalised,
        "reason": "By hand",
    }


class TestAnOverrideForOneOfTwoNames(EnrichmentCase):
    """An override wins over the guard where it names one record's name and no
    other's. The file takes no name over 256 characters, so that is an entry
    under the first 256 characters of a name, which still differ where the
    names differ in the word the bound falls in. One under the text both are
    cut to, or under 256 characters both begin with, is given to neither.
    Nothing of Entrio's is given with it, and only the record it names is
    sent a correction."""

    def setUp(self) -> None:
        super().setUp()
        self.warehouse.rows = [list(row) for row in VIEW]
        self.store.save_catalog_stream(
            [kept_answer(key=NEW_KEY, product=WHOLE_WORDS).to_row()], ANSWERS_STREAM
        )
        self.writer = Writer()

    def subject(self, *rows: Dict[str, str]) -> EntrioEnrichment:
        path = os.path.join(self.base, "overrides.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump({"overrides": list(rows)}, handle)
        return self.build(write_back=True, overrides_path=path, **APPLY)

    def run_over(
        self, subject: EntrioEnrichment, held: Dict[str, str]
    ) -> Dict[str, Dict[str, Any]]:
        """One run over the records ``held`` by ID, and their fields."""
        subject.start_run()
        nodes = [application(sys_id, name) for sys_id, name in held.items()]
        subject.stamp(nodes)
        subject.refresh(cast(Any, self.writer))
        return {str(node.extra_fields["sys_id"]): node.extra_fields for node in nodes}

    def sent(self) -> List[Tuple[str, str]]:
        return [
            (sys_id, values["normalised_product_name"]) for _, _, sys_id, values in self.writer.sent
        ]

    def assert_overridden(self, fields: Dict[str, Any], product: str) -> None:
        self.assertEqual(fields["name_match_status"], MATCHED)
        self.assertEqual(fields["name_match_source"], "Override")
        self.assertEqual(fields["name_match_reason"], "By hand")
        self.assertEqual(fields["normalised_vendor_name"], "Atlassian Pty")
        self.assertEqual(fields["normalised_product_name"], product)
        # Nothing Entrio said of the shared text comes with it.
        for absent in ("entrio_id", "vendor_name_comparison", "name_answered_on"):
            self.assertNotIn(absent, fields)

    def assert_guarded(self, fields: Dict[str, Any]) -> None:
        self.assertEqual(fields["name_match_status"], "Not reported")
        self.assertEqual(fields["name_match_reason"], AMBIGUOUS_NAME)
        self.assertEqual(fields["name_correction"], "None")
        for absent in ("normalised_product_name", "name_match_source", "entrio_id"):
            self.assertNotIn(absent, fields)

    def test_the_keys_an_override_cannot_be_read_by(self) -> None:
        named = [(KIND_APPLICATION, "Atlassian", LONG), (KIND_APPLICATION, "Atlassian", TWIN)]
        self.assertEqual(override_keys_of_several_names(named), {NEW_KEY})
        # Names alike in their first 256 characters share their former key too.
        beyond = [(KIND_APPLICATION, "Atlassian", LONG), (KIND_APPLICATION, "Atlassian", BEYOND)]
        self.assertEqual(override_keys_of_several_names(beyond), {NEW_KEY, OLD_KEY})
        # A record named by the 256 characters themselves shares that key.
        short = [(KIND_APPLICATION, "Atlassian", LONG), (KIND_APPLICATION, "Atlassian", CUT)]
        self.assertEqual(override_keys_of_several_names(short), {OLD_KEY})
        same = [(KIND_APPLICATION, "Atlassian", LONG), (KIND_APPLICATION, "ATLASSIAN", LONG)]
        self.assertEqual(override_keys_of_several_names(same), set())
        # A vendor two names are cut to shares its own key and no pair's.
        vendors = [(KIND_APPLICATION, LONG, "One"), (KIND_APPLICATION, TWIN, "Two")]
        shared_vendor = name_key(KIND_VENDOR, WHOLE_WORDS, "")
        self.assertEqual(override_keys_of_several_names(vendors), {shared_vendor})
        alike = [(KIND_APPLICATION, LONG, "One"), (KIND_APPLICATION, BEYOND, "Two")]
        self.assertEqual(
            override_keys_of_several_names(alike), {shared_vendor, name_key(KIND_VENDOR, CUT, "")}
        )
        # Many records of one vendor are one name of it.
        one = [(KIND_APPLICATION, "Atlassian", "One"), (KIND_APPLICATION, "atlassian", "Two")]
        self.assertEqual(override_keys_of_several_names(one), set())

    def test_one_of_the_two_has_an_override(self) -> None:
        subject = self.subject(override_row(CUT, "Jira"))
        with (
            self.assertLogs("ardoq_sync.sync.entrio_enrichment", "INFO") as logged,
            patch.object(AuditLogger, "log") as audited,
        ):
            subject.start_run()
            nodes = [application("a1", LONG), application("a2", TWIN)]
            subject.stamp(nodes)
        self.assert_overridden(nodes[0].extra_fields, "Jira")
        self.assertEqual(nodes[0].extra_fields["name_correction"], "Pending")
        self.assert_guarded(nodes[1].extra_fields)
        calls = [
            call.args + tuple(sorted(call.kwargs.items())) for call in as_mock(audited).mock_calls
        ]
        self.assertIn(("entrio.names.ambiguous", ("names", 1), ("records", 1)), calls)
        self.assertIn(("entrio.names.overridden", ("records", 1)), calls)
        counted = [line for line in logged.output if "override written for their own name" in line]
        self.assertEqual(len(counted), 1)
        self.assertIn("INFO", counted[0])
        self.assertIn("1 records", counted[0])
        self.assertEqual(parts_in(HOST, "\n".join(logged.output)), [])
        subject.refresh(cast(Any, self.writer))
        self.assertEqual(self.sent(), [("a1", "Jira")])
        # Entrio's side of the shared key is as without an override.
        (kept,) = [row for row in self.stream(ANSWERS_STREAM) if row["name_key"] == NEW_KEY]
        self.assertEqual((kept["match_status"], kept["entrio_product_name"]), ("Sent", ""))

    def test_each_has_an_override_of_its_own(self) -> None:
        subject = self.subject(override_row(CUT, "Jira"), override_row(TWIN_CUT, "Confluence"))
        with patch.object(AuditLogger, "log") as audited:
            subject.start_run()
            nodes = [application("a1", LONG), application("a2", TWIN)]
            subject.stamp(nodes)
        self.assert_overridden(nodes[0].extra_fields, "Jira")
        self.assert_overridden(nodes[1].extra_fields, "Confluence")
        names = [call.args[0] for call in as_mock(audited).mock_calls]
        self.assertNotIn("entrio.names.ambiguous", names)
        self.assertEqual(names.count("entrio.names.overridden"), 1)
        subject.refresh(cast(Any, self.writer))
        self.assertEqual(sorted(self.sent()), [("a1", "Jira"), ("a2", "Confluence")])

    def test_an_override_that_names_both_is_given_to_neither(self) -> None:
        both = {"a1": LONG, "a2": TWIN}
        for rows, held in (
            # Under the text both are cut to.
            ((override_row(WHOLE_WORDS, "Jira"),), both),
            # Under 256 characters both begin with.
            ((override_row(CUT, "Jira"),), {"a1": LONG, "a2": BEYOND}),
            # Under 256 characters that are another record's whole name.
            ((override_row(CUT, "Jira"),), {**both, "a3": CUT}),
            # One of another kind.
            ((override_row(CUT, "Jira", KIND_PRODUCT),), both),
        ):
            with (
                self.subTest(rows=len(rows), held=sorted(held)),
                self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"),
            ):
                fields = self.run_over(self.subject(*rows), held)
                self.assert_guarded(fields["a1"])
                self.assert_guarded(fields["a2"])
                self.assertEqual([sys_id for sys_id, _ in self.sent() if sys_id != "a3"], [])

    def test_a_guarded_record_is_counted_as_guarded_alone(self) -> None:
        # The entry is a third record's; the two guarded ones are counted once.
        subject = self.subject(override_row(CUT, "Jira"))
        subject.start_run()
        nodes = [application("a1", LONG), application("a2", TWIN), application("a3", CUT)]
        with (
            self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING") as logged,
            patch.object(AuditLogger, "log") as audited,
        ):
            subject.stamp(nodes)
        self.assertEqual(
            [call.args[0] for call in as_mock(audited).mock_calls], ["entrio.names.ambiguous"]
        )
        self.assertEqual(len(logged.output), 1)
        self.assertEqual(nodes[2].extra_fields["normalised_product_name"], "Jira")

    def test_the_entry_for_the_name_itself_wins_over_one_for_the_shared_text(self) -> None:
        subject = self.subject(override_row(WHOLE_WORDS, "Shared"), override_row(CUT, "Jira"))
        with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"):
            fields = self.run_over(subject, {"a1": LONG, "a2": TWIN})
        self.assert_overridden(fields["a1"], "Jira")
        self.assert_guarded(fields["a2"])

    def test_a_record_that_shares_only_its_vendor_takes_its_own_override(self) -> None:
        # The entry under the names as they are sent now is found first.
        subject = self.subject(
            {**override_row("One", "Former"), "vendor": CUT},
            {**override_row("One", "Uno"), "vendor": WHOLE_WORDS},
        )
        subject.start_run()
        nodes = [application("a1", "One", vendor=LONG), application("a2", "Two", vendor=TWIN)]
        with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"):
            subject.stamp(nodes)
        self.assert_overridden(nodes[0].extra_fields, "Uno")
        self.assert_guarded(nodes[1].extra_fields)

    def vendor_row(self, vendor: str, normalised: str = "Acme Corp") -> Dict[str, str]:
        return {
            "kind": KIND_VENDOR,
            "vendor": vendor,
            "product": "",
            "normalisedVendor": normalised,
            "normalisedProduct": "",
        }

    def test_a_vendor_s_entry_names_the_vendor_of_the_records_it_is_alone_for(self) -> None:
        # Two vendors that are one text as sent: an entry under the first 256
        # characters of one names that vendor, and the record stays guarded.
        held = [("a1", "One", LONG), ("a2", "Two", TWIN)]
        for entry, given in ((CUT, ["a1"]), (TWIN_CUT, ["a2"]), (WHOLE_WORDS, [])):
            with self.subTest(given=given):
                subject = self.subject(self.vendor_row(entry))
                subject.start_run()
                nodes = [application(sys_id, name, vendor=vendor) for sys_id, name, vendor in held]
                with (
                    self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"),
                    patch.object(AuditLogger, "log") as audited,
                ):
                    subject.stamp(nodes)
                for node in nodes:
                    fields = node.extra_fields
                    self.assert_guarded(fields)
                    self.assertEqual(
                        fields.get("normalised_vendor_name"),
                        "Acme Corp" if fields["sys_id"] in given else None,
                    )
                calls = [
                    call.args + tuple(sorted(call.kwargs.items()))
                    for call in as_mock(audited).mock_calls
                ]
                self.assertIn(("entrio.names.ambiguous", ("names", 1), ("records", 2)), calls)
                self.assertEqual(("entrio.names.overridden", ("records", 1)) in calls, bool(given))
                subject.refresh(cast(Any, self.writer))
                self.assertEqual(self.sent(), [])

    def test_a_vendor_s_entry_names_the_vendor_of_two_products_that_are_one_text(self) -> None:
        subject = self.subject(self.vendor_row("Atlassian", "Atlassian Pty"))
        with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"):
            fields = self.run_over(subject, {"a1": LONG, "a2": TWIN})
        for found in fields.values():
            self.assert_guarded(found)
            self.assertEqual(found["normalised_vendor_name"], "Atlassian Pty")
        self.assertEqual(self.sent(), [])

    def test_a_pair_s_entry_without_a_vendor_takes_the_vendor_s_entry(self) -> None:
        pair = {**override_row(CUT, "Jira"), "normalisedVendor": ""}
        subject = self.subject(pair, self.vendor_row("Atlassian", "Atlassian Pty"))
        with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"):
            fields = self.run_over(subject, {"a1": LONG, "a2": TWIN})
        self.assert_overridden(fields["a1"], "Jira")
        self.assert_guarded(fields["a2"])
        self.assertEqual(fields["a2"]["normalised_vendor_name"], "Atlassian Pty")

    def test_the_override_stands_when_the_other_name_goes(self) -> None:
        subject = self.subject(override_row(CUT, "Jira"))
        with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"):
            self.run_over(subject, {"a1": LONG, "a2": TWIN})
        self.assertEqual(self.sent(), [("a1", "Jira")])
        for _ in range(2):
            with patch.object(AuditLogger, "log") as audited:
                fields = self.run_over(subject, {"a1": LONG})
            # An override for a name that is one record's is no event.
            self.assertNotIn(
                "entrio.names.overridden", [call.args[0] for call in as_mock(audited).mock_calls]
            )
            self.assertEqual(fields["a1"]["name_match_source"], "Override")
            self.assertEqual(fields["a1"]["normalised_product_name"], "Jira")
        # Sent once: the record's values did not change when it was left alone.
        self.assertEqual(self.sent(), [("a1", "Jira")])

    def test_the_override_stands_when_another_name_comes(self) -> None:
        subject = self.subject(override_row(CUT, "Jira"))
        alone = self.run_over(subject, {"a1": LONG})
        self.assertEqual(alone["a1"]["normalised_product_name"], "Jira")
        self.assertEqual(self.sent(), [("a1", "Jira")])
        for _ in range(2):
            with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"):
                fields = self.run_over(subject, {"a1": LONG, "a2": TWIN})
            self.assert_overridden(fields["a1"], "Jira")
            self.assert_guarded(fields["a2"])
        self.assertEqual(self.sent(), [("a1", "Jira")])

    def with_entrio_s_answer(self) -> EntrioEnrichment:
        """Entrio holds an answer and an ID for the name, and the override
        names the vendor as Entrio does."""
        self.entrio.clean_names = [entrio_row(WHOLE_WORDS), entrio_row(CUT)]
        self.entrio.loaded = {NEW_KEY: ("Atlassian", WHOLE_WORDS)}
        self.entrio.org_ids = {NEW_KEY: "E-100"}
        return self.subject({**override_row(CUT, "Jira"), "normalisedVendor": "Atlassian"})

    def of_entrio(self, fields: Dict[str, Any]) -> Tuple[Any, Any]:
        self.assertEqual(
            (fields["name_match_source"], fields["normalised_product_name"]), ("Override", "Jira")
        )
        self.assertEqual(fields["normalised_vendor_name"], "Atlassian")
        return fields.get("entrio_id"), fields.get("vendor_name_comparison")

    def ids_sent(self) -> List[Any]:
        """Entrio's ID in each correction sent, in order; all carry the override's names."""
        for _, _, sys_id, values in self.writer.sent:
            self.assertEqual(
                (sys_id, values["normalised_vendor_name"], values["normalised_product_name"]),
                ("a1", "Atlassian", "Jira"),
            )
        return [values.get("entrio_id") for _, _, _, values in self.writer.sent]

    def test_what_entrio_answered_is_withheld_while_another_name_is_there(self) -> None:
        # The override's names never change. Entrio's ID and the comparison
        # with its vendor name go while the name is shared, and the same
        # names are sent again without the ID.
        subject = self.with_entrio_s_answer()
        for _ in range(2):
            fields = self.run_over(subject, {"a1": LONG})
            self.assertEqual(self.of_entrio(fields["a1"]), ("E-100", "Agree"))
        self.assertEqual(self.ids_sent(), ["E-100"])
        for _ in range(2):
            with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"):
                fields = self.run_over(subject, {"a1": LONG, "a2": TWIN})
            self.assertEqual(self.of_entrio(fields["a1"]), (None, None))
            self.assert_guarded(fields["a2"])
        self.assertEqual(self.ids_sent(), ["E-100", None])

    def test_what_entrio_answered_returns_when_the_other_name_goes(self) -> None:
        # The comparison is back in the first run alone and the ID in the
        # second, with one correction that carries the ID.
        subject = self.with_entrio_s_answer()
        with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"):
            fields = self.run_over(subject, {"a1": LONG, "a2": TWIN})
        self.assertEqual(self.of_entrio(fields["a1"]), (None, None))
        self.assertEqual(self.ids_sent(), [None])
        fields = self.run_over(subject, {"a1": LONG})
        self.assertEqual(self.of_entrio(fields["a1"]), (None, "Agree"))
        self.assertEqual(self.ids_sent(), [None])
        for _ in range(2):
            fields = self.run_over(subject, {"a1": LONG})
            self.assertEqual(self.of_entrio(fields["a1"]), ("E-100", "Agree"))
        self.assertEqual(self.ids_sent(), [None, "E-100"])


SHORT = "Short tool"


class TestAnOverrideForAShorterRecord(EnrichmentCase):
    """A record whose whole name is the first 256 characters of a longer
    record's name has that text as its own key. An override written under it
    is the shorter record's: the longer name does not take it by its former
    key, and is given what it would be with no override. With no such record
    in the run the entry is still read for the longer name."""

    def setUp(self) -> None:
        super().setUp()
        self.writer = Writer()

    def subject(self, *rows: Dict[str, str]) -> EntrioEnrichment:
        path = os.path.join(self.base, "overrides.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump({"overrides": list(rows)}, handle)
        return self.build(write_back=True, overrides_path=path, **APPLY)

    def run_over(
        self, subject: EntrioEnrichment, nodes: List[ResourceNode]
    ) -> Tuple[Dict[str, Dict[str, Any]], List[Tuple[Any, ...]], List[str]]:
        """One run: the fields by record, the audit events and the warnings."""
        subject.start_run()
        with (
            self.assertLogs("ardoq_sync.sync.entrio_enrichment", "INFO") as logged,
            patch.object(AuditLogger, "log") as audited,
        ):
            logging.getLogger("ardoq_sync.sync.entrio_enrichment").info("a line to find")
            subject.stamp(nodes)
        subject.refresh(cast(Any, self.writer))
        events = [
            call.args + tuple(sorted(call.kwargs.items())) for call in as_mock(audited).mock_calls
        ]
        warnings = [line for line in logged.output if line.startswith("WARNING")]
        return (
            {str(node.extra_fields["sys_id"]): node.extra_fields for node in nodes},
            events,
            warnings,
        )

    def sent_for(self) -> List[str]:
        return [sys_id for _, _, sys_id, _ in self.writer.sent]

    def test_a_pair_s_entry_is_the_shorter_record_s_in_either_order(self) -> None:
        for order in (("a1", "a2"), ("a2", "a1")):
            with self.subTest(order=order):
                names = {"a1": LONG, "a2": CUT}
                nodes = [application(sys_id, names[sys_id]) for sys_id in order]
                fields, events, warnings = self.run_over(
                    self.subject(override_row(CUT, "Jira")), nodes
                )
                self.assertEqual(fields["a2"]["name_match_source"], "Override")
                self.assertEqual(fields["a2"]["normalised_product_name"], "Jira")
                # The longer name is as with no override at all.
                self.assertEqual(fields["a1"]["name_match_status"], "Not reported")
                for absent in ("name_match_source", "normalised_product_name", "name_match_reason"):
                    self.assertNotIn(absent, fields["a1"])
                self.assertEqual(fields["a1"]["name_correction"], "None")
                # Only the shorter record is ever sent the entry's names.
                self.assertEqual(set(self.sent_for()), {"a2"})
                self.assertIn(("entrio.names.override_withheld", ("records", 1)), events)
                self.assertEqual(len(warnings), 1)
                self.assertIn("1 records are not given an override", warnings[0])
                self.assertEqual(parts_in(HOST, "\n".join(warnings)), [])

    def test_a_vendor_s_entry_is_the_shorter_vendor_s_in_either_order(self) -> None:
        entry = {
            "kind": KIND_VENDOR,
            "vendor": CUT,
            "product": "",
            "normalisedVendor": "Acme Corp",
            "normalisedProduct": "",
        }
        for order in (("a1", "a2"), ("a2", "a1")):
            with self.subTest(order=order):
                vendors = {"a1": LONG, "a2": CUT}
                nodes = [application(sys_id, SHORT, vendor=vendors[sys_id]) for sys_id in order]
                fields, events, warnings = self.run_over(self.subject(entry), nodes)
                self.assertEqual(fields["a2"]["normalised_vendor_name"], "Acme Corp")
                self.assertNotIn("normalised_vendor_name", fields["a1"])
                self.assertIn(("entrio.names.override_withheld", ("records", 1)), events)
                self.assertEqual(len(warnings), 1)

    def test_with_no_such_record_the_entry_is_still_the_longer_name_s(self) -> None:
        vendor_entry = {
            "kind": KIND_VENDOR,
            "vendor": CUT,
            "product": "",
            "normalisedVendor": "Acme Corp",
            "normalisedProduct": "",
        }
        for nodes, rows in (
            ([application("a1", LONG), application("a2", "JIRA")], (override_row(CUT, "Jira"),)),
            (
                [application("a1", SHORT, vendor=LONG), application("a2", "JIRA")],
                (vendor_entry,),
            ),
            # Another kind's record of those characters has another key.
            (
                [
                    application("a1", LONG),
                    record(
                        "p1",
                        "TechnologyProduct",
                        **{
                            NAME_KIND: KIND_PRODUCT,
                            SOURCE_VENDOR: "Atlassian",
                            SOURCE_PRODUCT: CUT,
                        },
                    ),
                ],
                (override_row(CUT, "Jira"),),
            ),
        ):
            with self.subTest(rows=rows[0]["kind"], held=len(nodes)):
                fields, events, warnings = self.run_over(self.subject(*rows), nodes)
                given = fields["a1"]
                self.assertEqual(
                    given.get("normalised_product_name") or given.get("normalised_vendor_name"),
                    "Jira" if rows[0]["kind"] == KIND_APPLICATION else "Acme Corp",
                )
                self.assertNotIn("entrio.names.override_withheld", [event[0] for event in events])
                self.assertEqual(warnings, [])

    def test_an_entry_under_the_longer_name_s_own_key_is_no_refusal(self) -> None:
        nodes = [application("a1", LONG), application("a2", CUT)]
        rows = (override_row(CUT, "Jira"), override_row(WHOLE_WORDS, "Whole"))
        fields, events, warnings = self.run_over(self.subject(*rows), nodes)
        self.assertEqual(fields["a1"]["normalised_product_name"], "Whole")
        self.assertEqual(fields["a2"]["normalised_product_name"], "Jira")
        self.assertNotIn("entrio.names.override_withheld", [event[0] for event in events])
        self.assertEqual(warnings, [])

    VENDOR_ENTRY: Dict[str, str] = {
        "kind": KIND_VENDOR,
        "vendor": CUT,
        "product": "",
        "normalisedVendor": "Acme Corp",
        "normalisedProduct": "",
    }

    def root(self, node_id: str, name: str) -> ResourceNode:
        return ResourceNode(id=node_id, name=name, depth=0, source="Vendor tree")

    def test_a_root_does_not_take_the_entry_of_a_shorter_root_in_either_order(self) -> None:
        subject = self.subject(self.VENDOR_ENTRY)
        subject.start_run()
        for roots in (
            [self.root("long", LONG), self.root("short", CUT)],
            [self.root("short", CUT), self.root("long", LONG)],
        ):
            with self.subTest(first=roots[0].id):
                named = {node.id: node.name for node in subject.cleansed_roots(roots)}
                self.assertEqual(named, {"long": LONG, "short": "Acme Corp"})

    def test_a_root_does_not_take_the_entry_of_a_vendor_the_stamp_saw(self) -> None:
        subject = self.subject(self.VENDOR_ENTRY)
        subject.start_run()
        with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "INFO"):
            logging.getLogger("ardoq_sync.sync.entrio_enrichment").info("a line to find")
            subject.stamp([application("a2", SHORT, vendor=CUT)])
        (named,) = subject.cleansed_roots([self.root("long", LONG)])
        self.assertEqual(named.name, LONG)

    def test_a_root_alone_still_takes_the_entry_under_its_first_characters(self) -> None:
        subject = self.subject(self.VENDOR_ENTRY)
        subject.start_run()
        # No other root and no record of those characters: before and after a stamp.
        nodes = [self.root("long", LONG), self.root("other", "Atlassian")]
        self.assertEqual(
            [node.name for node in subject.cleansed_roots(nodes)], ["Acme Corp", "Atlassian"]
        )
        subject.stamp([application("a2", SHORT, vendor="Atlassian")])
        self.assertEqual(
            [node.name for node in subject.cleansed_roots(nodes)], ["Acme Corp", "Atlassian"]
        )
        # A node below the root that is named by those characters is no vendor.
        below = ResourceNode(id="below", name=CUT, depth=1, source="Vendor tree")
        self.assertEqual(
            [node.name for node in subject.cleansed_roots([self.root("long", LONG), below])],
            ["Acme Corp", CUT],
        )

    def test_the_book_alone_reads_the_former_key_unless_it_is_taken(self) -> None:
        overrides = parse_overrides({"overrides": [override_row(CUT, "Jira")]})
        names, before = ("Atlassian", WHOLE_WORDS), ("Atlassian", CUT)
        free = AnswerBook({}, overrides)
        self.assertEqual(
            free.fields(KIND_APPLICATION, *names, before)["normalised_product_name"], "Jira"
        )
        self.assertFalse(free.withholds(KIND_APPLICATION, names, before))
        taken = AnswerBook({}, overrides, taken={OLD_KEY})
        self.assertEqual(
            taken.fields(KIND_APPLICATION, *names, before), {"name_match_status": "Not reported"}
        )
        self.assertTrue(taken.withholds(KIND_APPLICATION, names, before))
        # Nothing is withheld where no entry is under the former key, or none was.
        self.assertFalse(
            AnswerBook({}, {}, taken={OLD_KEY}).withholds(KIND_APPLICATION, names, before)
        )
        self.assertFalse(taken.withholds(KIND_APPLICATION, names, ("", "")))
        self.assertFalse(taken.withholds(KIND_APPLICATION, ("Atlassian", CUT), ("", "")))


def discovery(models: List[Dict[str, Any]]) -> ServiceNowConnector:
    return names_tests.connector(
        session(names_tests.api_with_discovery(models)), flags=names_tests.NAMES_AND_SAM
    )


def titles_of(snow: ServiceNowConnector) -> List[Dict[str, Any]]:
    return [
        found
        for found in snow.fetch_data()
        if found["kind"] == servicenow_names.DISCOVERED_SOFTWARE
    ]


class TestADiscoveredTitle(EnrichmentCase):
    """The title of discovered software is named, and keyed, by its names as
    they are sent: one an earlier release cut inside a word has another ID and
    states its former name, by which its component is found."""

    def test_a_title_within_the_bound_is_as_it_always_was(self) -> None:
        (title,) = titles_of(
            discovery([model(sys_id="d1", publisher=" Acme  Ltd ", display_name="Tool")])
        )
        self.assertEqual(title["id"], f"discovered-{name_key(KIND_DISCOVERY, 'Acme Ltd', 'Tool')}")
        self.assertEqual(title["name"], "Tool")
        self.assertEqual(title["fields"][SOURCE_VENDOR], "Acme Ltd")
        self.assertEqual(title["fields"]["vendor"], "Acme Ltd")
        self.assertNotIn(FORMER_NAME_KEY, title)

    def test_a_longer_title_ends_between_words_and_states_its_former_name(self) -> None:
        snow = discovery([model(sys_id="d1", publisher="Acme", display_name=LONG, version="1")])
        (title,) = titles_of(snow)
        self.assertEqual(title["name"], WHOLE_WORDS)
        self.assertEqual(parts_in(HOST, title["name"]), [])
        self.assertEqual(title["id"], f"discovered-{name_key(KIND_DISCOVERY, 'Acme', WHOLE_WORDS)}")
        self.assertNotEqual(title["id"], f"discovered-{name_key(KIND_DISCOVERY, 'Acme', CUT)}")
        # The field holds the name as ServiceNow does: what is sent is cut from it.
        self.assertEqual(title["fields"][SOURCE_PRODUCT], LONG)
        self.assertEqual(former_names_of(snow), {record_node_id(title["id"]): CUT})

    def test_a_long_publisher_changes_the_id_and_not_the_name(self) -> None:
        snow = discovery([model(sys_id="d1", publisher=OTHER, display_name="Tool")])
        (title,) = titles_of(snow)
        self.assertEqual(title["name"], "Tool")
        self.assertEqual(title["id"], f"discovered-{name_key(KIND_DISCOVERY, OTHER_WORDS, 'Tool')}")
        self.assertEqual(title["fields"]["vendor"], OTHER_WORDS)
        self.assertEqual(title["fields"][SOURCE_VENDOR], OTHER)
        # The name did not change, so the component is found by it as it is.
        self.assertEqual(former_names_of(snow), {})

    def test_a_title_without_a_product_is_named_by_its_publisher_in_whole_words(self) -> None:
        snow = discovery([model(sys_id="d1", publisher=OTHER, display_name="")])
        (title,) = titles_of(snow)
        self.assertEqual(title["name"], OTHER_WORDS)
        self.assertEqual(former_names_of(snow), {record_node_id(title["id"]): OTHER_CUT})

    def test_one_word_longer_than_the_bound_is_named_and_keyed_as_before(self) -> None:
        word = "x" * 300
        snow = discovery([model(sys_id="d1", publisher="Acme", display_name=word)])
        (title,) = titles_of(snow)
        self.assertEqual(title["name"], word[:MAX_NAME_LENGTH])
        self.assertEqual(
            title["id"], f"discovered-{name_key(KIND_DISCOVERY, 'Acme', word[:MAX_NAME_LENGTH])}"
        )
        self.assertEqual(former_names_of(snow), {})

    def test_models_that_differ_only_in_the_word_the_bound_falls_in_are_one_title(self) -> None:
        twin = LONG.replace(HOST, "web02.corp.example.com")
        snow = discovery(
            [
                model(sys_id="d1", publisher="Acme", display_name=LONG, version="1"),
                model(sys_id="d2", publisher="Acme", display_name=twin, version="2"),
            ]
        )
        (title,) = titles_of(snow)
        self.assertEqual(title["fields"]["discovery_model_count"], 2)
        # Of the two former names the first in the order of their text, whatever
        # order the models are read in: its component is the one renamed.
        self.assertLess(CUT, twin[:MAX_NAME_LENGTH])
        self.assertEqual(former_names_of(snow), {record_node_id(title["id"]): CUT})
        snow = discovery(
            [
                model(sys_id="d1", publisher="Acme", display_name=twin, version="2"),
                model(sys_id="d2", publisher="Acme", display_name=LONG, version="1"),
            ]
        )
        (title,) = titles_of(snow)
        self.assertEqual(former_names_of(snow), {record_node_id(title["id"]): CUT})

    def test_a_long_title_whose_whole_words_are_another_title_states_no_former_name(self) -> None:
        # The shorter title's component is the title's already, under the ID
        # the two now share: a former name would ask for a rename onto a name
        # that is held, every run. The longer one's old component is removed
        # as any component nothing reads is. Whichever model is read first.
        for order in (("d1", "d2"), ("d2", "d1")):
            with self.subTest(order=order):
                snow = discovery(
                    [
                        model(sys_id=order[0], publisher="Acme", display_name=LONG),
                        model(sys_id=order[1], publisher="Acme", display_name=WHOLE_WORDS),
                    ]
                )
                (title,) = titles_of(snow)
                self.assertEqual(title["name"], WHOLE_WORDS)
                self.assertEqual(title["fields"]["discovery_model_count"], 2)
                self.assertNotIn(FORMER_NAME_KEY, title)
                self.assertEqual(former_names_of(snow), {})

    def test_the_title_s_answer_is_found_under_its_former_key(self) -> None:
        old_key = name_key(KIND_DISCOVERY, "Acme", CUT)
        held = kept_answer(key=old_key, kind=KIND_DISCOVERY, vendor="Acme")
        self.store.save_catalog_stream([held.to_row()], ANSWERS_STREAM)
        snow = discovery([model(sys_id="d1", publisher="Acme", display_name=LONG, version="1")])
        nodes = [
            node
            for node in snow.resource_tree_from(snow.fetch_data())
            if node.extra_fields.get(NAME_KIND) == KIND_DISCOVERY
        ]
        subject = self.build()
        subject.start_run()
        subject.stamp(nodes)
        self.assertEqual(nodes[0].extra_fields["name_match_status"], MATCHED)
        self.assertEqual(nodes[0].extra_fields["normalised_product_name"], "Jira Software")


def vendor_id(name: str) -> str:
    return f"{VENDOR_NODE_PREFIX}{name_key(KIND_VENDOR, name, '')}"


class TestAVendor(EnrichmentCase):
    """A vendor's node ID is made of its name and follows it; its component is
    found by the name an earlier release pushed it under."""

    def records(self) -> List[ResourceNode]:
        app = {NAME_KIND: KIND_APPLICATION, SOURCE_PRODUCT: "Tool", SOURCE_VENDOR: LONG}
        title = {NAME_KIND: KIND_DISCOVERY, SOURCE_PRODUCT: "Other", SOURCE_VENDOR: OTHER}
        short = {NAME_KIND: KIND_PRODUCT, SOURCE_PRODUCT: "JIRA", SOURCE_VENDOR: "Atlassian"}
        return [
            record("a1", "BusinessApplication", **app),
            record("d1", "DiscoveredSoftware", **title),
            record("p1", "TechnologyProduct", **short),
            record("s1", "cmdb_ci_server"),
        ]

    def test_a_long_vendor_is_named_in_whole_words_and_says_its_former_name(self) -> None:
        subject = self.build(vendors=True)
        subject.start_run()
        nodes = self.records()
        subject.stamp(nodes)
        former = vendor_names_before(nodes, subject)
        vendors = {node.id: node.name for node in vendor_nodes(nodes, subject)[1:]}
        self.assertEqual(
            vendors,
            {
                vendor_id(WHOLE_WORDS): WHOLE_WORDS,
                vendor_id(OTHER_WORDS): OTHER_WORDS,
                vendor_id("Atlassian"): "Atlassian",
            },
        )
        self.assertEqual(former, {vendor_id(WHOLE_WORDS): CUT, vendor_id(OTHER_WORDS): OTHER_CUT})
        self.assertIn(vendor_id(WHOLE_WORDS), nodes[0].connections)

    def test_a_name_the_bound_falls_just_after_a_space_of(self) -> None:
        # An application's vendor was named with the space the cut ended in,
        # a title's without it: the title was made from a name cleaned twice.
        spaced = words(MAX_NAME_LENGTH) + "tail"
        self.assertTrue(clean(spaced).endswith(" "))
        subject = self.build(vendors=True)
        subject.start_run()
        for kind, former in (
            (KIND_APPLICATION, {vendor_id(clean(clean(spaced))): clean(spaced)}),
            (KIND_DISCOVERY, {}),
        ):
            fields = {NAME_KIND: kind, SOURCE_PRODUCT: "Tool", SOURCE_VENDOR: spaced}
            with self.subTest(kind=kind):
                self.assertEqual(
                    vendor_names_before([record("r1", "Record", **fields)], subject), former
                )

    def test_two_former_vendors_that_are_one_now_give_the_first_former_name(self) -> None:
        twin = LONG.replace(HOST, "web00.corp.example.com")
        subject = self.build(vendors=True)
        subject.start_run()
        nodes = [
            record(
                f"a{at}",
                "BusinessApplication",
                **{NAME_KIND: KIND_APPLICATION, SOURCE_PRODUCT: "Tool", SOURCE_VENDOR: vendor},
            )
            for at, vendor in enumerate((LONG, twin, LONG))
        ]
        self.assertLess(twin[:MAX_NAME_LENGTH], CUT)
        self.assertEqual(
            vendor_names_before(nodes, subject), {vendor_id(WHOLE_WORDS): twin[:MAX_NAME_LENGTH]}
        )

    def test_a_vendor_named_by_its_normalised_name_has_no_former_name(self) -> None:
        subject = self.build(vendors=True)
        subject.start_run()
        nodes = self.records()
        subject.stamp(nodes)
        for node in nodes[:2]:
            node.extra_fields["normalised_vendor_name"] = "Acme"
        self.assertEqual(vendor_names_before(nodes, subject), {})

    def test_off_no_former_name_is_stated(self) -> None:
        nodes = self.records()
        self.assertEqual(vendor_names_before(nodes, None), {})
        self.assertEqual(vendor_names_before(nodes, self.build()), {})

    def test_the_step_notes_the_former_names_for_the_push_and_not_in_the_report(self) -> None:
        subject = self.build(vendors=True)
        subject.start_run()
        snow = discovery([])
        nodes = self.records()
        subject.stamp(nodes)
        state = SimpleNamespace(entrio_enrichment=subject)
        run = TreeRun(cast(Any, state), cast(Any, None), cast(Any, None), cast(Any, None))
        Vendors().stamp(run, snow, nodes)
        self.assertEqual(
            run.note(AddedFormerNames).of(SOURCE_NAME),
            {vendor_id(WHOLE_WORDS): CUT, vendor_id(OTHER_WORDS): OTHER_CUT},
        )
        self.assertEqual(run.note(AddedFormerNames).of("AWS"), {})
        # Two steps that note names for one source both have theirs kept.
        noted = AddedFormerNames()
        noted.state("AWS", {"a": "A cut"})
        noted.state("AWS", {"b": "B cut"})
        self.assertEqual(noted.of("AWS"), {"a": "A cut", "b": "B cut"})
        self.assertIn(vendor_id(WHOLE_WORDS), [node.id for node in nodes])
        # A step writes nothing into what the connector's read reported.
        self.assertEqual(former_names_of(snow), {})
        # With nothing to state nothing is noted, and a run starts without notes.
        run.start()
        Vendors().stamp(run, snow, [record("p1", "TechnologyProduct")])
        self.assertEqual(run.note(AddedFormerNames).by_source, {})


class _NothingKept:
    """A store no run has written to."""

    def stream_catalog(self, stream: str) -> List[Dict[str, Any]]:
        return []


def estate() -> Tuple[List[ResourceNode], Dict[str, str], Dict[str, str]]:
    """A read of a CMDB with a discovered title whose product and publisher an
    earlier release cut inside a host name, and the vendor that publishes it:
    the tree as it is read now, the former names it states, and by each node
    whose ID follows its name the ID it had."""
    snow = discovery([model(sys_id="d1", publisher=OTHER, display_name=LONG, version="1")])
    nodes = snow.resource_tree_from(snow.fetch_data())
    settings = dataclasses.replace(snow.settings, unity_catalog_catalog="arch")
    subject = EntrioEnrichment(
        settings,
        _NothingKept(),
        lambda: cast(Any, None),
        lambda: cast(Any, None),
        vendors=True,
    )
    subject.start_run(NOW)
    stamp_names(nodes, subject)
    state = SimpleNamespace(entrio_enrichment=subject)
    run = TreeRun(cast(Any, state), cast(Any, None), cast(Any, None), cast(Any, None))
    Vendors().stamp(run, snow, nodes)
    title = record_node_id(f"discovered-{name_key(KIND_DISCOVERY, OTHER_WORDS, WHOLE_WORDS)}")
    was = {
        title: record_node_id(f"discovered-{name_key(KIND_DISCOVERY, OTHER_CUT, CUT)}"),
        vendor_id(OTHER_WORDS): vendor_id(OTHER_CUT),
    }
    # As the push takes them: what the read stated and what the step noted.
    former = {**former_names_of(snow), **run.note(AddedFormerNames).of(SOURCE_NAME)}
    return nodes, former, was


class TestRenamedInPlaceWithItsNewId(RenamedInPlace):
    """A title and a vendor pushed under a name cut inside a word, each under
    the node ID made of that name, are renamed where they stand: same ``_id``,
    references kept, nothing deleted, in every kind of environment."""

    ids_before: Dict[str, str] = {}

    def as_earlier(
        self, nodes: List[ResourceNode], former: Mapping[str, str]
    ) -> List[ResourceNode]:
        was = self.ids_before
        return [
            dataclasses.replace(
                node,
                id=was.get(node.id, node.id),
                name=former.get(node.id, node.name),
                parent_id=was.get(node.parent_id or "", node.parent_id),
                connections=[was.get(target, target) for target in node.connections],
            )
            for node in nodes
        ]

    def read(self) -> Tuple[List[ResourceNode], Dict[str, str], str]:
        nodes, former, was = estate()
        self.ids_before = was
        self.assertEqual(sorted(former), sorted(was))
        # The title names its vendor: a reference that must stand.
        title, vendor = sorted(was, key=lambda node_id: node_id.startswith(VENDOR_NODE_PREFIX))
        self.assertIn(vendor, next(node for node in nodes if node.id == title).connections)
        return nodes, former, SOURCE_NAME

    def test_where_names_are_real(self) -> None:
        self.renamed_in_place(self.read, None, PROD, renamed=2)

    def test_in_a_masked_primary(self) -> None:
        self.renamed_in_place(self.read, MASKING_ON, DEV, renamed=2, values=(HOST,))

    def test_in_a_masked_secondary(self) -> None:
        self.renamed_in_place(self.read, MASKING_ON, PROD, DEV, renamed=2, values=(HOST,))


class TestTheCanonicalModel(unittest.TestCase):
    """The crosswalk is kept by source and record ID. A title whose ID follows
    its name is another record to it: it takes the enterprise ID made from its
    own key, and the row of the ID it had is left as it is."""

    def test_a_title_under_its_new_id_takes_an_id_of_its_own_and_no_event(self) -> None:
        old, new = (
            f"ServiceNow:{record_node_id('discovered-' + name_key(KIND_DISCOVERY, 'Acme', name))}"
            for name in (CUT, WHOLE_WORDS)
        )
        first = resolve([], {old: None})
        after = resolve([], {**carried(first), new: None})
        self.assertEqual(ids(after), {old: mint_enterprise_id(old), new: mint_enterprise_id(new)})
        self.assertEqual((after.events, after.minted), ([], {mint_enterprise_id(new)}))
        settled = resolve([], carried(after))
        self.assertEqual((ids(settled), settled.events, settled.minted), (ids(after), [], set()))


if __name__ == "__main__":
    unittest.main()
