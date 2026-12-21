"""The corrections handed back to ServiceNow (ADR 0059): which records are due
one, that the same values are sent once, what a record says of a row that was
refused or is not held, and what is never corrected."""

import datetime as dt
import json
import logging
import os
import unittest
from typing import Any, Dict, List, Mapping, Optional
from unittest.mock import patch

from _fake_entrio import CLEAN_NAMES, COMPANY, VERSIONS
from test_entrio_enrichment import (
    ATLASSIAN_KEY,
    JIRA_KEY,
    NOW,
    EnrichmentCase,
    Writer,
    record,
    tree,
    versioned_tree,
)

from ardoq_sync.connectors.servicenow_names import WRITTEN_TABLE, CorrectionRefused
from ardoq_sync.entrio import lifecycle
from ardoq_sync.entrio import vendor_profile as profiles
from ardoq_sync.entrio.names import (
    KIND_PRODUCT,
    KIND_VENDOR,
    NAME_KIND,
    SOURCE_PRODUCT,
    SOURCE_VENDOR,
    name_key,
)
from ardoq_sync.entrio.portfolio import MAX_PORTFOLIO_ROWS
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync import entrio_enrichment as enrichment
from ardoq_sync.sync import name_corrections
from ardoq_sync.sync.entrio_enrichment import (
    ANSWERS_STREAM,
    CORRECTION_AGES_STREAM,
    CORRECTIONS_STREAM,
    PROFILES_STREAM,
    SENT_STREAM,
    VERSIONS_STREAM,
    EntrioEnrichment,
)
from ardoq_sync.sync.name_corrections import (
    NOT_HELD_REASON,
    UNREACHED_REASON,
    Correction,
    Verdict,
    carry_out,
    due,
    settled,
    unsendable,
    values_digest,
    verdicts,
)

APPLY: Dict[str, Any] = {"write_back_mode": "apply", "write_back_staging_table": "u_names"}
MICRO_FOCUS_KEY = name_key(KIND_VENDOR, "MICRO FOCUS LLC", "")
OPENTEXT: Dict[str, Any] = {**COMPANY, "name": "OpenText", "entrioID": "E-200", "solutions": []}


class CorrectionCase(EnrichmentCase):
    def learned(self, **options: Any) -> EntrioEnrichment:
        """An enrichment whose first run read Entrio's answers."""
        subject = self.build(write_back=True, answers="api", **options)
        subject.start_run()
        subject.refresh()
        return subject

    def run_once(
        self,
        subject: EntrioEnrichment,
        writer: Optional[Writer],
        nodes: Optional[List[ResourceNode]] = None,
    ) -> Dict[str, Dict[str, Any]]:
        subject.start_run()
        nodes = tree() if nodes is None else nodes
        subject.stamp(nodes)
        subject.refresh(writer)  # type: ignore[arg-type]
        return {node.id: node.extra_fields for node in nodes}

    def plan(self) -> Dict[str, Dict[str, Any]]:
        return {row["record_sys_id"]: row for row in self.stream(CORRECTIONS_STREAM)}


class TestWhatWasSent(CorrectionCase):
    def test_values_servicenow_took_and_does_not_hold_are_not_sent_again(self) -> None:
        subject = self.learned(**APPLY)
        writer = Writer()
        first = self.run_once(subject, writer)
        self.assertEqual(first["servicenow-a1"]["name_correction"], "Pending")
        self.assertEqual(len(writer.sent), 2)
        for expected_runs in (2, 3):
            fields = self.run_once(subject, writer)
            jira = fields["servicenow-a1"]
            self.assertEqual(jira["name_correction"], "Not held")
            self.assertEqual(jira["name_correction_reason"], NOT_HELD_REASON)
            self.assertEqual(jira["name_correction_runs"], expected_runs)
        self.assertEqual(len(writer.sent), 2)
        self.assertEqual({row["state"] for row in self.plan().values()}, {"Not held"})

    def test_a_field_that_holds_a_shorter_copy_costs_one_request(self) -> None:
        subject = self.learned(**APPLY)
        writer = Writer()
        fields: Dict[str, Dict[str, Any]] = {}
        for _ in range(3):
            nodes = tree()
            nodes[0].extra_fields.update(
                written_normalised_vendor_name="OpenText",
                written_normalised_product_name="OpenText Loadrunner by OpenTe",
            )
            fields = self.run_once(subject, writer, nodes)
        self.assertEqual([sent[2] for sent in writer.sent], ["a1", "p1"])
        self.assertEqual(fields["servicenow-p1"]["name_correction"], "Not held")

    def test_a_row_servicenow_refused_says_so_with_the_reason_and_is_not_sent_again(self) -> None:
        subject = self.learned(**APPLY)
        writer = Writer(refuse=["p1"])
        with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"):
            self.run_once(subject, writer)
        self.assertEqual(self.plan()["p1"]["state"], "Refused")
        self.assertIn("ignored", self.plan()["p1"]["reason"])
        asked = writer.asked
        fields = self.run_once(subject, writer)
        product = fields["servicenow-p1"]
        self.assertEqual(product["name_correction"], "Refused")
        self.assertIn("ignored", product["name_correction_reason"])
        self.assertEqual(writer.asked, asked)
        self.assertEqual(self.plan()["p1"]["state"], "Refused")

    def test_only_a_row_servicenow_took_counts_as_written(self) -> None:
        subject = self.learned(**APPLY)
        writer = Writer(refuse=["p1"])
        with (
            patch.object(subject, "_audit") as audit,
            self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"),
        ):
            self.run_once(subject, writer)
        applied = next(
            call.kwargs
            for call in audit.log.call_args_list
            if call.args == ("servicenow.write_back.applied",)
        )
        self.assertEqual(
            applied, {"planned": 2, "written": 1, "refused": 1, "not_held": 0, "requests": 2}
        )

    def test_the_bound_is_of_requests_and_later_runs_reach_the_rest(self) -> None:
        subject = self.learned(**APPLY)
        writer = Writer(refuse=["a1"])
        with (
            patch.object(name_corrections, "MAX_WRITES_PER_RUN", 1),
            self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"),
        ):
            self.run_once(subject, writer)
            # The refused row used the run's one request.
            self.assertEqual((writer.asked, writer.sent), (1, []))
            self.assertEqual(self.plan()["p1"]["state"], "Planned")
            self.run_once(subject, writer)
            self.assertEqual([sent[2] for sent in writer.sent], ["p1"])
            self.run_once(subject, writer)
        self.assertEqual(writer.asked, 2)

    def test_changed_values_are_sent(self) -> None:
        subject = self.learned(**APPLY)
        writer = Writer()
        self.run_once(subject, writer)
        self.entrio.clean_names = [
            {**CLEAN_NAMES[2], "entrioProductName": "Jira Cloud by Atlassian"},
            CLEAN_NAMES[0],
        ]
        subject.start_run()
        subject.refresh()
        fields = self.run_once(subject, writer)
        self.assertEqual(fields["servicenow-a1"]["name_correction"], "Pending")
        self.assertEqual(fields["servicenow-p1"]["name_correction"], "Not held")
        self.assertEqual([sent[2] for sent in writer.sent], ["a1", "p1", "a1"])
        self.assertEqual(writer.sent[-1][3]["normalised_product_name"], "Jira Cloud by Atlassian")

    def test_of_a_servicenow_that_does_not_answer_nothing_is_remembered(self) -> None:
        subject = self.learned(**APPLY)
        writer = Writer()
        writer.down = True
        with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"):
            self.run_once(subject, writer)
        self.assertEqual(writer.asked, 2)
        self.assertEqual(self.stream(SENT_STREAM), [])
        plan = self.plan()
        self.assertEqual({row["state"] for row in plan.values()}, {"Planned"})
        self.assertEqual({row["values_sha256"] for row in plan.values()}, {""})
        self.assertEqual(plan["a1"]["reason"], UNREACHED_REASON)
        writer.down = False
        fields = self.run_once(subject, writer)
        self.assertEqual(fields["servicenow-a1"]["name_correction"], "Pending")
        self.assertEqual(len(writer.sent), 2)

    def test_one_run_in_dry_run_has_everything_sent_again(self) -> None:
        subject = self.learned(**APPLY)
        writer = Writer()
        self.run_once(subject, writer)
        dry = self.build(write_back=True, answers="api")
        fields = self.run_once(dry, writer)
        self.assertEqual(fields["servicenow-a1"]["name_correction"], "Pending")
        self.assertEqual({row["state"] for row in self.plan().values()}, {"Planned"})
        self.assertEqual({row["values_sha256"] for row in self.plan().values()}, {""})
        self.run_once(subject, writer)
        self.assertEqual(len(writer.sent), 4)

    def test_a_run_that_did_not_read_servicenow_keeps_the_plan(self) -> None:
        subject = self.learned(**APPLY)
        writer = Writer()
        self.run_once(subject, writer)
        before = self.stream(CORRECTIONS_STREAM)
        subject.start_run()
        subject.refresh(writer)  # type: ignore[arg-type]
        self.assertEqual(self.stream(CORRECTIONS_STREAM), before)
        self.assertEqual(len(writer.sent), 2)


class TestOneRecordStopsNoOther(CorrectionCase):
    """A record ServiceNow turns away, or gives no answer for, is passed over."""

    def test_a_record_servicenow_gives_no_answer_for_does_not_stand_before_the_rest(self) -> None:
        subject = self.learned(**APPLY)
        writer = Writer(unanswered=["a1"])
        with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"):
            fields = self.run_once(subject, writer)
            self.assertEqual([sent[2] for sent in writer.sent], ["p1"])
            self.assertEqual(self.plan()["a1"]["state"], "Planned")
            self.assertEqual(self.plan()["a1"]["reason"], UNREACHED_REASON)
            self.assertEqual(fields["servicenow-a1"]["name_correction"], "Pending")
            # Asked again in every run until ServiceNow answers; the other is not.
            self.run_once(subject, writer)
        self.assertEqual((writer.asked, len(writer.sent)), (3, 1))
        writer.unanswered.clear()
        self.run_once(subject, writer)
        self.assertEqual([sent[2] for sent in writer.sent], ["p1", "a1"])

    def test_a_record_servicenow_turns_away_is_remembered_and_the_next_is_sent(self) -> None:
        subject = self.learned(**APPLY)
        writer = Writer()
        writer.http = {"a1": 404}
        with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"):
            self.run_once(subject, writer)
        self.assertEqual([sent[2] for sent in writer.sent], ["p1"])
        for _ in range(3):
            fields = self.run_once(subject, writer)
            self.assertEqual(fields["servicenow-a1"]["name_correction"], "Refused")
            self.assertIn("HTTP 404", fields["servicenow-a1"]["name_correction_reason"])
        self.assertEqual(writer.asked, 2)

    def test_sending_ends_after_a_few_requests_in_a_row_without_an_answer(self) -> None:
        log = logging.getLogger("test.name_corrections")
        columns = {"normalised_vendor_name": "u_vendor"}

        def corrections(count: int) -> List[Correction]:
            return [
                Correction("product", "t", f"{number:02d}", {"normalised_vendor_name": "V"}, "d")
                for number in range(count)
            ]

        down = Writer()
        down.down = True
        with self.assertLogs(log, "WARNING"):
            plan, counts = carry_out(corrections(8), columns, down, "u_names", log)
        self.assertEqual(down.asked, name_corrections.MAX_CONSECUTIVE_FAILURES)
        self.assertEqual(counts["requests"], name_corrections.MAX_CONSECUTIVE_FAILURES)
        self.assertEqual({row["state"] for row in plan}, {"Planned"})
        self.assertEqual([row["reason"] for row in plan], [UNREACHED_REASON] * 3 + [""] * 5)
        # An answer between two failures starts the count again.
        patchy = Writer(unanswered=["00", "01", "03", "04", "06", "07", "08"])
        with self.assertLogs(log, "WARNING"):
            plan, counts = carry_out(corrections(12), columns, patchy, "u_names", log)
        self.assertEqual([sent[2] for sent in patchy.sent], ["02", "05"])
        self.assertEqual(patchy.asked, 9)
        self.assertEqual(counts["written"], 2)

    def test_the_same_record_twice_in_a_tree_is_sent_once(self) -> None:
        subject = self.learned(**APPLY)
        writer = Writer()
        nodes = tree()
        nodes.append(tree()[1])
        self.run_once(subject, writer, nodes)
        self.assertEqual(sorted(sent[2] for sent in writer.sent), ["a1", "p1"])
        self.assertEqual(sorted(self.plan()), ["a1", "p1"])
        self.assertEqual(len(self.stream(CORRECTIONS_STREAM)), 2)


class TestAnAccountServiceNowRefuses(CorrectionCase):
    """A refusal of the account is told from a refusal of one record: it ends
    the run's sending, is remembered as nothing and mends itself."""

    COLUMNS = {"normalised_vendor_name": "u_vendor"}

    @staticmethod
    def corrections(count: int) -> List[Correction]:
        return [
            Correction("product", "t", f"{number:02d}", {"normalised_vendor_name": "V"}, "d")
            for number in range(count)
        ]

    def carry(self, writer: Writer, count: int) -> Dict[str, Any]:
        """A run of ``count`` corrections: its plan, what it remembered, the
        statuses it said the account was refused with, and its warnings."""
        log = logging.getLogger("test.name_corrections.account")
        remembered: List[str] = []
        refused: List[int] = []
        with self.assertLogs(log, "WARNING") as logs:
            log.warning("start")
            plan, counts = carry_out(
                self.corrections(count),
                self.COLUMNS,
                writer,
                "u_names",
                log,
                lambda correction, verdict: remembered.append(correction.sys_id),
                refused.append,
            )
        return {
            "states": [row["state"] for row in plan],
            "reasons": [row["reason"] for row in plan],
            "digests": [row["values_sha256"] for row in plan],
            "counts": counts,
            "remembered": remembered,
            "refused": refused,
            "warnings": [line for line in logs.output if "refuses the account" in line],
        }

    def test_a_401_or_403_on_the_first_request_ends_the_sending_and_remembers_nothing(
        self,
    ) -> None:
        for status in (401, 403):
            with self.subTest(status=status):
                writer = Writer()
                writer.http = {"*": status}
                run = self.carry(writer, 5)
                self.assertEqual(writer.asked, 1)
                self.assertEqual(run["states"], ["Planned"] * 5)
                self.assertEqual(run["digests"], [""] * 5)
                self.assertIn(f"HTTP {status}", run["reasons"][0])
                self.assertEqual(run["reasons"][1:], [""] * 4)
                self.assertEqual(run["remembered"], [])
                self.assertEqual(run["refused"], [status])
                self.assertEqual(len(run["warnings"]), 1)
                self.assertEqual(run["counts"]["refused"], 0)
                self.assertEqual(run["counts"]["requests"], 1)

    def test_the_same_status_three_times_in_a_row_is_the_account_s(self) -> None:
        writer = Writer()
        writer.http = {"*": 404}
        run = self.carry(writer, 6)
        self.assertEqual(writer.asked, name_corrections.MAX_SAME_REFUSALS)
        self.assertEqual(run["states"], ["Planned"] * 6)
        self.assertEqual(run["digests"], [""] * 6)
        self.assertEqual(run["remembered"], [])
        self.assertEqual(run["refused"], [404])
        self.assertEqual(len(run["warnings"]), 1)
        for reason in run["reasons"][:3]:
            self.assertIn("HTTP 404", reason)
        # After a success too: a 403 is the account's by the same count.
        writer = Writer()
        writer.http = {"01": 403, "02": 403, "03": 403}
        run = self.carry(writer, 6)
        self.assertEqual(writer.asked, 4)
        self.assertEqual(run["states"], ["Written", *["Planned"] * 5])
        self.assertEqual(run["remembered"], ["00"])
        self.assertEqual(run["refused"], [403])

    def test_a_run_of_refusals_a_success_breaks_is_each_record_s_own(self) -> None:
        writer = Writer()
        writer.http = {"00": 404, "01": 404, "03": 404, "04": 404, "06": 403}
        run = self.carry(writer, 8)
        self.assertEqual(writer.asked, 8)
        self.assertEqual(
            run["states"],
            [
                "Refused",
                "Refused",
                "Written",
                "Refused",
                "Refused",
                "Written",
                "Refused",
                "Written",
            ],
        )
        self.assertEqual(sorted(run["remembered"]), [f"{number:02d}" for number in range(8)])
        self.assertEqual(run["refused"], [])
        self.assertEqual(run["warnings"], [])
        self.assertEqual(run["counts"]["refused"], 5)

    def test_refusals_of_different_kinds_in_a_row_are_each_record_s_own(self) -> None:
        writer = Writer(refuse=["02"])
        writer.http = {"00": 404, "01": 409, "03": 404, "04": 404}
        run = self.carry(writer, 5)
        self.assertEqual(writer.asked, 5)
        self.assertEqual(run["states"], ["Refused"] * 5)
        self.assertEqual(sorted(run["remembered"]), ["00", "01", "02", "03", "04"])
        self.assertEqual(run["refused"], [])

    def test_a_refusal_is_kept_only_once_it_is_known_to_be_the_record_s_own(self) -> None:
        # Two of the same status and then the run's end: no third, so each stands.
        writer = Writer()
        writer.http = {"*": 404}
        run = self.carry(writer, 2)
        self.assertEqual(run["states"], ["Refused", "Refused"])
        self.assertEqual(run["remembered"], ["00", "01"])
        self.assertEqual(run["refused"], [])

    def test_a_401_after_the_first_request_is_no_answer(self) -> None:
        writer = Writer()
        writer.http = {"01": 401}
        run = self.carry(writer, 3)
        self.assertEqual(run["states"], ["Written", "Planned", "Written"])
        self.assertEqual(run["reasons"][1], UNREACHED_REASON)
        self.assertEqual(run["refused"], [])

    def test_once_the_role_is_mended_the_next_run_sends_with_nothing_done_by_hand(self) -> None:
        subject = self.learned(**APPLY)
        writer = Writer()
        writer.http = {"*": 403}
        with (
            patch.object(subject, "_audit") as audit,
            self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING") as logs,
        ):
            for _ in range(2):
                fields = self.run_once(subject, writer)
                self.assertEqual(fields["servicenow-a1"]["name_correction"], "Pending")
                self.assertEqual(self.stream(SENT_STREAM), [])
                self.assertEqual({row["state"] for row in self.plan().values()}, {"Planned"})
        self.assertEqual(writer.asked, 2)
        events = [
            call.kwargs
            for call in audit.log.call_args_list
            if call.args == ("servicenow.write_back.account_refused",)
        ]
        self.assertEqual(events, [{"status": 403, "requests": 1}] * 2)
        self.assertEqual(sum("refuses the account" in line for line in logs.output), 2)
        # The role is granted: the same mode, the same settings, no dry run.
        writer.http = {}
        fields = self.run_once(subject, writer)
        self.assertEqual(sorted(sent[2] for sent in writer.sent), ["a1", "p1"])
        self.assertNotIn("name_correction_reason", fields["servicenow-a1"])


class TestWhatIsRemembered(CorrectionCase):
    """What was sent is kept apart from the plan, as soon as it is known."""

    @staticmethod
    def held(nodes: List[ResourceNode]) -> List[ResourceNode]:
        """The tree once ServiceNow's own fields hold what was sent."""
        nodes[0].extra_fields.update(
            written_normalised_vendor_name="OpenText",
            written_normalised_product_name="OpenText Loadrunner by OpenText",
        )
        nodes[1].extra_fields.update(
            written_normalised_vendor_name="Atlassian",
            written_normalised_product_name="Atlassian Jira Software by Atlassian",
        )
        return nodes

    def test_a_field_an_operator_empties_is_not_filled_again(self) -> None:
        subject = self.learned(**APPLY)
        writer = Writer()
        self.run_once(subject, writer)
        for _ in range(3):
            fields = self.run_once(subject, writer, self.held(tree()))
            self.assertEqual(fields["servicenow-a1"]["name_correction"], "Written")
            self.assertEqual(self.plan(), {})
            # The operator empties the fields again.
            fields = self.run_once(subject, writer)
            self.assertEqual(fields["servicenow-a1"]["name_correction"], "Not held")
            self.assertEqual(fields["servicenow-a1"]["name_correction_reason"], NOT_HELD_REASON)
        self.assertEqual(sorted(sent[2] for sent in writer.sent), ["a1", "p1"])

    def test_the_reason_says_how_to_have_the_values_sent_again(self) -> None:
        self.assertIn("dry_run", NOT_HELD_REASON)
        self.assertIn("emptied", NOT_HELD_REASON)
        self.assertLessEqual(len(NOT_HELD_REASON), name_corrections.MAX_REASON_LENGTH)

    def test_a_read_of_servicenow_that_is_not_whole_forgets_nothing(self) -> None:
        subject = self.learned(**APPLY)
        writer = Writer()
        self.run_once(subject, writer)
        # Held back: a part of the tree, and no writer.
        self.run_once(subject, None, tree()[:1])
        self.assertEqual(len(self.stream(SENT_STREAM)), 2)
        self.run_once(subject, writer)
        self.assertEqual(len(writer.sent), 2)

    def test_an_answer_that_went_stale_and_is_fresh_again_is_not_sent_again(self) -> None:
        subject = self.learned(**APPLY)
        writer = Writer()
        self.run_once(subject, writer)
        self.now += dt.timedelta(days=120)
        # Stale as the run stamps; the run's end has Entrio confirm it again.
        fields = self.run_once(subject, writer)
        self.assertEqual(fields["servicenow-a1"]["name_match_status"], "Stale")
        self.assertEqual(fields["servicenow-a1"]["name_correction"], "None")
        self.assertEqual(self.plan(), {})
        fields = self.run_once(subject, writer)
        self.assertEqual(fields["servicenow-a1"]["name_match_status"], "Matched")
        self.assertEqual(fields["servicenow-a1"]["name_correction"], "Not held")
        self.assertEqual(len(writer.sent), 2)

    def test_a_record_a_whole_read_no_longer_holds_is_forgotten(self) -> None:
        subject = self.learned(**APPLY)
        writer = Writer()
        self.run_once(subject, writer)
        # The application a1 is gone from ServiceNow; its table is still read.
        nodes = tree()
        self.run_once(subject, writer, [nodes[0], nodes[2]])
        self.assertEqual([row["record_sys_id"] for row in self.stream(SENT_STREAM)], ["p1"])

    def test_a_table_whose_dedicated_fields_were_not_read_forgets_nothing(self) -> None:
        subject = self.learned(**APPLY)
        writer = Writer()
        self.run_once(subject, writer)
        # The application table's dedicated fields could not be read in this
        # run: its records carry no mark, and what was sent to them is kept.
        nodes = tree()
        for node in nodes[1:3]:
            del node.extra_fields[WRITTEN_TABLE]
        fields = self.run_once(subject, writer, nodes)
        self.assertEqual(fields["servicenow-a1"]["name_correction"], "None")
        self.assertEqual(len(self.stream(SENT_STREAM)), 2)
        self.run_once(subject, writer)
        self.assertEqual(len(writer.sent), 2)

    def test_a_plan_that_cannot_be_saved_costs_no_second_request(self) -> None:
        subject = self.learned(**APPLY)
        writer = Writer()
        save = self.store.save_catalog_stream

        def failing(items: Any, name: str) -> Any:
            if name == CORRECTIONS_STREAM:
                raise OSError("the volume is full")
            return save(items, name)

        with (
            patch.object(self.store, "save_catalog_stream", side_effect=failing),
            self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"),
        ):
            for _ in range(3):
                self.run_once(subject, writer)
        self.assertEqual(sorted(sent[2] for sent in writer.sent), ["a1", "p1"])

    def test_a_run_that_ends_between_two_requests_repeats_none_it_made(self) -> None:
        subject = self.learned(**APPLY)

        class Ends(Writer):
            def send_name_correction(
                self, staging_table: str, target_table: str, sys_id: str, values: Mapping[str, str]
            ) -> None:
                if sys_id == "p1" and not self.sent[1:]:
                    self.sent.append(("", "", "ended", {}))
                    raise KeyboardInterrupt
                super().send_name_correction(staging_table, target_table, sys_id, values)

        writer = Ends()
        with self.assertRaises(KeyboardInterrupt):
            self.run_once(subject, writer)
        self.assertEqual([row["record_sys_id"] for row in self.stream(SENT_STREAM)], ["a1"])
        self.run_once(subject, writer)
        self.run_once(subject, writer)
        self.assertEqual([sent[2] for sent in writer.sent], ["a1", "ended", "p1"])

    def test_what_was_sent_is_saved_before_the_next_request_or_no_more_is_sent(self) -> None:
        subject = self.learned(**APPLY)
        writer = Writer()
        save = self.store.save_catalog_stream

        def failing(items: Any, name: str) -> Any:
            if name == SENT_STREAM:
                raise OSError("the volume is full")
            return save(items, name)

        with (
            patch.object(self.store, "save_catalog_stream", side_effect=failing),
            self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"),
        ):
            self.run_once(subject, writer)
        self.assertEqual(writer.asked, 1)

    def test_a_run_in_dry_run_forgets_and_the_plan_remembers_nothing(self) -> None:
        subject = self.learned(**APPLY)
        writer = Writer()
        self.run_once(subject, writer)
        self.assertEqual(len(self.stream(SENT_STREAM)), 2)
        self.run_once(self.build(write_back=True, answers="api"), writer)
        self.assertEqual(self.stream(SENT_STREAM), [])
        # The plan is a report: emptied by hand, nothing is sent again.
        self.run_once(subject, writer)
        self.store.save_catalog_stream([], CORRECTIONS_STREAM)
        self.run_once(subject, writer)
        self.assertEqual(len(writer.sent), 4)


class TestValuesThatAreNotSent(CorrectionCase):
    """A value is checked where it would join a correction."""

    def test_a_value_that_could_be_run_or_hides_what_it_shows_is_named(self) -> None:
        refused = {
            '=HYPERLINK("http://x","y")': "formula",
            "+1": "formula",
            "-1": "formula",
            "@SUM(A1)": "formula",
            "<script>alert(1)</script>": "angle bracket",
            "a > b": "angle bracket",
            "Acme\u202egpj.exe": "control or format",
            "Acme\u200bCorp": "control or format",
            "Acme\x07": "control or format",
            "Acme\nCorp": "control or format",
        }
        for value, why in refused.items():
            with self.subTest(value=value.encode("unicode_escape")):
                reason = unsendable({"normalised_vendor_name": value})
                self.assertIn("normalised_vendor_name", reason)
                self.assertIn(why, reason)
                self.assertNotIn(value, reason)
        for value in ("OpenText", "AT&T", "Dun & Bradstreet (D-U-N-S)", "Caf\u00e9 3.1", "A=B"):
            with self.subTest(value=value.encode("unicode_escape")):
                self.assertEqual(unsendable({"normalised_vendor_name": value}), "")

    def test_an_entrio_id_that_is_not_an_identifier_is_named(self) -> None:
        for value in ("<img src=x>", "E 100", "../E-1", "E-1?x=1", "javascript:alert(1)"):
            with self.subTest(value=value):
                reason = unsendable({"entrio_id": value})
                self.assertIn("entrio_id", reason)
                self.assertNotIn(value, reason)
        self.assertEqual(unsendable({"entrio_id": "E-100"}), "")
        self.assertEqual(unsendable({"normalised_vendor_name": "E 100"}), "")
        self.assertEqual(unsendable({}), "")

    def bad(self, **changed: str) -> Dict[str, Dict[str, Any]]:
        """A run in which Entrio's answer for the application holds ``changed``."""
        self.entrio.clean_names = [{**CLEAN_NAMES[2], **changed}, CLEAN_NAMES[0]]
        subject = self.learned(**APPLY)
        self.writer = Writer()
        with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING") as logs:
            fields = self.run_once(subject, self.writer)
        self.logged = "".join(logs.output)
        return fields

    def test_a_name_of_entrio_s_that_is_a_formula_is_not_sent(self) -> None:
        formula = '=HYPERLINK("http://x","y")'
        fields = self.bad(entrioProductName=formula)
        jira = fields["servicenow-a1"]
        self.assertEqual(jira["name_correction"], "None")
        self.assertIn("normalised_product_name", jira["name_correction_reason"])
        self.assertNotIn("HYPERLINK", jira["name_correction_reason"])
        self.assertNotIn("name_correction_runs", jira)
        self.assertEqual([sent[2] for sent in self.writer.sent], ["p1"])
        self.assertEqual(sorted(self.plan()), ["p1"])
        self.assertIn("servicenow-a1", self.logged)
        self.assertNotIn("HYPERLINK", self.logged)

    def test_a_name_of_entrio_s_with_mark_up_or_a_hidden_character_is_not_sent(self) -> None:
        for name in ("<script>alert(1)</script>", "Jira\u202eerawtfoS"):
            with self.subTest(name=name.encode("unicode_escape")):
                fields = self.bad(entrioCompanyName=name)
                jira = fields["servicenow-a1"]
                self.assertEqual(jira["name_correction"], "None")
                self.assertIn("normalised_vendor_name", jira["name_correction_reason"])
                self.assertNotIn("a1", [sent[2] for sent in self.writer.sent])

    def test_an_entrio_id_that_is_not_one_is_not_sent(self) -> None:
        self.entrio.org_ids = {JIRA_KEY: "<img src=x>"}
        fields = self.bad()
        self.assertEqual(fields["servicenow-a1"]["name_correction"], "None")
        self.assertIn("entrio_id", fields["servicenow-a1"]["name_correction_reason"])
        self.assertEqual([sent[2] for sent in self.writer.sent], ["p1"])

    def test_the_check_is_made_with_the_write_back_off_too(self) -> None:
        self.entrio.clean_names = [{**CLEAN_NAMES[2], "entrioProductName": "=1+1"}, CLEAN_NAMES[0]]
        subject = self.build(answers="api")
        subject.start_run()
        subject.refresh()
        with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"):
            fields = self.run_once(subject, None)
        self.assertEqual(fields["servicenow-a1"]["name_correction"], "None")
        self.assertEqual(fields["servicenow-p1"]["name_correction"], "Pending")


class TestWhatIsNeverCorrected(CorrectionCase):
    def test_a_product_not_read_from_its_table_is_not_corrected(self) -> None:
        # As Software Asset Management adds one: named, with the model row's
        # sys_id and no mark of a table whose dedicated fields were read.
        added = record(
            "model-1",
            "TechnologyProduct",
            **{NAME_KIND: KIND_PRODUCT, SOURCE_VENDOR: "MICRO FOCUS LLC"},
            **{SOURCE_PRODUCT: "LoadRunner"},
        )
        subject = self.learned(**APPLY)
        writer = Writer()
        fields = self.run_once(subject, writer, [*tree(), added])
        self.assertEqual(fields["servicenow-model-1"]["normalised_vendor_name"], "OpenText")
        self.assertEqual(fields["servicenow-model-1"]["name_correction"], "None")
        self.assertNotIn("name_correction_runs", fields["servicenow-model-1"])
        self.assertEqual({sent[2] for sent in writer.sent}, {"a1", "p1"})
        self.assertNotIn("model-1", self.plan())
        ages = {row["record"] for row in self.stream(CORRECTION_AGES_STREAM)}
        self.assertNotIn("servicenow-model-1", ages)

    def test_the_mark_of_the_table_is_not_left_on_the_record(self) -> None:
        subject = self.learned()
        fields = self.run_once(subject, None)
        self.assertNotIn(WRITTEN_TABLE, fields["servicenow-a1"])

    def test_nothing_is_corrected_from_a_stale_answer(self) -> None:
        subject = self.learned(**APPLY)
        self.now = NOW + dt.timedelta(days=200)
        subject.start_run()
        nodes = versioned_tree(end_of_life_date="2030-01-01")
        subject.stamp(nodes)
        product = nodes[0].extra_fields
        self.assertEqual(product["name_match_status"], "Stale")
        # The dates are still shown; they are sent nowhere.
        self.assertEqual(product["entrio_end_of_life_date"], "2025-06-30")
        self.assertEqual(product["name_correction"], "None")
        writer = Writer()
        self.entrio.clean_names = "not a list"  # type: ignore[assignment]
        self.entrio.versions = "not a list"  # type: ignore[assignment]
        with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"):
            subject.refresh(writer)  # type: ignore[arg-type]
        self.assertEqual(writer.sent, [])
        self.assertEqual(self.stream(CORRECTIONS_STREAM), [])

    def test_dates_read_too_long_ago_are_shown_and_not_sent(self) -> None:
        subject = self.learned(**APPLY)
        self.assertEqual(
            {row["checked_at"] for row in self.stream(VERSIONS_STREAM)},
            {NOW.strftime("%Y-%m-%dT%H:%M:%SZ")},
        )
        self.now = NOW + dt.timedelta(days=200)
        # The names are confirmed again; the versions cannot be read.
        self.entrio.versions = "not a list"  # type: ignore[assignment]
        subject.start_run()
        with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"):
            subject.refresh()
        writer = Writer()
        with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"):
            fields = self.run_once(subject, writer, versioned_tree(end_of_life_date="2030-01-01"))
        product = fields["servicenow-p1"]
        self.assertEqual(product["name_match_status"], "Matched")
        self.assertEqual(product["entrio_end_of_life_date"], "2025-06-30")
        self.assertEqual(product["name_correction"], "Pending")
        sent = next(values for _, _, sys_id, values in writer.sent if sys_id == "p1")
        self.assertIn("normalised_product_name", sent)
        self.assertNotIn("entrio_end_of_life_date", sent)
        self.assertNotIn("entrio_end_of_support_date", sent)

    def test_nothing_is_corrected_while_entrio_holds_two_answers(self) -> None:
        self.entrio.clean_names = [
            *CLEAN_NAMES,
            {
                **CLEAN_NAMES[2],
                "entrioCompanyName": "Atlassian Pty",
                "entrioProductName": "Another Jira",
            },
        ]
        subject = self.learned(**APPLY)
        writer = Writer()
        fields = self.run_once(subject, writer)
        jira = fields["servicenow-a1"]
        self.assertEqual(jira["name_match_candidates"], 2)
        self.assertEqual(jira["name_correction"], "None")
        self.assertEqual([sent[2] for sent in writer.sent], ["p1"])


class TestNothingBorrowedFromAnAnswerThatCannotBeJudged(CorrectionCase):
    """A vendor name and ID taken from the vendor's own answer."""

    def test_an_override_of_the_product_sends_nothing_of_a_stale_vendor_answer(self) -> None:
        path = os.path.join(self.base, "overrides.json")
        row = {
            "kind": "application",
            "vendor": "Atlassian",
            "product": "JIRA",
            "normalisedVendor": "",
            "normalisedProduct": "Jira Software",
            "reason": "Agreed with the owner",
        }
        with open(path, "w", encoding="utf-8") as handle:
            json.dump({"overrides": [row]}, handle)
        subject = self.learned(overrides_path=path, **APPLY)
        self.now += dt.timedelta(days=400)
        writer = Writer()
        subject.start_run()
        nodes = tree()
        subject.stamp(nodes)
        subject._correct(writer)
        jira = nodes[1].extra_fields
        self.assertNotIn("entrio_id", jira)
        self.assertNotIn("normalised_vendor_name", jira)
        self.assertEqual(
            [(sent[2], sent[3]) for sent in writer.sent],
            [("a1", {"normalised_product_name": "Jira Software", "name_match_status": "Matched"})],
        )

    def test_a_pair_without_a_company_sends_nothing_of_one_of_two_vendor_answers(self) -> None:
        pair = {"originalName": "Atlassian", "entrioCompanyName": "", "entrioProductName": "Jira"}
        self.entrio.clean_names = [
            {**pair, "originalProductName": "JIRA"},
            {**pair, "originalProductName": "Other", "entrioCompanyName": "Atlassian Pty"},
            {**pair, "originalProductName": "Other2", "entrioCompanyName": "Atlassian Inc"},
        ]
        # The one ID Entrio holds is the vendor's own.
        self.entrio.org_ids = {ATLASSIAN_KEY: "E-100"}
        subject = self.learned(**APPLY)
        writer = Writer()
        fields = self.run_once(subject, writer)
        vendor = {row["name_key"]: row for row in self.stream(ANSWERS_STREAM)}[ATLASSIAN_KEY]
        self.assertEqual(vendor["candidates"], 2)
        self.assertNotIn("normalised_vendor_name", fields["servicenow-a1"])
        self.assertNotIn("entrio_id", fields["servicenow-a1"])
        for sent in writer.sent:
            self.assertNotIn("Atlassian Pty", sent[3].values())
            self.assertNotIn("Atlassian Inc", sent[3].values())
            self.assertNotIn("entrio_id", sent[3])


class TestTheRulesAlone(unittest.TestCase):
    NAMED = {
        "name_match_status": "Matched",
        "normalised_vendor_name": "OpenText",
        "normalised_product_name": "OpenText Loadrunner by OpenText",
    }
    DATES = {
        lifecycle.ENTRIO_END_OF_LIFE: "2025-06-30",
        lifecycle.END_OF_LIFE_SOURCE: lifecycle.SOURCE_ENTRIO,
    }

    def test_an_override_says_which_of_two_answers_to_use(self) -> None:
        two = {**self.NAMED, "name_match_candidates": "2"}
        self.assertEqual(due(two, "MICRO FOCUS LLC", "LoadRunner", {}, {})[0], "None")
        chosen = {**two, "name_match_source": "Override"}
        self.assertEqual(due(chosen, "MICRO FOCUS LLC", "LoadRunner", {}, {})[0], "Pending")

    def test_stale_dates_are_left_out_and_fresh_ones_carried(self) -> None:
        state, values = due({}, "v", "p", self.DATES, {})
        self.assertEqual((state, values), ("Pending", {lifecycle.ENTRIO_END_OF_LIFE: "2025-06-30"}))
        self.assertEqual(due({}, "v", "p", self.DATES, {}, dates_stale=True), ("None", {}))

    def test_a_field_holds_a_name_whatever_its_case_and_a_date_as_its_day(self) -> None:
        written = {
            "normalised_vendor_name": "OPENTEXT",
            "normalised_product_name": " opentext  loadrunner by opentext ",
            lifecycle.ENTRIO_END_OF_LIFE: "2025-06-30 00:00:00",
        }
        state, _ = due(self.NAMED, "MICRO FOCUS LLC", "LoadRunner", self.DATES, written)
        self.assertEqual(state, "Written")

    def test_a_digest_is_of_the_values_in_any_order(self) -> None:
        self.assertEqual(values_digest({"a": "1", "b": "2"}), values_digest({"b": "2", "a": "1"}))
        self.assertNotEqual(values_digest({"a": "1"}), values_digest({"a": "2"}))

    def test_only_a_row_that_was_sent_is_remembered(self) -> None:
        rows: List[Dict[str, Any]] = [
            {"source_table": "t", "record_sys_id": "1", "state": "Written", "values_sha256": "d1"},
            {"source_table": "t", "record_sys_id": "2", "state": "Planned", "values_sha256": "d2"},
            {"source_table": "t", "record_sys_id": "3", "state": "Refused", "values_sha256": ""},
            {"source_table": "", "record_sys_id": "4", "state": "Refused", "values_sha256": "d4"},
            {
                "source_table": "t",
                "record_sys_id": "5",
                "state": "Refused",
                "values_sha256": "d5",
                "reason": "why",
            },
        ]
        found = verdicts(rows)
        self.assertEqual(sorted(found), [("t", "1"), ("t", "5")])
        self.assertEqual(settled(found[("t", "1")], "d1"), ("Not held", NOT_HELD_REASON))
        self.assertEqual(settled(found[("t", "5")], "d5"), ("Refused", "why"))
        self.assertEqual(settled(found[("t", "5")], "other"), ("", ""))
        self.assertEqual(settled(None, "d1"), ("", ""))
        self.assertEqual(settled(Verdict("d", "Not held", ""), "d")[0], "Not held")

    def test_a_reason_is_bounded_and_carries_no_control_character(self) -> None:
        class Refusing:
            def send_name_correction(
                self, staging_table: str, target_table: str, sys_id: str, values: Mapping[str, str]
            ) -> None:
                raise CorrectionRefused("no\r\n" + "x" * 500)

        correction = Correction("product", "t", "1", {"normalised_vendor_name": "V"}, "d")
        log = logging.getLogger("test.name_corrections")
        with self.assertLogs(log, "WARNING"):
            plan, counts = carry_out(
                [correction], {"normalised_vendor_name": "u_vendor"}, Refusing(), "u_names", log
            )
        (row,) = plan
        self.assertLessEqual(len(row["reason"]), name_corrections.MAX_REASON_LENGTH)
        self.assertNotIn("\n", row["reason"])
        self.assertEqual(row["fields"], ["u_vendor"])
        self.assertEqual(counts["refused"], 1)


class TestEntrioIds(CorrectionCase):
    def test_an_answer_that_changed_loses_the_id_of_the_old_one(self) -> None:
        subject = self.build(vendors=True, answers="api")
        subject.start_run()
        subject.refresh()
        rows = {row["name_key"]: row for row in self.stream(ANSWERS_STREAM)}
        self.assertEqual(rows[JIRA_KEY]["entrio_id"], "E-100")
        self.entrio.clean_names = [
            {**CLEAN_NAMES[2], "entrioCompanyName": "NewCo", "entrioProductName": "NewCo Jira"}
        ]
        self.entrio.org_ids = {}
        subject.start_run()
        subject.refresh()
        rows = {row["name_key"]: row for row in self.stream(ANSWERS_STREAM)}
        self.assertEqual(rows[JIRA_KEY]["entrio_company_name"], "NewCo")
        self.assertEqual(rows[JIRA_KEY]["entrio_id"], "")
        # Asked for again, the new company's ID is the one kept.
        self.entrio.org_ids = {JIRA_KEY: "E-999"}
        subject.start_run()
        subject.refresh()
        rows = {row["name_key"]: row for row in self.stream(ANSWERS_STREAM)}
        self.assertEqual(rows[JIRA_KEY]["entrio_id"], "E-999")

    def test_a_vendor_node_takes_the_id_most_of_its_records_carry(self) -> None:
        def named(sys_id: str, entrio_id: str) -> ResourceNode:
            return record(
                sys_id,
                "TechnologyProduct",
                **{NAME_KIND: KIND_PRODUCT, "normalised_vendor_name": "Atlassian"},
                **({"entrio_id": entrio_id} if entrio_id else {}),
            )

        subject = self.build(vendors=True)
        records = [named("1", "E-7"), named("2", "E-100"), named("3", "E-100"), named("4", "")]
        for nodes in (records, list(reversed(records))):
            _, vendor = subject.vendor_nodes(nodes)
            self.assertEqual(vendor.extra_fields["entrio_id"], "E-100")
        tied = [named("1", "E-7"), named("2", "E-100")]
        for nodes in (tied, list(reversed(tied))):
            _, vendor = subject.vendor_nodes(nodes)
            self.assertEqual(vendor.extra_fields["entrio_id"], "E-100")

    def test_a_vendor_node_takes_the_spelling_most_of_its_records_use(self) -> None:
        def named(sys_id: str, vendor: str) -> ResourceNode:
            return record(
                sys_id, "TechnologyProduct", **{NAME_KIND: KIND_PRODUCT, SOURCE_VENDOR: vendor}
            )

        subject = self.build(vendors=True)
        records = [named("1", "ACME corp"), named("2", "Acme Corp"), named("3", "Acme Corp")]
        tied = [named("1", "acme corp"), named("2", "Acme Corp"), named("3", "ACME corp")]
        for given, expected in ((records, "Acme Corp"), (tied, "ACME corp")):
            for turn in range(len(given)):
                nodes = given[turn:] + given[:turn]
                _, vendor = subject.vendor_nodes(nodes)
                self.assertEqual(vendor.name, expected)
                self.assertEqual(vendor.extra_fields["vendor_product_count"], 3)


class TestAnswersThatAreNotBelieved(CorrectionCase):
    def test_an_empty_answer_where_names_were_matched_changes_nothing(self) -> None:
        subject = self.build(transport="file", answers="api")
        subject.start_run()
        subject.refresh()
        before = {row["name_key"]: row["match_status"] for row in self.stream(ANSWERS_STREAM)}
        self.assertIn("Matched", before.values())
        self.entrio.clean_names = []
        subject.start_run()
        with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING") as logs:
            subject.refresh()
        self.assertIn("no cleaned name", "".join(logs.output))
        after = {row["name_key"]: row["match_status"] for row in self.stream(ANSWERS_STREAM)}
        self.assertEqual(after, before)

    def test_an_empty_answer_is_believed_when_nothing_was_matched(self) -> None:
        self.entrio.clean_names = []
        subject = self.build(transport="file", answers="api")
        subject.start_run()
        subject.refresh()
        subject.start_run()
        subject.refresh()
        statuses = {row["match_status"] for row in self.stream(ANSWERS_STREAM)}
        self.assertEqual(statuses, {"No match"})

    def test_an_empty_portfolio_does_not_empty_the_answers(self) -> None:
        subject = self.build(transport="file", answers="api")
        subject.start_run()
        subject.refresh()
        before = self.stream(ANSWERS_STREAM)
        exported = self.exports()
        calls = len(self.entrio.calls)
        self.warehouse.rows = []
        subject.start_run()
        with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING") as logs:
            subject.refresh()
        self.assertIn("holds no name", "".join(logs.output))
        self.assertEqual(self.stream(ANSWERS_STREAM), before)
        self.assertEqual(self.exports(), exported)
        self.assertNotIn("web_api/cleanNames", self.entrio.paths()[calls:])

    def test_a_portfolio_that_was_always_empty_is_saved_as_empty(self) -> None:
        self.warehouse.rows = []
        subject = self.build(transport="file")
        subject.start_run()
        subject.refresh()
        self.assertEqual(self.stream(ANSWERS_STREAM), [])
        self.assertEqual(self.exports(), [])


class TestThePortfolioRead(CorrectionCase):
    def test_the_read_is_ordered_on_every_column_and_bounded(self) -> None:
        columns = ", ".join(enrichment.PORTFOLIO_COLUMNS)
        self.assertIn(f"ORDER BY {columns} ", enrichment.PORTFOLIO_READ)
        self.assertTrue(enrichment.PORTFOLIO_READ.endswith(f"LIMIT {MAX_PORTFOLIO_ROWS + 1}"))

    def test_the_file_is_the_same_whatever_order_the_rows_arrive_in(self) -> None:
        self.warehouse.rows = [
            ["product", "IBM", "Db2", "11", "", ""],
            ["product", "ibm", "DB2", "12", "", ""],
        ]
        subject = self.build(transport="file")
        subject.start_run()
        subject.refresh()
        first = self.exports()
        self.assertEqual(len(first), 2)
        self.warehouse.rows.reverse()
        subject.start_run()
        subject.refresh()
        self.assertEqual(self.exports(), first)

    def test_a_portfolio_past_the_bound_is_refused_whole(self) -> None:
        subject = self.build(transport="file", answers="api")
        with patch(
            "ardoq_sync.sync.entrio_enrichment.MAX_PORTFOLIO_ROWS", len(self.warehouse.rows) - 1
        ):
            subject.start_run()
            with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING") as logs:
                subject.refresh()
        self.assertIn("more than", "".join(logs.output))
        self.assertEqual(self.exports(), [])
        self.assertEqual(self.stream(ANSWERS_STREAM), [])
        self.assertNotIn("web_api/cleanNames", self.entrio.paths())

    def test_a_name_written_with_an_apostrophe_is_matched_as_it_was_handed(self) -> None:
        self.warehouse.rows = [["product", "Palisade", "@RISK", "8", "", ""]]
        self.entrio.clean_names = [
            {
                "originalName": "Palisade",
                "originalProductName": "'@RISK",
                "entrioCompanyName": "Lumivero",
                "entrioProductName": "@RISK by Lumivero",
            }
        ]
        subject = self.build(transport="file", answers="api")
        subject.start_run()
        subject.refresh()
        (answer,) = self.stream(ANSWERS_STREAM)
        self.assertEqual(answer["original_product_name"], "@RISK")
        self.assertEqual(answer["match_status"], "Matched")
        self.assertEqual(answer["entrio_company_name"], "Lumivero")


class TestVendorsInTurn(CorrectionCase):
    def setUp(self) -> None:
        super().setUp()
        self.entrio.org_ids = {JIRA_KEY: "E-100", ATLASSIAN_KEY: "E-100", MICRO_FOCUS_KEY: "E-200"}
        self.entrio.companies = {"E-100": COMPANY, "E-200": OPENTEXT}

    def read(self) -> List[str]:
        return [
            str(sent["params"]["id"])
            for _, path, sent in self.entrio.calls
            if path == "web_api/companies/GetCompanyById"
        ]

    def test_vendors_past_the_bound_are_read_in_later_runs_and_none_is_dropped(self) -> None:
        subject = self.build(vendors=True, answers="api")
        with patch.object(profiles, "MAX_COMPANY_READS", 1):
            for day, expected in enumerate((["E-100"], ["E-100", "E-200"], ["E-100", "E-200"])):
                self.now = NOW + dt.timedelta(days=day)
                subject.start_run()
                subject.refresh()
                kept = sorted(row["entrio_id"] for row in self.stream(PROFILES_STREAM))
                self.assertEqual(kept, expected)
        # Never read first, then the one read longest ago.
        self.assertEqual(self.read(), ["E-100", "E-200", "E-100"])
        read_at = {row["entrio_id"]: row["read_at"] for row in self.stream(PROFILES_STREAM)}
        self.assertLess(read_at["E-200"], read_at["E-100"])

    def test_when_a_profile_was_read_is_kept_and_never_stamped(self) -> None:
        subject = self.build(vendors=True, answers="api")
        subject.start_run()
        subject.refresh()
        subject.start_run()
        nodes = tree()
        subject.stamp(nodes)
        added = subject.vendor_nodes(nodes)
        for node in (*nodes, *added):
            self.assertNotIn("read_at", node.extra_fields)

    def test_a_vendor_not_read_loses_an_event_the_alerts_no_longer_hold(self) -> None:
        subject = self.build(vendors=True, answers="api")
        with patch.object(profiles, "MAX_COMPANY_READS", 1):
            subject.start_run()
            subject.refresh()
            self.assertIn("vendor_latest_event_type", self.stream(PROFILES_STREAM)[0])
            self.entrio.alerts = []
            self.now = NOW + dt.timedelta(days=1)
            subject.start_run()
            subject.refresh()
        atlassian = next(r for r in self.stream(PROFILES_STREAM) if r["entrio_id"] == "E-100")
        self.assertEqual(atlassian["vendor_hq_location"], "Sydney-Australia")
        self.assertNotIn("vendor_latest_event_type", atlassian)

    def test_alerts_are_asked_for_in_windows_of_five_days_that_do_not_overlap(self) -> None:
        subject = self.build(vendors=True, answers="api")
        subject.start_run()
        subject.refresh()
        days = self.entrio.alert_days
        self.assertEqual(len(days), len(set(days)))
        self.assertEqual(len(days), enrichment.ALERT_DAYS)
        self.assertEqual(max(days), NOW.date())


class TestTheRunsOwnClock(CorrectionCase):
    def test_an_answer_s_age_is_judged_by_the_run_s_start_not_the_day_it_is_made(self) -> None:
        self.learned()
        self.now = NOW + dt.timedelta(days=200)
        statuses: List[str] = []
        for started in (NOW, NOW, None):
            subject = self.build(answers="api")
            subject.start_run(started)
            nodes = tree()
            subject.stamp(nodes)
            statuses.append(nodes[1].extra_fields["name_match_status"])
            self.now += dt.timedelta(days=30)
        self.assertEqual(statuses, ["Matched", "Matched", "Stale"])

    def test_what_is_kept_is_timed_by_the_run_s_start(self) -> None:
        subject = self.build(answers="api")
        self.now = NOW + dt.timedelta(days=3)
        subject.start_run(NOW)
        subject.refresh()
        checked = {row["checked_at"] for row in self.stream(VERSIONS_STREAM)}
        self.assertEqual(checked, {NOW.strftime("%Y-%m-%dT%H:%M:%SZ")})
        self.assertEqual(max(self.entrio.alert_days, default=NOW.date()), NOW.date())
        self.assertEqual(VERSIONS[2]["version"], "12.6")
