"""The offline architecture review (ADR 0071): the four review questions asked
of the curated data, with no network and no credentials.

One run of the real engine reads the example architecture of the Payments
Platform and the invented estate of ``data/review_records``, pushes to the
Ardoq stand-in and builds the Gold views on the DuckDB model. The tests hold:

- every expected fact has the status ``data/review_expected.json`` gives it,
  so an answered fact that is lost fails, and so does a known gap that closed
  while its line still lists it; a partly answered fact is held thing by
  thing, a row the data holds in the view it names, and a name two entities
  share is told apart by type or reported;
- the command prints the four questions, the counts, the known gaps by name
  and that Ardoq was a stand-in, and its exit status follows the comparison;
- the run reaches for no network, and every source was read and pushed;
- every request the stand-in was sent is the one
  ``data/review_ardoq_requests.json`` records, byte for byte. The file was
  written by this module before anything else of the change it came with was
  made, with ``REVIEW_REQUESTS_RECORD`` naming the file to write. Record it
  again only for a change that is meant to alter what the engine sends, and
  say so with the change.

Ardoq is a stand-in in all of it: nothing here is confirmed against a tenant.
"""

import contextlib
import dataclasses
import functools
import hashlib
import io
import json
import os
import socket
import subprocess  # noqa: S404 - runs this repository's own script
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any, Dict, List, Mapping, Sequence, Tuple
from unittest.mock import patch

import _review_sources as sources
import offline_review
from _fakewarehouse_state import Row
from _review_answers import (
    ANSWERED,
    EXPECTED,
    MISSING,
    PARTLY,
    Curated,
    ExpectedFileError,
    Fact,
    Finding,
    application_problems,
    evaluate,
    expected_held,
    load_expected,
    problems,
)
from _review_run import (
    FLAGS_ON,
    STAND_IN_NOTICE,
    WORKSPACE_ROLES,
    NetworkUsed,
    ReviewRun,
    run_review,
)
from _review_runtime import PUBLIC_ADDRESS, run_with_runtime

from ardoq_sync.canonical.application_build_views import VIEW_APPLICATION_TECHNOLOGIES_CURRENT
from ardoq_sync.canonical.data_flow_views import VIEW_DATA_FLOWS_CURRENT
from ardoq_sync.canonical.gold_reconciliation import (
    VIEW_ENTITY_CURRENT,
    VIEW_RELATIONSHIPS_CURRENT,
)
from ardoq_sync.canonical.hosting_exposure_views import (
    VIEW_APPLICATION_HOSTING_EXPOSURE_CURRENT,
    VIEW_HOSTING_LINKS_CURRENT,
    VIEW_INTERNET_EXPOSURE_CURRENT,
)
from ardoq_sync.canonical.impact_coverage_views import (
    IMPACT_COVERAGE_VIEWS,
    VIEW_IMPACT_CURRENT,
    VIEW_REVIEW_COVERAGE_CURRENT,
)
from ardoq_sync.config import Config
from ardoq_sync.utils.flag_keys import FF_FEATURE_SERVICENOW_FLOW_RELATIONSHIPS

RECORDED = Path(__file__).parent / "data" / "review_ardoq_requests.json"
# The runs whose requests are recorded: the flags each switches on.
RECORDED_RUNS: Mapping[str, Sequence[str]] = {
    "canonical data model on": FLAGS_ON,
    "every flag off": (),
}
KNOWN_GAPS = (
    "libraries",
    "cluster-is-the-cloud-resource",
    "internet-exposure",
)


@functools.cache
def the_run() -> ReviewRun:
    """The one run every test of this module reads."""
    return run_review()


@functools.cache
def the_run_with_every_flag_off() -> ReviewRun:
    return run_review(flags_on=())


@functools.cache
def the_run_with_runtime() -> ReviewRun:
    return run_with_runtime()


def sent(run: ReviewRun) -> List[str]:
    """Each request the stand-in was sent, on a line: the method, the address
    and a digest of the body's bytes."""
    return [
        f"{method} {url} {hashlib.sha256(body).hexdigest()[:16]} ({len(body)} bytes)"
        for method, url, body in run.requests
    ]


def views(run: ReviewRun) -> Dict[str, List[Row]]:
    """The Gold views of a run, each row a copy a test may change."""
    return {view: [dict(row) for row in run.gold(view)] for view in run.gold_views()}


def curated_by_hand() -> Curated:
    return Curated(
        {
            VIEW_ENTITY_CURRENT: [
                {
                    "enterprise_entity_id": "e-1",
                    "canonical_name": "Orders",
                    "region": "westeurope",
                    "data_sensitivity": "UNCLASSIFIED",
                    "_attr_provenance": {"region": "Azure", "data_sensitivity": "DEFAULT_POLICY"},
                    "contributing_sources": ["Azure", "ServiceNow"],
                },
                {"enterprise_entity_id": "e-2", "canonical_name": "Billing", "region": None},
                {"enterprise_entity_id": "e-3", "canonical_name": None},
            ],
            VIEW_RELATIONSHIPS_CURRENT: [
                {
                    "source_enterprise_entity_id": "e-1",
                    "target_enterprise_entity_id": "e-2",
                    "relationship_type": "DEPENDS_ON",
                    "contributing_sources": ["ServiceNow"],
                }
            ],
            "vw_counts": [
                {"enterprise_entity_id": "e-2", "open": 1, "flagged": True, "tags": ["a"]}
            ],
        }
    )


def document(**changed: Any) -> Dict[str, Any]:
    held: Dict[str, Any] = {
        "about": "x",
        "application": {"key": "APM1", "name": "A"},
        "questions": [{"id": "q", "question": "Q?"}],
        "facts": [
            {"id": "f", "question": "q", "fact": "F.", "find": [{"relationship": ["a", "T", "b"]}]}
        ],
    }
    held.update(changed)
    return held


def fact(**changed: Any) -> List[Dict[str, Any]]:
    held: Dict[str, Any] = dict(document()["facts"][0])
    held.update(changed)
    return [held]


MARK_RULE = "Fact 'f': only a partly answered fact marks what is missing of it, and never all."
GAP_RULE = "Fact 'f': a fact that is not answered today gives its gap, and an answered one none."
# A document that is not well formed, and what it is refused with.
REFUSED: Sequence[Tuple[object, str]] = (
    ([], "The expected file is an object."),
    (document(extra=1), "The expected file has the unknown key(s) extra."),
    (document(questions="q"), "The expected file names an application, questions and facts."),
    (document(questions=[{"id": "q"}]), "A question is an id and a question."),
    (
        document(questions=[{"id": "q", "question": "Q?"}, {"id": "q", "question": "R?"}]),
        "Two questions share an id.",
    ),
    (
        document(questions=[{"id": "q", "question": "Q?"}, {"id": "r", "question": "R?"}]),
        "No fact is expected under r.",
    ),
    (document(facts=["f"]), "A fact is an object."),
    (document(facts=fact(note="n")), "Fact 'f' has the unknown key(s) note."),
    (document(facts=fact(id="")), "Fact '' needs an id of its own."),
    (document(facts=fact() + fact()), "Fact 'f' needs an id of its own."),
    (document(facts=fact(question="other")), "Fact 'f' names no question of the file."),
    (document(facts=fact(fact=" ")), "Fact 'f' states no fact."),
    (document(facts=fact(find=[])), "Fact 'f' names nothing to find."),
    (document(facts=fact(find=["a"])), "Fact 'f': what to find is an object."),
    (
        document(facts=fact(find=[{"view": "v"}])),
        "Fact 'f': what to find is a relationship, an entity or a row.",
    ),
    (
        document(facts=fact(find=[{"relationship": ["a", "T", "b"], "from": "X"}])),
        "Fact 'f' has the unknown key(s) from.",
    ),
    (
        document(facts=fact(find=[{"relationship": ["a", "b"]}])),
        "Fact 'f': a relationship is [source, type, target].",
    ),
    (
        document(facts=fact(find=[{"entity": "a", "has": {}}])),
        "Fact 'f': an entity is a name and the columns it has.",
    ),
    (
        document(facts=fact(find=[{"entity": "a", "has": {"c": 1}, "from": 2}])),
        "Fact 'f': an entity's source is text.",
    ),
    (
        document(facts=fact(find=[{"row": []}])),
        "Fact 'f': a row is a list of the values it holds.",
    ),
    (
        document(facts=fact(today="unknown", gap="g")),
        "Fact 'f' has a today that is not one of answered, partly, missing.",
    ),
    (document(facts=fact(today="missing")), GAP_RULE),
    (document(facts=fact(find=[{"row": ["a"], "today": "missing"}])), MARK_RULE),
    (
        document(facts=fact(find=[{"row": ["a"], "today": "missing"}], today="partly", gap="g")),
        MARK_RULE,
    ),
    (
        document(
            facts=fact(
                find=[{"row": ["a"]}, {"row": ["b"], "today": "missing"}], today="missing", gap="g"
            )
        ),
        MARK_RULE,
    ),
    (
        document(facts=fact(find=[{"row": ["a"], "today": "partly"}])),
        "Fact 'f': a thing to find is marked only as missing today.",
    ),
    (document(facts=fact(find=[{"row": ["a"], "in": ""}])), "Fact 'f': in is text."),
    (
        document(facts=fact(find=[{"relationship": ["a", "T", "b"], "source_type": 1}])),
        "Fact 'f': source_type is text.",
    ),
    (
        document(facts=fact(find=[{"relationship": ["a", "T", "b"], "target_type": ""}])),
        "Fact 'f': target_type is text.",
    ),
    (
        document(facts=fact(find=[{"row": ["a"], "source_type": "x"}])),
        "Fact 'f' has the unknown key(s) source_type.",
    ),
    (
        document(facts=fact(find=[{"entity": "a", "has": {"c": 1}, "in": "v"}])),
        "Fact 'f' has the unknown key(s) in.",
    ),
    (document(facts=fact(gap="why")), GAP_RULE),
)


class OfflineReviewTest(unittest.TestCase):
    """The one run: what it answers, what the command prints of it and what the
    engine sent. Every test here reads ``the_run()``, so the run is made once."""

    def test_every_fact_has_the_status_the_expected_file_gives_it(self) -> None:
        run = the_run()
        self.assertEqual(list(run.failed), [])
        text, found = offline_review.review(run)
        self.assertEqual(found, [], text)

    def test_every_question_has_answered_facts_and_the_counts_are_todays(self) -> None:
        expected = load_expected()
        findings = evaluate(expected, Curated.of(the_run()))
        counts = {
            question: [
                sum(1 for f in findings if f.fact.question == question and f.status == status)
                for status in (ANSWERED, PARTLY, MISSING)
            ]
            for question, _ in expected.questions
        }
        self.assertEqual(
            counts,
            {
                "composition": [10, 1, 0],
                "runtime": [6, 1, 1],
                "data-flows": [9, 0, 0],
                "impact": [8, 0, 0],
            },
        )

    def test_the_reference_application_is_one_entity_under_its_key(self) -> None:
        expected = load_expected()
        curated = Curated.of(the_run())
        self.assertEqual(
            (expected.application_key, expected.application_name),
            (sources.APPLICATION_KEY, sources.APPLICATION_NAME),
        )
        self.assertEqual(application_problems(expected, curated), [])
        renamed = dataclasses.replace(expected, application_key="APM00000")
        self.assertEqual(
            application_problems(renamed, curated),
            ["Payments Platform (APM00000) is 0 entities of the curated data; one is expected."],
        )

    def test_an_answered_fact_that_is_lost_fails_and_names_what_is_not_found(self) -> None:
        held = views(the_run())
        held[VIEW_RELATIONSHIPS_CURRENT] = [
            row
            for row in held[VIEW_RELATIONSHIPS_CURRENT]
            if row["relationship_type"] != "DEPENDS_ON"
        ]
        found = problems(evaluate(load_expected(), Curated(held)))
        self.assertEqual(len(found), 1)
        self.assertTrue(
            found[0].startswith("LOST dependents: was answered, is now missing. Not found: ")
        )
        self.assertIn('"Order Management", "DEPENDS_ON", "Payments Platform"', found[0])

    def test_a_fact_lost_in_part_fails_too(self) -> None:
        held = views(the_run())
        names = {
            row["enterprise_entity_id"]: row["canonical_name"] for row in held[VIEW_ENTITY_CURRENT]
        }
        held[VIEW_RELATIONSHIPS_CURRENT] = [
            row
            for row in held[VIEW_RELATIONSHIPS_CURRENT]
            if names.get(row["target_enterprise_entity_id"]) != "payments-gateway"
            or row["relationship_type"] != "REALIZED_BY"
        ]
        found = problems(evaluate(load_expected(), Curated(held)))
        self.assertEqual(
            [line.split(".")[0] for line in found],
            ["LOST repositories: was answered, is now partly"],
        )

    def test_a_known_gap_that_closed_fails_until_its_line_is_changed(self) -> None:
        held = views(the_run())
        held["vw_hosting_links_current"] = [
            *held["vw_hosting_links_current"],
            {
                "from_enterprise_entity_id": "aks-payments-prod",
                "to_enterprise_entity_id": "AKS Payments Production",
            },
        ]
        expected = load_expected()
        found = problems(evaluate(expected, Curated(held)))
        self.assertEqual(len(found), 1)
        self.assertTrue(
            found[0].startswith(
                "GAINED cluster-is-the-cloud-resource: listed as missing, is now answered."
            )
        )
        # The line changed as the message says: the two agree again.
        closed = dataclasses.replace(
            expected,
            facts=tuple(
                dataclasses.replace(held_fact, today=ANSWERED, gap="")
                if held_fact.id == "cluster-is-the-cloud-resource"
                else held_fact
                for held_fact in expected.facts
            ),
        )
        self.assertEqual(problems(evaluate(closed, Curated(held))), [])

    def test_a_gap_listed_as_partly_fails_when_the_rest_is_lost(self) -> None:
        held = views(the_run())
        held[VIEW_RELATIONSHIPS_CURRENT] = [
            row
            for row in held[VIEW_RELATIONSHIPS_CURRENT]
            if row["relationship_type"] != "CONNECTS"
        ]
        found = problems(evaluate(load_expected(), Curated(held)))
        self.assertIn("LOST libraries: was partly, is now missing", "\n".join(found))

    def test_one_held_thing_of_a_partly_answered_fact_lost_fails(self) -> None:
        # The fact is partly answered before and after: its status alone would not tell.
        held = views(the_run())
        names = {
            row["enterprise_entity_id"]: row["canonical_name"] for row in held[VIEW_ENTITY_CURRENT]
        }
        held[VIEW_RELATIONSHIPS_CURRENT] = [
            row
            for row in held[VIEW_RELATIONSHIPS_CURRENT]
            if names.get(row["target_enterprise_entity_id"]) != "pg"
        ]
        findings = evaluate(load_expected(), Curated(held))
        libraries = next(f for f in findings if f.fact.id == "libraries")
        self.assertEqual(libraries.status, PARTLY)
        self.assertEqual(
            problems(findings),
            [
                "LOST libraries: was partly, is still partly. Not found: "
                '{"relationship": ["payments-api", "CONNECTS", "pg"]}'
            ],
        )

    def test_one_missing_thing_of_a_partly_answered_fact_found_fails(self) -> None:
        held = views(the_run())
        held["vw_library_versions"] = [
            {"enterprise_entity_id": "payments-api", "library": "pg", "version": "8.11.5"}
        ]
        findings = evaluate(load_expected(), Curated(held))
        self.assertEqual(next(f for f in findings if f.fact.id == "libraries").status, PARTLY)
        found = problems(findings)
        self.assertEqual(len(found), 1)
        self.assertTrue(found[0].startswith("GAINED libraries: listed as partly, is still partly."))
        self.assertTrue(
            found[0].endswith(
                'Found: {"row": ["payments-api", "pg", "8.11.5"], "today": "missing"}'
            )
        )

    def test_a_row_the_data_holds_is_held_in_the_view_it_names(self) -> None:
        # The same values stand in another view too; only the view named counts.
        held = views(the_run())
        names = {"AKS Payments Production", "PostgreSQL Flexible Server Payments Production"}
        for row in held[VIEW_ENTITY_CURRENT]:
            if row["canonical_name"] in names:
                row["contributing_sources"] = ["Azure"]
        elsewhere = [
            view
            for view, rows in held.items()
            if view != VIEW_ENTITY_CURRENT
            and Curated({VIEW_ENTITY_CURRENT: held[VIEW_ENTITY_CURRENT], view: rows})
            .find({"row": ["AKS Payments Production", "ArchitectureAsCode", "Azure"], "in": view})
            .held
        ]
        self.assertTrue(elsewhere, "no other view holds the values: the test proves nothing")
        found = problems(evaluate(load_expected(), Curated(held)))
        self.assertEqual(len(found), 1)
        self.assertTrue(
            found[0].startswith("LOST declared-and-running: was answered, is now missing.")
        )

    def test_a_name_two_entities_share_is_told_apart_by_type_in_the_run(self) -> None:
        curated = Curated.of(the_run())
        plain = {"relationship": ["Payments Database", "Connects", "PostgreSQL"]}
        untold = curated.find(plain)
        self.assertFalse(untold.held)
        self.assertEqual(
            untold.problem,
            "'PostgreSQL' is 2 entities (technology standard, technologyproduct); "
            "say which with target_type.",
        )
        self.assertTrue(curated.find({**plain, "target_type": "technology standard"}).held)
        self.assertFalse(curated.find({**plain, "target_type": "technologyproduct"}).held)

    def test_the_report_gives_the_four_questions_the_counts_and_the_known_gaps(self) -> None:
        text, found = offline_review.review(the_run())
        self.assertEqual(found, [])
        lines = text.splitlines()
        self.assertEqual(
            lines[0],
            "Offline architecture review of Payments Platform (APM00042), "
            "from the curated data alone",
        )
        self.assertEqual(lines[1], STAND_IN_NOTICE)
        self.assertIn("stand-in", STAND_IN_NOTICE)
        self.assertIn("live Ardoq tenant", STAND_IN_NOTICE)
        self.assertEqual(
            [line for line in lines if line[:2] in ("1.", "2.", "3.", "4.")],
            [
                "1. What is it made of, in which technologies and versions?  "
                "[10 answered, 1 partly, 0 missing]",
                "2. Where does it run, and what is exposed to the internet?  "
                "[6 answered, 1 partly, 1 missing]",
                "3. What sends it data, what does it send out, how, and is any of it sensitive?  "
                "[9 answered, 0 partly, 0 missing]",
                "4. What is affected if it goes down?  [8 answered, 0 partly, 0 missing]",
            ],
        )
        self.assertIn("Known gaps (3): facts the curated data does not answer yet", lines)
        for identifier in KNOWN_GAPS:
            with self.subTest(gap=identifier):
                listed = [line for line in lines if line.startswith(f"   {identifier} [")]
                self.assertEqual(len(listed), 1)
        self.assertIn(
            "   answered  Order Management depends on it, as the CMDB records.  (from ServiceNow)",
            lines,
        )
        self.assertEqual(
            lines[-2:],
            [
                "Total: 33 answered, 2 partly, 1 missing of 36 expected facts.",
                "PASSED: every fact has the status the expected file gives it.",
            ],
        )

    def test_the_command_runs_the_review_and_exits_0(self) -> None:
        printed = io.StringIO()
        with redirect_stdout(printed):
            status = offline_review.main([])
        self.assertEqual(status, 0)
        # A second run of its own: the same review, to the letter.
        self.assertEqual(printed.getvalue(), offline_review.review(the_run())[0])

    def test_the_command_exits_1_and_says_what_disagrees(self) -> None:
        unfinished = dataclasses.replace(the_run(), failed=["github"])
        printed = io.StringIO()
        with (
            patch.object(offline_review, "run_review", return_value=unfinished),
            redirect_stdout(printed),
        ):
            status = offline_review.main(["--verbose"])
        self.assertEqual(status, 1)
        self.assertEqual(
            printed.getvalue().splitlines()[-2:],
            [
                "FAILED: the data and the expected file disagree on 1 point(s):",
                "   The run did not finish github.",
            ],
        )

    def test_every_source_was_read_pushed_and_reached_the_curated_data(self) -> None:
        run = the_run()
        self.assertEqual(tuple(run.workspaces), WORKSPACE_ROLES)
        for role, workspace in run.workspaces.items():
            with self.subTest(role=role):
                self.assertTrue(run.server.components_in(workspace))
        self.assertEqual(run.server.unauthenticated_requests, [])
        reached = {
            source
            for row in run.gold(VIEW_ENTITY_CURRENT)
            for source in row["contributing_sources"]
        }
        self.assertEqual(
            reached,
            {"ArchitectureAsCode", "ServiceNow", "Azure", "Collibra", "GitHub", "Kubernetes"},
        )
        self.assertIn(VIEW_RELATIONSHIPS_CURRENT, run.gold_views())

    def test_every_request_sent_to_the_stand_in_is_the_one_recorded(self) -> None:
        found = {
            "canonical data model on": sent(the_run()),
            "every flag off": sent(the_run_with_every_flag_off()),
        }
        self.assertEqual(sorted(found), sorted(RECORDED_RUNS))
        target = os.environ.get("REVIEW_REQUESTS_RECORD")
        if target:
            Path(target).write_text(json.dumps(found, indent=1) + "\n", "ascii")
            self.skipTest(f"Recorded to {target}; nothing was compared.")
        recorded: Dict[str, List[str]] = json.loads(RECORDED.read_text("ascii"))
        self.assertEqual(sorted(recorded), sorted(found))
        for name, requests in found.items():
            self.assertEqual(len(requests), len(recorded[name]), name)
            pairs = enumerate(zip(requests, recorded[name], strict=True), 1)
            changed = [
                f"request {number}: {now}, recorded {before}"
                for number, (now, before) in pairs
                if now != before
            ]
            self.assertEqual(changed, [], name)

    def test_the_seeded_version_mismatch_is_reported_and_changes_no_request(self) -> None:
        # ADR 0075: the records declare PostgreSQL 16.4 and have Azure report 15.
        # Both rows say so, and the version a service reports is nothing Ardoq
        # is sent: with the records as they were, the requests are the same.
        view = VIEW_APPLICATION_TECHNOLOGIES_CURRENT
        server = "PostgreSQL Flexible Server Payments Production"
        differing = [
            ["Payments Database", "PostgreSQL", "16.4", "DIFFERS", "15 (cloud service, Azure)"],
            [server, "PostgreSQL", "15", "DIFFERS", "16.4 (declared, ArchitectureAsCode)"],
        ]
        seeded = Curated.of(the_run())
        for row in differing:
            with self.subTest(row=row):
                self.assertTrue(seeded.find({"row": row, "in": view}).held)
        as_read = sources.recorded
        held = as_read("azure")
        servers = [
            resource
            for resource in held["resources"]
            if resource["type"] == "microsoft.dbforpostgresql/flexibleservers"
        ]
        self.assertEqual([resource["properties"]["version"] for resource in servers], ["15"])
        servers[0]["properties"]["version"] = "16"

        def earlier(source: str) -> Dict[str, Any]:
            return held if source == "azure" else as_read(source)

        with patch.object(sources, "recorded", earlier):
            before = run_review()
        recorded: Dict[str, List[str]] = json.loads(RECORDED.read_text("ascii"))
        self.assertEqual(sent(before), recorded["canonical data model on"])
        self.assertEqual(before.request_digest(), the_run().request_digest())
        agreeing = Curated(views(before))
        for row in differing:
            with self.subTest(row=row):
                self.assertFalse(agreeing.find({"row": row, "in": view}).held)
        self.assertTrue(
            agreeing.find({"row": [server, "PostgreSQL", "16", "AGREES"], "in": view}).held
        )
        self.assertFalse(agreeing.find({"row": ["PostgreSQL", "DIFFERS"], "in": view}).held)

    def test_the_cmdb_flow_types_change_no_request_and_give_a_recorded_flow(self) -> None:
        # ADR 0074: a flow the CMDB records is read only when asked for, reaches
        # the curated data as a flow and is nothing Ardoq is sent.
        asked = run_review(flags_on=(*FLAGS_ON, FF_FEATURE_SERVICENOW_FLOW_RELATIONSHIPS))
        recorded: Dict[str, List[str]] = json.loads(RECORDED.read_text("ascii"))
        self.assertEqual(sent(asked), recorded["canonical data model on"])
        self.assertEqual(asked.request_digest(), the_run().request_digest())
        flow = {"row": ["Order Management", "Payments Platform", "RECEIVES_DATA_FROM", "RECORDED"]}
        with_flows, without = Curated(views(asked)), Curated(views(the_run()))
        found = with_flows.find(flow)
        self.assertTrue(found.held)
        self.assertIn(VIEW_DATA_FLOWS_CURRENT, found.basis)
        pair = {"row": ["Payments Platform", "Order Management", "RECORDED ONLY"]}
        self.assertTrue(with_flows.find(pair).held)
        # Not asked for, the same record is not read: there is no such flow.
        self.assertFalse(without.find(flow).held)
        self.assertFalse(without.find(pair).held)
        self.assertTrue(
            without.find({"row": ["Payments Platform", "Order Management", "DEPENDENCY ONLY"]}).held
        )

    def test_the_two_readings_left_off_close_the_runtime_gaps_and_send_no_address(self) -> None:
        # ADR 0076: the two facts of where the application runs that this run
        # leaves unanswered are answered where the exposure assessment and the
        # reading of what a cluster stands on are switched on.
        asked, without = Curated(views(the_run_with_runtime())), Curated(views(the_run()))
        runtime = [fact for fact in load_expected().facts if fact.question == "runtime"]
        self.assertEqual(len(runtime), 8)
        for fact in runtime:
            for item in fact.find:
                with self.subTest(fact=fact.id, find=item):
                    self.assertTrue(asked.find(item).held)
        # The link is looked for where the fact names it: the two clusters also
        # stand on one row of what a failure reaches (ADR 0077), which is no link.
        cluster: Dict[str, Any] = {
            "row": ["aks-payments-prod", "AKS Payments Production"],
            "in": VIEW_HOSTING_LINKS_CURRENT,
        }
        link = asked.find({**cluster, "row": [*cluster["row"], "CLUSTER_IS_CLOUD_RESOURCE"]})
        self.assertEqual(link.basis, VIEW_HOSTING_LINKS_CURRENT)
        address = {"row": ["pip-payments-gateway", PUBLIC_ADDRESS, "Internet exposed", "Stated"]}
        self.assertEqual(asked.find(address).basis, VIEW_INTERNET_EXPOSURE_CURRENT)
        # Left off, neither is guessed: the views say the fact was not read.
        self.assertFalse(without.find(cluster).held)
        self.assertFalse(without.find(address).held)
        not_read = {"row": ["aks-payments-prod", "CLUSTER_IS_CLOUD_RESOURCE", "Not read"]}
        self.assertTrue(without.find({**not_read, "in": VIEW_HOSTING_LINKS_CURRENT}).held)
        unread = {"row": ["pip-payments-gateway", "Not read"]}
        self.assertTrue(without.find({**unread, "in": VIEW_INTERNET_EXPOSURE_CURRENT}).held)
        # The address is kept for the curated data alone: a run that keeps none
        # sends the stand-in the same bytes, and the summary names no address.
        kept, kept_none = the_run_with_runtime(), run_with_runtime(keep_address=False)
        self.assertFalse(Curated(views(kept_none)).find(address).held)
        self.assertEqual(sent(kept), sent(kept_none))
        for _, _, body in kept.requests:
            self.assertNotIn(PUBLIC_ADDRESS.encode("ascii"), body)
        for row in kept.gold(VIEW_APPLICATION_HOSTING_EXPOSURE_CURRENT):
            self.assertNotIn(PUBLIC_ADDRESS, json.dumps(row, default=str))
            self.assertNotIn("example.com", json.dumps(row, default=str))

    def test_impact_and_coverage_are_read_from_the_curated_data_and_sent_nowhere(self) -> None:
        # ADR 0077: what a failure reaches and what the data answers of a review
        # are views with no flag of their own, built wherever the curated data
        # is, and nothing Ardoq is sent.
        run = the_run()
        self.assertLessEqual(set(IMPACT_COVERAGE_VIEWS), set(run.gold_views()))
        curated = Curated(views(run))
        impact = [fact for fact in load_expected().facts if fact.question == "impact"]
        self.assertEqual(len(impact), 8)
        for fact in impact:
            self.assertEqual((fact.today, fact.gap), (ANSWERED, ""), fact.id)
            for item in fact.find:
                with self.subTest(fact=fact.id, find=item):
                    self.assertTrue(curated.find(item).held)
        # A connection of no direction is never an affected thing.
        sure = ["Payments Platform", "Payments data", "Affected"]
        self.assertFalse(curated.find({"row": sure, "in": VIEW_IMPACT_CURRENT}).held)
        # The run publishes to the stand-in, and hands the views its own target.
        said = {str(row["ardoq_publishing"]) for row in run.gold(VIEW_REVIEW_COVERAGE_CURRENT)}
        self.assertEqual(said, {"Publishes to Ardoq"})
        for _, _, body in run.requests:
            for word in (b"Possibly affected", b"review_area", b"vw_impact", b"recovery targets"):
                self.assertNotIn(word, body)

    def test_the_recorded_requests_are_a_run_that_pushed_every_source(self) -> None:
        # A run that sent nothing would agree with its record and prove nothing.
        run = the_run()
        batches = [
            body
            for method, url, body in run.requests
            if method == "POST" and url.endswith("/batch")
        ]
        self.assertEqual(len(batches), len(WORKSPACE_ROLES))
        self.assertTrue(all(len(body) > 1000 for body in batches))
        self.assertEqual(len(run.requests), 30)
        # The canonical model changes nothing of what Ardoq is sent, and a run
        # made again sends the same bytes.
        self.assertEqual(run.request_digest(), the_run_with_every_flag_off().request_digest())
        self.assertEqual(run_review(flags_on=()).request_digest(), run.request_digest())
        for _, _, body in run.requests:
            self.assertNotIn(b"offline-review-", body)


class WhatIsFoundTest(unittest.TestCase):
    """The three ways a fact names what the data must hold, on rows written by hand."""

    def test_a_relationship_is_found_by_the_names_of_its_ends_and_its_type(self) -> None:
        curated = curated_by_hand()
        found = curated.find({"relationship": ["Orders", "DEPENDS_ON", "Billing"]})
        self.assertEqual((found.held, found.basis), (True, "ServiceNow"))
        self.assertFalse(curated.find({"relationship": ["Billing", "DEPENDS_ON", "Orders"]}).held)
        self.assertFalse(curated.find({"relationship": ["Orders", "CONNECTS", "Billing"]}).held)

    def test_an_entity_is_found_by_its_values_and_by_the_source_of_each(self) -> None:
        curated = curated_by_hand()
        region = {"region": "westeurope"}
        reported = curated.find({"entity": "Orders", "has": region, "from": "Azure"})
        self.assertEqual((reported.held, reported.basis), (True, "Azure"))
        self.assertFalse(
            curated.find({"entity": "Orders", "has": region, "from": "ServiceNow"}).held
        )
        # A default is told from a finding by where the value came from.
        default = {"data_sensitivity": "UNCLASSIFIED"}
        self.assertTrue(
            curated.find({"entity": "Orders", "has": default, "from": "DEFAULT_POLICY"}).held
        )
        self.assertFalse(curated.find({"entity": "Orders", "has": default, "from": "Azure"}).held)
        self.assertFalse(curated.find({"entity": "Orders", "has": {"region": "north"}}).held)
        self.assertFalse(curated.find({"entity": "Nothing", "has": region}).held)
        unsourced = curated.find({"entity": "Billing", "has": {"region": None}})
        self.assertEqual((unsourced.held, unsourced.basis), (True, ""))

    def test_a_row_is_found_in_any_view_with_its_ids_read_as_names(self) -> None:
        curated = curated_by_hand()
        found = curated.find({"row": ["Billing", 1, "a"]})
        self.assertEqual((found.held, found.basis), (True, "vw_counts"))
        # A number is not a truth value's equal, and every value must be in one row.
        self.assertFalse(curated.find({"row": ["Billing", 1.0]}).held)
        self.assertTrue(curated.find({"row": ["Billing", True]}).held)
        self.assertFalse(curated.find({"row": ["Orders", 1]}).held)
        self.assertEqual(
            curated.find({"row": ["Orders", "Billing"]}).basis,
            f"{VIEW_RELATIONSHIPS_CURRENT}, ServiceNow",
        )


class HeldOneByOneTest(unittest.TestCase):
    """How a fact's line is held to the data, on rows written by hand."""

    FIND: Tuple[Dict[str, Any], ...] = (
        {"relationship": ["Orders", "DEPENDS_ON", "Billing"]},
        {"row": ["Billing", 1], "in": "vw_counts"},
        {"row": ["Billing", "nowhere"], "today": "missing"},
    )

    def lines(self, find: Sequence[Dict[str, Any]], today: str, curated: Curated) -> List[str]:
        held = Fact("f", "q", "F.", tuple(find), today, "" if today == ANSWERED else "why")
        return problems([Finding(held, tuple(curated.find(item) for item in find))])

    def test_a_partly_answered_fact_is_held_thing_by_thing(self) -> None:
        curated = curated_by_hand()
        self.assertEqual(
            expected_held(Fact("f", "q", "F.", self.FIND, PARTLY, "why")),
            [
                True,
                True,
                False,
            ],
        )
        self.assertEqual(self.lines(self.FIND, PARTLY, curated), [])
        # The same number found, but not the same things: one lost and one gained.
        swapped = [
            {"row": ["Billing", 1], "in": VIEW_ENTITY_CURRENT},
            self.FIND[0],
            {"row": ["Billing", True], "today": "missing"},
        ]
        found = self.lines(swapped, PARTLY, curated)
        self.assertEqual(
            [line.split(". ")[0] for line in found],
            ["LOST f: was partly, is still partly", "GAINED f: listed as partly, is still partly"],
        )
        self.assertIn(
            f'Not found: {{"row": ["Billing", 1], "in": "{VIEW_ENTITY_CURRENT}"}}', found[0]
        )
        self.assertTrue(found[1].endswith('Found: {"row": ["Billing", true], "today": "missing"}'))

    def test_a_partly_answered_fact_that_marks_nothing_is_held_to_its_status(self) -> None:
        # The form of a line written before a thing could be marked.
        curated = curated_by_hand()
        unmarked = [self.FIND[0], {"row": ["Billing", "nowhere"]}]
        self.assertIsNone(expected_held(Fact("f", "q", "F.", tuple(unmarked), PARTLY, "why")))
        self.assertEqual(self.lines(unmarked, PARTLY, curated), [])
        lost = self.lines(
            [{"row": ["no", "such"]}, {"row": ["Billing", "nowhere"]}], PARTLY, curated
        )
        self.assertEqual(
            [line.split(". ")[0] for line in lost], ["LOST f: was partly, is now missing"]
        )
        gained = self.lines([self.FIND[0], self.FIND[1]], PARTLY, curated)
        self.assertEqual(
            [line.split(". ")[0] for line in gained],
            ["GAINED f: listed as partly, is now answered"],
        )

    def test_a_row_that_names_its_view_is_found_in_no_other(self) -> None:
        curated = curated_by_hand()
        self.assertTrue(curated.find({"row": ["Billing", 1], "in": "vw_counts"}).held)
        self.assertFalse(curated.find({"row": ["Billing", 1], "in": VIEW_ENTITY_CURRENT}).held)
        self.assertFalse(curated.find({"row": ["Billing", 1], "in": "vw_absent"}).held)

    def test_a_name_several_entities_share_is_a_problem_and_never_a_first_match(self) -> None:
        curated = Curated(
            {
                VIEW_ENTITY_CURRENT: [
                    {"enterprise_entity_id": "a", "canonical_name": "App", "entity_type": "system"},
                    {
                        "enterprise_entity_id": "s",
                        "canonical_name": "Db",
                        "entity_type": "standard",
                    },
                    {"enterprise_entity_id": "p", "canonical_name": "Db", "entity_type": "product"},
                    # An ID given up for another: the same entity, not a second one.
                    {
                        "enterprise_entity_id": "old",
                        "current_enterprise_entity_id": "a",
                        "canonical_name": "App",
                        "entity_type": "system",
                    },
                ],
                VIEW_RELATIONSHIPS_CURRENT: [
                    {
                        "source_enterprise_entity_id": "a",
                        "target_enterprise_entity_id": "p",
                        "relationship_type": "USES",
                        "contributing_sources": ["X"],
                    },
                    {
                        "source_enterprise_entity_id": "p",
                        "target_enterprise_entity_id": "a",
                        "relationship_type": "SERVES",
                        "contributing_sources": ["X"],
                    },
                ],
            }
        )
        plain = {"relationship": ["App", "USES", "Db"]}
        untold = curated.find(plain)
        self.assertEqual(
            (untold.held, untold.problem),
            (False, "'Db' is 2 entities (product, standard); say which with target_type."),
        )
        self.assertEqual(
            self.lines([plain], ANSWERED, curated),
            [
                "AMBIGUOUS f: 'Db' is 2 entities (product, standard); say which with target_type.",
                'LOST f: was answered, is now missing. Not found: {"relationship": '
                '["App", "USES", "Db"]}',
            ],
        )
        self.assertTrue(curated.find({**plain, "target_type": "product"}).held)
        # The standard of the same name is not the product the application uses.
        self.assertFalse(curated.find({**plain, "target_type": "standard"}).held)
        back = {"relationship": ["Db", "SERVES", "App"]}
        self.assertEqual(
            curated.find(back).problem,
            "'Db' is 2 entities (product, standard); say which with source_type.",
        )
        self.assertTrue(curated.find({**back, "source_type": "product"}).held)
        self.assertFalse(curated.find({**plain, "source_type": "standard"}).held)


class ExpectedFileTest(unittest.TestCase):
    """The expected file: one fact on a line, and what a file must say to be read."""

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "expected.json"

    def test_the_expected_file_holds_one_fact_on_a_line(self) -> None:
        lines = EXPECTED.read_text("ascii").splitlines()
        facts = [line for line in lines if line.startswith('    {"id": ') and '"fact": ' in line]
        expected = load_expected()
        self.assertEqual(len(facts), 36)
        self.assertEqual(
            [json.loads(line.rstrip(","))["id"] for line in facts],
            [held.id for held in expected.facts],
        )
        self.assertEqual(
            [identifier for identifier, _ in expected.questions],
            ["composition", "runtime", "data-flows", "impact"],
        )

    def test_the_known_gaps_are_the_ones_named_and_each_says_why(self) -> None:
        gaps = [held for held in load_expected().facts if held.today != ANSWERED]
        self.assertEqual(tuple(held.id for held in gaps), KNOWN_GAPS)
        self.assertTrue(all(held.gap.strip() for held in gaps))
        self.assertEqual({held.today for held in gaps}, {PARTLY, MISSING})

    def test_the_file_holds_every_partly_fact_thing_by_thing_and_names_a_held_rows_view(
        self,
    ) -> None:
        for held in load_expected().facts:
            with self.subTest(fact=held.id):
                marks = expected_held(held)
                self.assertIsNotNone(marks, "a partly answered fact marks what is missing of it")
                for item, is_held in zip(held.find, marks or [], strict=True):
                    if "row" in item and is_held:
                        self.assertIn("in", item, "a row the data holds names its view")

    def test_a_file_that_is_not_well_formed_is_refused(self) -> None:
        for written, refused in REFUSED:
            with self.subTest(refused=refused):
                self.path.write_text(json.dumps(written), "ascii")
                with self.assertRaises(ExpectedFileError) as raised:
                    load_expected(self.path)
                self.assertEqual(str(raised.exception), refused)

    def test_a_file_with_marks_types_and_a_named_view_is_read(self) -> None:
        find = [
            {"relationship": ["a", "T", "b"], "source_type": "s", "target_type": "t"},
            {"entity": "a", "has": {"c": 1}, "today": "missing"},
            {"row": ["a"], "in": "v"},
        ]
        self.path.write_text(
            json.dumps(document(facts=fact(find=find, today="partly", gap="why"))), "ascii"
        )
        self.assertEqual(expected_held(load_expected(self.path).facts[0]), [True, False, True])

    def test_a_well_formed_file_is_read(self) -> None:
        self.path.write_text(json.dumps(document(facts=fact(today="partly", gap="why"))), "ascii")
        held = load_expected(self.path)
        self.assertEqual((held.application_key, held.application_name), ("APM1", "A"))
        self.assertEqual([(f.id, f.today, f.gap) for f in held.facts], [("f", "partly", "why")])


class OfflineAndInventedTest(unittest.TestCase):
    """What holds without the long run: the guard on the network, the invented
    records and the command's list of the expected facts."""

    def test_a_run_that_tries_the_network_fails_even_when_the_refusal_is_caught(self) -> None:
        def lookup(_: object) -> None:
            with contextlib.suppress(OSError):
                socket.getaddrinfo("example.com", 443)

        before = socket.getaddrinfo
        with self.assertRaises(NetworkUsed) as raised:
            run_review(flags_on=(), before_run=lookup)
        self.assertEqual(
            str(raised.exception), "the offline review tried the network: ['getaddrinfo']"
        )
        self.assertIs(socket.getaddrinfo, before)

    def test_the_run_leaves_the_bound_settings_as_they_were(self) -> None:
        before = Config.current()
        run_review(flags_on=())
        self.assertIs(Config.current(), before)

    def test_the_invented_records_are_small_plain_and_share_the_application_key(self) -> None:
        names = sorted(path.name for path in sources.RECORDS.iterdir())
        self.assertEqual(
            names,
            ["azure.json", "collibra.json", "github.json", "kubernetes.json", "servicenow.json"],
        )
        for name in names:
            with self.subTest(records=name):
                lowered = (sources.RECORDS / name).read_text("ascii").lower()
                self.assertIn(sources.APPLICATION_KEY.lower(), lowered)
                self.assertLess(len(lowered), 12_000)
                for word in ("password", "secret", "bearer", "private_key", "client_secret"):
                    self.assertNotIn(word, lowered)

    def test_the_command_lists_the_expected_facts_from_outside_the_checkout(self) -> None:
        script = Path(offline_review.__file__).resolve()
        with tempfile.TemporaryDirectory() as elsewhere:
            done = subprocess.run(  # noqa: S603 - this repository's own script, no shell
                [sys.executable, str(script), "--expected"],
                cwd=elsewhere,
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
                env={key: value for key, value in os.environ.items() if key != "PYTHONPATH"},
            )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout, offline_review.expected_facts(load_expected()))
        self.assertIn("   cluster-is-the-cloud-resource [missing]: ", done.stdout)
        self.assertTrue(
            done.stdout.startswith("1. What is it made of, in which technologies and versions?\n")
        )


if __name__ == "__main__":
    unittest.main()
