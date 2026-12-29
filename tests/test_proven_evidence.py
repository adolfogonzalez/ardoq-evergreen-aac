"""The evidence tables hold only what a record holds, and no document counts the
sources otherwise than the code does or calls more proven on an Ardoq tenant
than was recorded (ADR 0081)."""

import re
import unittest
from pathlib import Path
from typing import Dict, Iterator, List, Tuple
from unittest import mock

import _evidence_scans
from _evidence_scans import (
    LISTED_SOURCES,
    log_entries,
    source_counts,
    stated_counts,
    unrecorded_tenant_claims,
    without_table_rows,
    wrong_counts,
)

from ardoq_sync import doc_tables
from ardoq_sync.evidence_records import (
    FEATURE_EVIDENCE,
    SOURCE_EVIDENCE,
    TENANT_CHECKS,
    Evidence,
    Record,
    TenantCheck,
)
from ardoq_sync.source_descriptors import SOURCES, Source

ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / "tests"
README = ROOT / "README.md"
TEST_GUIDE = ROOT / "docs" / "testing.md"
EVERY_ROW: Tuple[Evidence, ...] = SOURCE_EVIDENCE + FEATURE_EVIDENCE
# A decision record keeps the words of its day. Those that called something
# confirmed on a tenant carry a later note that takes the word back, and are left
# out of the scan only while they do.
CORRECTED_RECORDS = {
    "*-ardoq-custom-fields-checked-against-the-workspace-model.md": (
        "## Note, 2026-12-29: not run against a tenant"
    ),
    "*-finos-calm-decorators-and-ccc-alignment.md": (
        "## Note, 2026-12-29: no check has run on an Ardoq tenant"
    ),
}
# What a kept run of the contract tests would look like in the list.
RECORDED = TenantCheck(
    "2030-01-02",
    "The shape of a batch",
    "docs/evidence.md",
    "the words of its page",
    ("batch", "null"),
)
# Of a tenant of Entrio, which the words of the scan cannot tell from one of Ardoq.
OF_ANOTHER_TENANT = "An operator who ran the former calls against a tenant that answered them"
ROWS = "src/ardoq_sync/evidence_records.py"


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def guides() -> Iterator[Path]:
    """The documents that describe the platform as it is: not the decision
    records, which say what was so on their date."""
    yield README
    yield ROOT / "CONTRIBUTING.md"
    yield from sorted((ROOT / "docs").glob("*.md"))


def shipped_texts() -> Iterator[Path]:
    yield from guides()
    for folder, pattern in (
        ("docs/adr", "*.md"),
        ("examples", "**/*.md"),
        ("infra", "**/*.md"),
        ("infra", "**/*.tf"),
        ("src/ardoq_sync", "**/*.py"),
    ):
        yield from sorted((ROOT / folder).glob(pattern))


class RowsTest(unittest.TestCase):
    def test_each_source_that_can_be_switched_on_has_one_row(self) -> None:
        self.assertEqual(
            [row.name for row in SOURCE_EVIDENCE],
            [source.name for source in SOURCES if source.listed],
            f"add a row for a new source to SOURCE_EVIDENCE in {ROWS}, in the order of the "
            "descriptors (it may say that nothing is recorded), and run "
            "python -m ardoq_sync.doc_tables",
        )

    def test_each_feature_flag_is_answered_for_by_one_row(self) -> None:
        of_sources = {source.flag for source in SOURCES}
        flags = [key for key in doc_tables.flags().values() if key not in of_sources]
        answered = [flag for row in EVERY_ROW for flag in row.flags]
        self.assertGreater(len(flags), 40)
        self.assertEqual(
            sorted(answered),
            sorted(flags),
            f"name a new flag in the flags of one row of FEATURE_EVIDENCE in {ROWS}, a new row "
            "if none fits, take a retired one out, and run python -m ardoq_sync.doc_tables",
        )
        names = [row.name for row in FEATURE_EVIDENCE]
        self.assertEqual(len(names), len(set(names)))

    def test_the_offline_modules_exist_run_offline_and_name_the_flag(self) -> None:
        constants = {key: name for name, key in doc_tables.flags().items()}
        of_source = {source.name: source.flag for source in SOURCES}
        for row in EVERY_ROW:
            with self.subTest(row=row.name):
                self.assertTrue(row.tests)
                self.assertEqual([t for t in row.tests if not (TESTS / t).is_file()], [])
                self.assertFalse([t for t in row.tests if t.startswith("test_live_")])
                held = "\n".join(read(TESTS / module) for module in row.tests)
                flags = [of_source[row.name]] if row.name in of_source else row.flags
                for flag in flags:
                    self.assertTrue(
                        flag in held or re.search(rf"\b{constants[flag]}\b", held),
                        f"none of the row's modules names {flag}",
                    )

    def test_every_row_says_what_is_open_and_what_needs_a_tenant(self) -> None:
        for row in EVERY_ROW:
            with self.subTest(row=row.name):
                for cell in (row.name, row.unproven, row.tenant):
                    self.assertTrue(cell.strip())
                self.assertRegex(row.adr or "ADR 0000", r"^ADR [0-9]{4}$")

    def test_a_cited_decision_record_exists(self) -> None:
        for row in EVERY_ROW:
            if row.adr:
                number = row.adr.removeprefix("ADR ")
                with self.subTest(row=row.name):
                    self.assertEqual(len(list((ROOT / "docs/adr").glob(f"{number}-*.md"))), 1)


class RecordsTest(unittest.TestCase):
    """Each record is an entry of the test log, in the log's own words."""

    entries: Dict[str, Tuple[str, ...]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.entries = {day: tuple(rows) for day, rows in log_entries(read(TEST_GUIDE)).items()}

    def entry(self, record: Record) -> str:
        found = [text for text in self.entries.get(record.date, ()) if record.quote in text]
        self.assertEqual(
            len(found),
            1,
            f"{record} is in {len(found)} entries of that date: copy words that stand in one "
            "entry only, after reading that it still says what the row says",
        )
        return found[0]

    def test_the_log_is_read(self) -> None:
        self.assertGreater(sum(len(rows) for rows in self.entries.values()), 100)

    def test_the_words_of_every_record_are_in_one_entry_of_its_date(self) -> None:
        for row in EVERY_ROW:
            for record in (*row.warehouse, *row.live):
                with self.subTest(row=row.name, date=record.date, quote=record.quote):
                    self.assertGreaterEqual(len(record.quote.split()), 4)
                    self.assertNotIn("|", record.quote)
                    self.entry(record)

    def test_a_warehouse_record_is_of_a_run_on_a_warehouse(self) -> None:
        for row in EVERY_ROW:
            for record in row.warehouse:
                with self.subTest(row=row.name, quote=record.quote):
                    # The system and what ran stand in the two cells after the
                    # date; the result may name a warehouse in passing.
                    _, system, ran, *_ = self.entry(record).split(" | ")
                    self.assertRegex(
                        f"{system} | {ran}", r"(?i)\b(?:warehouse|pipeline|canonical job)\b"
                    )

    def test_a_warehouse_run_stands_with_a_source_only_over_what_it_read(self) -> None:
        for row in SOURCE_EVIDENCE:
            for record in row.warehouse:
                with self.subTest(source=row.name, quote=record.quote):
                    _, system, *_ = self.entry(record).split(" | ")
                    self.assertIn(
                        "live records",
                        system,
                        "rows written by hand are evidence of the views: give the record to the "
                        "feature whose views it ran",
                    )

    def test_a_read_that_held_no_record_says_so_beside_its_date(self) -> None:
        words = doc_tables.HELD_NO_RECORD.strip()
        live = [
            line
            for line in read(ROOT / "docs/evidence.md").split("\n")
            if "| Live source |" in line
        ]
        self.assertIn(f"`{words}` after the date", live[0])
        tables = "\n".join((*doc_tables.source_evidence(()), *doc_tables.feature_evidence(())))
        empty = [record for row in EVERY_ROW for record in row.live if record.held_no_record]
        self.assertTrue(empty)
        self.assertEqual(tables.count(words), len(empty))
        for record in empty:
            with self.subTest(quote=record.quote):
                self.assertIn(f'{record.date} {words}: "{record.quote}"', tables)
        for row in EVERY_ROW:
            self.assertFalse([r for r in row.warehouse if r.held_no_record], row.name)

    def test_a_live_record_of_a_source_is_of_that_source(self) -> None:
        shown = {source.name: source.display_name for source in SOURCES}
        # The words of the name that tell the source from the others; what they
        # share ("cloud", "identity") tells nothing.
        shared = {"architecture", "architectures", "cloud", "identity", "resource"}
        for row in SOURCE_EVIDENCE:
            words = set(re.findall(r"[a-z0-9]+", shown[row.name].lower())) - shared
            for record in row.live:
                with self.subTest(source=row.name, quote=record.quote):
                    entry = set(re.findall(r"[a-z0-9]+", self.entry(record).lower()))
                    self.assertTrue(words & entry, f"the entry names none of {sorted(words)}")

    def test_a_check_on_a_tenant_is_in_the_page_it_names(self) -> None:
        for check in TENANT_CHECKS:
            with self.subTest(date=check.date):
                page = " ".join(read(ROOT / check.page).split())
                self.assertIn(check.quote, page)
                self.assertIn(check.date, page)
                self.assertTrue(check.subjects)
                for subject in check.subjects:
                    self.assertIn(subject, page)


class TablesTest(unittest.TestCase):
    def test_a_source_without_a_row_stops_the_page_from_being_written(self) -> None:
        added = Source(name="Added", workspace="default", display_name="Added", flag="x")
        with mock.patch.object(doc_tables, "SOURCES", (*SOURCES, added)):
            with self.assertRaisesRegex(doc_tables.PageError, "written down for Added"):
                doc_tables.source_evidence(())

    def test_a_row_without_a_record_says_that_none_is_recorded(self) -> None:
        rows = {
            line.split(" | ")[0][2:]: line.split(" | ")
            for line in doc_tables.TABLES["source-evidence"](())[2:]
        }
        by_name = {source.display_name: source.name for source in SOURCES if source.listed}
        evidence = {row.name: row for row in SOURCE_EVIDENCE}
        self.assertEqual(len(rows), LISTED_SOURCES)
        for title, cells in rows.items():
            row = evidence[by_name[re.sub(r" \(ADR [0-9]{4}\)$", "", title)]]
            with self.subTest(source=title):
                self.assertEqual(len(cells), 6)
                self.assertEqual(cells[2] == "None recorded", not row.warehouse)
                self.assertEqual(cells[3] == "None recorded", not row.live)
                for record in (*row.warehouse, *row.live):
                    self.assertIn(f'{record.date}: "{record.quote}"', cells[2] + cells[3])

    def test_the_page_says_that_no_check_ran_until_one_is_recorded(self) -> None:
        with mock.patch.object(doc_tables, "TENANT_CHECKS", ()):
            self.assertEqual(
                doc_tables.tenant_checks(()),
                ["None. No check has been run against an Ardoq tenant."],
            )
        with mock.patch.object(doc_tables, "TENANT_CHECKS", (RECORDED,)):
            self.assertEqual(
                doc_tables.tenant_checks(())[2:],
                ["| 2030-01-02 | The shape of a batch | `docs/evidence.md` |"],
            )


class CountsTest(unittest.TestCase):
    """The descriptors say how many sources there are, and so does every page."""

    def test_no_guide_states_a_count_the_code_does_not_give(self) -> None:
        problems: List[str] = []
        for page in guides():
            text = read(page)
            # A row of the test log says what a run saw on its day.
            text = without_table_rows(text) if page == TEST_GUIDE else text
            problems.extend(f"{page.relative_to(ROOT)}: {wrong}" for wrong in wrong_counts(text))
        self.assertEqual(problems, [])

    def test_the_readme_counts_the_sources_once(self) -> None:
        found = source_counts(read(README))
        self.assertEqual([count.stated for count in found], [LISTED_SOURCES], found)

    def test_a_count_is_read_however_it_is_written(self) -> None:
        cases = {
            "across fifteen enterprise sources": [15],
            "**19 Feature-Flagged Connectors**": [19],
            "the 17-workspace, 17-use-case metamodel": [17, 17],
            "all twenty-one\nsynced workspaces": [21],
            "Ardoq's fourteen Enterprise Architecture use cases": [14],
            "at most 30 sources, the four cloud sources, 40 sourced rows": [],
            "more than 50 sources": [],
            "fewer than 20 connectors": [],
            "An estate of 40 workspaces": [],
            "The run read 12 sources in parallel": [],
            "The platform reads 12 sources": [12],
            "a 403 source error": [],
        }
        for text, stated in cases.items():
            with self.subTest(text=text):
                self.assertEqual([count.stated for count in stated_counts(text)], stated)
        self.assertEqual(wrong_counts(f"The {LISTED_SOURCES} sources"), [])
        self.assertEqual(len(wrong_counts(f"The {LISTED_SOURCES + 1} sources")), 1)


class TenantClaimsTest(unittest.TestCase):
    """Nothing is called proven on an Ardoq tenant beyond the recorded checks."""

    def test_no_shipped_text_claims_more_than_the_recorded_checks(self) -> None:
        corrected: List[Path] = []
        for name, note in CORRECTED_RECORDS.items():
            found = list((ROOT / "docs" / "adr").glob(name))
            self.assertEqual(len(found), 1, name)
            self.assertIn(note, read(found[0]))
            corrected.extend(found)
        problems = [
            f"{path.relative_to(ROOT)}: {claim}"
            for path in shipped_texts()
            if path not in corrected
            for claim in unrecorded_tenant_claims(read(path))
            if not claim.startswith(OF_ANOTHER_TENANT)
        ]
        self.assertEqual(
            problems,
            [],
            "say what was not shown, or name a recorded check by its date and its subject "
            f"(TENANT_CHECKS in {ROWS})",
        )

    def test_a_claim_is_told_from_a_denial_and_from_a_recorded_check(self) -> None:
        claims = (
            "The defaults were confirmed against a live\nArdoq tenant by hand on 2026-12-02.",
            "Restores are proven on an Ardoq tenant.",
            "Verified in a sandbox workspace on 2026-11-01 and 2026-12-05.",
            "| Rename | Tested against a tenant |",
            "- Batches passed against a sandbox tenant.",
            "## Note, 2026-12-03: confirmed against an Ardoq tenant",
            "Restores were run on a live Ardoq tenant and work.",
            "The rename works in production Ardoq.",
            "A sync to our Ardoq sandbox succeeded in December.",
            "Every reference was seen in an Ardoq tenant.",
            "The defaults were confirmed in Ardoq by hand.",
            "Restores were confirmed against Ardoq, and no error was seen.",
            "Checked against an Ardoq tenant.",
            "The push was exercised on a customer tenant.",
            "Restores were confirmed on an Ardoq tenant on 2030-01-02",
            "The shape of a batch was confirmed against a tenant on 2030-01-03.",
            "The shape of a batch was confirmed against a sandbox tenant on 2026-11-01.",
            "Tested on the stand-in and on a live Ardoq tenant.",
            "The rename is verified by a manual test on an Ardoq tenant.",
            "The batch defaults are tested by hand against a live Ardoq tenant.",
        )
        recorded = (
            "The shape of a batch was confirmed against a sandbox tenant on 2030-01-02.",
            "## Note, 2030-01-02\n\nThe null that empties a field passed on a sandbox tenant.",
        )
        # With nothing recorded, no date excuses a claim.
        nothing: Dict[str, TenantCheck] = {}
        with mock.patch.object(_evidence_scans, "RECORDED_CHECKS", nothing):
            for text in (*claims, *recorded):
                with self.subTest(nothing_recorded=text):
                    self.assertEqual(len(unrecorded_tenant_claims(text)), 1)
        self.enterContext(
            mock.patch.object(_evidence_scans, "RECORDED_CHECKS", {RECORDED.date: RECORDED})
        )
        for text in claims:
            with self.subTest(claim=text):
                self.assertEqual(len(unrecorded_tenant_claims(text)), 1)
        allowed = (
            *recorded,
            "The URL of each Ardoq environment is validated by validate_url()",
            "The token is validated against the tenant that issued it",
            "It was tested against the fake Ardoq, which stands in for a live Ardoq tenant",
            "If the check passed against your Ardoq tenant, go on to step 3",
            "Every push is tested before it reaches an Ardoq tenant",
            "What a run left in Ardoq is read by the next run.",
            "The rename is not confirmed against a live tenant.",
            "Unverified: no Ardoq tenant was written to.",
            "What was tested offline, and what still needs an Ardoq tenant.",
            "The gateway was tested with a token of another audience.",
            "Confirmed against a Databricks workspace on 2026-12-15.",
        )
        for text in allowed:
            with self.subTest(allowed=text):
                self.assertEqual(unrecorded_tenant_claims(text), [])


if __name__ == "__main__":
    unittest.main()
