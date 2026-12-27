"""docs/non_functional_requirements.md: unique IDs, valid verification codes, existing paths."""

import re
import unittest
from pathlib import Path
from typing import Dict, List

REPO_ROOT = Path(__file__).resolve().parent.parent
NFR_DOC = REPO_ROOT / "docs" / "non_functional_requirements.md"
COLUMNS = 7
_ROW_ID = re.compile(r"^NFR-(PERF|REL|SEC|DATA|OBS|OPS|MAINT|COMP|SLO)-\d{2,}$")
_VERIFICATION = re.compile(r"^(AT|CI|CE|MON)\b")
_CODE_SPAN = re.compile(r"`([^`]+)`")


def _rows() -> List[List[str]]:
    rows: List[List[str]] = []
    for line in NFR_DOC.read_text(encoding="utf-8").splitlines():
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if _ROW_ID.fullmatch(cells[0]):
            rows.append(cells)
    return rows


_FILE_NAME = re.compile(r"^[\w.-]+\.(toml|yml|yaml|py|md|txt|json)$")


def _paths(cell: str):
    return [p for p in _CODE_SPAN.findall(cell) if "/" in p or _FILE_NAME.match(p)]


_AGREEMENT = re.compile(r"\b(NFR-[A-Z]+-\d{2,})\b \(\[[^\]]+\]\((adr/[^)]+\.md)\)\)")


def _origins() -> Dict[str, str]:
    """By origin, the requirements the first section says have it."""
    purpose = NFR_DOC.read_text(encoding="utf-8").split("## 1. Purpose", 1)[1].split("\n## ", 1)[0]
    rows = [
        [cell.strip() for cell in line.strip().strip("|").split("|")]
        for line in purpose.splitlines()
        if line.startswith("| ")
    ]
    return {row[0]: row[1] for row in rows[1:]}


class OriginOfThresholdsTest(unittest.TestCase):
    """A number copied from the code, a proposed one and an agreed one are told
    apart, and no agreement is claimed without its record."""

    def test_every_kind_of_requirement_has_one_origin(self):
        origins = _origins()
        self.assertEqual(list(origins), ["Copied from the code", "Proposed", "Agreed by the owner"])
        placed = _CODE_SPAN.findall(origins["Copied from the code"] + origins["Proposed"])
        self.assertEqual(sorted(placed), sorted({row[0].rsplit("-", 1)[0] for row in _rows()}))

    def test_the_proposed_targets_are_those_of_their_section(self):
        self.assertEqual(_CODE_SPAN.findall(_origins()["Proposed"]), ["NFR-SLO"])
        text = NFR_DOC.read_text(encoding="utf-8")
        proposed = text.split("## 10. Proposed Operational Targets", 1)[1].split("\n## ", 1)[0]
        self.assertEqual(
            re.findall(r"^\| (NFR-[A-Z]+-\d+)", proposed, re.MULTILINE),
            [row[0] for row in _rows() if row[0].startswith("NFR-SLO-")],
        )

    def test_an_agreed_target_names_the_record_of_the_agreement(self):
        agreed = _origins()["Agreed by the owner"]
        if agreed == "None":
            return
        known = {row[0] for row in _rows()}
        claims = _AGREEMENT.findall(agreed)
        advice = (
            "write each agreed requirement as `NFR-X-01` ([record](path)), the record a file that "
            "names it, or write None: a number nobody recorded an agreement to is not agreed"
        )
        self.assertEqual(len(claims), len(re.findall(r"NFR-[A-Z]+-\d+", agreed)), advice)
        self.assertTrue(claims, advice)
        for requirement, record in claims:
            with self.subTest(requirement=requirement):
                self.assertIn(requirement, known)
                path = NFR_DOC.parent / record
                self.assertTrue(path.is_file(), f"{record} does not exist: {advice}")
                self.assertIn(requirement, path.read_text(encoding="utf-8"), advice)


class NonFunctionalRequirementsTest(unittest.TestCase):
    def test_document_has_requirements(self):
        self.assertGreater(len(_rows()), 60)

    def test_rows_have_every_column(self):
        for row in _rows():
            with self.subTest(requirement=row[0]):
                self.assertEqual(len(row), COLUMNS)
                self.assertTrue(all(row), "empty cell")

    def test_ids_are_unique(self):
        ids = [row[0] for row in _rows()]
        self.assertEqual(len(ids), len(set(ids)))

    def test_verification_codes_are_valid(self):
        for row in _rows():
            with self.subTest(requirement=row[0]):
                self.assertRegex(row[5], _VERIFICATION)

    def test_proposed_targets_are_monitoring_only(self):
        for row in _rows():
            if row[0].startswith("NFR-SLO-"):
                with self.subTest(requirement=row[0]):
                    self.assertEqual(row[5], "MON")

    def test_every_cited_path_exists(self):
        for row in _rows():
            with self.subTest(requirement=row[0]):
                self.assertTrue(_paths(row[6]), "Enforced-in cell cites no path")
                for path in _paths(row[5]) + _paths(row[6]):
                    self.assertTrue((REPO_ROOT / path).exists(), f"{path} does not exist")
