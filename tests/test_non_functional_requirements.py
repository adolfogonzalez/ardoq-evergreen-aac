"""docs/non_functional_requirements.md: unique IDs, valid verification codes, existing paths."""

import re
import unittest
from pathlib import Path
from typing import List

REPO_ROOT = Path(__file__).resolve().parent.parent
NFR_DOC = REPO_ROOT / "docs" / "non_functional_requirements.md"
COLUMNS = 7
_ROW_ID = re.compile(r"^NFR-(PERF|REL|SEC|DATA|OBS|OPS|MAINT|COMP|SLO)-\d{2}$")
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
