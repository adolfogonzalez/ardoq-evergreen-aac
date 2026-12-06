"""Keeps docs/control_mapping_matrix.md honest: every control is present, cited paths
exist, and every control claimed as met cites a test that proves it."""

import re
import unittest
from pathlib import Path
from typing import List

REPO_ROOT = Path(__file__).resolve().parent.parent
MATRIX = REPO_ROOT / "docs" / "control_mapping_matrix.md"
STATUSES = {"Implemented", "Partial", "Gap"}
EXPECTED_IDS = (
    {f"S{n}" for n in range(1, 10)}
    | {f"P{n}" for n in range(1, 22)}
    | {f"C{n}" for n in range(1, 7)}
)
_CODE_SPAN = re.compile(r"`([^`]+)`")


def _rows() -> List[List[str]]:
    rows: List[List[str]] = []
    for line in MATRIX.read_text(encoding="utf-8").splitlines():
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) == 6 and re.fullmatch(r"[SPC]\d+", cells[0]):
            rows.append(cells)
    return rows


class ControlMatrixTest(unittest.TestCase):
    def test_every_expected_control_is_listed(self):
        self.assertEqual({row[0] for row in _rows()}, EXPECTED_IDS)

    def test_ids_are_unique(self):
        ids = [row[0] for row in _rows()]
        self.assertEqual(len(ids), len(set(ids)))

    def test_statuses_are_valid(self):
        for row in _rows():
            with self.subTest(control=row[0]):
                self.assertIn(row[3], STATUSES)

    def test_every_row_cites_something_that_exists(self):
        for row in _rows():
            with self.subTest(control=row[0]):
                paths = _CODE_SPAN.findall(row[4])
                self.assertTrue(paths, "Implemented-by cell cites no path")
                for path in paths:
                    self.assertTrue((REPO_ROOT / path).exists(), f"{path} does not exist")

    def test_controls_claimed_as_met_cite_a_test(self):
        for row in _rows():
            if row[3] == "Gap":
                continue
            with self.subTest(control=row[0]):
                tests = [p for p in _CODE_SPAN.findall(row[4]) if p.startswith("tests/test_")]
                self.assertTrue(tests, f"{row[3]} control cites no test")

    def test_references_to_other_controls_exist(self):
        ids = {row[0] for row in _rows()}
        for row in _rows():
            with self.subTest(control=row[0]):
                # Code spans hold rule codes such as `S101`, not control IDs.
                prose = _CODE_SPAN.sub("", row[5])
                for reference in re.findall(r"\b[SPCB]\d+\b", prose):
                    self.assertIn(reference, ids, f"Notes cite unknown control {reference}")
