"""Keeps the repository's own decision records (docs/adr) well formed and indexed."""

import re
import unittest
from pathlib import Path

ADR_DIR = Path(__file__).resolve().parent.parent / "docs" / "adr"
FILE_PATTERN = re.compile(r"^(\d{4})-[a-z0-9-]+\.md$")
STATUSES = ("Proposed", "Accepted", "Rejected", "Deprecated", "Superseded")


def records():
    return sorted(p for p in ADR_DIR.glob("*.md") if p.name != "README.md")


class AdrRecordsTest(unittest.TestCase):
    def test_file_names_follow_the_numbered_convention(self):
        for path in records():
            with self.subTest(adr=path.name):
                self.assertRegex(path.name, FILE_PATTERN)

    def test_numbers_are_sequential_without_gaps(self):
        matches = [FILE_PATTERN.match(p.name) for p in records()]
        numbers = [int(m.group(1)) for m in matches if m is not None]
        self.assertEqual(len(numbers), len(matches))
        self.assertEqual(numbers, list(range(1, len(numbers) + 1)))

    def test_each_record_has_a_matching_title_status_and_date(self):
        for path in records():
            number = path.name[:4]
            lines = path.read_text(encoding="utf-8").splitlines()
            with self.subTest(adr=path.name):
                self.assertTrue(lines[0].startswith(f"# {number}. "), lines[0])
                status = next(line for line in lines if line.startswith("- **Status:**"))
                self.assertTrue(status.split("**Status:**")[1].strip().startswith(STATUSES))
                self.assertTrue(
                    any(re.fullmatch(r"- \*\*Date:\*\* \d{4}-\d{2}-\d{2}", line) for line in lines)
                )

    def test_every_record_is_indexed(self):
        index = (ADR_DIR / "README.md").read_text(encoding="utf-8")
        for path in records():
            with self.subTest(adr=path.name):
                self.assertIn(f"({path.name})", index)


if __name__ == "__main__":
    unittest.main()
