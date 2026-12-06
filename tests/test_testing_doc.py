"""Every test module is described in docs/testing.md, directly or by a wildcard row."""

import fnmatch
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TESTING_DOC = REPO_ROOT / "docs" / "testing.md"


class TestingDocTest(unittest.TestCase):
    def test_every_test_module_is_listed(self):
        listed = re.findall(r"`(test_[^`]*\.py)`", TESTING_DOC.read_text(encoding="utf-8"))
        for module in sorted(p.name for p in (REPO_ROOT / "tests").glob("test_*.py")):
            with self.subTest(module=module):
                self.assertTrue(any(fnmatch.fnmatch(module, entry) for entry in listed))


if __name__ == "__main__":
    unittest.main()
