"""What the repository says about itself, held to what it holds: the README's
layout table and console-script entry points. Offline, from the standard library
alone, so it runs wherever the repository is checked out."""

import ast
import re
import sys
import tomllib
import unittest
from pathlib import Path
from typing import Dict, List

REPO_ROOT = Path(__file__).resolve().parent.parent
README = REPO_ROOT / "README.md"
PACKAGE = REPO_ROOT / "src" / "ardoq_sync"
# Package files that are not a part of the layout: markers and the module runner.
UNLISTED_PACKAGE_FILES = {"__init__.py", "__main__.py", "py.typed"}
# Standard-library modules that open a socket or start a process.
CONNECTING_MODULES = {
    "asyncio",
    "ftplib",
    "http",
    "smtplib",
    "socket",
    "ssl",
    "subprocess",
    "urllib",
}


def layout_rows() -> List[List[str]]:
    """The paths of each row of the README's Layout table."""
    section = README.read_text(encoding="utf-8").split("\n## Layout\n", 1)[1].split("\n## ", 1)[0]
    rows = [line.split("|")[1] for line in section.splitlines() if line.startswith("| `")]
    return [re.findall(r"`([^`]+)`", row) for row in rows]


class ReadmeLayoutTest(unittest.TestCase):
    def test_every_path_of_the_layout_exists(self) -> None:
        rows = layout_rows()
        self.assertGreater(len(rows), 18)
        for path in (path for row in rows for path in row):
            with self.subTest(path=path):
                self.assertTrue((REPO_ROOT / path).exists(), f"{path} does not exist")

    def test_every_part_of_the_package_has_a_row(self) -> None:
        listed = {path.rstrip("/") for row in layout_rows() for path in row}
        parts = {
            f"src/ardoq_sync/{entry.name}"
            for entry in PACKAGE.iterdir()
            if entry.name not in UNLISTED_PACKAGE_FILES
            and not entry.name.startswith((".", "__pycache__"))
            and (entry.is_dir() or entry.suffix == ".py")
        }
        self.assertEqual(sorted(parts - listed), [], "missing from the README's Layout")


class ConsoleScriptsTest(unittest.TestCase):
    def test_every_console_script_resolves_to_a_module_file(self) -> None:
        with (REPO_ROOT / "pyproject.toml").open("rb") as handle:
            scripts: Dict[str, str] = tomllib.load(handle)["project"]["scripts"]
        self.assertEqual(len(scripts), 4)
        for name, target in scripts.items():
            module = PACKAGE.parent / target.split(":", 1)[0].replace(".", "/")
            source = module / "__init__.py" if module.is_dir() else module.with_suffix(".py")
            with self.subTest(script=name):
                self.assertTrue(source.is_file(), source)


class OfflineTest(unittest.TestCase):
    def test_this_module_imports_the_standard_library_and_nothing_that_connects(self) -> None:
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        imported = {
            name.split(".")[0]
            for node in ast.walk(tree)
            if isinstance(node, (ast.Import, ast.ImportFrom))
            for name in (
                [alias.name for alias in node.names]
                if isinstance(node, ast.Import)
                else [node.module or ""]
            )
        }
        self.assertEqual(sorted(imported - sys.stdlib_module_names), [])
        self.assertEqual(sorted(imported & CONNECTING_MODULES), [])


if __name__ == "__main__":
    unittest.main()
