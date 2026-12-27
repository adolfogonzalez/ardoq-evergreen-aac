"""The tables the guides restate from the code are written from it, and a
stale page fails the check (``python -m ardoq_sync.doc_tables --check``)."""

import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from typing import List, Sequence, Tuple
from unittest import mock

from ardoq_sync import doc_tables
from ardoq_sync.feature_manifest import FLAG_NEEDS
from ardoq_sync.source_descriptors import SOURCES, WORKSPACES, Source
from ardoq_sync.utils import flag_keys

ROOT = Path(__file__).resolve().parents[1]
FLAG_PAGE = "docs/ardoq_sync_config_management.md"
SOURCE_PAGE = "docs/adding_a_source.md"


def cells(line: str) -> List[str]:
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def marked(name: str, body: Sequence[str] = ()) -> str:
    lines = [
        "# A page",
        "",
        "Written by hand.",
        "",
        doc_tables.begin_marker(name),
        *body,
        doc_tables.end_marker(name),
        "",
        "Written by hand too.",
        "",
    ]
    return "\n".join(lines)


def part(text: str, name: str) -> List[str]:
    lines = text.split("\n")
    start = lines.index(doc_tables.begin_marker(name)) + 1
    return lines[start : lines.index(doc_tables.end_marker(name), start)]


def run(arguments: Sequence[str]) -> Tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        status = doc_tables.main(list(arguments))
    return status, out.getvalue(), err.getvalue()


class TestTables(unittest.TestCase):
    def test_the_flag_table_has_a_row_for_every_flag_in_the_order_defined(self) -> None:
        keys = [
            value
            for name, value in vars(flag_keys).items()
            if name.startswith("FF_") and isinstance(value, str)
        ]
        self.assertGreater(len(keys), 50)
        self.assertEqual(list(doc_tables.flags().values()), keys)
        table = doc_tables.flag_table(())
        self.assertEqual(cells(table[0]), ["Flag", "Default", "Needs", "Gates"])
        self.assertEqual(cells(table[1]), ["---"] * 4)
        self.assertEqual([cells(row)[0] for row in table[2:]], [f"`{key}`" for key in keys])

    def test_a_flag_row_says_its_default_and_the_flag_it_needs(self) -> None:
        rows = {cells(row)[0].strip("`"): cells(row) for row in doc_tables.flag_table(())[2:]}
        for key in doc_tables.flags().values():
            with self.subTest(flag=key):
                self.assertEqual(rows[key][1], "On" if key in flag_keys.ON_UNLESS_SET else "Off")
                needed = FLAG_NEEDS.get(key)
                self.assertEqual(rows[key][2], f"`{needed}`" if needed else "-")
        self.assertTrue(FLAG_NEEDS)
        self.assertTrue(flag_keys.ON_UNLESS_SET)

    def test_what_a_flag_gates_is_kept_from_the_page(self) -> None:
        key = flag_keys.FF_CONNECTOR_AWS
        current = [
            "| Flag | Default | Needs | Gates |",
            "| --- | --- | --- | --- |",
            f"| `{key}` | On | `stale` | Reads `a | b`, then stops. |",
            "| `feature.retired.enabled` | Off | - | Gone. |",
        ]
        self.assertEqual(
            doc_tables.kept_gates(current),
            {key: "Reads `a | b`, then stops.", "feature.retired.enabled": "Gone."},
        )
        table = doc_tables.flag_table(current)
        (row,) = [line for line in table if line.startswith(f"| `{key}` |")]
        self.assertEqual(row, f"| `{key}` | Off | - | Reads `a | b`, then stops. |")
        self.assertFalse([line for line in table if "feature.retired.enabled" in line])
        self.assertEqual(
            sorted(doc_tables.undescribed(table)),
            sorted(set(doc_tables.flags().values()) - {key}),
        )

    def test_the_source_table_has_a_row_for_every_source(self) -> None:
        table = doc_tables.source_table(())
        self.assertEqual(
            cells(table[0]),
            [
                "Source",
                "API id",
                "Flag",
                "Workspace",
                "Canonical tables",
                "Provider",
                "Traits",
                "Push stage",
            ],
        )
        expected = [
            [
                f"`{s.name}`",
                f"`{s.api_id}`" if s.api_id else "-",
                f"`{s.flag}`" if s.flag else "-",
                f"`{s.workspace}`",
                "yes" if s.canonical else "no",
                f"`{s.provider}`" if s.provider else "-",
                ", ".join(s.traits) or "-",
                s.stage,
            ]
            for s in SOURCES
        ]
        self.assertEqual([cells(row) for row in table[2:]], expected)
        self.assertTrue(any(row[1] == "-" for row in expected))
        self.assertTrue(any(row[6] != "-" for row in expected))
        named = {s.flag for s in SOURCES if s.flag}
        self.assertLessEqual(named, set(doc_tables.flags().values()))

    def test_the_workspace_table_has_a_row_for_every_workspace(self) -> None:
        table = doc_tables.workspace_table(())
        expected = [
            [
                f"`{w.role}`",
                f"`{w.setting}`",
                w.ardoq_name,
                "yes" if w.falls_back_to_default else "no",
                "yes" if w.threat_intel else "no",
            ]
            for w in WORKSPACES
        ]
        self.assertEqual([cells(row) for row in table[2:]], expected)
        self.assertEqual(len(cells(table[0])), 5)

    def test_the_names_are_those_of_the_listed_sources(self) -> None:
        lines = doc_tables.source_names(())
        self.assertTrue(all(len(line) <= 79 for line in lines))
        names = [s.display_name for s in SOURCES if s.listed and s.display_name]
        expected = f"The {len(names)} sources: " + ", ".join(names) + "."
        self.assertEqual(" ".join(lines), expected)
        unlisted = [s for s in SOURCES if not s.listed]
        self.assertTrue(unlisted)
        hidden = Source(name="hidden", workspace="default", display_name="Hidden", listed=False)
        with mock.patch.object(doc_tables, "SOURCES", (*SOURCES, hidden)):
            self.assertEqual(doc_tables.source_names(()), lines)

    def test_no_cell_of_a_table_holds_a_bar_but_what_a_person_wrote(self) -> None:
        for name in ("sources", "workspaces", "source-evidence", "feature-evidence"):
            for row in doc_tables.TABLES[name](()):
                with self.subTest(table=name, row=row):
                    self.assertEqual(row.count("|"), len(cells(row)) + 1)
        self.assertEqual(len({len(cells(row)) for row in doc_tables.source_table(())}), 1)


class TestRewrite(unittest.TestCase):
    def test_only_what_stands_between_the_marks_is_replaced(self) -> None:
        before = marked("workspaces", ["an old row", "another"])
        after, todo = doc_tables.rewrite(before)
        self.assertEqual(todo, [])
        self.assertEqual(part(after, "workspaces"), doc_tables.workspace_table(()))
        self.assertEqual(after, marked("workspaces", doc_tables.workspace_table(())))
        self.assertEqual(doc_tables.rewrite(after), (after, []))

    def test_a_page_may_hold_several_parts(self) -> None:
        text = marked("sources") + marked("source-names", ["old"])
        after, _ = doc_tables.rewrite(text)
        self.assertEqual(part(after, "sources"), doc_tables.source_table(()))
        self.assertEqual(part(after, "source-names"), doc_tables.source_names(()))
        self.assertEqual(after.count("Written by hand."), 2)

    def test_a_flag_without_a_sentence_is_named(self) -> None:
        after, todo = doc_tables.rewrite(marked("flags"))
        self.assertEqual(
            todo,
            [
                f"the flag {key} has no sentence in its Gates cell"
                for key in doc_tables.flags().values()
            ],
        )
        described = [row[:-2] + "Something. |" for row in part(after, "flags")[2:]]
        again, todo = doc_tables.rewrite(marked("flags", ["h", "r", *described]))
        self.assertEqual(todo, [])
        self.assertEqual(part(again, "flags")[2:], described)

    def test_a_page_that_is_not_marked_as_expected_is_refused(self) -> None:
        begin, end = doc_tables.begin_marker("sources"), doc_tables.end_marker("sources")
        cases = {
            "no part of the page is marked": "# A page\n\nNothing generated.\n",
            "is not closed": f"{begin}\n| a |\n",
            "which is none of ours": marked("unknown"),
            "line 1 is a marker": f"{end}\n{begin}\n{end}\n",
            "line 4 is a marker": f"{begin}\n{end}\n\n<!-- generated:Sources -->\n",
            "is not closed on": f"{begin}\n{doc_tables.end_marker('flags')}\n",
        }
        for message, text in cases.items():
            with self.subTest(message=message):
                with self.assertRaises(doc_tables.PageError) as raised:
                    doc_tables.rewrite(text)
                self.assertIn(message.removesuffix(" on"), str(raised.exception))


class TestCommand(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.page = Path(folder.name) / "page.md"
        self.fresh = marked("workspaces", doc_tables.workspace_table(()))
        self.stale = marked("workspaces", doc_tables.workspace_table(())[:-1])

    def test_a_page_as_the_code_says_passes_and_is_not_written(self) -> None:
        self.page.write_text(self.fresh, encoding="utf-8")
        stamp = self.page.stat().st_mtime_ns
        for arguments in (["--check", str(self.page)], [str(self.page)]):
            with self.subTest(arguments=arguments):
                self.assertEqual(run(arguments), (0, "", ""))
                self.assertEqual(self.page.stat().st_mtime_ns, stamp)

    def test_the_check_fails_on_a_stale_page_with_the_difference(self) -> None:
        self.page.write_text(self.stale, encoding="utf-8")
        status, out, err = run(["--check", str(self.page)])
        self.assertEqual(status, 1)
        missing = doc_tables.workspace_table(())[-1]
        self.assertIn(f"+{missing}\n", out)
        self.assertIn(f"--- {self.page}\n", out)
        self.assertEqual(
            err, f"{self.page} is stale: run python -m ardoq_sync.doc_tables {self.page}\n"
        )
        self.assertEqual(self.page.read_text(encoding="utf-8"), self.stale)

    def test_a_usual_page_that_is_stale_is_rewritten_by_the_bare_command(self) -> None:
        self.page.write_text(self.stale, encoding="utf-8")
        with mock.patch.object(doc_tables, "PAGES", (str(self.page),)):
            status, _, err = run(["--check"])
        self.assertEqual(status, 1)
        self.assertEqual(err, f"{self.page} is stale: run python -m ardoq_sync.doc_tables\n")

    def test_without_the_check_a_stale_page_is_rewritten(self) -> None:
        self.page.write_text(self.stale, encoding="utf-8")
        self.assertEqual(run([str(self.page)]), (0, f"{self.page} rewritten\n", ""))
        self.assertEqual(self.page.read_text(encoding="utf-8"), self.fresh)
        self.assertEqual(run(["--check", str(self.page)])[0], 0)

    def test_a_flag_without_a_sentence_fails_either_way(self) -> None:
        for arguments in (["--check", str(self.page)], [str(self.page)]):
            with self.subTest(arguments=arguments):
                self.page.write_text(marked("flags"), encoding="utf-8")
                status, _, err = run(arguments)
                self.assertEqual(status, 1)
                self.assertIn(
                    f"the flag {flag_keys.FF_CONNECTOR_AWS} has no sentence in its Gates cell",
                    err,
                )

    def test_a_page_that_cannot_be_read_fails_and_the_others_are_still_read(self) -> None:
        self.page.write_text(self.stale, encoding="utf-8")
        absent = self.page.with_name("absent.md")
        unmarked = self.page.with_name("unmarked.md")
        unmarked.write_text("# Nothing\n", encoding="utf-8")
        status, out, err = run([str(absent), str(unmarked), str(self.page)])
        self.assertEqual(status, 1)
        self.assertIn(f"{absent}: ", err)
        self.assertIn(f"{unmarked}: no part of the page is marked as generated\n", err)
        self.assertEqual(out, f"{self.page} rewritten\n")

    def test_a_command_that_cannot_be_understood_exits_2(self) -> None:
        with self.assertRaises(SystemExit) as raised:
            run(["--unknown"])
        self.assertEqual(raised.exception.code, 2)


class TestThePages(unittest.TestCase):
    """The pages of the repository as they stand."""

    def test_every_page_is_as_the_code_says(self) -> None:
        for name in doc_tables.PAGES:
            with self.subTest(page=name):
                text = (ROOT / name).read_text(encoding="utf-8")
                self.assertEqual(doc_tables.rewrite(text), (text, []))

    def test_each_table_stands_on_the_page_that_names_it(self) -> None:
        held = {
            "README.md": ["source-names"],
            SOURCE_PAGE: ["sources", "workspaces"],
            FLAG_PAGE: ["flags"],
            "docs/evidence.md": ["source-evidence", "feature-evidence", "tenant-checks"],
        }
        self.assertEqual(sorted(held), sorted(doc_tables.PAGES))
        for name, parts in held.items():
            text = (ROOT / name).read_text(encoding="utf-8")
            with self.subTest(page=name):
                self.assertEqual(
                    [n for n in doc_tables.TABLES if doc_tables.begin_marker(n) in text],
                    [n for n in doc_tables.TABLES if n in parts],
                )
        self.assertEqual(
            sorted(name for parts in held.values() for name in parts), sorted(doc_tables.TABLES)
        )

    def test_the_generated_text_is_plain_and_names_no_task_or_requirement(self) -> None:
        for name, table in doc_tables.TABLES.items():
            current = part((ROOT / FLAG_PAGE).read_text(encoding="utf-8"), "flags")
            text = "\n".join(table(current if name == "flags" else ()))
            with self.subTest(table=name):
                self.assertTrue(text.isascii())
                self.assertNotRegex(text, r"\bT\d{3}\b|\bFR-\d|\bSC-\d")


if __name__ == "__main__":
    unittest.main()
