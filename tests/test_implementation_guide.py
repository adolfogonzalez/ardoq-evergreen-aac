"""docs/full_platform_implementation_guide.md shows only code the repository contains.

Every fenced block opens with a location anchor. A CREATE FILE block must equal
the file; an IN FILE block must name a real file and a symbol that file defines
(in its AST, or in its text when it is not Python), and its lines must appear in
the file in the same order. Links, cited paths and the test modules each module
runs must exist."""

import ast
import re
import unittest
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
GUIDE = REPO_ROOT / "docs" / "full_platform_implementation_guide.md"
_BLOCK = re.compile(r"^```(\w+)\n(.*?)^```$", re.MULTILINE | re.DOTALL)
_ANCHOR = re.compile(r"^# --- (CREATE FILE|IN FILE|RUN FROM|LAYOUT): (.+?) ---$")
_LINK = re.compile(r"\]\(([^)#\s]+)(?:#[^)]*)?\)")
_CODE_SPAN = re.compile(r"`([^`]+)`")
_ROOTS = ("src/", "tests/", "docs/", "examples/", "schemas/", "infra/", "scripts/")


def _blocks():
    for match in _BLOCK.finditer(GUIDE.read_text(encoding="utf-8")):
        lines = match.group(2).splitlines()
        anchor = _ANCHOR.match(lines[0]) if lines else None
        body = lines[1:]
        if body and body[0].startswith("# Why: "):
            body = body[1:]
        yield match.group(1), lines[0] if lines else "", anchor, body


def _defined_symbols(nodes: Sequence[ast.stmt]) -> Tuple[Set[str], Dict[str, Set[str]]]:
    names: Set[str] = set()
    classes: Dict[str, Set[str]] = {}
    for node in nodes:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            names.add(node.name)
        elif isinstance(node, ast.ClassDef):
            names.add(node.name)
            class_names, _ = _defined_symbols(node.body)
            classes[node.name] = class_names
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    names.add(target.id)
                elif isinstance(target, ast.Tuple):
                    for element in target.elts:
                        if isinstance(element, ast.Name):
                            names.add(element.id)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names.add(node.target.id)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                names.add(alias.asname or alias.name.split(".")[0])
    return names, classes


def _missing_python_symbols(source: str, symbol_spec: str) -> List[str]:
    tree = ast.parse(source)
    if symbol_spec == "module docstring":
        return [] if ast.get_docstring(tree) else ["module docstring"]
    top_level, classes = _defined_symbols(tree.body)
    current_class: Optional[str] = None
    missing: List[str] = []
    for raw in symbol_spec.split(","):
        symbol = raw.strip()
        if not symbol:
            continue
        if "." in symbol:
            cls_name, member = symbol.split(".", 1)
            current_class = cls_name
            if member not in classes.get(cls_name, set()):
                missing.append(symbol)
        elif symbol not in top_level and (
            current_class is None or symbol not in classes.get(current_class, set())
        ):
            missing.append(symbol)
    return missing


def _is_subsequence(excerpt: Sequence[str], lines: Sequence[str]) -> bool:
    remaining = iter(lines)
    return all(any(line == candidate for candidate in remaining) for line in excerpt)


class ImplementationGuideTest(unittest.TestCase):
    def test_every_block_opens_with_an_anchor(self):
        blocks = list(_blocks())
        self.assertGreater(len(blocks), 40)
        for language, first, anchor, _ in blocks:
            with self.subTest(block=first):
                self.assertIsNotNone(anchor, f"{language} block has no location anchor")

    def test_created_files_match_the_repository(self):
        checked = 0
        for _, first, anchor, body in _blocks():
            if anchor and anchor.group(1) == "CREATE FILE":
                with self.subTest(block=first):
                    path = REPO_ROOT / anchor.group(2)
                    self.assertEqual("\n".join(body) + "\n", path.read_text(encoding="utf-8"))
                    checked += 1
        self.assertGreaterEqual(checked, 2)

    def test_excerpts_name_defined_symbols_and_match_their_files(self):
        checked = 0
        stale: List[str] = []
        for _, first, anchor, body in _blocks():
            if not anchor or anchor.group(1) != "IN FILE":
                continue
            with self.subTest(block=first):
                parts = anchor.group(2).split(" :: ", 1)
                self.assertEqual(len(parts), 2, f"{first} must specify '<path> :: <symbol>'")
                relative_path, symbol_spec = parts
                path = REPO_ROOT / relative_path
                self.assertTrue(path.is_file(), f"{path} does not exist")
                content = path.read_text(encoding="utf-8")
                excerpt = [line for line in body if line.strip()]
                self.assertTrue(excerpt)
                if path.suffix == ".py":
                    self.assertEqual(
                        _missing_python_symbols(content, symbol_spec),
                        [],
                        f"{relative_path} does not define {symbol_spec!r}",
                    )
                else:
                    self.assertTrue(
                        symbol_spec in content or excerpt[0] in content,
                        f"{relative_path} does not contain {symbol_spec!r}",
                    )
                if not _is_subsequence(excerpt, content.splitlines()):
                    stale.append(first)
                checked += 1
        self.assertGreater(checked, 40)
        # Reported together: one stale excerpt does not hide the next.
        self.assertEqual(stale, [], "these excerpts differ from their files; copy them again")

    def test_every_module_is_present(self):
        text = GUIDE.read_text(encoding="utf-8")
        for number in range(11):
            with self.subTest(module=number):
                self.assertRegex(text, re.compile(rf"^## Module {number}: ", re.MULTILINE))

    def test_links_and_cited_paths_exist(self):
        # Code blocks hold backticks of their own, which would misalign the spans.
        text = _BLOCK.sub("", GUIDE.read_text(encoding="utf-8"))
        for link in _LINK.findall(text):
            if "://" in link:
                continue
            with self.subTest(link=link):
                self.assertTrue((GUIDE.parent / link).exists(), f"{link} does not exist")
        for span in _CODE_SPAN.findall(text):
            path = span.rstrip("/")
            if span.startswith(_ROOTS) and not any(c in span for c in " *<>|="):
                with self.subTest(path=span):
                    self.assertTrue((REPO_ROOT / path).exists(), f"{span} does not exist")

    def test_every_test_a_module_runs_exists(self):
        modules = set(re.findall(r"tests/(test_\w+\.py)", GUIDE.read_text(encoding="utf-8")))
        self.assertGreater(len(modules), 30)
        for module in sorted(modules):
            with self.subTest(module=module):
                self.assertTrue((REPO_ROOT / "tests" / module).is_file())

    def test_the_guide_is_ascii(self):
        self.assertTrue(GUIDE.read_text(encoding="utf-8").isascii())


if __name__ == "__main__":
    unittest.main()
