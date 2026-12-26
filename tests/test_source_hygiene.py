"""Source, tests, documentation and build configuration stay plain ASCII, product code and
infrastructure carry no ephemeral ticket or task references, and the ignore
files keep local state out of git and out of the image's build context."""

import ast
import fnmatch
import functools
import re
import shutil
import subprocess  # noqa: S404
import tempfile
import unittest
from pathlib import Path
from typing import Dict, Iterator, List, Set, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
SUFFIXES = {".py", ".toml", ".yml", ".yaml", ".txt", ".json", ".md", ".tf"}
# Tracked files of no such suffix that are checked as well.
CHECKED_FILES = frozenset(
    {
        "Dockerfile",
        ".dockerignore",
        ".gitignore",
        ".github/CODEOWNERS",
        "schemas/calm/SHA256SUMS",
    }
)
# Generated, untracked caches: a local terraform init's providers and Python bytecode.
SKIPPED_PARTS = frozenset({"__pycache__", ".terraform"})


def _tracked() -> List[str]:
    """Every file git tracks, relative to the root."""
    git = shutil.which("git")
    # Without git the rule is not checked at all, so the check fails rather than skips.
    if git is None:
        raise AssertionError("git is needed to list the tracked files the rules cover.")
    listed = subprocess.run(  # noqa: S603
        [git, "ls-files", "-z"], cwd=REPO_ROOT, capture_output=True, check=True, timeout=60
    )
    names = [name for name in listed.stdout.decode("utf-8").split("\0") if name]
    if "CONTRIBUTING.md" not in names:
        raise AssertionError("git lists no CONTRIBUTING.md: the tracked files could not be read.")
    return names


def _checked(name: str) -> bool:
    """Whether the ASCII rule covers tracked file ``name``."""
    return Path(name).suffix in SUFFIXES or name in CHECKED_FILES


def _files() -> Iterator[Path]:
    for name in _tracked():
        if _checked(name) and (REPO_ROOT / name).is_file():
            yield REPO_ROOT / name


def _non_ascii_lines(path: Path, root: Path = REPO_ROOT) -> List[str]:
    """``<path>:<number>`` of each line of ``path`` that holds a byte past
    ASCII. The file is read as bytes and split at each newline: text split by
    ``str.splitlines`` loses U+0085, U+2028 and U+2029, which it takes for
    line ends, so a line holding one of them would pass."""
    data = path.read_bytes()
    if data.isascii():
        return []
    name = path.relative_to(root)
    return [
        f"{name}:{number}" for number, line in enumerate(data.split(b"\n"), 1) if not line.isascii()
    ]


class SourceIsAsciiTest(unittest.TestCase):
    def test_every_tracked_file_of_the_named_types_is_checked(self) -> None:
        self.assertEqual(len(SUFFIXES), 8)
        named = {REPO_ROOT / name for name in _tracked() if Path(name).suffix in SUFFIXES}
        unchecked = sorted(
            str(path.relative_to(REPO_ROOT)) for path in named - set(_files()) if path.is_file()
        )
        self.assertEqual(unchecked, [])
        names = [
            "NOTES.md",
            "tools/x.py",
            ".github/x.yml",
            "Dockerfile",
            "schemas/calm/SHA256SUMS",
        ]
        self.assertTrue(all(_checked(name) for name in names))
        binary = ["diagrams/workspace.lucid", "assets/diagram.png"]
        self.assertFalse(any(_checked(name) for name in binary))

    def test_no_non_ascii_characters(self) -> None:
        offenders = [found for path in _files() for found in _non_ascii_lines(path)]
        self.assertEqual(offenders, [], "Use ASCII; escape non-ASCII test data as \\uXXXX.")

    def test_a_character_text_takes_for_a_line_end_is_found(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for character in ("\u2028", "\u2029", "\u0085", "\u00e9"):
                with self.subTest(character=f"U+{ord(character):04X}"):
                    text = f"a = 1\nb = 'x{character}y'\nc = 3\n"
                    path = root / "held.py"
                    path.write_bytes(text.encode("utf-8"))
                    self.assertEqual(_non_ascii_lines(path, root), ["held.py:2"])
            # Read as text and split at line ends, the three would pass.
            self.assertTrue(all(line.isascii() for line in "x\u2028\u2029\u0085y".splitlines()))
            plain = root / "plain.py"
            plain.write_bytes(b"a = 1\n")
            self.assertEqual(_non_ascii_lines(plain, root), [])


# A module past this is doing more than one job; it is split by responsibility.
MAX_MODULE_LINES = 1499
SIZED = ("src/ardoq_sync", "scripts")


class ModuleSizeTest(unittest.TestCase):
    def test_every_module_stays_under_fifteen_hundred_lines(self) -> None:
        oversized = {
            str(path.relative_to(REPO_ROOT)): lines
            for directory in SIZED
            for path in sorted((REPO_ROOT / directory).rglob("*.py"))
            if not SKIPPED_PARTS.intersection(path.parts)
            and (lines := len(path.read_text(encoding="utf-8").splitlines())) > MAX_MODULE_LINES
        }
        self.assertEqual(oversized, {})


_ENDS_A_BLOCK = (ast.Return, ast.Raise, ast.Continue, ast.Break)


@functools.lru_cache(maxsize=None)
def _parsed(source: str) -> ast.Module:
    """``source`` parsed. Three checks walk every module and none changes a
    tree, so each module is parsed once for them all."""
    return ast.parse(source)


def _unreachable(source: str) -> List[int]:
    """The line of each statement that follows a ``return``, ``raise``,
    ``continue`` or ``break`` in its own block, and so can never run."""
    found: List[int] = []
    for node in ast.walk(_parsed(source)):
        for name in ("body", "orelse", "finalbody"):
            block: object = getattr(node, name, None)
            if not isinstance(block, list):
                continue
            statements = [item for item in block if isinstance(item, ast.stmt)]  # pyright: ignore[reportUnknownVariableType]
            for index, statement in enumerate(statements[:-1]):
                if isinstance(statement, _ENDS_A_BLOCK):
                    found.append(statements[index + 1].lineno)
    return sorted(found)


class NoUnreachableCodeTest(unittest.TestCase):
    """Code after the statement that ends its block reads as a rule that holds
    and never runs: a check written there checks nothing."""

    def test_no_statement_follows_the_one_that_ends_its_block(self) -> None:
        dead = {
            str(path.relative_to(REPO_ROOT)): lines
            for directory in SIZED
            for path in sorted((REPO_ROOT / directory).rglob("*.py"))
            if not SKIPPED_PARTS.intersection(path.parts)
            and (lines := _unreachable(path.read_text(encoding="utf-8")))
        }
        self.assertEqual(dead, {})

    def test_each_way_a_block_ends_is_caught(self) -> None:
        sample = (
            "def check(value):\n"
            "    if value:\n"
            "        return []\n"
            "    return []\n"
            "    value = 1\n"
            "    return [value]\n"
            "for item in ():\n"
            "    continue\n"
            "    print(item)\n"
            "while True:\n"
            "    break\n"
            "    pass\n"
            "try:\n"
            "    pass\n"
            "finally:\n"
            "    raise ValueError\n"
            "    pass\n"
        )
        self.assertEqual(_unreachable(sample), [5, 9, 12, 17])
        self.assertEqual(_unreachable("def f(x):\n    if x:\n        return 1\n    return 2\n"), [])


# ``str.isdigit``, ``str.isnumeric`` and ``str.isdecimal`` are each true of
# characters that are not the ASCII digits, and ``int`` behind any of them raises
# or reads another script's digits. ``ardoq_sync.utils.numbers`` is the one module
# that may name them; everything else reads a number through it.
DIGIT_CHECKS = ("isdigit", "isnumeric", "isdecimal")
UNICODE_DIGIT_READERS = ("digit", "decimal", "numeric")
NUMBERS_MODULE = "src/ardoq_sync/utils/numbers.py"
# By file, the receivers that are bytes, of which ``isdigit`` is true for the
# ASCII digits alone. An entry that excuses nothing fails the suite.
BYTES_DIGIT_CHECKS: Dict[str, Tuple[str, ...]] = {
    "src/ardoq_sync/architecture/pr_policy.py": ("escape",),
}


def _digit_checks(source: str) -> List[Tuple[int, str]]:
    """The line and the receiver of each use of a digit check: the attribute
    ``<receiver>.isdigit`` however it is used (called, passed as a function,
    kept in a name, asked of ``str`` itself); the name written out as an
    argument of a call (``getattr(<receiver>, "isdigit")``,
    ``operator.methodcaller("isdigit")``) or as a key (``vars(str)["isdigit"]``,
    ``str.__dict__["isdigit"]``); and ``unicodedata``'s ``digit``, ``decimal``
    and ``numeric``, which read a digit of any script. A name built at run time
    is not seen."""
    tree = _parsed(source)
    found: List[Tuple[int, str]] = []
    unicode_names = {"unicodedata"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            unicode_names.update(
                alias.asname for alias in node.names if alias.name == "unicodedata" and alias.asname
            )
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            receiver = ast.unparse(node.value)
            if node.attr in DIGIT_CHECKS or (
                node.attr in UNICODE_DIGIT_READERS and receiver in unicode_names
            ):
                found.append((node.lineno, receiver))
        elif isinstance(node, ast.ImportFrom) and node.module == "unicodedata":
            found.extend(
                (node.lineno, "unicodedata")
                for alias in node.names
                if alias.name in UNICODE_DIGIT_READERS
            )
        elif isinstance(node, ast.Call) and any(_names_a_check(arg) for arg in node.args):
            getattr_of = isinstance(node.func, ast.Name) and node.func.id == "getattr"
            named = node.args[0] if getattr_of else node.func
            found.append((node.lineno, ast.unparse(named)))
        elif isinstance(node, ast.Subscript) and _names_a_check(node.slice):
            found.append((node.lineno, ast.unparse(node.value)))
    return sorted(found)


def _names_a_check(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value in DIGIT_CHECKS


# In a pattern over text, ``\d`` matches the digits of every script unless the
# pattern is compiled or used with ``re.ASCII``; ``int`` then reads what it
# matched, or the match passes for an identifier written in ASCII digits.
ASCII_FLAGS = ("re.ASCII", "re.A")
# By file, the text constants that hold a backslash and a ``d`` and are no
# pattern matched against text from outside, each with the reason. An entry
# that excuses nothing fails the suite.
_ENDS_A_TIER = (
    "a lookahead that ends a tier's number at a digit of any script, as it always "
    "has: what it matches is converted to nothing, and [0-9] would match more"
)
UNICODE_DIGIT_PATTERNS_EXCUSED: Dict[str, Dict[str, str]] = {
    "src/ardoq_sync/sync/mapper.py": {
        r"high|\btier[ _-]?1(?!\d)|(?<![\w-])restricted\b": _ENDS_A_TIER,
        r"medium|\btier[ _-]?2(?!\d)|(?<![\w-])confidential\b": _ENDS_A_TIER,
    },
}


def _own_constants(call: ast.Call) -> Iterator[ast.Constant]:
    """The constants among the arguments of ``call``, without those of a call
    nested in them: a flag excuses the patterns of the call it is passed to."""
    pending: List[ast.AST] = [*call.args, *(keyword.value for keyword in call.keywords)]
    while pending:
        node = pending.pop()
        if isinstance(node, ast.Constant):
            yield node
        elif not isinstance(node, ast.Call):
            pending.extend(ast.iter_child_nodes(node))


def _passes_ascii(call: ast.Call) -> bool:
    return any(
        isinstance(node, ast.Attribute) and ast.unparse(node) in ASCII_FLAGS
        for argument in (*call.args, *(keyword.value for keyword in call.keywords))
        for node in ast.walk(argument)
    )


def _unicode_digit_patterns(source: str) -> List[Tuple[int, str]]:
    """The line and the text of each text constant that holds ``\\d`` and is
    not an argument of a call that is also passed ``re.ASCII`` or ``re.A``:
    written raw or escaped, whole or as a part of an f-string or of a
    concatenation, compiled or handed to a function of ``re``, or kept in a
    name. A bytes pattern, in which ``\\d`` is the ASCII digits, and a
    docstring are left out. A pattern built at run time, a flag imported under
    a name of its own and the inline ``(?a)`` are not seen: the first passes,
    the other two are found and are written with ``[0-9]``."""
    tree = _parsed(source)
    passed: Set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
            passed.add(id(node.value))
        elif isinstance(node, ast.Call) and _passes_ascii(node):
            passed.update(id(constant) for constant in _own_constants(node))
    return sorted(
        (node.lineno, node.value)
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and "\\d" in node.value
        and id(node) not in passed
    )


class NumbersAreAsciiDigitsTest(unittest.TestCase):
    def checks(self) -> Dict[str, List[Tuple[int, str]]]:
        return {
            name: calls
            for directory in SIZED
            for path in sorted((REPO_ROOT / directory).rglob("*.py"))
            if not SKIPPED_PARTS.intersection(path.parts)
            and (name := path.relative_to(REPO_ROOT).as_posix()) != NUMBERS_MODULE
            and (calls := _digit_checks(path.read_text(encoding="utf-8")))
        }

    def test_only_the_numbers_module_asks_whether_text_is_digits(self) -> None:
        left = {
            name: kept
            for name, calls in self.checks().items()
            if (
                kept := [
                    (line, receiver)
                    for line, receiver in calls
                    if receiver not in BYTES_DIGIT_CHECKS.get(name, ())
                ]
            )
        }
        self.assertEqual(left, {}, "read the text with ardoq_sync.utils.numbers")

    def test_the_numbers_module_is_where_the_check_is(self) -> None:
        source = (REPO_ROOT / NUMBERS_MODULE).read_text(encoding="utf-8")
        self.assertEqual([receiver for _, receiver in _digit_checks(source)], ["text"])

    def test_every_excused_receiver_still_excuses_a_check(self) -> None:
        checks = self.checks()
        for name, receivers in BYTES_DIGIT_CHECKS.items():
            asked = {receiver for _, receiver in checks.get(name, ())}
            with self.subTest(file=name):
                self.assertEqual(sorted(set(receivers) - asked), [])

    def test_each_form_of_check_is_found(self) -> None:
        forms = {
            "a call": ("x = int(t) if t.isdigit() else 0\n", [(1, "t")]),
            "a call behind an ASCII check": (
                "x = int(t) if t.isascii() and t.isdigit() else 0\n",
                [(1, "t")],
            ),
            "isnumeric": ("x = t.isnumeric()\n", [(1, "t")]),
            "isdecimal": ("x = int(t) if t.isdecimal() else 0\n", [(1, "t")]),
            "of an expression": ("x = a.b.strip().isdigit()\n", [(1, "a.b.strip()")]),
            "passed as a function": ("ok = all(map(str.isdigit, parts))\n", [(1, "str")]),
            "asked of str itself": ("x = int(t) if str.isdigit(t) else 0\n", [(1, "str")]),
            "kept in a name": ("check = t.isdigit\nx = check()\n", [(1, "t")]),
            "getattr with the name": ("x = getattr(t, 'isdigit')()\n", [(1, "t")]),
            "getattr with a default": ("x = getattr(t, 'isdecimal', None)\n", [(1, "t")]),
            "on a later line": (
                "def f(t):\n    return (\n        t.isnumeric()\n    )\n",
                [(3, "t")],
            ),
            "methodcaller": (
                "import operator\ncheck = operator.methodcaller('isdigit')\n",
                [(2, "operator.methodcaller")],
            ),
            "methodcaller by its own name": (
                "check = methodcaller('isdecimal')\n",
                [(1, "methodcaller")],
            ),
            "a key of vars": ("check = vars(str)['isdigit']\n", [(1, "vars(str)")]),
            "a key of the type's dict": (
                "check = str.__dict__['isnumeric']\n",
                [(1, "str.__dict__")],
            ),
            "unicodedata.digit": (
                "import unicodedata\nx = unicodedata.digit(c, -1)\n",
                [(2, "unicodedata")],
            ),
            "unicodedata.decimal": (
                "import unicodedata\nx = unicodedata.decimal(c)\n",
                [(2, "unicodedata")],
            ),
            "unicodedata.numeric": (
                "import unicodedata\nread = unicodedata.numeric\n",
                [(2, "unicodedata")],
            ),
            "unicodedata under another name": (
                "import unicodedata as u\nx = u.digit(c)\n",
                [(2, "u")],
            ),
            "imported from unicodedata": (
                "from unicodedata import category, decimal\nx = decimal(c)\n",
                [(1, "unicodedata")],
            ),
        }
        for form, (source, expected) in forms.items():
            with self.subTest(form=form):
                self.assertEqual(_digit_checks(source), expected)

    def test_what_is_no_digit_check_is_not_found(self) -> None:
        for source in (
            "x = t.isascii() and t.isalpha()\n",
            "x = is_ascii_digits(t)\n",
            "# t.isdigit() in a comment\nx = 'isdigit'\n",
            "x = getattr(t, name)\n",
            "x = getattr(t, 'isascii')()\n",
            "check = operator.methodcaller('isascii')\n",
            "check = vars(str)['isalpha']\n",
            "import unicodedata\nx = unicodedata.category(c)\n",
            "from unicodedata import normalize\n",
            # Another module's attribute of the same name reads no digit.
            "import decimal\nx = decimal.Decimal(1)\ny = row.numeric\n",
        ):
            with self.subTest(source=source):
                self.assertEqual(_digit_checks(source), [])


class PatternsMatchAsciiDigitsTest(unittest.TestCase):
    def patterns(self) -> Dict[str, List[Tuple[int, str]]]:
        return {
            name: found
            for directory in SIZED
            for path in sorted((REPO_ROOT / directory).rglob("*.py"))
            if not SKIPPED_PARTS.intersection(path.parts)
            and (name := path.relative_to(REPO_ROOT).as_posix())
            and (found := _unicode_digit_patterns(path.read_text(encoding="utf-8")))
        }

    def test_no_pattern_matches_the_digits_of_every_script(self) -> None:
        left = {
            name: kept
            for name, found in self.patterns().items()
            if (
                kept := [
                    (line, text)
                    for line, text in found
                    if text not in UNICODE_DIGIT_PATTERNS_EXCUSED.get(name, {})
                ]
            )
        }
        self.assertEqual(left, {}, "write [0-9], or pass re.ASCII to the call the pattern is in")

    def test_every_excused_pattern_still_excuses_one_and_says_why(self) -> None:
        patterns = self.patterns()
        for name, excused in UNICODE_DIGIT_PATTERNS_EXCUSED.items():
            held = {text for _, text in patterns.get(name, ())}
            with self.subTest(file=name):
                self.assertEqual(sorted(set(excused) - held), [])
                self.assertTrue(all(reason.strip() for reason in excused.values()))

    def test_each_form_of_pattern_is_found(self) -> None:
        forms = {
            "compiled": ('import re\nP = re.compile(r"\\d+")\n', [(2, "\\d+")]),
            "compiled with another flag": (
                'P = re.compile(r"v\\d", re.IGNORECASE)\n',
                [(1, "v\\d")],
            ),
            "used without compiling": (
                'n = re.match(r"(\\d+)\\.", text)\n',
                [(1, "(\\d+)\\.")],
            ),
            "findall": ('n = re.findall(r"\\d{4}", text)\n', [(1, "\\d{4}")]),
            "written with the backslash escaped": ('P = re.compile("\\\\d+")\n', [(1, "\\d+")]),
            "kept in a name": (
                'NUMBER = r"\\d{4}"\nP = re.compile(NUMBER, re.ASCII)\n',
                [(1, "\\d{4}")],
            ),
            "a part of an f-string": (
                'P = re.compile(rf"{HEAD}-\\d+")\n',
                [(1, "-\\d+")],
            ),
            "a part of a concatenation": (
                'P = re.compile(r"[a-z]+" + r"\\d")\n',
                [(1, "\\d")],
            ),
            "in a negative lookahead": ('P = re.compile(r"tier1(?!\\d)")\n', [(1, "tier1(?!\\d)")]),
            "in a class": ('P = re.compile(r"[\\d.]+")\n', [(1, "[\\d.]+")]),
            "with the flag on another call": (
                'P = wrap(re.compile(r"\\d"), re.ASCII)\n',
                [(1, "\\d")],
            ),
            "with the flag imported by its own name": (
                'from re import ASCII\nP = re.compile(r"\\d", ASCII)\n',
                [(2, "\\d")],
            ),
            "with the flag written in the pattern": (
                'P = re.compile(r"(?a)\\d")\n',
                [(1, "(?a)\\d")],
            ),
            "on a later line": (
                'P = re.compile(\n    r"a"\n    r"\\d",\n)\n',
                [(2, "a\\d")],
            ),
        }
        for form, (source, expected) in forms.items():
            with self.subTest(form=form):
                self.assertEqual(_unicode_digit_patterns(source), expected)

    def test_a_pattern_of_ascii_digits_is_not_found(self) -> None:
        for source in (
            'P = re.compile(r"[0-9]+")\n',
            'P = re.compile(r"\\d+", re.ASCII)\n',
            'P = re.compile(r"\\d+", re.A)\n',
            'P = re.compile(r"\\d+", re.IGNORECASE | re.ASCII)\n',
            'P = re.compile(r"\\d+", flags=re.ASCII)\n',
            'P = re.compile(rf"{HEAD}\\d+" + r"\\d", re.ASCII)\n',
            'n = re.fullmatch(r"\\d{4}", text, re.ASCII)\n',
            'P = re.compile(rb"\\d+")\n',
            'def f():\n    """Matches ``\\\\d`` in ASCII."""\n',
            '# re.compile(r"\\d")\nP = re.compile(r"\\w+\\s\\D")\n',
        ):
            with self.subTest(source=source):
                self.assertEqual(_unicode_digit_patterns(source), [])

    def test_what_the_check_guards_against(self) -> None:
        # U+0663 is an Arabic-Indic three.
        self.assertIsNotNone(re.fullmatch(r"\d", "\u0663"))
        self.assertEqual(int("\u0663"), 3)
        self.assertIsNone(re.fullmatch(r"\d", "\u0663", re.ASCII))
        self.assertIsNone(re.fullmatch(r"[0-9]", "\u0663"))


# The ServiceNow asset, software and vulnerability modules (ADR 0032), and placement
# and rotation (ADR 0033), are split by responsibility, each part small enough to
# read whole.
SERVICENOW_PRODUCT_MODULES = (
    "connectors/servicenow_ham.py",
    "connectors/servicenow_sam.py",
    "connectors/servicenow_vr.py",
    "canonical/exposure_and_assets.py",
)
ROTATION_MODULES = (
    "connectors/active_placement.py",
    "connectors/placement_names.py",
    "architecture/rotation_policy.py",
    "sync/rotation_posture.py",
    "canonical/site_rotation.py",
    "canonical/site_rotation_extraction.py",
    "canonical/site_rotation_moves.py",
    "canonical/site_rotation_upkeep.py",
    "canonical/site_rotation_views.py",
    "api/service/site_rotations.py",
)
MAX_SMALL_MODULE_LINES = 400


class SmallModuleSizeTest(unittest.TestCase):
    def test_each_product_and_rotation_module_stays_under_four_hundred_lines(self) -> None:
        for name in (*SERVICENOW_PRODUCT_MODULES, *ROTATION_MODULES):
            path = REPO_ROOT / "src" / "ardoq_sync" / name
            with self.subTest(module=name):
                lines = len(path.read_text(encoding="utf-8").splitlines())
                self.assertLess(lines, MAX_SMALL_MODULE_LINES)


# Ephemeral task, requirement and ticket IDs mean nothing to a reader of the code and go
# stale over time; the code states the behaviour directly.
PROCESS_REFERENCES = re.compile(
    r"\btask T\d{3}\b"
    r"|\bT\d{3}\b"
    r"|\bN?FR-[A-Z0-9-]+\b"
    r"|\bSC-\d{3}\b"
    r"|\b(?:EA|ARDOQ)-\d{3}\b"
    r"|\b(?i:data-model section) \d+\b"
)


def _product_files() -> Iterator[Path]:
    yield from sorted((REPO_ROOT / "src" / "ardoq_sync").rglob("*.py"))
    yield from sorted(
        path
        for path in (REPO_ROOT / "infra" / "terraform").rglob("*.tf")
        if not SKIPPED_PARTS.intersection(path.parts)
    )


def process_references(text: str) -> List[int]:
    """Lines of ``text`` that name an ephemeral task, requirement or backlog ticket ID."""
    return [
        number
        for number, line in enumerate(text.splitlines(), 1)
        if PROCESS_REFERENCES.search(line)
    ]


class NoProcessReferencesTest(unittest.TestCase):
    def test_product_code_and_infrastructure_name_no_ephemeral_tickets(self) -> None:
        offenders = [
            f"{path.relative_to(REPO_ROOT)}:{number}"
            for path in _product_files()
            if "__pycache__" not in path.parts
            for number in process_references(path.read_text(encoding="utf-8"))
        ]
        self.assertEqual(
            offenders, [], "State the behaviour instead of citing ephemeral ticket IDs."
        )

    def test_each_kind_of_reference_is_caught(self) -> None:
        caught = [
            "# Staged by the exposure ingest (task T009).",
            "# Bounded paging (NFR-REL-06).",
            "# Canonical attributes, most trusted first (FR-016).",
            "# Latency target (SC-004).",
            "# Tracked under ticket (EA-104).",
            "# Kept 400 days (data-model section 15).",
            "# Data-model section 1: the tables stewards review.",
        ]
        for line in caught:
            with self.subTest(line=line):
                self.assertEqual(process_references(line), [1])
        for line in (
            "# Task 4 applies the snapshot.",
            "# ADR 0015 records the layout.",
            "FRAME-1 = 'x'",
            "# The FR-style keyboard layout",
        ):
            with self.subTest(line=line):
                self.assertEqual(process_references(line), [])


# Nothing the image needs is outside src/ and the three files the Dockerfile copies;
# the rest would only slow the build and could carry local state into it.
DOCKER_CONTEXT_EXCLUDED = {
    ".git",
    ".venv",
    ".bootstrap",
    "infra",
    "docs",
    "schemas",
    "tests",
    "examples",
    "scripts",
    "typings",
}
# The bootstrap's generated files are local to each operator workspace.
GIT_EXCLUDED = {".bootstrap/"}


def ignore_patterns(path: Path) -> Set[str]:
    """The patterns of an ignore file, without comments and blank lines."""
    return {
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }


def copied_sources(dockerfile: str) -> Set[str]:
    """What the Dockerfile copies from the build context (not from another stage)."""
    sources: Set[str] = set()
    for line in dockerfile.splitlines():
        words = line.split()
        if not words or words[0] != "COPY" or any(w.startswith("--from") for w in words):
            continue
        sources.update(w.rstrip("/") for w in words[1:-1] if not w.startswith("--"))
    return sources


class IgnoreFilesTest(unittest.TestCase):
    def test_the_build_context_leaves_out_what_the_image_never_copies(self) -> None:
        missing = DOCKER_CONTEXT_EXCLUDED - ignore_patterns(REPO_ROOT / ".dockerignore")
        self.assertEqual(missing, set())

    def test_caches_and_build_metadata_are_left_out_at_any_depth(self) -> None:
        # src/ardoq_sync.egg-info and nested caches were copied.
        patterns = ignore_patterns(REPO_ROOT / ".dockerignore")
        for pattern in ("**/.mypy_cache", "**/.pytest_cache", "**/.ruff_cache", "**/*.egg-info"):
            with self.subTest(pattern=pattern):
                self.assertIn(pattern, patterns)

    def test_the_build_context_keeps_everything_the_image_copies(self) -> None:
        sources = copied_sources((REPO_ROOT / "Dockerfile").read_text(encoding="utf-8"))
        self.assertTrue({"pyproject.toml", "README.md", "LICENSE", "src"} <= sources, sources)
        patterns = ignore_patterns(REPO_ROOT / ".dockerignore")
        excluded = sorted(
            source
            for source in sources
            if any(fnmatch.fnmatch(source, pattern) for pattern in patterns)
        )
        self.assertEqual(excluded, [])

    def test_git_ignores_bootstrap_output_and_per_user_settings(self) -> None:
        missing = GIT_EXCLUDED - ignore_patterns(REPO_ROOT / ".gitignore")
        self.assertEqual(missing, set())

    def test_copies_from_another_stage_are_not_context_sources(self) -> None:
        dockerfile = "COPY a b ./\nCOPY --from=build /dist/ /tmp/dist/\nRUN true\n"
        self.assertEqual(copied_sources(dockerfile), {"a", "b"})
