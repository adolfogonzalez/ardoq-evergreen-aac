"""Source, tests, documentation and build configuration stay plain ASCII, product code and
infrastructure carry no ephemeral ticket or task references, and the ignore
files keep local state out of git and out of the image's build context."""

import fnmatch
import re
import unittest
from pathlib import Path
from typing import Iterator, List, Set

REPO_ROOT = Path(__file__).resolve().parent.parent
CHECKED = ("src", "tests", "scripts", ".github", "docs", "schemas", "infra", "examples")
CHECKED_FILES = (
    "pyproject.toml",
    ".pre-commit-config.yaml",
    "requirements.txt",
    "requirements-connectors.txt",
    "requirements-api.txt",
    "Dockerfile",
    ".dockerignore",
    ".gitignore",
    "README.md",
    "CHANGELOG.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
)
SUFFIXES = {".py", ".toml", ".yml", ".yaml", ".txt", ".json", ".md", ".tf"}
# Generated, untracked caches: a local terraform init's providers and Python bytecode.
SKIPPED_PARTS = frozenset({"__pycache__", ".terraform"})


def _files():
    for directory in CHECKED:
        for path in (REPO_ROOT / directory).rglob("*"):
            if (
                path.is_file()
                and path.suffix in SUFFIXES
                and not SKIPPED_PARTS.intersection(path.parts)
            ):
                yield path
    for name in CHECKED_FILES:
        yield REPO_ROOT / name


class SourceIsAsciiTest(unittest.TestCase):
    def test_no_non_ascii_characters(self) -> None:
        offenders: List[str] = []
        for path in _files():
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                if not line.isascii():
                    offenders.append(f"{path.relative_to(REPO_ROOT)}:{number}")
        self.assertEqual(offenders, [], "Use ASCII; escape non-ASCII test data as \\uXXXX.")


# A module past this is doing more than one job; it is split by responsibility.
MAX_MODULE_LINES = 999
SIZED = ("src/ardoq_sync", "scripts")


class ModuleSizeTest(unittest.TestCase):
    def test_every_module_stays_under_a_thousand_lines(self) -> None:
        oversized = {
            str(path.relative_to(REPO_ROOT)): lines
            for directory in SIZED
            for path in sorted((REPO_ROOT / directory).rglob("*.py"))
            if not SKIPPED_PARTS.intersection(path.parts)
            and (lines := len(path.read_text(encoding="utf-8").splitlines())) > MAX_MODULE_LINES
        }
        self.assertEqual(oversized, {})


# Placement and rotation are split by responsibility, each part small enough to
# read whole (ADR 0033).
ROTATION_MODULES = (
    "connectors/active_placement.py",
    "architecture/rotation_policy.py",
    "sync/rotation_posture.py",
    "canonical/site_rotation.py",
    "canonical/site_rotation_moves.py",
    "canonical/site_rotation_views.py",
    "api/service/site_rotations.py",
)
MAX_ROTATION_MODULE_LINES = 400


class RotationModuleSizeTest(unittest.TestCase):
    def test_each_rotation_module_stays_under_four_hundred_lines(self) -> None:
        for name in ROTATION_MODULES:
            path = REPO_ROOT / "src" / "ardoq_sync" / name
            with self.subTest(module=name):
                lines = len(path.read_text(encoding="utf-8").splitlines())
                self.assertLess(lines, MAX_ROTATION_MODULE_LINES)


# Ephemeral requirement and ticket IDs mean nothing to a reader of the code and go
# stale over time; the code states the behaviour directly.
PROCESS_REFERENCES = re.compile(
    r"\bN?FR-[A-Z0-9-]+\b"
    r"|\bSC-\d{3}\b"
    r"|\b(?:EA|ARDOQ)-\d{3}\b"
)


def _product_files() -> Iterator[Path]:
    yield from sorted((REPO_ROOT / "src" / "ardoq_sync").rglob("*.py"))
    yield from sorted(
        path
        for path in (REPO_ROOT / "infra" / "terraform").rglob("*.tf")
        if not SKIPPED_PARTS.intersection(path.parts)
    )


def process_references(text: str) -> List[int]:
    """Lines of ``text`` that name an ephemeral requirement or backlog ticket ID."""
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
            "# Bounded paging (NFR-REL-06).",
            "# Canonical attributes, most trusted first (FR-016).",
            "# Latency target (SC-004).",
            "# Tracked under ticket (ARDOQ-104).",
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
