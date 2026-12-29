"""The tables of the guides that say what the code already says, written from it.

A guide that lists every flag or every source by hand goes stale with the next
flag or source. The lists are written here instead, from the flag keys
(``ardoq_sync.utils.flag_keys``), the feature rows
(``ardoq_sync.feature_manifest``), the description of the sources
(``ardoq_sync.source_descriptors``) and the evidence of each
(``ardoq_sync.evidence_records``), into the part of a page between two
marker lines::

    <!-- generated:sources by python -m ardoq_sync.doc_tables -->
    ...
    <!-- /generated:sources -->

Whatever stands between the two lines is replaced; everything else on the page
is a person's and is left alone. One column is a person's too: what a flag
gates is a sentence nobody can work out from the code, so the ``Gates`` cell of
a flag's row is read from the page and written back. A flag with no sentence
yet gets an empty cell and the command fails until someone writes it.

Run from the root of the checkout::

    python -m ardoq_sync.doc_tables            # rewrite the pages
    python -m ardoq_sync.doc_tables --check    # change nothing; fail when one is stale

Both take the pages to read as arguments and read ``PAGES`` when given none.
The exit status is 0 when every page is as the code says, 1 when one is stale
(with ``--check``), has a flag without a sentence or cannot be read as marked,
and 2 for a command that cannot be understood. This module imports the
standard library and the descriptions only (ADR 0066).
"""

import argparse
import difflib
import re
import sys
import textwrap
from pathlib import Path
from typing import Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from ardoq_sync.evidence_records import (
    FEATURE_EVIDENCE,
    SOURCE_EVIDENCE,
    TENANT_CHECKS,
    Evidence,
    Record,
)
from ardoq_sync.feature_manifest import FLAG_NEEDS
from ardoq_sync.source_descriptors import SOURCES, WORKSPACES
from ardoq_sync.utils import flag_keys

# The pages rewritten when the command names none, from the root of a checkout.
PAGES: Tuple[str, ...] = (
    "README.md",
    "docs/adding_a_source.md",
    "docs/ardoq_sync_config_management.md",
    "docs/evidence.md",
)
COMMAND = "python -m ardoq_sync.doc_tables"
_BEGIN = re.compile(r"^<!-- generated:([a-z][a-z-]*) by [^>]*-->$")
_FLAG_ROW = re.compile(r"^\| `([^`|]+)` \|")
_WIDTH = 79
DASH = "-"
NO_RECORD = "None recorded"
HELD_NO_RECORD = " (held no record)"


class PageError(ValueError):
    """A page is not marked as this module can read it."""


def begin_marker(name: str) -> str:
    return f"<!-- generated:{name} by {COMMAND} -->"


def end_marker(name: str) -> str:
    return f"<!-- /generated:{name} -->"


def flags() -> Dict[str, str]:
    """Every flag's key by the name of its constant, in the order they are defined."""
    return {
        name: value
        for name, value in vars(flag_keys).items()
        if name.startswith("FF_") and isinstance(value, str)
    }


def _code(value: str) -> str:
    return f"`{value}`" if value else DASH


def _yes(value: bool) -> str:
    return "yes" if value else "no"


def _table(header: Sequence[str], rows: Sequence[Sequence[str]]) -> List[str]:
    lines = ["| " + " | ".join(header) + " |", "| " + " | ".join("---" for _ in header) + " |"]
    lines.extend("| " + " | ".join(row) + " |" for row in rows)
    return lines


def kept_gates(current: Sequence[str]) -> Dict[str, str]:
    """By flag, the ``Gates`` cell of its row in ``current``, the lines between
    the markers now: the last cell of the row, which may itself hold a bar."""
    kept: Dict[str, str] = {}
    for line in current:
        found = _FLAG_ROW.match(line)
        if found is None:
            continue
        cells = line.strip().removeprefix("|").removesuffix("|").split("|", 3)
        if len(cells) == 4:
            kept[found.group(1)] = cells[3].strip()
    return kept


def flag_table(current: Sequence[str]) -> List[str]:
    """Every flag with what it is when the flag service does not hold it, the
    flag that must be on too, and the sentence a person wrote of what it gates."""
    kept = kept_gates(current)
    rows = [
        (
            _code(key),
            "On" if key in flag_keys.ON_UNLESS_SET else "Off",
            _code(FLAG_NEEDS.get(key, "")),
            kept.get(key, ""),
        )
        for key in flags().values()
    ]
    return _table(("Flag", "Default", "Needs", "Gates"), rows)


def source_table(current: Sequence[str]) -> List[str]:
    rows = [
        (
            _code(source.name),
            _code(source.api_id),
            _code(source.flag),
            _code(source.workspace),
            _yes(source.canonical),
            _code(source.provider),
            ", ".join(source.traits) or DASH,
            source.stage,
        )
        for source in SOURCES
    ]
    header = (
        "Source",
        "API id",
        "Flag",
        "Workspace",
        "Canonical tables",
        "Provider",
        "Traits",
        "Push stage",
    )
    return _table(header, rows)


def workspace_table(current: Sequence[str]) -> List[str]:
    rows = [
        (
            _code(workspace.role),
            _code(workspace.setting),
            workspace.ardoq_name,
            _yes(workspace.falls_back_to_default),
            _yes(workspace.threat_intel),
        )
        for workspace in WORKSPACES
    ]
    header = (
        "Workspace",
        "Setting",
        "Name in Ardoq",
        "Falls back to default",
        "Threat intelligence",
    )
    return _table(header, rows)


def source_names(current: Sequence[str]) -> List[str]:
    """The sources an operator can switch on, counted, by the name each is shown under."""
    names = [source.display_name for source in SOURCES if source.listed and source.display_name]
    return textwrap.wrap(f"The {len(names)} sources: " + ", ".join(names) + ".", _WIDTH)


def _records(records: Sequence[Record]) -> str:
    said = (
        f'{record.date}{HELD_NO_RECORD if record.held_no_record else ""}: "{record.quote}"'
        for record in records
    )
    return "; ".join(said) or NO_RECORD


def _evidence_table(subject: str, rows: Sequence[Tuple[str, Evidence]]) -> List[str]:
    header = (
        subject,
        "Offline",
        "Warehouse",
        "Live source",
        "Still to be proven",
        "Needs an Ardoq tenant",
    )
    return _table(
        header,
        [
            (
                f"{title} ({row.adr})" if row.adr else title,
                ", ".join(_code(module) for module in row.tests),
                _records(row.warehouse),
                _records(row.live),
                row.unproven,
                row.tenant,
            )
            for title, row in rows
        ],
    )


def source_evidence(current: Sequence[str]) -> List[str]:
    """What is shown of each source an operator can switch on. Raises
    ``PageError`` for a source whose evidence nobody has written down."""
    by_name = {row.name: row for row in SOURCE_EVIDENCE}
    listed = [source for source in SOURCES if source.listed]
    missing = [source.name for source in listed if source.name not in by_name]
    if missing:
        raise PageError(f"no evidence is written down for {', '.join(missing)}")
    return _evidence_table(
        "Source", [(source.display_name, by_name[source.name]) for source in listed]
    )


def feature_evidence(current: Sequence[str]) -> List[str]:
    return _evidence_table("Feature", [(row.name, row) for row in FEATURE_EVIDENCE])


def tenant_checks(current: Sequence[str]) -> List[str]:
    if not TENANT_CHECKS:
        return ["None. No check has been run against an Ardoq tenant."]
    rows = [(check.date, check.shown, _code(check.page)) for check in TENANT_CHECKS]
    return _table(("Date", "What it showed", "Recorded in"), rows)


# What may stand between two markers, by the name the markers give it. Each
# takes the lines that stand there now and returns the lines that should.
TABLES: Mapping[str, Callable[[Sequence[str]], List[str]]] = {
    "flags": flag_table,
    "sources": source_table,
    "workspaces": workspace_table,
    "source-names": source_names,
    "source-evidence": source_evidence,
    "feature-evidence": feature_evidence,
    "tenant-checks": tenant_checks,
}


def undescribed(lines: Sequence[str]) -> List[str]:
    """The flags of a flag table whose ``Gates`` cell is empty."""
    return [flag for flag, gates in kept_gates(lines).items() if not gates]


def rewrite(text: str) -> Tuple[str, List[str]]:
    """``text`` with every marked part as the code says, and what a person
    still has to write. Raises ``PageError`` for a page with no marked part, a
    part of an unknown name or a part that is not closed."""
    lines = text.split("\n")
    out: List[str] = []
    todo: List[str] = []
    parts = 0
    index = 0
    while index < len(lines):
        line = lines[index]
        out.append(line)
        index += 1
        begun = _BEGIN.match(line)
        if begun is None:
            if line.startswith(("<!-- generated:", "<!-- /generated:")):
                raise PageError(f"line {index} is a marker with no part open or of no known form")
            continue
        name = begun.group(1)
        if name not in TABLES:
            raise PageError(f"line {index} marks a part named '{name}', which is none of ours")
        try:
            end = lines.index(end_marker(name), index)
        except ValueError:
            raise PageError(f"the part '{name}' begun on line {index} is not closed") from None
        written = TABLES[name](lines[index:end])
        if name == "flags":
            todo.extend(
                f"the flag {flag} has no sentence in its Gates cell"
                for flag in undescribed(written)
            )
        out.extend(written)
        out.append(lines[end])
        index = end + 1
        parts += 1
    if not parts:
        raise PageError("no part of the page is marked as generated")
    return "\n".join(out), todo


def _diff(path: str, before: str, after: str) -> str:
    return "".join(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile=path,
            tofile=f"{path} (as the code says)",
        )
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog=COMMAND,
        description="Writes the tables of the guides that restate the code, or checks them.",
    )
    parser.add_argument("pages", nargs="*", help="the pages to read; the usual ones when none")
    parser.add_argument(
        "--check", action="store_true", help="change nothing; exit 1 when a page is stale"
    )
    arguments = parser.parse_args(argv)
    failed = False
    for name in arguments.pages or PAGES:
        path = Path(name)
        try:
            before = path.read_text(encoding="utf-8")
            after, todo = rewrite(before)
        except (OSError, PageError) as error:
            sys.stderr.write(f"{name}: {error}\n")
            failed = True
            continue
        # A page named on the command line is none of the usual ones, so the
        # command that rewrites it names it too.
        rewriting = f"{COMMAND} {name}" if arguments.pages else COMMAND
        for item in todo:
            sys.stderr.write(f"{name}: {item}; write it and run {rewriting} again\n")
        failed = failed or bool(todo)
        if after == before:
            continue
        if arguments.check:
            sys.stdout.write(_diff(name, before, after))
            sys.stderr.write(f"{name} is stale: run {rewriting}\n")
            failed = True
        else:
            path.write_text(after, encoding="utf-8")
            sys.stdout.write(f"{name} rewritten\n")
    return 1 if failed else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
