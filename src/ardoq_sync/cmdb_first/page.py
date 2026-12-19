"""The published page of the map of data elements (ADR 0045).

``docs/cmdb_data_elements.md`` is written by ``render`` from the map and from
nothing else, so the page cannot say what the map does not. After editing
``data_elements.json``, write the page again:

    python -m ardoq_sync.cmdb_first.page docs/cmdb_data_elements.md
"""

import sys
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

from ardoq_sync.cmdb_first.elements import (
    HOME_CMDB,
    HOME_CONNECTOR,
    HOME_DERIVED,
    DataElements,
    load,
    table_rows,
)

_INTRODUCTION = """\
# Where Each Data Element Lives

The ServiceNow CMDB is the system of record for most of what the model carries;
the connectors enrich it and confirm it (ADR 0045). This page says, for every
data element, which CMDB table and field holds it and which connectors also read
it. It is the answer to "where would I find that in the CMDB?".

The page is not written by hand. It is the map in
`src/ardoq_sync/cmdb_first/data_elements.json`, which
`src/ardoq_sync/cmdb_first/elements.py` reads and checks and
`src/ardoq_sync/cmdb_first/page.py` writes out, and `tests/test_cmdb_first.py`
fails when this page is not what the map gives. To change where an element
lives, edit the map, then run
`python -m ardoq_sync.cmdb_first.page docs/cmdb_data_elements.md`.
"""

_READING = "## How to read the table"
_COLUMNS: Tuple[Tuple[str, str], ...] = (
    ("Data element", "What an architect calls it"),
    (
        "At home in",
        "`CMDB`: a CMDB table is its system of record. `Connector only`: no CMDB table holds "
        "it. `Worked out by the sync`: computed each run from what was read",
    ),
    (
        "CMDB table and field",
        "Where a base instance holds it, as `table.field`. A field named on `cmdb_ci` is on "
        "every class that extends it",
    ),
    (
        "Columns an instance adds",
        "Columns that are not in a base instance; an instance that wants the element adds them",
    ),
    (
        "Enriched by",
        "The connectors that also read the element, and so show what the CMDB lacks or where "
        "it differs",
    ),
)

_COMPARISON = """\
## What the sync does with the map

With `feature.cmdb_first.enabled` on, a configuration item and the resource
discovered for it are set side by side, on the elements whose entry in the map
has an `enrich` rule:
"""

_RULES = """\
Nothing either side was read with is changed. Where the item holds no value
and the resource does, the resource's value is listed in `CMDB_Enriched_Fields`
on the item, with the source it came from; where the resource holds none and
the item does, the item's value is listed in `CMDB_Supplied_Fields` on the
resource. Neither is written into the field itself: a tag the CMDB knows is
not a tag the resource carries. Where both hold a value and they differ, both
keep their own and the difference is listed in `CMDB_Differences`.

Two values are the same when they are equal without regard to case, or when
the map lists them together under `same`. A host name is the same as its first
label written without the domain; a mail address is the same with or without a
display name around it; a serial number a hypervisor or a firmware made up is
no value. A list or a mapping where one value is expected is neither compared
nor taken as blank.
"""

_STATUS = """\
Every configuration item that should be discovered, and every discovered
resource, then carries `CMDB_Status`:
"""
_STATUSES: Tuple[Tuple[str, str, str], ...] = (
    ("Both", "In CMDB", "The item names the resource and this run discovered it"),
    (
        "Both",
        "More than one match",
        "An identifier is claimed by two configuration items, or carried by two resources of "
        "one source: it names neither, and nothing is compared",
    ),
    (
        "A configuration item",
        "CMDB only, not discovered",
        "Every source it names was read whole this run, and none holds the resource",
    ),
    (
        "A configuration item",
        "Source not read this run",
        "A source it names was not read whole this run",
    ),
    (
        "A configuration item",
        "No identifier to match",
        "It is of a class Discovery fills, and holds no identifier a resource could be found by",
    ),
    ("A discovered resource", "Not in CMDB", "No configuration item names it"),
)
_CLOSING = """\
A run that reads no whole ServiceNow tree compares nothing, and Ardoq keeps the
values it held.

The verification of the map against a live instance is recorded in
`docs/testing.md`.
"""


def _yes(value: bool) -> str:
    return "Yes" if value else "No"


def _code(values: Sequence[str]) -> str:
    return ", ".join(f"`{value}`" for value in values)


def render(elements: DataElements) -> str:
    """The whole page for ``elements``, ending in one newline."""
    homes = [element.home for element in elements.elements]
    lines: List[str] = [
        _INTRODUCTION,
        f"The map describes {len(homes)} data elements: {homes.count(HOME_CMDB)} at home in "
        f"the CMDB, {homes.count(HOME_CONNECTOR)} that only a connector reads, and "
        f"{homes.count(HOME_DERIVED)} the sync works out from what it read.",
        "",
        _READING,
        "",
        "| Column | Meaning |",
        "| --- | --- |",
        *(f"| {column} | {meaning} |" for column, meaning in _COLUMNS),
        "",
        "## The map",
        "",
        "| Data element | At home in | CMDB table and field | Columns an instance adds "
        "| Enriched by |",
        "| --- | --- | --- | --- | --- |",
        *("| " + " | ".join(row) + " |" for row in table_rows(elements)),
        "",
        "## What each element is",
        "",
        *(f"- **{element.name}:** {element.about}" for element in elements.elements),
        "",
        _COMPARISON,
        "| Element | The item's field | Where the discovered resource holds it, first found wins "
        "| Compared as | A difference is reported | Offered to the side that holds none |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for element, enrich in elements.enriched:
        lines.append(
            f"| {element.name} | `{enrich.field}` | {_code(enrich.places)} "
            f"| {enrich.compared_as} | {_yes(enrich.compare)} | {_yes(enrich.offer)} |"
        )
    lines += ["", _RULES, "Words the map says mean the same:", ""]
    for element, enrich in elements.enriched:
        for group in enrich.same:
            lines.append(f"- {element.name}: {_code(sorted(group))}")
    lines += [
        "",
        "Words that stand for no value, wherever they are read: "
        + _code(sorted(elements.blank_values))
        + ".",
        "",
        _STATUS,
        "| On | `CMDB_Status` | Meaning |",
        "| --- | --- | --- |",
        *(f"| {on} | `{status}` | {meaning} |" for on, status, meaning in _STATUSES),
        "",
        _CLOSING,
    ]
    return "\n".join(lines).rstrip("\n") + "\n"


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Writes the page to the path given; 2 when none is given, or an option is."""
    arguments = list(sys.argv[1:] if argv is None else argv)
    if len(arguments) != 1 or arguments[0].startswith("-"):
        sys.stderr.write("usage: python -m ardoq_sync.cmdb_first.page <path of the page>\n")
        return 2
    Path(arguments[0]).write_text(render(load()), encoding="utf-8")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
