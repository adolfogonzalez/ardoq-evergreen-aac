"""The portfolio that is handed to Entrio, as a file (ADR 0059).

The rows are those of the Gold view of the names ServiceNow holds; nothing is
sent that Gold does not hold. Entrio publishes no call that takes a portfolio,
so the engine writes a CSV file and a manifest beside it, and an operator
uploads the file to Entrio. Whether Entrio's import takes these columns as they
are named has not been checked against a tenant.
"""

import csv
import hashlib
import io
import json
from typing import Any, Dict, Iterable, List, Mapping, NamedTuple, Sequence, Set, Tuple

from ardoq_sync.entrio.names import (
    KIND_VENDOR,
    NAME_KINDS,
    as_held,
    clean,
    name_key,
    names_before,
    sent_name,
)

MAX_PORTFOLIO_ROWS = 200_000
EXPORT_FOLDER = "entrio_portfolio"
# The file's columns, in order. The first three are the names Entrio's clean
# names answer gives back; the rest say what a row is.
COLUMNS: Tuple[str, ...] = (
    "originalID",
    "originalName",
    "originalProductName",
    "version",
    "kind",
    "sourcing",
)
# A cell that starts with one of these is a formula to a spreadsheet.
_FORMULA_STARTS = ("=", "+", "-", "@", "\t", "\r")


class PortfolioRow(NamedTuple):
    """One distinct name of the portfolio."""

    kind: str
    vendor: str
    product: str
    version: str = ""
    sourcing: str = ""
    # A vendor's row only: the kinds of record that name the vendor.
    of_kinds: Tuple[str, ...] = ()
    # The two names as a release before ADR 0068 sent them, where its cut fell
    # inside a word; two empty texts for every other row.
    before: Tuple[str, str] = ("", "")
    # Whether more than one name, whole, is cut to these: what is known of the
    # text is then known of none of them, and nothing is kept or carried
    # under its key (ADR 0068).
    shared: bool = False

    @property
    def key(self) -> str:
        return name_key(self.kind, self.vendor, self.product)

    @property
    def former_key(self) -> str:
        """The key the names were kept and handed over under before ADR 0068,
        where that is another; else an empty text."""
        return name_key(self.kind, *self.before) if any(self.before) else ""


class PortfolioTooLarge(ValueError):
    """The portfolio holds more rows than one export may."""


def rows_from_view(rows: Iterable[Mapping[str, Any]]) -> List[PortfolioRow]:
    """The view's rows as portfolio rows: one for each key, ordered by it, so the
    same portfolio always gives the same file whatever order the view answers
    in. Of two spellings of one name the first in the order of their text is
    kept, and a vendor is of every kind any of its spellings is of. A row that
    names differing in more than case and spacing are cut to is ``shared``.
    More rows than one export may hold are refused whole, never cut."""
    found: List[PortfolioRow] = []
    whole: Dict[str, Set[Tuple[str, str]]] = {}
    read = 0
    for held in rows:
        read += 1
        if read > MAX_PORTFOLIO_ROWS:
            raise PortfolioTooLarge(f"The portfolio holds more than {MAX_PORTFOLIO_ROWS} rows.")
        kind = clean(held.get("name_kind")).lower()
        vendor, product = sent_name(held.get("vendor_name")), sent_name(held.get("product_name"))
        if kind not in NAME_KINDS or not (vendor or product):
            continue
        of_kinds = tuple(
            sorted(
                {part.strip() for part in str(held.get("record_kinds") or "").lower().split(";")}
                - {""}
            )
        )
        row = PortfolioRow(
            kind,
            vendor,
            product,
            clean(held.get("version")),
            clean(held.get("sourcing")),
            of_kinds if kind == KIND_VENDOR else (),
            names_before(held.get("vendor_name"), held.get("product_name")),
        )
        found.append(row)
        whole.setdefault(row.key, set()).add(
            (
                as_held(held.get("vendor_name")).casefold(),
                as_held(held.get("product_name")).casefold(),
            )
        )
    by_key: Dict[str, PortfolioRow] = {}
    for row in sorted(found):
        first = by_key.setdefault(row.key, row)
        if first is not row and row.of_kinds:
            by_key[row.key] = first._replace(
                of_kinds=tuple(sorted({*first.of_kinds, *row.of_kinds}))
            )
    return [by_key[key]._replace(shared=len(whole[key]) > 1) for key in sorted(by_key)]


def sent_rows(rows: Sequence[PortfolioRow], kinds: Sequence[str]) -> List[PortfolioRow]:
    """The rows of the kinds the operator lets leave. A vendor leaves only while
    a kind of record that names it may: the vendor of nothing but applications
    stays when applications do, and so does one no kind of record is known to
    name."""
    return [
        row
        for row in rows
        if row.kind in kinds
        and (row.kind != KIND_VENDOR or any(kind in kinds for kind in row.of_kinds))
    ]


def neutralised(value: str) -> str:
    """``value`` as a cell no spreadsheet reads as a formula."""
    return f"'{value}" if value.startswith(_FORMULA_STARTS) else value


def as_handed(value: str) -> str:
    """A name Entrio gives back, as it was before ``neutralised`` wrote it to the
    file: without the one apostrophe put before a formula character."""
    if value.startswith("'") and value[1:].startswith(_FORMULA_STARTS):
        return value[1:]
    return value


class Export(NamedTuple):
    """A portfolio file and its manifest, each named by the file's hash."""

    csv_name: str
    csv_text: str
    manifest_name: str
    manifest_text: str
    sha256: str
    row_count: int


def build_export(rows: Sequence[PortfolioRow]) -> Export:
    """The CSV file of ``rows``, every cell quoted, and its manifest."""
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, quoting=csv.QUOTE_ALL, lineterminator="\n")
    writer.writerow(COLUMNS)
    counts: Dict[str, int] = dict.fromkeys(NAME_KINDS, 0)
    for row in rows:
        counts[row.kind] += 1
        cells = (row.key, row.vendor, row.product, row.version, row.kind, row.sourcing)
        writer.writerow([neutralised(cell) for cell in cells])
    text = buffer.getvalue()
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    manifest = {
        "file": f"portfolio-{digest[:16]}.csv",
        "sha256": digest,
        "columns": list(COLUMNS),
        "rows": len(rows),
        "rowsByKind": counts,
        "encoding": "utf-8",
    }
    return Export(
        csv_name=f"portfolio-{digest[:16]}.csv",
        csv_text=text,
        manifest_name=f"portfolio-{digest[:16]}.manifest.json",
        manifest_text=json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        sha256=digest,
        row_count=len(rows),
    )
