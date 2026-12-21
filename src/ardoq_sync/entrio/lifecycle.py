"""The release, end of support and end of life dates Entrio holds for the
versions the organisation loaded, as the fields a product is given (ADR 0059).

ServiceNow owns a product's ``end_of_life_date`` and ``end_of_support_date``.
Entrio's dates are fields of their own. Where ServiceNow states no date the
product takes Entrio's, and says so in a field beside it; where both state one
the product keeps ServiceNow's, and a field says whether the two agree.

A row says when it was last read from Entrio. One not read again within the
bound an answer to a name has is stale: its dates stay on the product, and no
correction is planned from them.
"""

import datetime as dt
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from ardoq_sync.entrio.answers import is_stale, timestamp
from ardoq_sync.entrio.names import clean, fold

MAX_VERSION_ROWS = 200_000
# The fields ServiceNow owns, as its connector names them.
END_OF_LIFE = "end_of_life_date"
END_OF_SUPPORT = "end_of_support_date"
# Entrio's own.
ENTRIO_RELEASE = "entrio_release_date"
ENTRIO_END_OF_SUPPORT = "entrio_end_of_support_date"
ENTRIO_END_OF_LIFE = "entrio_end_of_life_date"
ENTRIO_DOMAIN = "entrio_domain"
ENTRIO_NOTE = "entrio_lifecycle_note"
# Where the date a product shows came from, and whether the two sources agree.
END_OF_LIFE_SOURCE = "end_of_life_date_source"
END_OF_SUPPORT_SOURCE = "end_of_support_date_source"
DATE_COMPARISON = "lifecycle_date_comparison"
SOURCE_SERVICENOW = "ServiceNow"
SOURCE_ENTRIO = "Entrio"
DATE_SOURCES: Tuple[str, ...] = (SOURCE_SERVICENOW, SOURCE_ENTRIO)
AGREE = "Agree"
DIFFER = "Differ"
ENTRIO_DATE_FIELDS: Tuple[str, ...] = (ENTRIO_RELEASE, ENTRIO_END_OF_SUPPORT, ENTRIO_END_OF_LIFE)
LIFECYCLE_FIELDS: Tuple[str, ...] = (
    *ENTRIO_DATE_FIELDS,
    ENTRIO_DOMAIN,
    ENTRIO_NOTE,
    END_OF_LIFE_SOURCE,
    END_OF_SUPPORT_SOURCE,
    DATE_COMPARISON,
)
# The stored row's columns, and Entrio's name for each.
_ROW: Tuple[Tuple[str, str], ...] = (
    ("product", "product"),
    ("version", "version"),
    (ENTRIO_RELEASE, "entrioReleaseDate"),
    (ENTRIO_END_OF_SUPPORT, "entrioEOSDate"),
    (ENTRIO_END_OF_LIFE, "entrioEOLDate"),
    (ENTRIO_DOMAIN, "entrioDomain"),
)

# When the row was last read from Entrio. Kept with the row, never stamped.
CHECKED_AT = "checked_at"

Lifecycles = Mapping[Tuple[str, str], Mapping[str, str]]


def iso_day(value: object) -> str:
    """``value`` as a day, YYYY-MM-DD, when it starts with one; else an empty text."""
    text = clean(value)[:10]
    try:
        return dt.date.fromisoformat(text).isoformat()
    except ValueError:
        return ""


def version_rows(
    rows: Iterable[Mapping[str, Any]], notes: Mapping[str, str], now: str = ""
) -> List[Dict[str, str]]:
    """Entrio's version rows as stored rows: one for each product and version,
    the first in the order of their text, with dates that are days, the note
    only where ``notes`` names its code, and ``now`` as when they were read."""
    held: Dict[Tuple[str, str], Dict[str, str]] = {}
    ordered = sorted(rows, key=lambda row: tuple(clean(row.get(name)) for _, name in _ROW))
    for row in ordered:
        product, version = clean(row.get("product")), clean(row.get("version"))
        if not product:
            continue
        stored = {
            "product": product,
            "version": version,
            ENTRIO_RELEASE: iso_day(row.get("entrioReleaseDate")),
            ENTRIO_END_OF_SUPPORT: iso_day(row.get("entrioEOSDate")),
            ENTRIO_END_OF_LIFE: iso_day(row.get("entrioEOLDate")),
            ENTRIO_DOMAIN: clean(row.get("entrioDomain")),
            ENTRIO_NOTE: notes.get(str(row.get("note")), ""),
            CHECKED_AT: timestamp(now),
        }
        held.setdefault((fold(product), fold(version)), {k: v for k, v in stored.items() if v})
    return [held[key] for key in sorted(held)]


def index(rows: Iterable[Mapping[str, Any]]) -> Dict[Tuple[str, str], Dict[str, str]]:
    """Stored rows by folded product and version."""
    found: Dict[Tuple[str, str], Dict[str, str]] = {}
    for row in rows:
        product = clean(row.get("product"))
        if product:
            fields = {
                name: text
                for name in (*ENTRIO_DATE_FIELDS, ENTRIO_DOMAIN, ENTRIO_NOTE)
                if (text := clean(row.get(name)))
            }
            if checked := timestamp(row.get(CHECKED_AT)):
                fields[CHECKED_AT] = checked
            found.setdefault((fold(product), fold(row.get("version"))), fields)
    return found


def _held(
    lifecycles: Lifecycles, names: Sequence[str], version: str
) -> Optional[Mapping[str, str]]:
    for name in names:
        if name and (found := lifecycles.get((fold(name), fold(version)))) is not None:
            return found
    return None


def is_stale_row(
    lifecycles: Lifecycles, names: Sequence[str], version: str, today: dt.date
) -> bool:
    """Whether the row a product's dates come from was last read longer ago than
    an answer may stand. False when Entrio holds no row for the version."""
    found = _held(lifecycles, names, version)
    return found is not None and is_stale(found.get(CHECKED_AT, ""), today)


def lifecycle_fields(
    lifecycles: Lifecycles,
    names: Sequence[str],
    version: str,
    stated: Mapping[str, Any],
) -> Dict[str, str]:
    """What a product of ``version`` known by any of ``names`` is given: Entrio's
    dates, each of ServiceNow's two dates that it does not state, and where each
    date it shows came from. ``stated`` holds the product's fields as ServiceNow
    gave them. Nothing when Entrio holds no row for the version."""
    found = _held(lifecycles, names, version)
    fields: Dict[str, str] = {}
    compared: List[bool] = []
    pairs = (
        (END_OF_LIFE, ENTRIO_END_OF_LIFE, END_OF_LIFE_SOURCE),
        (END_OF_SUPPORT, ENTRIO_END_OF_SUPPORT, END_OF_SUPPORT_SOURCE),
    )
    for owned, entrio, source in pairs:
        own = iso_day(stated.get(owned))
        theirs = found.get(entrio, "") if found is not None else ""
        if stated.get(owned):
            # Stated, in whatever form: ServiceNow's stands and is never replaced.
            if found is not None:
                fields[source] = SOURCE_SERVICENOW
            if own and theirs:
                compared.append(own == theirs)
        elif theirs:
            fields[owned] = theirs
            fields[source] = SOURCE_ENTRIO
    if found is None:
        return {}
    fields.update({name: value for name, value in found.items() if name != CHECKED_AT})
    if compared:
        fields[DATE_COMPARISON] = AGREE if all(compared) else DIFFER
    return fields
