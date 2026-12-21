"""How the answer to a name changed over time, kept within a bound (ADR 0059).

An entry is written when what Entrio says of a name changes: a name gains an
answer, the answer names another company or product, or Entrio stops having
one. A name keeps its newest ``HISTORY_PER_NAME`` entries, and no entry older
than ``HISTORY_DAYS`` is kept, so the history never grows past a few rows a
name however long the feature runs.
"""

import datetime as dt
from typing import Any, Dict, Iterable, List, Mapping

from ardoq_sync.entrio.answers import ANSWERED, TIME_FORMAT, Answer, timestamp
from ardoq_sync.entrio.names import clean

HISTORY_PER_NAME = 5
HISTORY_DAYS = 730
_COLUMNS = (
    "name_key",
    "name_kind",
    "original_vendor_name",
    "original_product_name",
    "entrio_company_name",
    "entrio_product_name",
    "match_reason",
    "match_status",
    "observed_at",
)


def changes(
    previous: Mapping[str, Answer], answers: Mapping[str, Answer], now: str
) -> List[Dict[str, str]]:
    """An entry for each name whose answer in ``answers`` is not the one
    ``previous`` held. A name that only went from not sent to sent has none."""
    entries: List[Dict[str, str]] = []
    for key in sorted(answers):
        held, before = answers[key], previous.get(key)
        said_before = before.said if before is not None else ("", "", "")
        if held.said == said_before:
            continue
        if held.status not in ANSWERED and (before is None or before.status not in ANSWERED):
            continue
        entries.append(
            {
                "name_key": held.key,
                "name_kind": held.kind,
                "original_vendor_name": held.vendor,
                "original_product_name": held.product,
                "entrio_company_name": held.entrio_vendor,
                "entrio_product_name": held.entrio_product,
                "match_reason": held.reason,
                "match_status": held.status,
                "observed_at": now,
            }
        )
    return entries


def kept(
    stored: Iterable[Mapping[str, Any]], added: Iterable[Mapping[str, str]], now: str
) -> List[Dict[str, str]]:
    """The history after a run: what was stored and what was added, without the
    entries past the age bound and with each name's newest entries only. In the
    order of the name and the time, so the same history is always the same rows."""
    oldest = (dt.datetime.strptime(now, TIME_FORMAT) - dt.timedelta(days=HISTORY_DAYS)).strftime(
        TIME_FORMAT
    )
    by_name: Dict[str, Dict[str, Dict[str, str]]] = {}
    for row in (*stored, *added):
        entry = {column: clean(row.get(column)) for column in _COLUMNS}
        observed = timestamp(entry["observed_at"])
        if not entry["name_key"] or not observed or observed < oldest:
            continue
        # One entry a name and a moment: a run that is repeated adds nothing.
        by_name.setdefault(entry["name_key"], {})[observed] = entry
    history: List[Dict[str, str]] = []
    for key in sorted(by_name):
        entries = by_name[key]
        history.extend(entries[at] for at in sorted(entries)[-HISTORY_PER_NAME:])
    return history
