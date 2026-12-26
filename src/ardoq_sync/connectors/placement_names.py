"""How the readers of ``active_placement`` cut a site and a unit (ADR 0033).

A text longer than ``MAX_TEXT`` is cut at it. Two cuts are in use. A site, and a
unit the placement ledger reads a zone or an ESXi host from (a cloud's and
VMware's), is cut at the limit wherever it falls: the ledger tells a move by
comparing the text of two runs and makes its row IDs of it, so another cut of
the same place would be recorded as a move (ADR 0068). The unit of any other
source is a name alone and is cut between two words (``unit_named``).
"""

import ipaddress

from ardoq_sync.utils.text import bounded, one_line, words_within

MAX_TEXT = 256


def text(value: object) -> str:
    """``value`` as one bounded line, or nothing when it is not text."""
    return bounded(one_line(value), MAX_TEXT)


def _no_address(name: str) -> str:
    """``name``, or nothing when it is an IP address: the ledgers and their
    evidence hold names, never an address."""
    try:
        ipaddress.ip_address(name.removeprefix("[").removesuffix("]"))
    except ValueError:
        return name
    return ""


def named(value: object) -> str:
    """``value`` as a site, unit or host name, cut at the limit wherever it falls,
    or nothing when it is an IP address."""
    return _no_address(text(value))


def unit_named(value: object) -> str:
    """``value`` as the name of a unit no ledger reads a zone or a host from: whole
    within the limit, else ended at the last space within it; one longer word is
    cut at the limit, so a unit is never left out for its length. Nothing when it
    is an IP address. A longer text whose whole words are an address alone is cut
    at the limit instead, as it always was: it is a name, and is not left out
    for its first word. ``canonical.site_rotation_extraction.words_within_sql``
    is the same cut in SQL. What it answers, ``named`` leaves as it is."""
    line = one_line(value)
    return _no_address(words_within(line, MAX_TEXT)) or _no_address(line[:MAX_TEXT].rstrip())
