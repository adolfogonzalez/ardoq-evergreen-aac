"""How every identity source reads a value of a record it was given (ADR 0054).

Pure and small: a record's text, its lists, a moment in time and a bounded list,
read the same way whichever cloud answered, and the one judgement they share,
whether an identity is still used.
"""

import hashlib
import re
import unicodedata
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from ardoq_sync.data_flows.rules import ACCESS_GRANTS_FIELD
from ardoq_sync.identity_attributes import (
    ACTIVE,
    NO_SIGN_IN,
    UNUSED,
    UNUSED_AFTER_DAYS,
)
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.bounded_lists import is_more, more
from ardoq_sync.utils.dog_tag import ADDRESS_PLACEHOLDER, address_spans
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.text import ASCII_CONTROLS, words_within

MAX_LIST_LENGTH = 50
MAX_TEXT_LENGTH = 256
# Why an identity is high privilege when no reason of it can be written.
REASON_NOT_SHOWN = "Too long to display"
# The longest identifier a cloud gives an identity (an AWS ARN is at most 2,048).
MAX_IDENTIFIER_LENGTH = 2048

# What stands where a mail address was: a person's address is never kept.
ADDRESS_REMOVED = ADDRESS_PLACEHOLDER
# The kinds of character no node carries: controls, the format characters that
# reorder or hide text (a right-to-left override, a zero-width space), line and
# paragraph separators, and lone surrogates.
_UNPRINTED_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp", "Cs"})
# A mail address on a node: an ``@`` between a character of a local part and one
# of a domain, with every such character around them. A letter or a digit of any
# script counts, so an address is found whatever alphabet it is written in, and
# no run is bounded, so none of a long local part or domain is left in place.
_LOCAL_MARKS = frozenset("_.%+-")
_DOMAIN_MARKS = frozenset("_.-")
# As far as an address that holds a given character can reach to the right.
_ADDRESS_RUN = re.compile(r"[\w.%+@-]*")


def _of_local(character: str) -> bool:
    return character.isalnum() or character in _LOCAL_MARKS


def _of_domain(character: str) -> bool:
    return character.isalnum() or character in _DOMAIN_MARKS


def _addresses(text: str) -> Iterator[Tuple[int, int]]:
    """Where each address of ``text`` begins and ends, in one pass. A full stop
    that ends a sentence after an address is not part of it."""
    for start, end in address_spans(text, _of_local, _of_domain):
        while text[end - 1] == ".":
            end -= 1
        yield start, end


def _run_start(value: str, position: int) -> int:
    """Where the run of address characters that reaches ``position`` begins."""
    start = position
    while start > 0 and (value[start - 1] == "@" or _of_local(value[start - 1])):
        start -= 1
    return start


def cut(value: str, limit: int = MAX_TEXT_LENGTH) -> str:
    """``value`` no longer than ``limit``. A mail address the cut would fall in is
    replaced whole first, so that no part of it is kept. Only the run of address
    characters the limit falls in is searched, each character once."""
    if len(value) <= limit:
        return value
    begin = _run_start(value, limit)
    found = _ADDRESS_RUN.match(value, limit)
    run = value[begin : found.end() if found else limit]
    for start, end in _addresses(run):
        if begin + start < limit < begin + end:
            return (value[: begin + start] + ADDRESS_REMOVED)[:limit]
    return value[:limit]


def cut_words(value: str, limit: int = MAX_TEXT_LENGTH) -> str:
    """``value`` no longer than ``limit``, for a text of several words such as
    a role with its scope or a reason: it is cut between two words, never
    inside one, so no part of a name or an address is kept, and is empty when
    its first word is longer (ADR 0067)."""
    return words_within(value, limit)


def text_of(value: object) -> str:
    """``value`` as a bounded text; anything that is not a text is empty."""
    return cut(value.strip()) if isinstance(value, str) else ""


def name_of(value: object) -> str:
    """``value`` as the name of a component: a text longer than the bound ends
    between two words, never inside one (ADR 0068), and is empty when its
    first word is longer, or when it is not a text. The caller then names the
    node as it names one the source gave no name: by its identifier."""
    return cut_words(value.strip()) if isinstance(value, str) else ""


def named(former: Dict[str, str], node_id: str, shown: str, before: str) -> str:
    """``shown``, the name of the node ``node_id``. Where a release that cut a
    name inside a word named the node ``before`` and that differs, ``former``
    is given it by the node's ID, so the component pushed under it is found
    and renamed in place (ADR 0068)."""
    if before != shown:
        former[node_id] = before
    return shown


def records_of(value: object) -> List[Dict[str, Any]]:
    """The objects of a list a record holds; anything else is no objects."""
    if not is_json_array(value):
        return []
    return [item for item in value if is_json_object(item)]


def texts_of(value: object) -> List[str]:
    """The texts of a list a record holds; anything else is no texts."""
    return [item for item in value if isinstance(item, str)] if is_json_array(value) else []


def moment_of(value: object) -> Optional[datetime]:
    """The moment a time or an ISO 8601 text names, in UTC when it names no zone,
    or None when it names none."""
    if isinstance(value, datetime):
        moment = value
    elif isinstance(value, str) and value.strip():
        try:
            moment = datetime.fromisoformat(value.strip())
        except ValueError:
            return None
    else:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _printed(value: str) -> str:
    """``value`` without the characters no node carries."""
    if value.isascii():
        return ASCII_CONTROLS.sub("", value)
    return "".join(
        character
        for character in value
        if unicodedata.category(character) not in _UNPRINTED_CATEGORIES
    )


def address_free_text(value: str, limit: int = MAX_TEXT_LENGTH) -> str:
    """Text from outside as a node may carry it: without control, format and
    separator characters, with each mail address replaced whole, however long,
    and then no longer than ``limit``. The addresses are replaced before the
    text is cut, as far as the run of address characters the limit falls in
    reaches, so a cut leaves no part of one; each character is read once."""
    printed = _printed(value)
    if len(printed) > limit:
        found = _ADDRESS_RUN.match(printed, limit)
        printed = printed[: found.end() if found else limit]
    parts: List[str] = []
    kept = 0
    for start, end in _addresses(printed):
        parts.append(printed[kept:start])
        parts.append(ADDRESS_REMOVED)
        kept = end
    parts.append(printed[kept:])
    return "".join(parts)[:limit].strip()


def clean_node(node: ResourceNode) -> None:
    """Cleans the name and every text field of ``node``, lists of texts
    included. The grants a record states are IDs of other records, as its
    connections hold them, and stay as they are: a grant rewritten here would
    name no record, and the connection beside it would be no permission."""
    node.name = address_free_text(node.name)
    for key, value in node.extra_fields.items():
        if key == ACCESS_GRANTS_FIELD:
            continue
        if isinstance(value, str):
            node.extra_fields[key] = address_free_text(value, MAX_IDENTIFIER_LENGTH)
        elif is_json_array(value):
            node.extra_fields[key] = [
                address_free_text(item, MAX_IDENTIFIER_LENGTH) if isinstance(item, str) else item
                for item in value
            ]


def short_hash(value: str) -> str:
    """Twelve hexadecimal characters that stand for ``value`` and do not give it away."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


def bounded(values: Sequence[str]) -> List[str]:
    """``values`` sorted and bounded. A value that repeats is kept each time, so
    the list agrees with a count of what it lists, and a list that is cut ends
    by saying how many it leaves out."""
    held = sorted(value for value in values if value)
    if len(held) <= MAX_LIST_LENGTH:
        return held
    return [*held[:MAX_LIST_LENGTH], more(len(held) - MAX_LIST_LENGTH)]


def reasons_shown(reasons: Sequence[str]) -> List[str]:
    """``bounded`` for the reasons an identity is high privilege. A reason
    that is one word longer than is kept is left out whole (ADR 0067); when
    that leaves none, the list says so and is never empty. Entra's reasons
    begin with a name; those of the other sources begin with a short word of
    the sync's own or of the grammar, so they are never left out."""
    return bounded(reasons) or [REASON_NOT_SHOWN]


def is_cut(values: Sequence[object]) -> bool:
    """Whether a list ``bounded`` made had no room for every value."""
    last = values[-1] if values else None
    return isinstance(last, str) and is_more(last)


def activity_fields(last_used: Optional[datetime], now: datetime) -> Dict[str, Any]:
    """When an identity was last used and whether that is recent. ``None`` is a
    read that recorded no use, which the caller knows to be whole."""
    if last_used is None:
        return {"identity_activity": NO_SIGN_IN}
    return {
        "identity_last_used": last_used.date().isoformat(),
        "identity_activity": UNUSED if (now - last_used).days > UNUSED_AFTER_DAYS else ACTIVE,
    }
