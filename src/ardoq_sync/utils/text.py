"""Text from outside, made fit to keep: one line, a bound, a cut between words.

Every source hands the sync text someone else wrote. Before it becomes a field
it loses its control characters, its surrounding space and whatever is past a
bound. These are the few ways that is done, so that a connector names its
limit and its set of control characters and writes none of the steps again.

Four sets of control characters are in use, and they are not the same: each
reader took the set that suited what it reads. They are named here, side by
side, and a reader passes the one it always used. Changing which set a reader
uses changes what it writes, so that is a decision of its own.

A text cut to a bound is cut between two words where a part of a word must
never be written: masking replaces a host name, an address or an identifier
only whole (ADR 0061). A field's text is always cut so, and a list between two
of its entries (ADR 0067).
"""

import html
import re
from typing import List, Pattern, Sequence

# ASCII's own: C0 and DEL. A run of them is one match in the second, which is
# for a reader that puts one space where they were.
ASCII_CONTROLS = re.compile(r"[\x00-\x1f\x7f]")
ASCII_CONTROL_RUNS = re.compile(r"[\x00-\x1f\x7f]+")
# With the C1 block, which a text decoded as Latin-1 may hold.
LATIN_CONTROLS = re.compile(r"[\x00-\x1f\x7f-\x9f]")
# With Unicode's line and paragraph separators, which end a line in a log.
LINE_CONTROLS = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
# With the marks that reorder the text after them, for text shown to a reader.
DIRECTION_CONTROLS = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]")

# An HTML or XML tag, bounded so that a text of angle brackets is read once.
MARKUP = re.compile(r"</?[A-Za-z!][^<>]{0,256}>")


def one_line(value: object, controls: Pattern[str] = ASCII_CONTROL_RUNS) -> str:
    """``value`` with a space where each match of ``controls`` was and no space
    around it; nothing for a value that is no text."""
    if not isinstance(value, str):
        return ""
    return controls.sub(" ", value).strip()


def bounded(value: object, limit: int) -> str:
    """``value`` without the space around it, cut to ``limit`` characters;
    nothing for a value that is no text. The cut may fall inside a word: use
    ``words_within`` where a part of one must not be kept."""
    return value.strip()[:limit] if isinstance(value, str) else ""


def words_within(text: str, limit: int, *, ascii_spaces_only: bool = False) -> str:
    """``text`` whole when it has at most ``limit`` characters, or cut at the
    last space before them, never inside a word; nothing when its first word
    is longer. Any space is a place to cut, or ASCII's alone for a reader
    that says ``ascii_spaces_only``: to it a no-break space is part of a
    word."""
    if len(text) <= limit:
        return text
    for cut in range(limit, 0, -1):
        if text[cut] == " " if ascii_spaces_only else text[cut].isspace():
            return text[:cut].rstrip()
    return ""


# What a URL holds between its scheme and its path, query or fragment: its
# hosts, each with a user and often a password before it. Bounded, so a long
# run is read once.
_AUTHORITY = re.compile(r"(?<=://)[^\s/?#]{1,2048}")
_FIRST_USER = re.compile(r"^[^@]{1,512}@")
_LATER_USER = re.compile(r"(?<=,)[^@,]{1,512}@")


def _hosts(match: "re.Match[str]") -> str:
    return _LATER_USER.sub("", _FIRST_USER.sub("", match.group()))


def without_userinfo(text: str) -> str:
    """``text`` with the user and password of each URL in it removed, the
    scheme and the host left: a reader that replaces a mail address would
    take the password and the host for one and leave the user. Only what
    stands before the path, the query and the fragment is read, so an address
    in those is left for the reader.

    Everything before the first ``@`` there is taken as the user, since a
    password may hold a comma; each later host of a list then loses its own.
    So the hosts of a list that come before the first host with a user are
    not shown. No secret is written.

    Not found, and left as it is: a user before a password that holds a ``/``,
    ``?`` or ``#`` that is not encoded, and a user and password of more than
    512 characters (ADR 0067)."""
    return _AUTHORITY.sub(_hosts, text)


def clipped(value: str, limit: int) -> str:
    """``value`` whole when it has at most ``limit`` characters, or its start
    with three dots in place of the rest, ``limit`` characters in all."""
    return value if len(value) <= limit else value[: limit - 3] + "..."


def clipped_words(value: str, limit: int) -> str:
    """``value`` whole when it has at most ``limit`` characters, or its words
    with three dots in place of the rest, at most ``limit`` characters in all
    and no word cut; the dots alone when its first word is longer."""
    return value if len(value) <= limit else words_within(value, limit - 3) + "..."


def entries_within(entries: Sequence[str], limit: int, separator: str = ", ") -> List[str]:
    """As many of ``entries`` from the first as, joined by ``separator``, have
    at most ``limit`` characters, each whole; none when the first is longer.
    For a list that says in words of its own what it left out: any other is
    joined by ``bounded_lists.joined_within``, which ends with the count."""
    kept: List[str] = []
    length = 0
    for entry in entries:
        length += len(entry) + (len(separator) if kept else 0)
        if length > limit:
            break
        kept.append(entry)
    return kept


def markup_as_words(value: str, raw_limit: int, controls: Pattern[str]) -> str:
    """``value`` as one line of words: its tags removed, its character
    references read, each match of ``controls`` a space and runs of space one.
    Only the first ``raw_limit`` characters are read, cut between two words."""
    text = html.unescape(MARKUP.sub(" ", words_within(value, raw_limit)))
    return " ".join(controls.sub(" ", text).split())
