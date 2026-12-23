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
only whole (ADR 0061).
"""

import html
import re
from typing import Pattern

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


def clipped(value: str, limit: int) -> str:
    """``value`` whole when it has at most ``limit`` characters, or its start
    with three dots in place of the rest, ``limit`` characters in all."""
    return value if len(value) <= limit else value[: limit - 3] + "..."


def markup_as_words(value: str, raw_limit: int, controls: Pattern[str]) -> str:
    """``value`` as one line of words: its tags removed, its character
    references read, each match of ``controls`` a space and runs of space one.
    Only the first ``raw_limit`` characters are read, cut between two words."""
    text = html.unescape(MARKUP.sub(" ", words_within(value, raw_limit)))
    return " ".join(controls.sub(" ", text).split())
