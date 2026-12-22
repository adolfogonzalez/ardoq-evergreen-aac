"""How a list too long to keep whole says what it left out (ADR 0061).

A connector that keeps only some of a list ends it with a count of the rest,
``... and N more``: as the last element of an array, or after the last entry
of a text. The count is no entry, so masking masks the entries before it and
keeps it as it stands, and a reader of the text can tell how many the list
stood for.

A list or a text cut to a bound is cut between two of its entries or words,
never inside one: the masking replaces an address, an identifier or a name
only whole, so a part of one would be written as it stands.
"""

from typing import Optional, Sequence, Tuple

MORE_START = "... and "
MORE_END = " more"
# A count of more digits than this was never written by a list: such a text
# ends with an entry of its own.
MAX_COUNT_DIGITS = 9


def more(left: int) -> str:
    """The count of ``left`` entries a list left out."""
    return f"{MORE_START}{left}{MORE_END}"


def ended(text: str, left: int) -> str:
    """``text`` followed by the count of ``left`` entries it left out, or
    ``text`` alone when it left none out."""
    if left <= 0:
        return text
    return f"{text} {more(left)}" if text else more(left)


def left_out(value: str) -> Optional[int]:
    """The number ``value`` counts when it is a count of entries left out and
    nothing else, or None."""
    if not (value.startswith(MORE_START) and value.endswith(MORE_END)):
        return None
    digits = value[len(MORE_START) : len(value) - len(MORE_END)]
    if not (0 < len(digits) <= MAX_COUNT_DIGITS and digits.isascii() and digits.isdigit()):
        return None
    return int(digits)


def is_more(value: str) -> bool:
    """Whether ``value`` is a count of entries left out, and nothing else."""
    return left_out(value) is not None


def without_more(text: str) -> Tuple[str, str]:
    """``text`` cut before the count of entries left out that ends it: what
    stands before the count, and the count with the space before it. A text
    that ends with no count is returned whole, with an empty count."""
    held = text.rstrip()
    start = held.rfind(MORE_START)
    if start < 0 or not is_more(held[start:]):
        return text, ""
    if start == 0:
        return "", held
    if not held[start - 1].isspace():
        return text, ""
    head = held[:start].rstrip()
    return head, held[len(head) :]


def joined_within(
    entries: Sequence[str], limit: int, separator: str = ", ", most: Optional[int] = None
) -> str:
    """``entries``, in their order, joined by ``separator`` in at most ``limit``
    characters: all of them when they fit, or as many whole as fit, and no more
    than ``most``, before the count of the rest. The count stands alone when
    not even the first entry fits beside it."""
    room = len(entries) if most is None else max(0, min(most, len(entries)))
    if room == len(entries):
        whole = separator.join(entries)
        if len(whole) <= limit:
            return whole
    kept, length = 0, 0
    for entry in entries[:room]:
        grown = length + (len(separator) if kept else 0) + len(entry)
        # The count of what is left once this entry is kept, and its space.
        if grown + 1 + len(more(len(entries) - kept - 1)) > limit:
            break
        kept, length = kept + 1, grown
    return ended(separator.join(entries[:kept]), len(entries) - kept)


def words_within(text: str, limit: int) -> str:
    """``text`` whole when it has at most ``limit`` characters, or cut at the
    last space before them, never inside a word; nothing when its first word
    is longer."""
    if len(text) <= limit:
        return text
    for cut in range(limit, 0, -1):
        if text[cut].isspace():
            return text[:cut].rstrip()
    return ""
