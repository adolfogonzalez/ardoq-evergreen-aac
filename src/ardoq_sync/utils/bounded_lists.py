"""How a list too long to keep whole says what it left out (ADR 0061).

A connector that keeps only some of a list ends it with a count of the rest,
``... and N more``: as the last element of an array, or after the last entry
of a text. The count is no entry, so masking masks the entries before it and
keeps it as it stands, and a reader of the text can tell how many the list
stood for.
"""

from typing import Optional, Tuple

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
