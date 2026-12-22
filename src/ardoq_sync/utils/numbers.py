"""Numbers read from text that came from outside the process.

``str.isdigit`` is true of characters ``int`` cannot read (a superscript two),
and ``int`` reads digits of other scripts and refuses a text of several thousand
digits. A check with the one and a conversion with the other therefore raises
on input an outside system chose. ``float`` and ``Decimal`` read more still:
``nan``, ``inf``, an underscore between digits and the digits of every script.
These functions are the one place in the package that decides what a number in
text is: the ASCII digits ``0`` to ``9`` for a whole number, and for a number
with a fraction every ordinary way to write one with them (a sign, a point, an
exponent, space about it) and nothing else.
``tests/test_source_hygiene.py`` fails on ``isdigit``, ``isnumeric`` or
``isdecimal`` anywhere else in ``src/`` or ``scripts/``, and on a pattern that
matches digits with ``\\d`` and no ``re.ASCII``. The bootstrap, which runs
without the package, keeps a copy of ``ascii_int`` that a test holds to this
one.
"""

import math
import re
from decimal import Decimal
from typing import Optional, Union

# The longest text read as a number: every such number fits in a signed 64-bit
# integer, so nothing downstream overflows a column, a float or a comparison.
MAX_DIGITS = 18
# The longest text read as a number with a fraction, the space about it aside:
# no amount, measure or duration a source writes comes near it.
MAX_NUMBER_CHARS = 64
_NUMBER = re.compile(r"[+-]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?")


def is_ascii_digits(text: str) -> bool:
    """Whether ``text`` is one or more of the digits ``0`` to ``9`` and nothing
    else, of any length: an identifier written in digits has no bound."""
    return text.isascii() and text.isdigit()


def ascii_int(text: str, max_digits: int = MAX_DIGITS) -> Optional[int]:
    """``text`` as a whole number, or None when it is anything but one to
    ``max_digits`` ASCII digits: no sign, no space, no separator. Leading zeros
    are read, as ``int`` reads them."""
    if len(text) > max_digits or not is_ascii_digits(text):
        return None
    return int(text)


def ascii_digits_exceed(text: str, limit: int) -> bool:
    """Whether ``text`` is ASCII digits that state a number greater than
    ``limit``, whatever its length: a declared size is judged without being
    read as a number when it has more digits than one is read from, since it
    is then more than any ``limit`` below ten to the eighteenth. Leading zeros
    count for nothing. False for text that is no number."""
    if not is_ascii_digits(text):
        return False
    number = ascii_int(text.lstrip("0") or "0")
    return number is None or number > limit


def _stated(text: str, max_chars: int) -> Optional[float]:
    """The float ``text`` states, an infinity for a number too large for one,
    or None for text that is no number. ``float`` decides and converts: the
    space a number may have about it is the space ``float`` takes off, no more
    (the four separators U+001C to U+001F are space to ``str.strip`` and none
    to ``float``). What ``float`` reads and no source means as a number is
    then refused by its form."""
    try:
        number = float(text)
    except ValueError:
        return None
    body = text.strip()
    if len(body) > max_chars or _NUMBER.fullmatch(body) is None:
        return None
    return number


def is_ascii_number(text: str, max_chars: int = MAX_NUMBER_CHARS) -> bool:
    """Whether ``text`` is a number as a person or a program ordinarily writes
    one, in ASCII: at most one sign, digits with at most one point among,
    before or after them (``5``, ``5.``, ``.5``, ``+5.25``) and, at most, an
    exponent (``1e-5``, ``8.4E4``), with at most ``max_chars`` characters. It
    is what ``float`` and ``Decimal`` read, less what no source means as a
    number: ``nan``, ``inf`` and ``Infinity``, an underscore between digits,
    the digits of another script and a text longer than any amount, measure or
    duration. A number too large for a float is one here.

    Two rules of space. A place that converted the text as it came hands
    it as it came, to this function or to ``ascii_number``, and the space
    ``float`` takes off is taken off: a messaging retention and number field,
    a masked cost, the wait of the acceptance check and a figure a store
    answers (``number_of``). A place that took the space off with ``str.strip`` before it
    converted still does, and hands what is left: the FinOps coverage and
    amount, the ServiceNow amount, the scorecard's number and the backfill
    script's comparison."""
    return _stated(text, max_chars) is not None


def ascii_number(text: str, max_chars: int = MAX_NUMBER_CHARS) -> Optional[float]:
    """``text`` as a float, or None when it is no number (``is_ascii_number``)
    or states one too large for a float, which ``float`` reads as an
    infinity. What is returned is always finite, and nothing raises."""
    number = _stated(text, max_chars)
    return None if number is None else finite_float(number)


def finite_float(value: Union[int, float]) -> Optional[float]:
    """``value`` as a float, or None when it is NaN, an infinity or a whole
    number too large for one: a JSON document may hold each of them, and
    ``float`` raises ``OverflowError`` on the last."""
    try:
        number = float(value)
    except OverflowError:
        return None
    return number if math.isfinite(number) else None


def number_of(value: object) -> Optional[float]:
    """A value a store answered for a number column, as a finite float, or
    None. A statement's JSON result gives every value as text and a driver
    gives a number of its own type, so text is read by ``ascii_number``, as
    it came, and an ``int``, a ``float`` or a ``Decimal`` by ``finite_float``.
    Anything else is no number: a flag, bytes, a list, nothing at all, and
    an object only ``float`` could read. A driver that answers scalar types
    of its own (numpy, pyarrow) needs them added here first."""
    if isinstance(value, str):
        return ascii_number(value)
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return finite_float(value)
    if isinstance(value, Decimal):
        return finite_float(float(value)) if value.is_finite() else None
    return None


def required_number(value: object, what: str) -> float:
    """``number_of(value)`` where a number has to be there: a figure the
    engine's own statement computed. ``ValueError`` names ``what`` and never
    the value, as ``float`` raised it for text that is no number."""
    number = number_of(value)
    if number is None:
        raise ValueError(f"{what} is not a finite number")
    return number
