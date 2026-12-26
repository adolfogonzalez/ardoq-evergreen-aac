"""One writing for an IP address, so two sources that hold the same address
compare equal.

A CMDB writes an address as a person typed it and a dependency export as a
tool printed it: ``2001:DB8::1`` and ``2001:0db8:0:0:0:0:0:1`` are one address,
and so are ``010.001.001.001`` and ``10.1.1.1`` to the people who fill a CMDB.
Whatever joins on an address joins on this form.
"""

import ipaddress
import re
from typing import Sequence, Tuple

MAX_ADDRESS_LENGTH = 64
# The zeros a person pads an octet with. The standard library refuses them,
# because some tools read a padded octet as octal; a CMDB never means that.
_PADDING = re.compile(r"(^|\.)0+(?=[0-9])")
_DOTTED = re.compile(r"[0-9]{1,6}(\.[0-9]{1,6}){3}")


_GROUPS = 8
_MAPPED_PREFIX = "::ffff:"


def _dotted(packed: bytes) -> str:
    return ".".join(str(octet) for octet in packed)


def _longest_zero_run(groups: Sequence[int]) -> Tuple[int, int]:
    """Where the longest run of two or more zero groups starts and how long it
    is, the first of two that are equal; a length of 0 where there is none."""
    best_start, best_length, start = 0, 0, -1
    for place, group in enumerate([*groups, 1]):
        if group == 0:
            start = place if start < 0 else start
            continue
        if start >= 0 and place - start > max(best_length, 1):
            best_start, best_length = start, place - start
        start = -1
    return best_start, best_length


def _ipv6(address: ipaddress.IPv6Address) -> str:
    """The address as RFC 5952 writes it, built here: what ``str`` gives an
    IPv4-mapped address differs between the versions of Python this runs on."""
    zone = f"%{address.scope_id.lower()}" if address.scope_id else ""
    packed = address.packed
    if address.ipv4_mapped is not None:
        return f"{_MAPPED_PREFIX}{_dotted(packed[-4:])}{zone}"
    groups = [int.from_bytes(packed[place : place + 2], "big") for place in range(0, 16, 2)]
    start, length = _longest_zero_run(groups)
    if not length:
        return ":".join(f"{group:x}" for group in groups) + zone
    head = ":".join(f"{group:x}" for group in groups[:start])
    tail = ":".join(f"{group:x}" for group in groups[start + length :])
    return f"{head}::{tail}{zone}"


def canonical_ip(value: object) -> str:
    """``value`` as an IP address in its canonical writing: an IPv4 address
    without padding; an IPv6 address compressed and in lower case, its zone
    in lower case too, and one that maps an IPv4 address with that address
    dotted (``::ffff:10.1.1.1``). The text is the same on every version of
    Python. Nothing for what is not one address, a list of addresses
    included."""
    if not isinstance(value, str):
        return ""
    text = value.strip()
    if not text or len(text) > MAX_ADDRESS_LENGTH:
        return ""
    if _DOTTED.fullmatch(text):
        text = _PADDING.sub(r"\1", text)
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return ""
    if isinstance(address, ipaddress.IPv4Address):
        return _dotted(address.packed)
    return _ipv6(address)
