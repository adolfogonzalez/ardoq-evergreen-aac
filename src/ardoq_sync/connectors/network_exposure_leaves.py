"""The pieces every cloud's exposure leaves are read with (ADR 0049).

Reading a nested document without raising, lists bounded and known to be cut,
and what a rule's sources come to: the whole internet, a private range, or part
of the internet, which nobody works out and which therefore closes nothing.
Pure functions over what a connector already holds; no address is kept.
"""

import ipaddress
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Sequence, Tuple

from ardoq_sync.connectors.network_exposure import ALL_PORTS, ANY_IPV4, ANY_IPV6, MAX_KEYS, key_of
from ardoq_sync.utils.json_types import is_json_array, is_mapping

Leaves = Dict[str, Any]
BOTH_FAMILIES = (ANY_IPV4, ANY_IPV6)
ALL_PORTS_SPAN = (0, 65535)


def leaf_at(document: object, *path: str) -> object:
    current = document
    for name in path:
        if not is_mapping(current):
            return None
        current = current.get(name)
    return current


def leaf_items(value: object, limit: int = MAX_KEYS) -> Sequence[Any]:
    return value[:limit] if is_json_array(value) else ()


def leaf_cut(value: object, limit: int = MAX_KEYS) -> bool:
    """Whether ``value`` holds more than is read of it."""
    return is_json_array(value) and len(value) > limit


def leaf_ids(values: object, *path: str) -> List[str]:
    """The text at ``path`` of each mapping in ``values``, or each text itself."""
    found: List[str] = []
    for value in leaf_items(values):
        text = leaf_at(value, *path) if path else value
        if isinstance(text, str) and text:
            found.append(text)
    return found


def open_rule(protocol: str, ports: str, source: str) -> Dict[str, str]:
    protocol = protocol.lower()
    if protocol in ("", "*", "-1", "all", "any"):
        spec = ALL_PORTS if ports == ALL_PORTS else f"any/{ports}"
    else:
        spec = protocol if ports == ALL_PORTS and protocol == "icmp" else f"{protocol}/{ports}"
    return {"ports": spec, "source": source}


# Ranges no host on the internet sends from: private, shared, loopback and
# link-local. A range inside one of them lets nobody on the internet in.
PRIVATE_RANGES = tuple(
    ipaddress.ip_network(text)
    for text in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "fc00::/7",
        "fe80::/10",
        "::1/128",
    )
)


PRIVATE, PUBLIC, NO_RANGE = "private", "public", ""


def range_reach(text: str) -> str:
    """What a range written as ``text`` covers: the whole of its family, a
    private range, a public one, or nothing when it is no range."""
    try:
        network = ipaddress.ip_network(text.strip(), strict=False)
    except ValueError:
        return NO_RANGE
    if network.prefixlen == 0:
        return ANY_IPV4 if network.version == 4 else ANY_IPV6
    inside = any(
        network.version == own.version and network.subnet_of(own)  # type: ignore[arg-type]
        for own in PRIVATE_RANGES
    )
    return PRIVATE if inside else PUBLIC


@dataclass(frozen=True)
class Sources:
    """What a rule's sources come to: the address families it opens whole, and
    whether another source of it is neither the whole internet nor private."""

    families: Tuple[str, ...] = ()
    narrowed: bool = False


def read_sources(
    values: Iterable[object], internet: Sequence[str] = (), private: Sequence[str] = ()
) -> Sources:
    """Reads a rule's sources. ``internet`` and ``private`` are the words a cloud
    uses for the whole internet and for its own networks. A range of prefix
    length zero is the whole of its family however it is written; any other
    range that is not private, and any word not known, narrows the rule: part of
    the internet may be let in, and how much is not worked out."""
    families: Dict[str, None] = {}
    narrowed = False
    for value in values:
        if value is None:
            continue
        text = key_of(value)
        if not text:
            narrowed = narrowed or not isinstance(value, str)
        elif text in internet:
            families.update(dict.fromkeys(BOTH_FAMILIES))
        elif text in private:
            continue
        else:
            reach = range_reach(text)
            if reach in BOTH_FAMILIES:
                families[reach] = None
            elif reach != PRIVATE:
                narrowed = True
    return Sources(tuple(family for family in BOTH_FAMILIES if family in families), narrowed)
