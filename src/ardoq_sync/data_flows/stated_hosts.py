"""The host name a cloud's own record states a resource is reached at (ADR 0083).

Application telemetry names what an application called by a host name. A name
says nothing of whose it is, except where the provider states of one resource
that this is its name: the server name of a managed database, the endpoint of
a storage account. A connector keeps those names on its record, and the data
flow views tie a call to the one record that states the very name called.

``stated_hosts.json`` lists the properties, by source and type. Each is one the
provider documents as the whole host name of that resource. Nothing is worked
out from how a name is built, a name without a domain is never kept, and
neither is a name a person can add to a resource.

The field has no name in Ardoq, so none is sent there. The module reads no
configuration and no network.
"""

import json
import re
from functools import lru_cache
from importlib import resources
from typing import Any, Dict, FrozenSet, List, Mapping, Set, Tuple
from urllib.parse import urlsplit

from ardoq_sync.data_flows.observed import host_name
from ardoq_sync.utils.ip_addresses import canonical_ip
from ardoq_sync.utils.json_types import is_json_array, is_json_object, is_mapping

STATED_HOSTS_FIELD = "stated_host_names"
STATED_HOSTS_FILE = "stated_hosts.json"

MAX_FILE_BYTES = 64 * 1024
MAX_PATHS = 10
_KEYS: FrozenSet[str] = frozenset({"$comment", "sources"})
_SOURCE = re.compile(r"[A-Za-z][A-Za-z0-9]{0,39}")
_TYPE = re.compile(r"[A-Za-z][A-Za-z0-9.:/]{0,127}")
# A key, bare or, where it holds a dot or a slash itself, between quotes; and at
# the end the mark of a property that lists several names.
_KEY = r"(?:[A-Za-z][A-Za-z0-9]{0,63}|'[A-Za-z][A-Za-z0-9./-]{0,127}')"
_PATH = re.compile(rf"{_KEY}(?:\.{_KEY}){{0,4}}(?:\[\])?")
_KEYS_OF_PATH = re.compile(rf"{_KEY}|\[\]")
LISTED = "[]"
MAX_LISTED = 20
MAX_LIST_CHARACTERS = 8 * 1024

HostPaths = Mapping[Tuple[str, str], Tuple[Tuple[str, ...], ...]]


class StatedHostsError(ValueError):
    """The file does not say what it must."""


def _paths(raw: object, where: str) -> Tuple[Tuple[str, ...], ...]:
    if not is_json_array(raw) or not 1 <= len(raw) <= MAX_PATHS:
        raise StatedHostsError(f"{where} must list 1 to {MAX_PATHS} properties.")
    found: List[Tuple[str, ...]] = []
    for item in raw:
        if not isinstance(item, str) or not _PATH.fullmatch(item):
            raise StatedHostsError(f"{where} must hold keys of letters and digits joined by dots.")
        path = tuple(key.strip("'") for key in _KEYS_OF_PATH.findall(item))
        if path in found:
            raise StatedHostsError(f"{where} names a property twice.")
        found.append(path)
    return tuple(found)


def parse_paths(text: str) -> HostPaths:
    """The properties ``text`` lists, by source and lower-cased type, or
    StatedHostsError saying what is wrong with it."""
    if len(text.encode("utf-8")) > MAX_FILE_BYTES:
        raise StatedHostsError(f"The stated host names are larger than {MAX_FILE_BYTES} bytes.")
    try:
        raw: object = json.loads(text)
    except ValueError as error:
        raise StatedHostsError("The stated host names are not valid JSON.") from error
    if not is_json_object(raw) or frozenset(raw) != _KEYS or not is_json_object(raw["sources"]):
        raise StatedHostsError(f"The file must hold exactly {', '.join(sorted(_KEYS))}.")
    found: Dict[Tuple[str, str], Tuple[Tuple[str, ...], ...]] = {}
    for source, types in raw["sources"].items():
        if not _SOURCE.fullmatch(source) or not is_json_object(types) or not types:
            raise StatedHostsError("sources must name each source with the types it lists.")
        for kind, paths in types.items():
            key = (source, kind.lower())
            if not _TYPE.fullmatch(kind) or key in found:
                raise StatedHostsError(f"{source} names a type twice or one that is no type.")
            found[key] = _paths(paths, f"{source}.{kind}")
    return found


@lru_cache(maxsize=1)
def load_paths() -> HostPaths:
    """The properties that ship with the package."""
    text = resources.files(__package__ or "ardoq_sync.data_flows").joinpath(STATED_HOSTS_FILE)
    return parse_paths(text.read_text(encoding="utf-8"))


def stating_sources() -> Tuple[str, ...]:
    """The sources whose records may state a host name, in order."""
    return tuple(sorted({source for source, _ in load_paths()}))


def states_hosts(source: str, resource_type: object) -> bool:
    """Whether ``source`` states a host name of resources of this type."""
    return isinstance(resource_type, str) and (source, resource_type.lower()) in load_paths()


def _host_of(value: object) -> str:
    """The whole host name ``value`` holds, as itself or in an address of a web
    service, or nothing. A name without a domain, and an IP address, is none."""
    text = value.strip() if isinstance(value, str) else ""
    if "://" in text:
        try:
            text = urlsplit(text).hostname or ""
        except ValueError:
            return ""
    name = host_name(text)
    return name if "." in name and not canonical_ip(name) else ""


def _listed(value: object) -> List[object]:
    """The entries of a property that lists names: a list, or the JSON text of one
    as an annotation holds it. Anything else, or a list too long to be one, is none."""
    if isinstance(value, str) and len(value) <= MAX_LIST_CHARACTERS:
        try:
            value = json.loads(value)
        except (ValueError, RecursionError):
            return []
    return list(value) if is_json_array(value) and len(value) <= MAX_LISTED else []


def stated_hosts(source: str, resource_type: object, properties: object) -> List[str]:
    """The host names ``properties``, a resource's own document, states of a
    resource of this type, each once and in order; none for a type not listed."""
    if not isinstance(resource_type, str):
        return []
    found: Set[str] = set()
    for path in load_paths().get((source, resource_type.lower()), ()):
        held: Any = properties
        for key in path:
            if key == LISTED:
                found.update(_host_of(name) for name in _listed(held))
                break
            held = held.get(key) if is_mapping(held) else None
        else:
            found.add(_host_of(held))
    return sorted(found - {""})
