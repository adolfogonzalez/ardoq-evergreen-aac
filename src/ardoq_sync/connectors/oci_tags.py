"""Which Oracle Cloud tag is believed when a defined tag and a free-form tag
both speak (ADR 0056).

A defined tag is governed: only who may use its namespace can set it. Anyone
who may update a resource can set a free-form tag on it. So for the two things
the estate reads from tags, the owner and the dog-tag, a defined tag that
states a value is read alone, and a free-form tag fills in only where no
defined tag speaks. The OCI source and the Oracle Cloud identity source both
read their tags through here, so one cloud answers one way.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping

from ardoq_sync.models import OWNER_EMAIL_KEYS
from ardoq_sync.utils.dog_tag import names_a_token, read_dog_tag
from ardoq_sync.utils.json_types import is_json_object

# The tags an owner is read from, in a namespace of defined tags or free-form.
OWNER_TAGS = ("Owner", "owner_email")

# Every name under which the sync and the canonical model would read an owner
# from a tag, so an overruled free-form tag can be left out whole.
_OWNER_NAMES = frozenset(key for key in OWNER_EMAIL_KEYS if "." not in key)

TagMaps = List[Mapping[str, Any]]


def namespaces_of(defined: object) -> TagMaps:
    """Each namespace of defined tags, in name order; none when ``defined`` is
    not a mapping of namespaces."""
    if not is_json_object(defined):
        return []
    return [space for _, space in sorted(defined.items()) if is_json_object(space)]


def _owner_in(tags: Mapping[str, Any]) -> str:
    for name in OWNER_TAGS:
        value: object = tags.get(name)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def defined_owner(defined: object) -> str:
    """The owner a defined tag names, from the first namespace by name that
    names one, or nothing."""
    for space in namespaces_of(defined):
        owner = _owner_in(space)
        if owner:
            return owner
    return ""


def owner_of(freeform: object, defined: object) -> str:
    """The owner the tags name: a defined tag's where one states it, else a
    free-form tag's."""
    return defined_owner(defined) or (_owner_in(freeform) if is_json_object(freeform) else "")


def dog_tag_sources(freeform: object, defined: object) -> TagMaps:
    """The tag maps a dog-tag is read from: the defined namespaces alone where
    one carries a dog-tag that holds a token, so a free-form tag can neither
    displace it nor add to it, else the free-form tags where they carry one. A
    defined dog-tag that is empty, or holds delimiters alone, states nothing, as
    an empty owner states none, so the free-form tag then answers; where that
    carries none either, the defined tags are read as they stand. The
    namespaces are read in the order the service gave them, as before."""
    governed: TagMaps = (
        [space for space in defined.values() if is_json_object(space)]
        if is_json_object(defined)
        else []
    )
    if any(names_a_token(space) for space in governed):
        return governed
    free: TagMaps = [freeform] if is_json_object(freeform) else []
    return free if read_dog_tag(*free).present else governed


def without_owner(freeform: Mapping[str, Any]) -> Dict[str, Any]:
    """``freeform`` without the tags an owner is read from. Used where a defined
    tag names the owner: an owner is otherwise read from the first field that
    holds an address, so a defined value that is no address would let the
    free-form tag answer after all."""
    return {name: value for name, value in freeform.items() if name not in _OWNER_NAMES}
