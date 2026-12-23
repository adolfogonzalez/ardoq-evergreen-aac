"""The Resource Manager tags of a GCP resource, as Cloud Asset search returns them (ADR 0038).

A search result names the tags bound to the resource itself (``tags``) and the tags
in force on it (``effective_tags``), which add those it inherits from its project,
folder or organisation; a tag bound lower replaces an inherited one of the same key.
Both are fields of the page the connector already asks for, so nothing here makes a
request. Keys and values arrive in namespaced form, ``<parent>/<key>`` and
``<parent>/<key>/<value>``; a node carries the short names. An unexpected shape
raises nothing and yields no tag. Network tags are firewall targets and are not read.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Tuple, cast

from ardoq_sync.utils.json_types import is_mapping
from ardoq_sync.utils.text import bounded

# The fields of a search result this module reads; each is a path of the read mask.
SEARCH_FIELDS: Tuple[str, ...] = ("tags", "effective_tags")
# The node fields: every tag in force, by short key, and the keys that are inherited.
TAGS_FIELD = "resource_manager_tags"
INHERITED_FIELD = "resource_manager_tags_inherited"
# A resource takes at most 50 bindings of its own; the same bound again covers what
# it inherits, and bounds what one result can make the sync hold.
MAX_TAGS = 100
MAX_TEXT = 256


@dataclass(frozen=True)
class ResourceTags:
    """The tags in force on one resource: its own, and those it inherits."""

    own: Mapping[str, str] = field(default_factory=lambda: dict[str, str]())
    inherited: Mapping[str, str] = field(default_factory=lambda: dict[str, str]())

    def fields(self) -> Dict[str, Any]:
        """The node fields, or none when the resource has no tag."""
        if not self.own and not self.inherited:
            return {}
        fields: Dict[str, Any] = {TAGS_FIELD: {**self.inherited, **self.own}}
        if self.inherited:
            fields[INHERITED_FIELD] = sorted(self.inherited)
        return fields


def _text(value: object) -> str:
    return bounded(value, MAX_TEXT)


def _short(tag: object) -> Tuple[str, str]:
    """The short key and short value of one tag, or empty text for either."""
    namespaced_key = _text(getattr(tag, "tag_key", None))
    namespaced_value = _text(getattr(tag, "tag_value", None))
    key = namespaced_key.split("/", 1)[1] if "/" in namespaced_key else namespaced_key
    if namespaced_key and namespaced_value.startswith(f"{namespaced_key}/"):
        # A value's short name may hold a slash; the key's namespaced name precedes it.
        return key, namespaced_value[len(namespaced_key) + 1 :]
    return key, namespaced_value.rsplit("/", 1)[-1]


def _sequence(value: object) -> List[object]:
    if isinstance(value, (str, bytes, Mapping)) or not isinstance(value, Iterable):
        return []
    items: List[object] = []
    for item in cast(Iterable[object], value):
        if len(items) >= MAX_TAGS:
            break
        items.append(item)
    return items


def _named(tags: object) -> Dict[str, str]:
    named: Dict[str, str] = {}
    for tag in _sequence(tags):
        key, value = _short(tag)
        if key and value:
            named[key] = value
    return named


def resource_tags(result: object) -> ResourceTags:
    """The tags of one search result. A key bound to the resource itself is its own,
    whatever ``effective_tags`` says of it; every other key in force is inherited."""
    own = _named(getattr(result, "tags", None))
    inherited: Dict[str, str] = {}
    for detail in _sequence(getattr(result, "effective_tags", None)):
        for key, value in _named(getattr(detail, "effective_tags", None)).items():
            if key not in own and len(own) + len(inherited) < MAX_TAGS:
                inherited.setdefault(key, value)
    return ResourceTags(own, inherited)


def _texts(held: object) -> Dict[str, str]:
    if not is_mapping(held):
        return {}
    return {
        _text(key): _text(value)
        for key, value in list(held.items())[:MAX_TAGS]
        if _text(key) and _text(value)
    }


def from_record(record: object) -> ResourceTags:
    """The tags a fetched record holds under ``own`` and ``inherited``."""
    if not is_mapping(record):
        return ResourceTags()
    return ResourceTags(_texts(record.get("own")), _texts(record.get("inherited")))


def as_record(tags: ResourceTags) -> Dict[str, Dict[str, str]]:
    """``tags`` as the plain record ``from_record`` reads."""
    return {"own": dict(tags.own), "inherited": dict(tags.inherited)}
