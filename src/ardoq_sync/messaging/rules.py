"""Reads ``rules.json`` and says, from a resource's own control-plane document,
what a messaging resource is and what it names (ADR 0062).

The rules file is the one place a kind of resource is described: its type as
its source writes it, what it is called, the fields to carry and where the
document holds each, and the other resources the document names. Nothing here
makes a request, and nothing is kept of a document beyond the paths the file
names: no message, key, connection string or schema definition is ever read.

A field is described by a small object:

- ``{"value": "Yes"}``: always that value.
- ``{"path": "a.b"}``: the value at that path; a true or false reads Yes or No.
- ``"map"``: the value read through a table; ``"other"`` is what a value the
  table lacks reads as (empty: nothing), without it the value itself.
- ``"present"``: what any value at the path reads as.
- ``"absent"``: what a missing value reads as; ``"or"``: another description to
  try instead.
- ``"unit"``: ``seconds`` or ``days``, read as hours.
- ``"last"``: the last segment of a path-like value.
- ``{"join": [paths]}``: the values at those paths, joined.
- ``{"flags": {name: path}}``: the names whose path is true, joined.
- ``"parts"``: the value is a list of objects, said as one text the way a
  listing is.

A path that meets a list goes on through each object of the list, so
``policies.name`` is the name of every policy. A part of a listing is a path, or
``{"path", "label", "count"}``: the label is said before the value, and with
``count`` the value is how many things the path holds.
"""

import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from ardoq_sync.messaging.model import (
    CONSUMERS_RECORDED_FIELD,
    DEFAULT_CONSUMER_FIELD,
    DOCUMENT_FIELDS,
    KEYS_FIELD,
    KIND_FIELD,
    LINK_CONSUMES,
    LINK_DEAD_LETTER,
    LINK_ROLES,
    LINK_SOURCE,
    LINKS_FIELD,
    MESSAGING_KINDS,
    MESSAGING_SOURCES,
    MESSAGING_TYPE_ROWS,
    NO,
    NOT_REPORTED,
    NUMBER_FIELDS,
    PARTLY_READ,
    READ,
    READ_STATUS_FIELD,
    ROLE_FIELD,
    ROLES,
    SERVICE_FIELD,
    SUMMARY_FIELDS,
    YES,
)
from ardoq_sync.utils.bounded_lists import joined_within
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.numbers import ascii_number, finite_float
from ardoq_sync.utils.text import bounded, words_within

RULES_FILE = "rules.json"
RULES_VERSION = 1
MAX_TEXT_CHARS = 256
MAX_LIST_ITEMS = 50
MAX_PATH_SEGMENTS = 12
MAX_OR_DEPTH = 4
# A nested document some services hand over as JSON text is read no larger.
MAX_EMBEDDED_JSON_CHARS = 65_536
SECONDS_PER_HOUR = 3600
HOURS_PER_DAY = 24
HOUR_DECIMALS = 2
ROOT_KEY_SEPARATOR = "/~/"
# Where the reader of a namespace's listings says what a record belongs to.
PARENT_PATH = "messagingParent"
ROOT_PATH = "messagingRoot"

# Every consumer of the kind is a resource its own service lists under it.
CONSUMERS_ALL = "all"
# Every consumer is a resource of its own service, and one may be held in
# another project or account, which the read of this one does not list.
CONSUMERS_SCOPE = "scope"
# The control plane names some consumers of the kind and not all.
CONSUMERS_SOME = "some"
_CONSUMERS = (CONSUMERS_ALL, CONSUMERS_SCOPE, CONSUMERS_SOME, "")
_READ_STATUSES = (READ, PARTLY_READ, NOT_REPORTED)
_UNITS = ("seconds", "days")
_FORMATS = ("", "bigquery", "host")
_KEY_CASES = ("", "lower")
_FIELD_KEYS = frozenset(
    {
        "value",
        "path",
        "map",
        "other",
        "present",
        "absent",
        "or",
        "unit",
        "last",
        "join",
        "flags",
        "parts",
    }
)
# A description that says a value outright, or reads flags or joined paths,
# stands alone: nothing beside it would be read.
_ALONE_KEYS = ("value", "flags", "join")
_PART_KEYS = frozenset({"path", "label", "count"})
_TOP_KEYS = frozenset({"version", "sources"})
_SOURCE_KEYS = frozenset({"readStatus", "keyCase", "kinds"})
_KEY_KEYS = frozenset({"path"})
_LIST_BY_KEYS = frozenset({"parents", "model"})
_CHILD_KEYS = frozenset({"path", "notInTiers"})
# The api-version of a request: a date, with or without ``-preview``.
_API_VERSION = re.compile(r"\d{4}-\d{2}-\d{2}(-preview)?", re.ASCII)
# No path or listing of the file may name what holds a key, a connection string,
# a password or a token, nor the request that answers with one: that the
# internals never read a secret is then the parser's to hold, not the file's.
_SECRET_WORDS = (
    "primarykey",
    "secondarykey",
    "accesskey",
    "privatekey",
    "listkeys",
    "regeneratekeys",
    "connectionstring",
    "password",
    "secret",
    "token",
    "credential",
    "saskey",
    "bootstrapserver",
)
# A property named so may hold a person's address, a URL with a token in it or
# a sign-in name. None is read into a field, a name or a listing's text. A link
# may read one only under a guard: as its host alone, or only when the value
# starts as another resource's ID does.
# A property or listing named exactly this holds keys whatever is under it.
_SECRET_SEGMENTS = frozenset({"key", "keys"})
# The listing of shared access rules: read as each rule's name and rights and
# as nothing else, since what else a rule holds is its keys.
_ACCESS_RULES = "authorizationrules"
_ACCESS_RULE_PARTS = ("name", "properties.rights")
_ADDRESS_WORDS = ("endpoint", "url", "username", "passphrase")
_RESOURCE_PREFIXES = ("arn:",)
FORMAT_HOST = "host"
_SUMMARY_KEYS = frozenset({"path", "parts", "notInTiers"})
# The links whose target the judgements of a region read: what a consumer takes
# from, and the dead-letter target a resource names. Only these may say the
# target may be in another region.
_REGION_JUDGED_ROLES = frozenset({LINK_CONSUMES, LINK_SOURCE, LINK_DEAD_LETTER})
_LINK_KEYS = frozenset(
    {
        "role",
        "path",
        "when",
        "inRoot",
        "onlyPrefix",
        "keyOnlyPrefix",
        "prefix",
        "format",
        "anyRegion",
    }
)
_KIND_KEYS = frozenset(
    {
        "type",
        "kind",
        "service",
        "role",
        "consumers",
        "apiVersion",
        "keys",
        "fields",
        "links",
        "children",
        "summaries",
        "defaultNames",
        "namedInRoot",
        "listBy",
        "name",
        "readStatus",
        "identifierPrefix",
        "keptOnlyPrefixed",
    }
)
BIGQUERY_PARTS = 3
_KNOWN_TYPES = frozenset(
    (source, resource_type) for source, resource_type, _ in MESSAGING_TYPE_ROWS
)

FieldSpec = Mapping[str, Any]


@dataclass(frozen=True)
class LinkRule:
    """Another resource a document names, and what it is to this one."""

    role: str
    path: str
    when: str = ""
    in_root: bool = False
    only_prefix: str = ""
    # A value without this prefix is kept as a name and matched to no node: a
    # bare name could be another kind of resource's.
    key_only_prefix: str = ""
    prefix: str = ""
    format: str = ""
    # The resource named may be in another region than the one naming it, as
    # the cloud allows: what an unread kind of it could name is not known under
    # any region's root.
    any_region: bool = False


@dataclass(frozen=True)
class PartRule:
    """One thing said of a row of a listing: the value at a path, or how many
    things the path holds, after a label where it has one."""

    path: str
    label: str = ""
    count: bool = False


@dataclass(frozen=True)
class SummaryRule:
    """A listing under a resource that is said on the resource as one text, and
    the tiers of the resource that lack the listing."""

    path: str
    parts: Tuple[PartRule, ...]
    not_in_tiers: Tuple[str, ...] = ()


@dataclass(frozen=True)
class ChildRule:
    """A listing under a resource, and the tiers of the resource that lack it."""

    path: str
    not_in_tiers: Tuple[str, ...] = ()


@dataclass(frozen=True)
class ListBy:
    """A type that is listed once for each resource of its parent types."""

    parents: Tuple[str, ...]
    model: Mapping[str, str]


@dataclass(frozen=True)
class KindRule:
    """One kind of messaging resource, as ``rules.json`` describes it."""

    source: str
    resource_type: str
    kind: str
    service: str
    role: str
    read_status: str
    key_case: str = ""
    consumers: str = ""
    api_version: str = ""
    keys: Tuple[str, ...] = ()
    fields: Mapping[str, FieldSpec] = field(default_factory=dict[str, FieldSpec])
    links: Tuple[LinkRule, ...] = ()
    children: Tuple[ChildRule, ...] = ()
    summaries: Mapping[str, SummaryRule] = field(default_factory=dict[str, SummaryRule])
    default_names: Tuple[str, ...] = ()
    named_in_root: bool = False
    list_by: Optional[ListBy] = None
    # Where the document says the resource's name, when the inventory's own
    # naming would show its identifier.
    name_path: str = ""
    # A resource the inventory lists under an identifier that does not start so
    # is not one yet: a subscription nobody confirmed has no identifier of its own.
    identifier_prefix: str = ""
    # Properties of the document that are kept on a node only while their value
    # starts as named here: one that may else hold a person's address or a URL
    # with a token in it.
    kept_only_prefixed: Mapping[str, str] = field(default_factory=dict[str, str])


class MessagingRules:
    """Every kind the rules file names, found by source and resource type."""

    def __init__(self, kinds: Sequence[KindRule]) -> None:
        self._kinds: Dict[Tuple[str, str], KindRule] = {}
        for kind in kinds:
            key = (kind.source, kind.resource_type.lower())
            if key in self._kinds:
                raise ConfigurationError(
                    f"Messaging rules name {kind.source} {kind.resource_type} twice."
                )
            self._kinds[key] = kind

    def kinds(self, source: Optional[str] = None) -> Tuple[KindRule, ...]:
        """The kinds of ``source``, or of every source, in the file's order."""
        return tuple(
            kind for kind in self._kinds.values() if source is None or kind.source == source
        )

    def kind(self, source: str, resource_type: object) -> Optional[KindRule]:
        """The rule for a resource type as ``source`` writes it; case is not told
        apart, as Azure writes a type in either."""
        if not isinstance(resource_type, str):
            return None
        return self._kinds.get((source, resource_type.lower()))

    def facts(self, rule: KindRule, document: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
        """The fields a node of ``rule`` carries, from its ``document``; with no
        document, only what the resource is and that its internals were not read."""
        facts: Dict[str, Any] = {
            KIND_FIELD: rule.kind,
            SERVICE_FIELD: rule.service,
            ROLE_FIELD: rule.role,
            READ_STATUS_FIELD: _read_status(rule, document),
        }
        if rule.consumers:
            facts[CONSUMERS_RECORDED_FIELD] = rule.consumers
        if document is None:
            return facts
        for name, spec in rule.fields.items():
            value = _typed(name, evaluate(spec, document))
            if value is not None:
                facts[name] = value
        keys = _keys(rule, document)
        if keys:
            facts[KEYS_FIELD] = keys
        links = _links(rule, document)
        if links:
            facts[LINKS_FIELD] = links
        own_name: object = document.get("name")
        if isinstance(own_name, str) and own_name in rule.default_names:
            facts[DEFAULT_CONSUMER_FIELD] = True
        return facts


def resource_name(rule: KindRule, document: Mapping[str, Any]) -> str:
    """The name ``document`` gives a resource of ``rule``, cut between two
    words (ADR 0068), or nothing where the rule names no property for it, the
    document holds none or its one word is longer than the bound: the caller
    then names the resource as it names any other."""
    if not rule.name_path:
        return ""
    found = walk(document, rule.name_path)
    return words_within(found.strip(), MAX_TEXT_CHARS) if isinstance(found, str) else ""


def name_cut_inside_a_word(rule: KindRule, document: Mapping[str, Any]) -> str:
    """The name releases before ADR 0068 read for a resource of ``rule``: cut
    at the bound, whatever stood there. Only to find the component such a
    release pushed and rename it in place; nothing is written with it."""
    return bounded(walk(document, rule.name_path), MAX_TEXT_CHARS) if rule.name_path else ""


def kept_properties(rule: KindRule, properties: Mapping[str, Any]) -> Dict[str, Any]:
    """``properties`` without those ``rule`` keeps only under a prefix, where
    the value does not start with it."""
    return {
        name: value
        for name, value in properties.items()
        if name not in rule.kept_only_prefixed
        or (isinstance(value, str) and value.startswith(rule.kept_only_prefixed[name]))
    }


def _read_status(rule: KindRule, document: Optional[Mapping[str, Any]]) -> str:
    """Whether the internals of a resource were read: never for a source whose
    inventory answers with no document, and not for a resource without one."""
    if rule.read_status != READ or document is None:
        return NOT_REPORTED
    return READ


def walk(document: object, path: str) -> object:
    """The value at dotted ``path`` of ``document``, or None. A nested document
    held as JSON text is read on the way."""
    current: object = document
    for segment in path.split("."):
        if isinstance(current, str) and current.lstrip().startswith("{"):
            current = _embedded(current)
        if is_json_array(current):
            # Each object of a list is read on; anything else in it is passed over.
            current = [
                item[segment]
                for item in current[:MAX_LIST_ITEMS]
                if is_json_object(item) and segment in item
            ]
            continue
        if not is_json_object(current):
            return None
        current = current.get(segment)
    return current


def _embedded(text: str) -> object:
    if len(text) > MAX_EMBEDDED_JSON_CHARS:
        return None
    try:
        parsed: object = json.loads(text)
    except (ValueError, RecursionError):
        # Not a document, or one nested deeper than any policy is.
        return None
    return parsed


def _missing(value: object) -> bool:
    return value is None or value == "" or value == [] or value == {}


def _scalar(value: object) -> object:
    """A value as a field holds it: Yes or No, a number, or bounded text. A
    text is cut between two words, and a list between two entries, where it
    ends with the count of those left out (ADR 0067)."""
    if isinstance(value, bool):
        return YES if value else NO
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, str):
        return words_within(value.strip(), MAX_TEXT_CHARS)
    if is_json_array(value):
        texts = (str(item).strip() for item in value if isinstance(item, (str, int)))
        # An entry that is nothing but space is no entry.
        return joined_within(sorted(filter(None, texts)), MAX_TEXT_CHARS, most=MAX_LIST_ITEMS)
    return None


def evaluate(spec: FieldSpec, document: Mapping[str, Any], depth: int = 0) -> object:
    """What ``spec`` reads from ``document``; None for nothing."""
    if "value" in spec:
        return spec["value"]
    if "flags" in spec:
        flags: Mapping[str, str] = spec["flags"]
        named = [name for name, path in flags.items() if walk(document, path) is True]
        return joined_within(named, MAX_TEXT_CHARS)
    if "join" in spec:
        paths: Sequence[str] = spec["join"]
        parts = [_scalar(walk(document, path)) for path in paths]
        # Each part is whole; the field is cut once, between two of them.
        return joined_within([str(part) for part in parts if not _missing(part)], MAX_TEXT_CHARS)
    found = walk(document, str(spec["path"]))
    if "parts" in spec:
        rows = [row for row in found if is_json_object(row)] if is_json_array(found) else []
        # A listing in a field is cut once, between two rows, at a field's limit.
        listed = SummaryRule("", _part_rules(spec["parts"], "a field"))
        return summary_text(listed, rows, MAX_TEXT_CHARS)
    if _missing(found):
        if "or" in spec and depth < MAX_OR_DEPTH:
            return evaluate(spec["or"], document, depth + 1)
        return spec.get("absent")
    if "present" in spec:
        return spec["present"]
    value = _scalar(found)
    if "map" in spec:
        table: Mapping[str, str] = spec["map"]
        text = str(value)
        if text in table:
            return table[text]
        if "other" in spec:
            return spec["other"]
        return value
    if "unit" in spec:
        return _hours(value, str(spec["unit"]))
    if spec.get("last") and isinstance(value, str):
        return value.rstrip("/").rsplit("/", 1)[-1]
    return value


def _hours(value: object, unit: str) -> Optional[float]:
    """A duration as hours: a number, or the seconds text ``"86400s"``. None
    for what is no finite number of zero or more."""
    number: Optional[float]
    if isinstance(value, str):
        number = ascii_number(value.removesuffix("s"))
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        number = finite_float(value)
    else:
        return None
    if number is None or number < 0:
        return None
    hours = number / SECONDS_PER_HOUR if unit == "seconds" else number * HOURS_PER_DAY
    return round(hours, HOUR_DECIMALS)


def _typed(name: str, value: object) -> object:
    """``value`` as the field ``name`` holds it: a number for a number field,
    whole where it is whole, and text for any other; None for nothing."""
    if _missing(value):
        return None
    if name not in NUMBER_FIELDS:
        return _words(str(value))
    if isinstance(value, str):
        # A 64-bit number comes as text from an API that speaks protobuf's JSON.
        value = ascii_number(value)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = finite_float(value)
    if number is None:
        return None
    return int(value) if number.is_integer() else value


def _words(text: str) -> Optional[str]:
    """``text`` as a field holds it: cut between two words where it is longer
    than is kept; None when its first word is longer (ADR 0067). A list or a
    listing reaches here already cut between two entries, and is not cut
    again."""
    return words_within(text, MAX_TEXT_CHARS) or None


def _cased(rule: KindRule, key: str) -> str:
    return key.lower() if rule.key_case == "lower" else key


def _root_key(rule: KindRule, document: Mapping[str, Any], name: str) -> str:
    root = document.get(ROOT_PATH)
    if not isinstance(root, str) or not root or not name:
        return ""
    return _cased(rule, f"{root}{ROOT_KEY_SEPARATOR}{name}")


def _keys(rule: KindRule, document: Mapping[str, Any]) -> List[str]:
    """The names other documents know this resource by."""
    keys: List[str] = []
    for path in rule.keys:
        value = walk(document, path)
        if isinstance(value, str) and value.strip():
            keys.append(_cased(rule, value.strip()))
    if rule.named_in_root:
        name = document.get("name")
        key = _root_key(rule, document, name if isinstance(name, str) else "")
        if key:
            keys.append(key)
    return keys


def _bigquery_parts(table: str) -> Optional[Tuple[str, str, str]]:
    """Project, dataset and table of ``project.dataset.table``, or of the older
    ``project:dataset.table``; a project may itself hold a domain and a colon."""
    parts = table.rsplit(".", BIGQUERY_PARTS - 1)
    if len(parts) == BIGQUERY_PARTS and all(parts) and not any(":" in p for p in parts[1:]):
        return parts[0], parts[1], parts[2]
    project, _, rest = table.rpartition(":")
    dataset, _, name = rest.partition(".")
    if project and dataset and name and "." not in name:
        return project, dataset, name
    return None


def _bigquery_link(table: str) -> Tuple[str, str]:
    """The key and the shown name of a BigQuery table. The table is shown by its
    resource path, as Cloud Asset Inventory names it, so a masked environment's
    text masking finds its project as it does in any other Google Cloud path."""
    parts = _bigquery_parts(table)
    if parts is None:
        return "", ""
    path = "projects/{}/datasets/{}/tables/{}".format(*parts)
    return f"//bigquery.googleapis.com/{path}", _short(path)


def _host(url: str) -> str:
    """The host of ``url`` alone: a push endpoint's path and query may hold a token."""
    try:
        return (urlsplit(url).hostname or "")[:MAX_TEXT_CHARS]
    except ValueError:
        return ""


def _entity(value: str) -> str:
    """The name of an entity of the same namespace. Resource Manager documents
    it as a name; were it given as the entity's URL, its path is the name, and
    no host or query is kept."""
    if "://" not in value:
        return value
    try:
        return urlsplit(value).path.strip("/")
    except ValueError:
        return ""


def _short(value: str) -> str:
    """A name to show for a target the tree does not hold."""
    return value[:MAX_TEXT_CHARS]


def _link(rule: KindRule, link: LinkRule, document: Mapping[str, Any], value: str) -> List[str]:
    """One link as ``[role, key, shown]``; an empty key names no node."""
    if link.format == FORMAT_HOST:
        return [link.role, "", _host(value)]
    if link.format == "bigquery":
        return [link.role, *_bigquery_link(value)]
    if link.in_root:
        name = _entity(value)
        return [link.role, _root_key(rule, document, name), _short(name)]
    if link.key_only_prefix and not value.startswith(link.key_only_prefix):
        return [link.role, "", _short(value)]
    return [link.role, _cased(rule, f"{link.prefix}{value}"), _short(value)]


def _links(rule: KindRule, document: Mapping[str, Any]) -> List[List[str]]:
    links: List[List[str]] = []
    for link in rule.links:
        if link.when and walk(document, link.when) is not True:
            continue
        found = walk(document, link.path)
        values = found if is_json_array(found) else [found]
        for value in values[:MAX_LIST_ITEMS]:
            if not isinstance(value, str) or not value.strip():
                continue
            text = value.strip()
            if link.only_prefix and not text.startswith(link.only_prefix):
                continue
            made = _link(rule, link, document, text)
            if made[1] or made[2]:
                links.append(made)
    return links


def summary_text(
    rule: SummaryRule, rows: Sequence[Mapping[str, Any]], limit: int = MAX_TEXT_CHARS * 2
) -> str:
    """The rows of a listing as one text: each ``first (rest, rest)``, in order
    of name. Only the parts the rule names are read from a row, and only the
    first rows are read at all, so the work is bounded; every row past them is
    counted with the rows left out, unread (ADR 0067). Where the rows read
    show nothing the listing is empty, as it was: a count alone would list
    nothing."""
    entries: List[str] = []
    for row in rows[:MAX_LIST_ITEMS]:
        shown: List[str] = []
        for part in rule.parts:
            found = walk(row, part.path)
            value = (len(found) if is_json_array(found) else 0) if part.count else _scalar(found)
            if _missing(value):
                continue
            text = str(value)
            text = text.rstrip("/").rsplit("/", 1)[-1] if text.startswith("/") else text
            shown.append(f"{part.label}: {text}" if part.label else text)
        if shown:
            rest = f" ({'; '.join(shown[1:])})" if len(shown) > 1 else ""
            entries.append(f"{shown[0]}{rest}")
    if not entries:
        return ""
    return joined_within(sorted(entries), limit, beyond=max(0, len(rows) - MAX_LIST_ITEMS))


def _text(value: object, what: str, allow_empty: bool = False) -> str:
    if not isinstance(value, str) or (not value and not allow_empty):
        raise ConfigurationError(f"Messaging rules: {what} must be text.")
    if len(value) > MAX_TEXT_CHARS:
        raise ConfigurationError(f"Messaging rules: {what} is too long.")
    return value


def _path(value: object, what: str, guarded: bool = False) -> str:
    """A dotted path of the file. One that ends in a property that may hold an
    address is refused unless what reads it is ``guarded``."""
    path = _text(value, what)
    segments = path.split(".")
    if len(segments) > MAX_PATH_SEGMENTS or not all(segments):
        raise ConfigurationError(f"Messaging rules: {what} is not a dotted path.")
    for segment in segments:
        _no_secret(segment, what)
    if not guarded and _names_an_address(path):
        raise ConfigurationError(f"Messaging rules: {what} reads an address without a guard.")
    return path


def _names_an_address(path: str) -> bool:
    return path.rsplit(".", 1)[-1].lower().endswith(_ADDRESS_WORDS)


def _no_secret(segment: str, what: str, access_rules: bool = False) -> None:
    """Refuses a segment named like a secret however it is written: in any
    case, with or without ``_``, ``-`` and spaces, and in ASCII alone, so that
    no letter of another alphabet stands in for one of these. The listing of
    access rules is refused too unless ``access_rules`` allows it."""
    lowered = segment.lower().replace("_", "").replace("-", "").replace(" ", "")
    if (
        not segment.isascii()
        or lowered in _SECRET_SEGMENTS
        or (lowered == _ACCESS_RULES and not access_rules)
        or any(word in lowered for word in _SECRET_WORDS)
    ):
        raise ConfigurationError(f"Messaging rules: {what} names what may hold a secret.")


def _flag(value: Mapping[str, Any], key: str, what: str) -> bool:
    """A true or false of the file; anything else under ``key`` is refused."""
    held: object = value.get(key, False)
    if not isinstance(held, bool):
        article = "an" if key[:1].lower() in "aeiou" else "a"
        raise ConfigurationError(
            f"Messaging rules: {what} has {article} {key} that is not true or false."
        )
    return held


def _texts(value: object, what: str) -> Tuple[str, ...]:
    if not is_json_array(value) or len(value) > MAX_LIST_ITEMS:
        raise ConfigurationError(f"Messaging rules: {what} must be a short list.")
    return tuple(_text(item, what) for item in value)


def _field_spec(value: object, what: str, depth: int = 0) -> FieldSpec:
    if not is_json_object(value) or not value or set(value) - _FIELD_KEYS:
        raise ConfigurationError(f"Messaging rules: {what} is not a field description.")
    if len(value) > 1 and any(key in value for key in _ALONE_KEYS):
        raise ConfigurationError(f"Messaging rules: {what} describes a field in two ways.")
    _flag(value, "last", what)
    if "value" in value:
        _text(value["value"], what)
        return value
    if "flags" in value:
        flags = value["flags"]
        if not is_json_object(flags) or not flags:
            raise ConfigurationError(f"Messaging rules: {what} names no flag.")
        for name, path in flags.items():
            _text(name, what)
            _path(path, what)
        return value
    if "join" in value:
        for path in _texts(value["join"], what):
            _path(path, what)
        return value
    # A description with ``present`` says that word and never the value read.
    _path(value.get("path"), what, guarded="present" in value and "parts" not in value)
    if "parts" in value:
        _part_rules(value["parts"], what)
    table = value.get("map", {})
    if not is_json_object(table) or not all(isinstance(v, str) for v in table.values()):
        raise ConfigurationError(f"Messaging rules: {what} has a map that is not text to text.")
    for key in ("other", "present", "absent"):
        if key in value:
            _text(value[key], what, allow_empty=key == "other")
    if value.get("unit", _UNITS[0]) not in _UNITS:
        raise ConfigurationError(f"Messaging rules: {what} has an unknown unit.")
    if "or" in value:
        if depth >= MAX_OR_DEPTH:
            raise ConfigurationError(f"Messaging rules: {what} nests too deep.")
        _field_spec(value["or"], what, depth + 1)
    return value


def _link_rule(value: object, what: str) -> LinkRule:
    if not is_json_object(value) or set(value) - _LINK_KEYS:
        raise ConfigurationError(f"Messaging rules: {what} is not a link description.")
    role = _text(value.get("role"), what)
    if role not in LINK_ROLES:
        raise ConfigurationError(f"Messaging rules: {what} has the unknown role {role!r}.")
    link_format = _text(value.get("format", ""), what, allow_empty=True)
    if link_format not in _FORMATS:
        raise ConfigurationError(f"Messaging rules: {what} has an unknown format.")
    only_prefix = _text(value.get("onlyPrefix", ""), what, allow_empty=True)
    any_region = _flag(value, "anyRegion", what)
    if any_region and role not in _REGION_JUDGED_ROLES:
        raise ConfigurationError(
            f"Messaging rules: {what} has an anyRegion on a {role} link, which no "
            "judgement reads; only a link a consumer takes by or a dead-letter target "
            "is named by may carry one."
        )
    return LinkRule(
        role=role,
        path=_path(
            value.get("path"),
            what,
            guarded=link_format == FORMAT_HOST or only_prefix in _RESOURCE_PREFIXES,
        ),
        when=_path(value["when"], what) if "when" in value else "",
        in_root=_flag(value, "inRoot", what),
        only_prefix=only_prefix,
        key_only_prefix=_text(value.get("keyOnlyPrefix", ""), what, allow_empty=True),
        prefix=_text(value.get("prefix", ""), what, allow_empty=True),
        format=link_format,
        any_region=any_region,
    )


def _summaries(value: object, what: str) -> Dict[str, SummaryRule]:
    if not is_json_object(value):
        raise ConfigurationError(f"Messaging rules: {what} has summaries that are no object.")
    made: Dict[str, SummaryRule] = {}
    for name, spec in value.items():
        if name not in SUMMARY_FIELDS or not is_json_object(spec) or set(spec) - _SUMMARY_KEYS:
            raise ConfigurationError(f"Messaging rules: {what} summarises no known field.")
        listing = _segment(spec.get("path"), what, access_rules=True)
        parts = _part_rules(spec.get("parts"), what)
        if listing.lower() == _ACCESS_RULES and parts != tuple(
            PartRule(path) for path in _ACCESS_RULE_PARTS
        ):
            raise ConfigurationError(
                f"Messaging rules: {what} reads more of an access rule than its name and rights."
            )
        made[name] = SummaryRule(listing, parts, _texts(spec.get("notInTiers", []), what))
    return made


def _part_rules(value: object, what: str) -> Tuple[PartRule, ...]:
    """The parts of a listing's text: each a path, or a path with a label."""
    if not is_json_array(value) or not value or len(value) > MAX_LIST_ITEMS:
        raise ConfigurationError(f"Messaging rules: {what} summarises nothing.")
    parts: List[PartRule] = []
    for part in value:
        if not is_json_object(part):
            parts.append(PartRule(_path(part, what)))
            continue
        if set(part) - _PART_KEYS:
            raise ConfigurationError(f"Messaging rules: {what} has an unknown part key.")
        parts.append(
            PartRule(
                _path(part.get("path"), what),
                _label(part.get("label", ""), what),
                _flag(part, "count", what),
            )
        )
    return tuple(parts)


def _label(value: object, what: str) -> str:
    """What a part's value is said after: words that name no secret, so that a
    label never presents what follows it as one."""
    label = _text(value, what, allow_empty=True)
    _no_secret(label, what)
    return label


def _segment(value: object, what: str, access_rules: bool = False) -> str:
    """One segment of a request path: letters and digits alone."""
    segment = _text(value, what)
    if not segment.isascii() or not segment.isalnum():
        raise ConfigurationError(f"Messaging rules: {what} names a listing that is no word.")
    _no_secret(segment, what, access_rules)
    return segment


def _children(value: object, what: str) -> Tuple[ChildRule, ...]:
    """Each listing under a kind: its name, or its name with the tiers that lack it."""
    if not is_json_array(value) or len(value) > MAX_LIST_ITEMS:
        raise ConfigurationError(f"Messaging rules: {what} has children that are no short list.")
    children: List[ChildRule] = []
    for child in value:
        if is_json_object(child):
            if set(child) - _CHILD_KEYS:
                raise ConfigurationError(f"Messaging rules: {what} has an unknown child key.")
            children.append(
                ChildRule(
                    _segment(child.get("path"), what), _texts(child.get("notInTiers", []), what)
                )
            )
        else:
            children.append(ChildRule(_segment(child, what)))
    return tuple(children)


def _list_by(value: object, what: str) -> Optional[ListBy]:
    if value is None:
        return None
    if (
        not is_json_object(value)
        or set(value) - _LIST_BY_KEYS
        or not is_json_object(value.get("model"))
    ):
        raise ConfigurationError(f"Messaging rules: {what} has a listing that is no object.")
    model = {_text(k, what): _path(v, what) for k, v in value["model"].items()}
    parents = _texts(value.get("parents"), what)
    if not parents or not model:
        raise ConfigurationError(f"Messaging rules: {what} is listed by nothing.")
    return ListBy(parents, model)


def _kind_rule(source: str, defaults: Mapping[str, Any], value: object) -> KindRule:
    if not is_json_object(value) or set(value) - _KIND_KEYS:
        raise ConfigurationError(f"Messaging rules: a kind of {source} is not a kind description.")
    resource_type = _text(value.get("type"), f"a type of {source}")
    if (source, resource_type) not in _KNOWN_TYPES:
        raise ConfigurationError(f"Messaging rules: {source} has a type the model does not name.")
    what = f"{source} {resource_type}"
    kind = _text(value.get("kind"), what)
    if kind not in MESSAGING_KINDS:
        raise ConfigurationError(f"Messaging rules: {what} is called by no known kind.")
    api_version = _text(value.get("apiVersion", ""), what, allow_empty=True)
    if api_version and not _API_VERSION.fullmatch(api_version):
        raise ConfigurationError(f"Messaging rules: {what} has an api-version that is no date.")
    role = _text(value.get("role"), what)
    consumers = _text(value.get("consumers", ""), what, allow_empty=True)
    if role not in ROLES or consumers not in _CONSUMERS:
        raise ConfigurationError(f"Messaging rules: {what} has an unknown role or consumers.")
    fields = value.get("fields", {})
    if not is_json_object(fields) or set(fields) - set(DOCUMENT_FIELDS):
        raise ConfigurationError(f"Messaging rules: {what} fills a field that is not a document's.")
    links = value.get("links", [])
    if not is_json_array(links) or len(links) > MAX_LIST_ITEMS:
        raise ConfigurationError(f"Messaging rules: {what} has links that are no short list.")
    keys = value.get("keys", [])
    if not is_json_array(keys) or not all(
        is_json_object(key) and frozenset(key) == _KEY_KEYS for key in keys
    ):
        raise ConfigurationError(f"Messaging rules: {what} has keys that are no list of paths.")
    kept = value.get("keptOnlyPrefixed", {})
    if not is_json_object(kept) or set(kept.values()) - set(_RESOURCE_PREFIXES):
        raise ConfigurationError(f"Messaging rules: {what} keeps properties by no known prefix.")
    made_links = tuple(_link_rule(link, what) for link in links)
    for link in made_links:
        # A property of the document itself is kept on the node with the
        # document's other plain properties, so the guard of the link that
        # reads it must hold there too.
        if (
            "." not in link.path
            and _names_an_address(link.path)
            and link.format != FORMAT_HOST
            and kept.get(link.path) != link.only_prefix
        ):
            raise ConfigurationError(
                f"Messaging rules: {what} would keep {link.path} whatever it holds."
            )
    return KindRule(
        source=source,
        resource_type=resource_type,
        kind=kind,
        service=_text(value.get("service"), what),
        role=role,
        read_status=_read_status_of(value.get("readStatus", defaults["readStatus"]), what),
        key_case=str(defaults.get("keyCase", "")),
        consumers=consumers,
        api_version=api_version,
        keys=tuple(_path(key.get("path"), what) for key in keys if is_json_object(key)),
        fields={name: _field_spec(spec, f"{what} {name}") for name, spec in fields.items()},
        links=made_links,
        children=_children(value.get("children", []), what),
        summaries=_summaries(value.get("summaries", {}), what),
        default_names=_texts(value.get("defaultNames", []), what),
        named_in_root=_flag(value, "namedInRoot", what),
        list_by=_list_by(value.get("listBy"), what),
        name_path=_path(value["name"], what) if "name" in value else "",
        identifier_prefix=_text(value.get("identifierPrefix", ""), what, allow_empty=True),
        kept_only_prefixed={_text(k, what): _text(v, what) for k, v in kept.items()},
    )


def _read_status_of(value: object, what: str) -> str:
    if value not in _READ_STATUSES:
        raise ConfigurationError(f"Messaging rules: {what} has an unknown read status.")
    return str(value)


def parse_rules(document: object) -> MessagingRules:
    """The rules ``document`` holds; anything it should not hold is refused."""
    if (
        not is_json_object(document)
        or set(document) - _TOP_KEYS
        or document.get("version") != RULES_VERSION
    ):
        raise ConfigurationError(f"Messaging rules must be version {RULES_VERSION}.")
    sources = document.get("sources")
    if not is_json_object(sources) or set(sources) - set(MESSAGING_SOURCES):
        raise ConfigurationError("Messaging rules name a source that holds no messaging.")
    kinds: List[KindRule] = []
    for source, defaults in sources.items():
        if (
            not is_json_object(defaults)
            or set(defaults) - _SOURCE_KEYS
            or not is_json_array(defaults.get("kinds"))
        ):
            raise ConfigurationError(f"Messaging rules: {source} lists no kinds.")
        if (
            defaults.get("readStatus") not in _READ_STATUSES
            or defaults.get("keyCase", "") not in _KEY_CASES
        ):
            raise ConfigurationError(f"Messaging rules: {source} has an unknown default.")
        kinds.extend(_kind_rule(source, defaults, kind) for kind in defaults["kinds"])
    return MessagingRules(kinds)


@lru_cache(maxsize=1)
def default_rules() -> MessagingRules:
    """The packaged rules, read once."""
    text = resources.files("ardoq_sync.messaging").joinpath(RULES_FILE).read_text("utf-8")
    try:
        document: object = json.loads(text)
    except ValueError as e:
        raise ConfigurationError("The packaged messaging rules are not JSON.") from e
    return parse_rules(document)
