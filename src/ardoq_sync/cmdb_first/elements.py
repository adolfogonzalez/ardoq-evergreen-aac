"""The map of data elements: where each lives in the ServiceNow CMDB, and which
connectors enrich or confirm it (ADR 0045).

The map is one data file, ``data_elements.json`` beside this module. To say
where a data element lives, edit that file; nothing else decides. Each entry
names:

- ``element`` and ``about``: the data element in an architect's words;
- ``home``: ``cmdb`` when the CMDB is its system of record, ``connector`` when
  no CMDB table holds it and a connector is the only source, ``derived`` when
  the sync works it out from what it read;
- ``cmdb``: the tables and fields of a base instance that hold it, each as
  ``table.field``, and ``customColumns``: columns an instance adds for it;
- ``fields``: the names the model carries it under;
- ``enrichedBy``: the connectors that also read it;
- ``enrich``: how a configuration item and the resource discovered for it are
  compared: the item's ``field``, the places ``from`` which the discovered
  resource's value is taken (the first that holds one), whether a disagreement
  is reported (``compare``), whether the value one side holds is offered to the
  side that holds none (``offer``), how two values are compared (``compareAs``:
  ``text``, ``host``, ``serial`` or ``email``) and the words that mean the
  ``same``.

Beside the entries, ``blankValues`` lists the words a system writes where it
holds no value, such as ``unknown``: a field that holds one holds nothing.

The file is read and checked the first time the map is asked for, not when
this module is imported, so a faulty map stops only a run that uses it. An
entry that contradicts itself, or names a connector that is not described,
raises ``DataElementError`` naming the entry.
"""

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Dict, FrozenSet, List, Mapping, Optional, Tuple

from ardoq_sync.source_descriptors import SOURCES
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.serial_numbers import serial_key

MAP_FILE = "data_elements.json"
HOME_CMDB = "cmdb"
HOME_CONNECTOR = "connector"
HOME_DERIVED = "derived"
HOMES: Tuple[str, ...] = (HOME_CMDB, HOME_CONNECTOR, HOME_DERIVED)
HOME_WORDS: Mapping[str, str] = {
    HOME_CMDB: "CMDB",
    HOME_CONNECTOR: "Connector only",
    HOME_DERIVED: "Worked out by the sync",
}
# The node's own name, where every other place is a field of the node.
NAME_PLACE = "name"
AS_TEXT = "text"
AS_HOST = "host"
AS_SERIAL = "serial"
AS_EMAIL = "email"
COMPARED_AS: Tuple[str, ...] = (AS_TEXT, AS_HOST, AS_SERIAL, AS_EMAIL)
MAX_ELEMENTS = 500
MAX_BLANK_VALUES = 200
# "Ann Smith <ann@example.com>" names the address between the brackets.
_ADDRESS = re.compile(r"<([^<>\s]+@[^<>\s]+)>\s*$")


class DataElementError(ValueError):
    """The map of data elements contradicts itself."""


def _host_key(value: str) -> Tuple[str, bool]:
    """A host name's first label, and whether the name is qualified."""
    name = value.strip().lower().rstrip(".")
    label, dot, _ = name.partition(".")
    return label, bool(dot)


def same_host(one: str, other: str) -> bool:
    """Whether two host names name one host: equal without case, or equal in
    their first label when either is written without its domain."""
    a, b = one.strip().lower().rstrip("."), other.strip().lower().rstrip(".")
    if a == b:
        return True
    (a_label, a_qualified), (b_label, b_qualified) = _host_key(a), _host_key(b)
    return a_label == b_label and not (a_qualified and b_qualified)


def _address(value: str) -> str:
    found = _ADDRESS.search(value)
    return (found.group(1) if found else value).strip().lower()


@dataclass(frozen=True)
class Enrichment:
    """How a configuration item's value of one field is compared with the value
    of the resource discovered for it."""

    field: str
    places: Tuple[str, ...]
    compare: bool
    offer: bool
    compared_as: str = AS_TEXT
    same: Tuple[FrozenSet[str], ...] = ()

    def agree(self, one: str, other: str) -> bool:
        """Whether two values say the same: equal without case and outer space, two
        of the words the map says mean the same, or the same host, serial number
        or mail address where the map says the value is one."""
        a, b = one.strip().lower(), other.strip().lower()
        if a == b or any(a in words and b in words for words in self.same):
            return True
        if self.compared_as == AS_HOST:
            return same_host(a, b)
        if self.compared_as == AS_EMAIL:
            return _address(a) == _address(b)
        return False

    def usable(self, value: str) -> bool:
        """Whether ``value`` is one to offer or compare: a serial number a
        hypervisor or a firmware made up names no machine."""
        return self.compared_as != AS_SERIAL or serial_key(value) is not None


@dataclass(frozen=True)
class DataElement:
    name: str
    about: str
    home: str
    cmdb: Tuple[str, ...]
    custom_columns: Tuple[str, ...]
    fields: Tuple[str, ...]
    enriched_by: Tuple[str, ...]
    enrich: Optional[Enrichment]


@dataclass(frozen=True)
class DataElements:
    """The map as loaded: its elements, in the file's order, and the words that
    stand for no value."""

    elements: Tuple[DataElement, ...]
    blank_values: FrozenSet[str] = frozenset()

    @property
    def enriched(self) -> Tuple[Tuple[DataElement, Enrichment], ...]:
        """Each element a configuration item and its resource are compared on."""
        return tuple(
            (element, element.enrich) for element in self.elements if element.enrich is not None
        )

    def carried_fields(self) -> FrozenSet[str]:
        """Every name the model carries a described data element under."""
        return frozenset(field for element in self.elements for field in element.fields)

    def is_blank(self, text: str) -> bool:
        """Whether ``text`` is empty or a word written where no value is held."""
        stripped = text.strip()
        return not stripped or stripped.lower() in self.blank_values


def _texts(entry: Mapping[str, object], key: str, where: str) -> Tuple[str, ...]:
    value: object = entry.get(key, [])
    if not is_json_array(value) or not all(isinstance(item, str) and item for item in value):
        raise DataElementError(f"{where}: {key} must be a list of names")
    return tuple(str(item) for item in value)


def _columns(entry: Mapping[str, object], key: str, where: str) -> Tuple[str, ...]:
    columns = _texts(entry, key, where)
    for column in columns:
        table, separator, field = column.partition(".")
        if not separator or not table or not field or "." in field:
            raise DataElementError(f"{where}: {key} entry {column!r} must be table.field")
    return columns


def _enrichment(entry: Mapping[str, object], where: str) -> Optional[Enrichment]:
    raw: object = entry.get("enrich")
    if raw is None:
        return None
    if not is_json_object(raw):
        raise DataElementError(f"{where}: enrich must be an object")
    field: object = raw.get("field")
    compare: object = raw.get("compare")
    offer: object = raw.get("offer")
    compared_as: object = raw.get("compareAs", AS_TEXT)
    if not isinstance(field, str) or not field:
        raise DataElementError(f"{where}: enrich needs a field")
    if "." in field:
        # The item's value is one of its own fields; only a resource's may be a
        # key of a tag map.
        raise DataElementError(f"{where}: enrich field {field!r} must be a field, not a path")
    if not isinstance(compare, bool) or not isinstance(offer, bool):
        raise DataElementError(f"{where}: enrich needs compare and offer, each true or false")
    if not compare and not offer:
        raise DataElementError(f"{where}: enrich neither compares nor offers")
    if not isinstance(compared_as, str) or compared_as not in COMPARED_AS:
        raise DataElementError(f"{where}: compareAs must be one of {', '.join(COMPARED_AS)}")
    places = _texts(raw, "from", where)
    if not places:
        raise DataElementError(f"{where}: enrich needs at least one place to read from")
    groups: object = raw.get("same", [])
    if not is_json_array(groups):
        raise DataElementError(f"{where}: same must be a list of lists of words")
    same: List[FrozenSet[str]] = []
    for group in groups:
        if not is_json_array(group) or not all(isinstance(word, str) for word in group):
            raise DataElementError(f"{where}: same must be a list of lists of words")
        same.append(frozenset(str(word).strip().lower() for word in group))
    return Enrichment(field, places, compare, offer, compared_as, tuple(same))


def _blank_values(document: Mapping[str, object]) -> FrozenSet[str]:
    raw: object = document.get("blankValues", [])
    if (
        not is_json_array(raw)
        or len(raw) > MAX_BLANK_VALUES
        or not all(isinstance(word, str) and word.strip() for word in raw)
    ):
        raise DataElementError(f"blankValues must be a list of at most {MAX_BLANK_VALUES} words")
    return frozenset(str(word).strip().lower() for word in raw)


def parse(document: object, sources: FrozenSet[str]) -> DataElements:
    """The data elements of ``document``; raises DataElementError on the first
    entry that contradicts itself or names a source outside ``sources``."""
    entries: object = document.get("elements") if is_json_object(document) else None
    if (
        not is_json_object(document)
        or not is_json_array(entries)
        or not entries
        or len(entries) > MAX_ELEMENTS
    ):
        raise DataElementError(f"the map needs between 1 and {MAX_ELEMENTS} elements")
    elements: List[DataElement] = []
    names: Dict[str, None] = {}
    carried: Dict[str, str] = {}
    compared: Dict[str, str] = {}
    for position, entry in enumerate(entries, start=1):
        if not is_json_object(entry):
            raise DataElementError(f"element {position}: must be an object")
        name: object = entry.get("element")
        about: object = entry.get("about")
        home: object = entry.get("home")
        if not isinstance(name, str) or not name.strip():
            raise DataElementError(f"element {position}: needs a name")
        where = f"element {name!r}"
        if name in names:
            raise DataElementError(f"{where}: is described twice")
        names[name] = None
        if not isinstance(about, str) or not about.strip():
            raise DataElementError(f"{where}: needs a sentence about it")
        if not isinstance(home, str) or home not in HOMES:
            raise DataElementError(f"{where}: home must be one of {', '.join(HOMES)}")
        cmdb = _columns(entry, "cmdb", where)
        custom = _columns(entry, "customColumns", where)
        if (home == HOME_CMDB) != bool(cmdb or custom):
            raise DataElementError(
                f"{where}: an element at home in the CMDB names its columns, and no other does"
            )
        fields = _texts(entry, "fields", where)
        for field in fields:
            if field in carried:
                raise DataElementError(f"{where}: {field} is also carried by {carried[field]!r}")
            carried[field] = name
        enriched_by = _texts(entry, "enrichedBy", where)
        unknown = sorted(set(enriched_by) - sources)
        if unknown:
            raise DataElementError(f"{where}: no source is described as {', '.join(unknown)}")
        if home == HOME_CONNECTOR and not enriched_by:
            raise DataElementError(f"{where}: an element only a connector reads names it")
        enrich = _enrichment(entry, where)
        if enrich is not None:
            if home != HOME_CMDB:
                raise DataElementError(f"{where}: only an element at home in the CMDB is enriched")
            if enrich.field in compared:
                raise DataElementError(
                    f"{where}: {enrich.field} is also compared by {compared[enrich.field]!r}"
                )
            compared[enrich.field] = name
        elements.append(
            DataElement(name, about.strip(), home, cmdb, custom, fields, enriched_by, enrich)
        )
    return DataElements(tuple(elements), _blank_values(document))


def read_map(path: Path) -> DataElements:
    """The map in the file at ``path``; DataElementError when it is not JSON or
    contradicts itself."""
    try:
        document: object = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise DataElementError(f"the map {path.name} cannot be read: {type(e).__name__}") from e
    return parse(document, frozenset(source.name for source in SOURCES))


@lru_cache(maxsize=1)
def load() -> DataElements:
    """The packaged map, read and checked once for the process."""
    return read_map(Path(__file__).resolve().parent / MAP_FILE)


def _cell(values: Tuple[str, ...], code: bool = True) -> str:
    return ", ".join(f"`{value}`" if code else value for value in values) or "-"


def table_rows(elements: DataElements) -> List[Tuple[str, str, str, str, str]]:
    """The map as the rows of the published table: data element, where it is at
    home, its CMDB columns, the columns an instance adds, and the connectors that
    enrich it."""
    return [
        (
            element.name,
            HOME_WORDS[element.home],
            _cell(element.cmdb),
            _cell(element.custom_columns),
            _cell(element.enriched_by, code=False),
        )
        for element in elements.elements
    ]
