"""The mapping file of a declared source: what to request and what each record
becomes (ADR 0041).

A declared source has no connector of its own. A JSON file beside this module
names its collections, the path each is listed at and where a record holds its
ID, its name and its fields; ``ardoq_sync.declared_sources.reader`` reads any such
file. This module parses and checks a file and imports nothing of the engine,
so the type registry can read the files too.
"""

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

from ardoq_sync.utils.json_types import is_json_array, is_json_object

SCHEMA_VERSION = 1
DEFINITIONS_DIR = Path(__file__).resolve().parent
AUTH_BEARER = "bearer"
MAX_DEPTH = 6
MAX_COLLECTIONS = 40
MAX_PAGE_SIZE = 1000
MAX_PAGES = 10_000
DEFAULT_MAX_PAGES = 200
DEFAULT_MAX_RECORDS = 50_000
MAX_RECORDS = 500_000

_SOURCE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
_TYPE = re.compile(r"^[A-Za-z][A-Za-z0-9]{0,63}$")
_SETTING = re.compile(r"^[A-Z][A-Z0-9_]{0,127}$")
_FIELD = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_PARAM = re.compile(r"^[A-Za-z0-9_.\[\]-]{1,64}$")
_HEADER_VALUE = re.compile(r"^[A-Za-z0-9.+/-]{1,128}$")
# A dotted path into a record: keys of letters, digits, "_" and "-".
_RECORD_PATH = re.compile(r"^[A-Za-z0-9_-]{1,64}(\.[A-Za-z0-9_-]{1,64}){0,7}$")
# A request path: literal segments and {Type.record.path} placeholders.
_PLACEHOLDER = re.compile(r"\{([^{}]*)\}")
_PLACEHOLDER_BODY = re.compile(r"^([A-Za-z][A-Za-z0-9]{0,63})\.([A-Za-z0-9_.-]{1,200})$")
_LITERAL_PATH = re.compile(r"^(/[A-Za-z0-9._~-]*)+$")


class DefinitionError(ValueError):
    """A mapping file is not one the reader can follow."""


@dataclass(frozen=True)
class Paging:
    """Page-numbered listing: the two query parameters, the page size, where the
    answer names the next page (empty when it does not) and the most pages read."""

    page_param: str
    size_param: str
    size: int
    next_page: str
    max_pages: int


@dataclass(frozen=True)
class Collection:
    """One kind of record: where it is listed and what a record becomes."""

    path: str
    params: Mapping[str, str]
    record_type: str
    ardoq_type: str
    id_path: str
    name_path: str
    description_path: str
    fields: Mapping[str, str]
    dog_tag_topics: str
    depth: int
    children: Tuple["Collection", ...]


@dataclass(frozen=True)
class Definition:
    """A declared source, as its mapping file gives it."""

    source: str
    base_url_setting: str
    token_setting: str
    accept: str
    records_path: str
    paging: Optional[Paging]
    max_records: int
    collections: Tuple[Collection, ...]

    def all_collections(self) -> Tuple[Collection, ...]:
        """Every collection, a parent before its children."""
        found: List[Collection] = []

        def walk(items: Tuple[Collection, ...]) -> None:
            for item in items:
                found.append(item)
                walk(item.children)

        walk(self.collections)
        return tuple(found)

    def type_registry(self) -> Dict[str, str]:
        """The type registry entries of this source: ``<source>_<type>_<depth>`` to
        the Ardoq component type the file names."""
        return {
            f"{self.source}_{item.record_type}_{item.depth}": item.ardoq_type
            for item in self.all_collections()
        }


def placeholders(template: str) -> Tuple[Tuple[str, str], ...]:
    """The ``(type, record path)`` pairs a request path or parameter names."""
    pairs: List[Tuple[str, str]] = []
    for body in _PLACEHOLDER.findall(template):
        matched = _PLACEHOLDER_BODY.fullmatch(body)
        if matched is None or not _RECORD_PATH.fullmatch(matched.group(2)):
            raise DefinitionError(f"placeholder {{{body}}} is not {{Type.record.path}}")
        pairs.append((matched.group(1), matched.group(2)))
    return tuple(pairs)


class _Parser:
    """Reads one document, naming the file and the place in every refusal."""

    def __init__(self, name: str) -> None:
        self._name = name
        self._types: List[str] = []

    def fail(self, where: str, reason: str) -> DefinitionError:
        return DefinitionError(f"{self._name}: {where}: {reason}")

    def mapping(self, value: object, where: str, known: Tuple[str, ...]) -> Dict[str, Any]:
        """``value`` as an object; with ``known`` given, one that holds no other key."""
        if not is_json_object(value):
            raise self.fail(where, "must be an object")
        document: Dict[str, Any] = dict(value)
        unknown = sorted(set(document) - set(known)) if known else []
        if unknown:
            raise self.fail(where, f"unknown key {', '.join(unknown)}")
        return document

    def text(
        self,
        document: Mapping[str, Any],
        key: str,
        where: str,
        pattern: "re.Pattern[str]",
        default: Optional[str] = None,
    ) -> str:
        value = document.get(key, default)
        if not isinstance(value, str) or not pattern.fullmatch(value):
            raise self.fail(where, f"{key} is missing or not in the form the reader accepts")
        return value

    def number(
        self, document: Mapping[str, Any], key: str, where: str, default: int, most: int
    ) -> int:
        value = document.get(key, default)
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= most:
            raise self.fail(where, f"{key} must be a whole number from 1 to {most}")
        return value

    def template(self, value: str, where: str, ancestors: Tuple[str, ...]) -> None:
        try:
            named = placeholders(value)
        except DefinitionError as e:
            raise self.fail(where, str(e)) from e
        for record_type, _ in named:
            if record_type not in ancestors:
                raise self.fail(where, f"{{{record_type}...}} names no collection above this one")

    def paging(self, value: object) -> Optional[Paging]:
        if value is None:
            return None
        document = self.mapping(
            value, "paging", ("pageParam", "sizeParam", "size", "nextPage", "maxPages")
        )
        next_page = document.get("nextPage", "")
        if not isinstance(next_page, str) or (next_page and not _RECORD_PATH.fullmatch(next_page)):
            raise self.fail("paging", "nextPage must be a path into the answer")
        return Paging(
            page_param=self.text(document, "pageParam", "paging", _PARAM),
            size_param=self.text(document, "sizeParam", "paging", _PARAM),
            size=self.number(document, "size", "paging", 100, MAX_PAGE_SIZE),
            next_page=next_page,
            max_pages=self.number(document, "maxPages", "paging", DEFAULT_MAX_PAGES, MAX_PAGES),
        )

    def collection(self, value: object, ancestors: Tuple[str, ...]) -> Collection:
        depth = len(ancestors)
        where = "collections" if not ancestors else f"children of {ancestors[-1]}"
        document = self.mapping(
            value,
            where,
            (
                "path",
                "params",
                "type",
                "ardoqType",
                "id",
                "name",
                "description",
                "fields",
                "dogTagTopics",
                "children",
            ),
        )
        record_type = self.text(document, "type", where, _TYPE)
        where = f"collection {record_type}"
        if depth >= MAX_DEPTH:
            raise self.fail(where, f"is nested deeper than {MAX_DEPTH} levels")
        if record_type in self._types:
            raise self.fail(where, "is declared more than once")
        self._types.append(record_type)
        if len(self._types) > MAX_COLLECTIONS:
            raise self.fail(where, f"is one more than the {MAX_COLLECTIONS} collections allowed")

        path = document.get("path")
        if not isinstance(path, str) or not _LITERAL_PATH.fullmatch(_PLACEHOLDER.sub("x", path)):
            raise self.fail(where, "path must start with / and hold only segments and placeholders")
        if ".." in path.split("/"):
            raise self.fail(where, "path may not climb")
        self.template(path, where, ancestors)

        params = self.mapping(document.get("params", {}), f"{where} params", ())
        for key, item in params.items():
            if not _PARAM.fullmatch(key) or not isinstance(item, str) or len(item) > 200:
                raise self.fail(where, f"parameter {key} must be a short text")
            self.template(item, where, ancestors)

        fields = self.mapping(document.get("fields", {}), f"{where} fields", ())
        for key, item in fields.items():
            if not _FIELD.fullmatch(key):
                raise self.fail(where, f"field {key} must be a lower-case name")
            if not isinstance(item, str) or not _RECORD_PATH.fullmatch(item):
                raise self.fail(where, f"field {key} must name a path into the record")

        optional = {key: document.get(key, "") for key in ("name", "description", "dogTagTopics")}
        for key, item in optional.items():
            if not isinstance(item, str) or (item and not _RECORD_PATH.fullmatch(item)):
                raise self.fail(where, f"{key} must name a path into the record")

        ardoq_type = document.get("ardoqType")
        if not isinstance(ardoq_type, str) or not 1 <= len(ardoq_type.strip()) <= 100:
            raise self.fail(where, "ardoqType must name an Ardoq component type")
        children: object = document.get("children", [])
        if not is_json_array(children):
            raise self.fail(where, "children must be a list")
        return Collection(
            path=path,
            params=params,
            record_type=record_type,
            ardoq_type=ardoq_type.strip(),
            id_path=self.text(document, "id", where, _RECORD_PATH),
            name_path=optional["name"],
            description_path=optional["description"],
            fields=fields,
            dog_tag_topics=optional["dogTagTopics"],
            depth=depth,
            children=tuple(self.collection(child, (*ancestors, record_type)) for child in children),
        )

    def definition(self, value: object) -> Definition:
        document = self.mapping(
            value,
            "the file",
            (
                "schemaVersion",
                "source",
                "description",
                "settings",
                "auth",
                "accept",
                "records",
                "paging",
                "maxRecords",
                "collections",
            ),
        )
        if document.get("schemaVersion") != SCHEMA_VERSION:
            raise self.fail("the file", f"schemaVersion must be {SCHEMA_VERSION}")
        if document.get("auth") != AUTH_BEARER:
            raise self.fail("the file", f"auth must be {AUTH_BEARER!r}")
        settings = self.mapping(document.get("settings"), "settings", ("baseUrl", "token"))
        collections: object = document.get("collections")
        if not is_json_array(collections) or not collections:
            raise self.fail("the file", "collections must be a list of at least one")
        return Definition(
            source=self.text(document, "source", "the file", _SOURCE),
            base_url_setting=self.text(settings, "baseUrl", "settings", _SETTING),
            token_setting=self.text(settings, "token", "settings", _SETTING),
            accept=self.text(document, "accept", "the file", _HEADER_VALUE, "application/json"),
            records_path=self.text(document, "records", "the file", _RECORD_PATH),
            paging=self.paging(document.get("paging")),
            max_records=self.number(
                document, "maxRecords", "the file", DEFAULT_MAX_RECORDS, MAX_RECORDS
            ),
            collections=tuple(self.collection(item, ()) for item in collections),
        )


def parse_definition(document: object, name: str = "definition") -> Definition:
    """The definition ``document`` holds; ``name`` is the file named in a refusal."""
    return _Parser(name).definition(document)


def load_definition(path: Path) -> Definition:
    """The definition in the file at ``path``."""
    try:
        document: object = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise DefinitionError(f"{path.name}: cannot be read as JSON: {e}") from e
    return parse_definition(document, path.name)


def packaged_definitions(directory: Path = DEFINITIONS_DIR) -> Tuple[Definition, ...]:
    """Every definition shipped beside this module, in file name order. Two files
    for one source are refused."""
    definitions = tuple(load_definition(path) for path in sorted(directory.glob("*.json")))
    names = [definition.source for definition in definitions]
    repeated = sorted({name for name in names if names.count(name) > 1})
    if repeated:
        raise DefinitionError(f"More than one file declares: {', '.join(repeated)}")
    return definitions
