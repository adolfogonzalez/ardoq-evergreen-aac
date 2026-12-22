"""What is sensitive, read from ``classification.json`` (ADR 0061).

One file says of every published attribute, every field the mapper derives,
every source's component names and every column of a published view whether it
is sensitive, and of what kind. Nothing here decides anything else: a name the
file does not hold is ``unclassified`` and is masked.
"""

import json
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources
from typing import Any, Dict, Iterator, List, Mapping, Optional, Tuple

from ardoq_sync.masking.names import is_placeholder
from ardoq_sync.masking.pseudonyms import (
    ENGINE_ONLY_KINDS,
    KIND_ID,
    KIND_NAME,
    KIND_PLAIN,
    KIND_UNCLASSIFIED,
    KINDS,
    LIST_SUFFIX,
    Pseudonymizer,
    split_values,
)
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.json_types import is_json_array, is_json_object

CLASSIFICATION_FILE = "classification.json"
# The kinds of field whose values are names free text may repeat, each with
# the kind one value of it has.
_NAME_KINDS: Mapping[str, str] = {
    KIND_NAME: KIND_NAME,
    f"{KIND_NAME}{LIST_SUFFIX}": KIND_NAME,
    KIND_ID: KIND_ID,
    f"{KIND_ID}{LIST_SUFFIX}": KIND_ID,
}


def _kind(value: object, where: str) -> str:
    if not isinstance(value, str) or value not in KINDS or value == KIND_UNCLASSIFIED:
        raise ConfigurationError(f"{CLASSIFICATION_FILE}: {where} names no kind.")
    return value


def _two_lists(section: object, where: str) -> Dict[str, str]:
    """A section that lists its sensitive names with their kind and its plain
    names; a name in both, or twice, is a mistake in the file."""
    if not is_json_object(section):
        raise ConfigurationError(f"{CLASSIFICATION_FILE}: {where} is not an object.")
    sensitive: object = section.get("sensitive")
    plain: object = section.get("plain")
    if not is_json_object(sensitive) or not is_json_array(plain):
        raise ConfigurationError(f"{CLASSIFICATION_FILE}: {where} needs sensitive and plain.")
    kinds: Dict[str, str] = {}
    for name, kind in sensitive.items():
        found = _kind(kind, f"{where}.sensitive.{name}")
        if found == KIND_PLAIN:
            raise ConfigurationError(
                f"{CLASSIFICATION_FILE}: {where}.sensitive.{name} is plain; list it under plain."
            )
        kinds[str(name)] = found
    for name in plain:
        if not isinstance(name, str) or name in kinds:
            raise ConfigurationError(
                f"{CLASSIFICATION_FILE}: {where}.plain repeats or misnames an entry."
            )
        kinds[name] = KIND_PLAIN
    return kinds


def _view_columns(section: object) -> Dict[str, str]:
    """The kind of each column of a published view. A view masks its columns
    in SQL, which has no function for a kind only the engine masks."""
    kinds = _two_lists(section, "view_columns")
    for name, kind in kinds.items():
        if kind in ENGINE_ONLY_KINDS:
            raise ConfigurationError(
                f"{CLASSIFICATION_FILE}: view_columns.sensitive.{name} is {kind}, "
                "which no view can mask."
            )
    return {name.lower(): kind for name, kind in kinds.items()}


def attribute_values(fields: Mapping[str, Any]) -> Iterator[Tuple[str, Any]]:
    """Each field of a node by the attribute it is, and each leaf of a field
    that holds others by the path the registry addresses it by
    (``kubernetes_cluster.cloud_cluster_name``): a name a leaf holds is a name
    of the tree as much as one a field holds."""
    for attribute, value in fields.items():
        yield attribute, value
        if is_json_object(value):
            for leaf, held in value.items():
                yield f"{attribute}.{leaf}", held


def name_values(value: Any, pseudonyms: Pseudonymizer) -> List[str]:
    """The names one field holds: its text, split where it lists several. A
    value of any length is one: it is masked in its field, so it is masked
    wherever its tree's text repeats it. A value the scrub of free text finds
    by its shape is not: replaced there by it too, it would be shown under
    two pseudonyms, one of them the other's. Nor is a source's word for
    having no value (``names.PLACEHOLDERS``), which names nothing and which
    its field keeps."""
    if isinstance(value, str):
        return [
            part
            for part in split_values(value)
            if not is_placeholder(part) and not pseudonyms.found_by_shape(part)
        ]
    if is_json_array(value):
        return [name for item in value for name in name_values(item, pseudonyms)]
    return []


def _envelope_keys(section: object, whole: frozenset[str]) -> Dict[str, str]:
    kinds = _two_lists(section, "envelope_keys")
    if whole & set(kinds):
        raise ConfigurationError(
            f"{CLASSIFICATION_FILE}: envelope_keys.plain_whole repeats a key of the section."
        )
    return kinds


@dataclass(frozen=True)
class SourceNames:
    """The kind of one source's component names: its own, and that of single
    resource types."""

    default: str
    types: Mapping[str, str] = field(default_factory=dict[str, str])


@dataclass(frozen=True)
class Classification:
    attributes: Mapping[str, str]
    mapper_fields: Mapping[str, str]
    name_default: str
    sources: Mapping[str, SourceNames]
    view_columns: Mapping[str, str]
    # The keys only an evidence envelope holds, and those whose whole value is
    # kept: counts by a code.
    envelope_keys: Mapping[str, str] = field(default_factory=dict[str, str])
    envelope_whole: frozenset[str] = frozenset()

    def attribute_kind(self, attribute: str) -> str:
        return self.attributes.get(attribute, KIND_UNCLASSIFIED)

    def names_held(
        self, fields: Mapping[str, Any], pseudonyms: Pseudonymizer
    ) -> Iterator[Tuple[str, str]]:
        """Each name and identifier a node's ``fields`` hold, in a field or in a
        leaf of one, with the kind one value of its field has: what free text
        of its tree may repeat."""
        for attribute, value in attribute_values(fields):
            single = _NAME_KINDS.get(self.attribute_kind(attribute))
            if single is not None:
                for held in name_values(value, pseudonyms):
                    yield held, single

    def field_kinds(self, attribute_registry: Mapping[str, str]) -> Dict[str, str]:
        """The kind of each Ardoq field ``attribute_registry`` maps an attribute
        to, and of the mapper's own. Where two attributes share a field, the
        field is as sensitive as either: an unclassified one first, then the
        sensitive one."""
        kinds: Dict[str, str] = dict(self.mapper_fields)
        for attribute, target in attribute_registry.items():
            found = self.attribute_kind(attribute)
            held: Optional[str] = kinds.get(target)
            if held is None or held == KIND_PLAIN or found == KIND_UNCLASSIFIED:
                kinds[target] = found
        return kinds

    def name_kind(self, source: str, resource_type: str) -> str:
        """The kind of the name of a component ``source`` pushes as
        ``resource_type``; the file's default, which masks, when it lists neither."""
        names = self.sources.get(source)
        if names is None:
            return self.name_default
        return names.types.get(resource_type, names.default)

    def names_source(self, source: str) -> bool:
        return source in self.sources

    def column_kind(self, column: str) -> str:
        return self.view_columns.get(column.lower(), KIND_UNCLASSIFIED)

    def envelope_kind(self, key: str) -> str:
        """The kind of what an evidence envelope holds under ``key``, in snake
        case: that of the view column of the name, else of the attribute, else
        of the envelope key."""
        for kinds in (self.view_columns, self.attributes, self.envelope_keys):
            found = kinds.get(key)
            if found is not None:
                return found
        return KIND_UNCLASSIFIED

    def keeps_whole(self, key: str) -> bool:
        """Whether everything an envelope holds under ``key`` is kept as it is."""
        return key in self.envelope_whole


def parse_classification(document: object) -> Classification:
    """The classification a decoded file holds; a file that is not as documented raises."""
    if not is_json_object(document):
        raise ConfigurationError(f"{CLASSIFICATION_FILE} is not an object.")
    mapper: object = document.get("mapper_fields")
    names: object = document.get("component_names")
    if not is_json_object(mapper) or not is_json_object(names):
        raise ConfigurationError(f"{CLASSIFICATION_FILE} needs mapper_fields and component_names.")
    listed: object = names.get("sources")
    if not is_json_object(listed):
        raise ConfigurationError(f"{CLASSIFICATION_FILE}: component_names needs sources.")
    sources: Dict[str, SourceNames] = {}
    for source, entry in listed.items():
        if not is_json_object(entry):
            raise ConfigurationError(f"{CLASSIFICATION_FILE}: source {source} is not an object.")
        types: Any = entry.get("types", {})
        if not is_json_object(types):
            raise ConfigurationError(f"{CLASSIFICATION_FILE}: {source}.types is not an object.")
        sources[str(source)] = SourceNames(
            _kind(entry.get("default"), f"component_names.sources.{source}.default"),
            {
                str(name): _kind(kind, f"component_names.sources.{source}.types.{name}")
                for name, kind in types.items()
            },
        )
    # A file without envelope keys names none: every key of an envelope that is
    # no column and no attribute is then masked.
    envelope: object = document.get("envelope_keys", {"sensitive": {}, "plain": []})
    whole: object = envelope.get("plain_whole", []) if is_json_object(envelope) else None
    if not is_json_array(whole) or not all(isinstance(name, str) for name in whole):
        raise ConfigurationError(f"{CLASSIFICATION_FILE}: envelope_keys.plain_whole is no list.")
    default = _kind(names.get("default"), "component_names.default")
    if default == KIND_PLAIN:
        raise ConfigurationError(
            f"{CLASSIFICATION_FILE}: component_names.default must mask; {KIND_NAME} does."
        )
    return Classification(
        attributes=_two_lists(document.get("attributes"), "attributes"),
        mapper_fields={
            str(name): _kind(kind, f"mapper_fields.{name}") for name, kind in mapper.items()
        },
        name_default=default,
        sources=sources,
        view_columns=_view_columns(document.get("view_columns")),
        envelope_keys=_envelope_keys(envelope, frozenset(str(name) for name in whole)),
        envelope_whole=frozenset(str(name) for name in whole),
    )


@lru_cache(maxsize=1)
def load_classification() -> Classification:
    """The classification shipped with the package, read once."""
    text = (
        resources.files("ardoq_sync.masking")
        .joinpath(CLASSIFICATION_FILE)
        .read_text(encoding="utf-8")
    )
    try:
        document: object = json.loads(text)
    except ValueError as e:
        raise ConfigurationError(f"{CLASSIFICATION_FILE} is not valid JSON.") from e
    return parse_classification(document)
