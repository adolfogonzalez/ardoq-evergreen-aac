"""The capabilities a technology product offers, and which an instance uses.

A product reference library is a folder of ``<name>.json`` files, one product
each: ``{"schemaVersion": 1, "product": {...}}``. A product names the technology
product it describes by the ID the sync stamps on that product's instances, the
documents it was written from, and its capabilities. A capability is a part of
the product an owner switches on by configuration, such as a bucket's
versioning; it names the property of the provider's resource document that
shows it and when that property means the capability is in use.

The library says nothing of how a vendor builds its product. It records what a
resource document can show, so the capabilities in use across an estate are
read, never written by hand (ADR 0037).
"""

import json
import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple

from ardoq_sync.architecture.technology_products import classify_technology_product
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.json_types import is_json_array, is_json_object

logger = logging.getLogger(__name__)

SCHEMA_VERSION = 1
SETTING = "PRODUCT_REFERENCE_PATH"
# The node field a connector stamps with the IDs of the capabilities in use.
CAPABILITIES_FIELD = "product_capabilities"
# The field beside it with the IDs that were looked for: a capability that is in
# this list and not in the other is not in use, and one in neither was never
# looked for. It has no name in Ardoq (ADR 0090).
LOOKED_FOR_FIELD = "product_capabilities_looked_for"

MAX_PRODUCTS = 500
MAX_CAPABILITIES = 50
MAX_DOCUMENTS = 10
MAX_FILE_BYTES = 256 * 1024
MAX_NAME_LENGTH = 80
MAX_DESCRIPTION_LENGTH = 400
MAX_PATH_SEGMENTS = 8

WHEN_PRESENT = "present"
WHEN_EQUALS = "equals"
WHEN_AT_LEAST = "atLeast"

_ID = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
_SEGMENT = re.compile(r"^[A-Za-z0-9_]+$")
_PRODUCT_KEYS = frozenset({"id", "documents", "capabilities"})
_CAPABILITY_KEYS = frozenset({"id", "name", "description", "property", "orProperty", "when"})


class ProductReferenceError(ConfigurationError):
    """A product reference library that cannot be read as one."""


@dataclass(frozen=True)
class Capability:
    """One capability: the property that shows it and when it is in use."""

    capability_id: str
    name: str
    description: str
    path: Tuple[str, ...]
    # WHEN_PRESENT, or the value the property equals or the number it reaches.
    equals: Optional[object] = None
    at_least: int = 0
    when: str = WHEN_PRESENT
    # A second property that shows the same capability, where the provider uses
    # another one for some instances of the product.
    or_path: Tuple[str, ...] = ()

    @property
    def paths(self) -> Tuple[Tuple[str, ...], ...]:
        """Where the capability is shown: one property, or either of two."""
        return (self.path, self.or_path) if self.or_path else (self.path,)

    @property
    def source_property(self) -> str:
        return " or ".join(".".join(path) for path in self.paths)

    def in_use(self, properties: Mapping[str, Any]) -> bool:
        return any(self._shown(properties, path) for path in self.paths)

    def _shown(self, properties: Mapping[str, Any], path: Tuple[str, ...]) -> bool:
        value: object = properties
        for segment in path:
            if not is_json_object(value):
                return False
            value = value.get(segment)
        if self.when == WHEN_EQUALS:
            return type(value) is type(self.equals) and value == self.equals
        if self.when == WHEN_AT_LEAST:
            return (
                isinstance(value, (int, float))
                and not isinstance(value, bool)
                and value >= self.at_least
            )
        # Present: a value that says something. An empty list of rules, an empty
        # document and false all say the capability is not configured.
        return value is not None and value is not False and value not in ("", [], {})


@dataclass(frozen=True)
class ProductReference:
    """A product's capabilities and the documents they were written from."""

    product_id: str
    documents: Tuple[str, ...]
    capabilities: Tuple[Capability, ...]


def _text(value: object, what: str, limit: int) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise ProductReferenceError(f"{what} must be text of 1 to {limit} characters.")
    return value.strip()


def _identifier(value: object, what: str) -> str:
    text = _text(value, what, MAX_NAME_LENGTH)
    if not _ID.match(text):
        raise ProductReferenceError(
            f"{what} must be lower-case letters and digits joined by hyphens."
        )
    return text


def _keys(document: Mapping[str, Any], allowed: frozenset[str], what: str) -> None:
    unknown = sorted(set(document) - allowed)
    if unknown:
        raise ProductReferenceError(f"{what} holds a key that is not known: {unknown[0][:40]!r}.")


def _documents(value: object, what: str) -> Tuple[str, ...]:
    if not is_json_array(value) or not 1 <= len(value) <= MAX_DOCUMENTS:
        raise ProductReferenceError(f"{what}.documents must list 1 to {MAX_DOCUMENTS} addresses.")
    documents: List[str] = []
    for entry in value:
        address = _text(entry, f"{what}.documents", MAX_DESCRIPTION_LENGTH)
        if not address.startswith("https://") or any(c.isspace() for c in address):
            raise ProductReferenceError(f"{what}.documents must be https addresses.")
        documents.append(address)
    return tuple(documents)


def _path(value: object, what: str) -> Tuple[str, ...]:
    path = tuple(_text(value, what, 200).split("."))
    if len(path) > MAX_PATH_SEGMENTS or not all(_SEGMENT.match(segment) for segment in path):
        raise ProductReferenceError(
            f"{what} must be at most {MAX_PATH_SEGMENTS} names joined by dots."
        )
    return path


def _capability(value: object, what: str) -> Capability:
    if not is_json_object(value):
        raise ProductReferenceError(f"{what} must be an object.")
    _keys(value, _CAPABILITY_KEYS, what)
    capability_id = _identifier(value.get("id"), f"{what}.id")
    when: object = value.get("when", WHEN_PRESENT)
    equals: Optional[object] = None
    at_least = 0
    kind = WHEN_PRESENT
    if is_json_object(when) and set(when) == {WHEN_AT_LEAST}:
        lowest: object = when[WHEN_AT_LEAST]
        if type(lowest) is not int:
            raise ProductReferenceError(f"{what}.when.{WHEN_AT_LEAST} must be a whole number.")
        at_least, kind = lowest, WHEN_AT_LEAST
    elif is_json_object(when):
        if set(when) != {WHEN_EQUALS} or not isinstance(when[WHEN_EQUALS], (str, bool, int)):
            raise ProductReferenceError(
                f"{what}.when must be 'present', an object with 'equals' and a text, a number "
                "or true or false, or one with 'atLeast' and a whole number."
            )
        equals, kind = when[WHEN_EQUALS], WHEN_EQUALS
    elif when != WHEN_PRESENT:
        raise ProductReferenceError(
            f"{what}.when must be 'present' or an object with 'equals' or 'atLeast'."
        )
    return Capability(
        capability_id=capability_id,
        name=_text(value.get("name"), f"{what}.name", MAX_NAME_LENGTH),
        description=_text(value.get("description"), f"{what}.description", MAX_DESCRIPTION_LENGTH),
        path=_path(value.get("property"), f"{what}.property"),
        or_path=(_path(value["orProperty"], f"{what}.orProperty") if "orProperty" in value else ()),
        equals=equals,
        at_least=at_least,
        when=kind,
    )


def parse_product(document: object, what: str) -> ProductReference:
    """The product ``document`` declares; ``what`` names it in a refusal."""
    if not is_json_object(document) or document.get("schemaVersion") != SCHEMA_VERSION:
        raise ProductReferenceError(
            f"{what} must be an object with schemaVersion {SCHEMA_VERSION}."
        )
    _keys(document, frozenset({"schemaVersion", "product"}), what)
    product = document.get("product")
    if not is_json_object(product):
        raise ProductReferenceError(f"{what}.product must be an object.")
    _keys(product, _PRODUCT_KEYS, f"{what}.product")
    product_id = _identifier(product.get("id"), f"{what}.product.id")
    listed = product.get("capabilities")
    if not is_json_array(listed) or not 1 <= len(listed) <= MAX_CAPABILITIES:
        raise ProductReferenceError(
            f"{what}.product.capabilities must list 1 to {MAX_CAPABILITIES} capabilities."
        )
    capabilities = tuple(
        _capability(entry, f"{what}.product.capabilities[{index}]")
        for index, entry in enumerate(listed)
    )
    ids = [capability.capability_id for capability in capabilities]
    if len(set(ids)) != len(ids):
        raise ProductReferenceError(f"{what}.product.capabilities names a capability twice.")
    return ProductReference(
        product_id=product_id,
        documents=_documents(product.get("documents"), f"{what}.product"),
        capabilities=capabilities,
    )


@dataclass(frozen=True)
class CapabilityLibrary:
    """The products of a library, by the ID of the technology product each describes."""

    products: Mapping[str, ProductReference]

    def __bool__(self) -> bool:
        return bool(self.products)

    def get(self, product_id: str) -> Optional[ProductReference]:
        return self.products.get(product_id)

    def stated(
        self,
        source: str,
        resource_type: str,
        document: object,
        kind: Optional[str] = None,
        told: Optional[Callable[[Tuple[str, ...]], bool]] = None,
    ) -> Dict[str, List[str]]:
        """The fields a resource states its capabilities by: the IDs in use and
        the IDs looked for, each in the library's order. Nothing for a product the
        library does not describe, and nothing where ``document`` holds nothing: a
        document that was not read shows no capability in use and none missing.
        ``told`` says whether the reader can be given a property, where it is not
        given the document itself: one it cannot be given was not looked for."""
        reference = self._reference(source, resource_type, kind)
        if reference is None or not is_json_object(document) or not document:
            return {}
        looked_for = [
            c for c in reference.capabilities if told is None or all(told(p) for p in c.paths)
        ]
        if not looked_for:
            return {}
        return {
            CAPABILITIES_FIELD: [c.capability_id for c in looked_for if c.in_use(document)],
            LOOKED_FOR_FIELD: [c.capability_id for c in looked_for],
        }

    def defined(
        self, source: str, resource_type: str, kind: Optional[str] = None
    ) -> Optional[FrozenSet[str]]:
        """The IDs of the capabilities the library describes for a resource's
        product; None for a resource of a product it does not describe. A
        capability that is not among them was never looked for on the resource,
        which is not the same as one that is not in use."""
        reference = self._reference(source, resource_type, kind)
        if reference is None:
            return None
        return frozenset(c.capability_id for c in reference.capabilities)

    def _reference(
        self, source: str, resource_type: str, kind: Optional[str]
    ) -> Optional[ProductReference]:
        if not self.products:
            return None
        product = classify_technology_product(
            {
                "source": source,
                "depth": 2,
                "resource_type": resource_type,
                "extra_fields": {"kind": kind} if kind else {},
            }
        )
        return self.products.get(product.product_id) if product is not None else None


EMPTY_LIBRARY = CapabilityLibrary({})


def stated_capabilities(record: Mapping[str, Any]) -> Dict[str, List[str]]:
    """The two capability fields of a fetched record, for its node; nothing for a
    record on which no capability was looked for."""
    in_use: object = record.get(CAPABILITIES_FIELD)
    looked_for: object = record.get(LOOKED_FOR_FIELD)
    if not is_json_array(in_use) or not is_json_array(looked_for):
        return {}
    return {
        CAPABILITIES_FIELD: [str(name) for name in in_use],
        LOOKED_FOR_FIELD: [str(name) for name in looked_for],
    }


def _read(path: Path) -> object:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            raise ProductReferenceError(f"{path.name} is larger than {MAX_FILE_BYTES} bytes.")
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as e:
        raise ProductReferenceError(f"{path.name} could not be read as JSON.") from e


def load_library(directory: str) -> CapabilityLibrary:
    """The library in ``directory``: every ``*.json`` file directly in it, in name
    order. A folder that is missing, a file that is not a product and a product
    described twice are refused, so a library is whole or it is not used."""
    root = Path(directory)
    if not root.is_dir():
        raise ProductReferenceError(f"{SETTING} does not name a folder.")
    files: Sequence[Path] = sorted(p for p in root.iterdir() if p.suffix == ".json" and p.is_file())
    if len(files) > MAX_PRODUCTS:
        raise ProductReferenceError(f"{SETTING} holds more than {MAX_PRODUCTS} products.")
    products: Dict[str, ProductReference] = {}
    for path in files:
        product = parse_product(_read(path), path.name)
        if product.product_id in products:
            raise ProductReferenceError(f"{path.name} describes a product another file describes.")
        products[product.product_id] = product
    logger.info("Product reference library: %d products.", len(products))
    return CapabilityLibrary(products)


def library_of(path: Optional[str]) -> CapabilityLibrary:
    """The library at ``path``, or an empty one when no path is configured."""
    return load_library(path) if path else EMPTY_LIBRARY
