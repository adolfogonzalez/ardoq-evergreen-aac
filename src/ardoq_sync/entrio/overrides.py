"""The names an operator sets by hand, which win over Entrio's (ADR 0059).

A JSON file an operator keeps, at ENTRIO_NAME_OVERRIDES_PATH:

    {"overrides": [{"kind": "product", "vendor": "MICRO FOCUS LLC",
                    "product": "LoadRunner", "normalisedVendor": "OpenText",
                    "normalisedProduct": "OpenText LoadRunner",
                    "reason": "Agreed with the CMDB owner"}]}

A file that does not read as that is refused whole, with the row that is wrong.
"""

import json
import os
from typing import Dict, Mapping, NamedTuple

from ardoq_sync.entrio.names import MAX_NAME_LENGTH, NAME_KINDS, clean, name_key
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.security import sanitize_for_log

MAX_OVERRIDES = 10_000
MAX_FILE_BYTES = 8 * 1024 * 1024
_REQUIRED = ("kind", "vendor", "product", "normalisedVendor", "normalisedProduct")
_KEYS = frozenset((*_REQUIRED, "reason"))


class Override(NamedTuple):
    """The names one pair is given by hand, and why."""

    kind: str
    vendor: str
    product: str
    normalised_vendor: str
    normalised_product: str
    reason: str


def _override(row: object, at: int) -> Override:
    if not is_json_object(row):
        raise ConfigurationError(f"Override {at} is not an object.")
    unknown = sorted(set(row) - _KEYS)
    if unknown:
        raise ConfigurationError(
            f"Override {at} has a key that is not known: {sanitize_for_log(unknown[0], 60)}."
        )
    for key in _KEYS & set(row):
        value: object = row[key]
        if not isinstance(value, str) or len(value) > MAX_NAME_LENGTH:
            raise ConfigurationError(
                f"Override {at}: {key} must be text of at most {MAX_NAME_LENGTH} characters."
            )
    missing = [key for key in _REQUIRED if key not in row]
    if missing:
        raise ConfigurationError(f"Override {at} lacks {missing[0]}.")
    kind = str(row["kind"]).strip().lower()
    if kind not in NAME_KINDS:
        raise ConfigurationError(f"Override {at}: kind must be one of {', '.join(NAME_KINDS)}.")
    override = Override(
        kind,
        clean(row["vendor"]),
        clean(row["product"]),
        clean(row["normalisedVendor"]),
        clean(row["normalisedProduct"]),
        clean(row.get("reason", "")),
    )
    if not (override.vendor or override.product):
        raise ConfigurationError(f"Override {at} names neither a vendor nor a product.")
    if not (override.normalised_vendor or override.normalised_product):
        raise ConfigurationError(f"Override {at} gives no normalised name.")
    return override


def parse_overrides(document: object) -> Dict[str, Override]:
    """The overrides of a parsed file, by the key of the pair each is for."""
    rows: object = document.get("overrides") if is_json_object(document) else None
    if not is_json_object(document) or set(document) - {"overrides", "$comment"}:
        raise ConfigurationError("The override file holds one key: overrides.")
    if not is_json_array(rows):
        raise ConfigurationError("The override file's overrides must be a list.")
    if len(rows) > MAX_OVERRIDES:
        raise ConfigurationError(f"The override file holds more than {MAX_OVERRIDES} rows.")
    overrides: Dict[str, Override] = {}
    for at, row in enumerate(rows, start=1):
        override = _override(row, at)
        key = name_key(override.kind, override.vendor, override.product)
        if key in overrides:
            raise ConfigurationError(f"Override {at} repeats an earlier row's names.")
        overrides[key] = override
    return overrides


def load_overrides(path: str) -> Mapping[str, Override]:
    """The overrides in the file at ``path``; a file that is missing, too large or
    not understood raises ConfigurationError."""
    try:
        if os.path.getsize(path) > MAX_FILE_BYTES:
            raise ConfigurationError(f"The override file is larger than {MAX_FILE_BYTES} bytes.")
        with open(path, "r", encoding="utf-8") as handle:
            document: object = json.loads(handle.read(MAX_FILE_BYTES + 1))
    except (OSError, ValueError) as e:
        raise ConfigurationError(
            f"The override file could not be read: {sanitize_for_log(e)}"
        ) from e
    return parse_overrides(document)
