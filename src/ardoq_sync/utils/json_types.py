"""Type guards for decoded JSON.

``json.loads`` and the HTTP clients return ``Any``. An ``isinstance(value, dict)``
check narrows that to ``dict`` with unknown key and value types, so every later
access is untyped. These guards narrow to the shapes JSON actually has: object
keys are always strings, and values stay ``Any`` until the caller checks them.
"""

from types import MappingProxyType
from typing import Any, Dict, List, Mapping, Sequence, TypeGuard


def is_json_object(value: object) -> TypeGuard[Dict[str, Any]]:
    return isinstance(value, dict)


def is_json_array(value: object) -> TypeGuard[List[Any]]:
    return isinstance(value, list)


def is_mapping(value: object) -> TypeGuard[Mapping[str, Any]]:
    """Any mapping, for values that may be a dict or a read-only mapping view."""
    return isinstance(value, Mapping)


def is_sequence(value: object) -> TypeGuard[Sequence[Any]]:
    """Any sequence, strings included; check for ``str`` first where that matters."""
    return isinstance(value, Sequence)


# The typed default in read-only lookups such as ``(record.get("a") or EMPTY_OBJECT).get("b")``,
# where a ``{}`` literal would be typed dict[Unknown, Unknown]. It cannot be mutated.
EMPTY_OBJECT: Mapping[str, Any] = MappingProxyType({})
