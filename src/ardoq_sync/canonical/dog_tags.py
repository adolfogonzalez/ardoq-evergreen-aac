"""Dog-tags of cleansed records, as SQL (ADR 0022).

A record's dog-tag is what its connector stamped (``ardoq_sync.utils.dog_tag``):
the primary ``dog_tag_apm`` and ``dog_tag_trmp`` keys and every key under
``dog_tag_apm_all`` and ``dog_tag_trmp_all``, at the record's top level or in its
extra_fields. Entrio's catalogue is staged as Entrio returns it, so an Entrio
record's raw ``dog_tag``, ``dogtag`` or ``u_dog_tag`` is read here instead: split
on a double underscore, commas, semicolons, bars and spaces, each part upper-cased.

Only a well-formed key counts. A malformed one is no key for identity resolution,
survivorship or the relationships; data quality reports it from the node stamps.

``primary_sql`` and ``all_sql`` are SQL expressions over a cleansed row.
"""

import re
from typing import Mapping, Tuple

from ardoq_sync.canonical import classification as classes
from ardoq_sync.utils.dog_tag import (
    APM_PATTERN,
    DOG_TAG_APM_ALL_FIELD,
    DOG_TAG_APM_FIELD,
    DOG_TAG_TRMP_ALL_FIELD,
    DOG_TAG_TRMP_FIELD,
    TRMP_PATTERN,
)

APM = "APM"
TRMP = "TRMP"
# Each kind's primary and full key fields, and its key pattern.
_FIELDS: Mapping[str, Tuple[str, str]] = {
    APM: (DOG_TAG_APM_FIELD, DOG_TAG_APM_ALL_FIELD),
    TRMP: (DOG_TAG_TRMP_FIELD, DOG_TAG_TRMP_ALL_FIELD),
}
_PATTERNS: Mapping[str, "re.Pattern[str]"] = {APM: APM_PATTERN, TRMP: TRMP_PATTERN}
# Whose own key each kind is: an application's APMnnnnn, a product's TRMPnnnnn.
# Identity resolution keys only these records by their dog-tag; any other record's
# dog-tag names what it supports or runs, which the relationships record.
# An application is a ServiceNow Business Application, a declared software system or
# a system Collibra registers, or the company application Entrio catalogues. Never
# infrastructure, a container, a component, a repository or a data set: fifty
# machines tagged with one application's key are fifty machines, not the application.
KEY_CLASSES: Mapping[str, Tuple[str, ...]] = {
    APM: (classes.BUSINESS_APPLICATION, classes.SOFTWARE_SYSTEM, classes.ORGANIZATION),
    TRMP: (classes.TECHNOLOGY_PRODUCT, classes.TECHNOLOGY_STANDARD),
}
KEY_PREFIXES: Mapping[str, str] = {APM: "apm|", TRMP: "trmp|"}
# The raw fields of a source staged before its connector stamps a dog-tag.
RAW_FIELDS: Tuple[str, ...] = ("dog_tag", "dogtag", "u_dog_tag")
RAW_SOURCES: Tuple[str, ...] = ("entrio",)
# The delimiters of a raw dog-tag, without the whitespace class: a SQL literal of
# this package holds no backslash, so only a space separates.
RAW_DELIMITERS = "__|[,;| ]+"


def _literal(value: str) -> str:
    if "'" in value or "\\" in value:
        raise ValueError(f"Dog-tag literal {value!r} may not hold a quote or a backslash.")
    return f"'{value}'"


def _pattern(kind: str) -> str:
    return _literal(_PATTERNS[kind].pattern)


def _text_sql(name: str) -> str:
    """The text a record holds under ``name``, top level first, trimmed; null when blank."""
    return (
        "coalesce("
        + ", ".join(
            f"nullif(trim(get_json_object(attributes_json, '$.{prefix}{name}')), '')"
            for prefix in ("", "extra_fields.")
        )
        + ")"
    )


def _raw_parts_sql(kind: str) -> str:
    raw = "coalesce(" + ", ".join(_text_sql(name) for name in RAW_FIELDS) + ")"
    return f"filter(split(upper({raw}), {_literal(RAW_DELIMITERS)}), t -> t RLIKE {_pattern(kind)})"


def primary_sql(token: str, kind: str) -> str:
    """The record's primary key of ``kind``, upper-cased, or null: a value that is no
    well-formed key is none."""
    stamped = f"upper({_text_sql(_FIELDS[kind][0])})"
    value = f"CASE WHEN {stamped} RLIKE {_pattern(kind)} THEN {stamped} END"
    if token in RAW_SOURCES:
        return f"coalesce({value}, get({_raw_parts_sql(kind)}, 0))"
    return value


def all_sql(token: str, kind: str) -> str:
    """Every well-formed key of ``kind`` the record names, as ARRAY<STRING>, never
    null: the full field when stamped, else the primary key alone."""
    every = _FIELDS[kind][1]
    arrays = [
        f"from_json(get_json_object(attributes_json, '$.{prefix}{every}'), 'ARRAY<STRING>')"
        for prefix in ("", "extra_fields.")
    ]
    if token in RAW_SOURCES:
        # A raw tag naming only the other kind of key is no answer: the record's own
        # key, a Business Application's APM, comes next.
        arrays.append(f"nullif({_raw_parts_sql(kind)}, array())")
    arrays.append(f"array({primary_sql(token, kind)})")
    return (
        f"filter(transform(coalesce({', '.join(arrays)}), t -> upper(trim(t))), "
        f"t -> t RLIKE {_pattern(kind)})"
    )
