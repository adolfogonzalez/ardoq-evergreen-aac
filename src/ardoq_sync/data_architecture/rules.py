"""The rules that say which resources are data stores, where a store says how
sensitive its data is and who owns it, and which jurisdiction a region is in
(ADR 0051).

The rules are one JSON file beside this module, so a new kind of store, a new
tag an estate classifies its data with or a new region is a line in that file
and no code. The file is checked when it is read: a rule the stamps could not
follow is refused, and nothing is stamped from a file that is partly wrong.

A resource type may end in ``*`` to match every name that starts with what
precedes it. A region is named whole, as its provider names it, and is in one
jurisdiction: ``eu-west-2`` is in the United Kingdom and ``eu-jovanovac-1`` in
Serbia whatever their names begin with, so no rule reads a prefix as a place. A
region whose name ends in a digit also matches its zones, one letter after it
or a hyphen and one letter (``eu-west-2a``, ``europe-west2-a``), and nothing
longer: ``us-east-1-qro-1a`` is a zone in Mexico that only begins like a region
of the United States. A region the file does not name has no jurisdiction.

A resource type is compared as its source emits it: the AWS source writes
``AWS-S3-Bucket`` for ``AWS::S3::Bucket``, and both spellings are one type. A
short region name that is only one provider's (``ca``, ``de``, ``in``) is read
on that provider's resources alone, so the same letters as a location's display
name elsewhere are not a place. ``global`` is a location and no jurisdiction.
"""

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.numbers import is_ascii_digits

SCHEMA_VERSION = 1
RULES_FILE = Path(__file__).resolve().parent / "rules.json"
MAX_NAMES = 500
MAX_NAME_LENGTH = 128
WILDCARD = "*"

_LABEL = re.compile(r"^[A-Za-z][A-Za-z0-9 /&-]{0,63}$")
_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,126}\*?$")
_KEY = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")
# A region is named whole: no pattern, so no prefix is ever read as a place.
_REGION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,126}$")
_WORD = re.compile(r"^[A-Za-z0-9/_.-][A-Za-z0-9/_. -]{0,31}$")
_ZONE_SUFFIX = re.compile(r"-?[a-z]")
_PUNCTUATION = re.compile(r"[\W_]+")
MAX_HOST_LENGTH = 255
# What follows the region in the host name of a bucket's own region.
_S3_HOST_ENDINGS: Tuple[Tuple[str, ...], ...] = (("amazonaws", "com"), ("amazonaws", "com", "cn"))


class DataRulesError(ValueError):
    """The rules file is not one the stamps can follow."""


def _matches(pattern: str, value: str, zones: bool) -> bool:
    if pattern.endswith(WILDCARD):
        return value.startswith(pattern[:-1])
    if value == pattern:
        return True
    # A zone is its region and a letter, or its region, a hyphen and a letter.
    # A region named without a number (``us``, ``eastus``) has no zone names, so
    # ``users`` and ``eastusstage`` are not in it.
    if not zones or not is_ascii_digits(pattern[-1]) or not value.startswith(pattern):
        return False
    return _ZONE_SUFFIX.fullmatch(value[len(pattern) :]) is not None


def _type_name(resource_type: str) -> str:
    """A resource type as it is compared: lower case, and the ``::`` of a
    CloudFormation type name read as the ``-`` the AWS source writes for it."""
    return resource_type.strip().lower().replace("::", "-")


def _said(value: str) -> str:
    """``value`` as an owner is compared: lower case, with every run of
    punctuation and spaces read as one space, so ``N.A.`` is ``n a``."""
    return _PUNCTUATION.sub(" ", value.lower()).strip()


@dataclass(frozen=True)
class DataRules:
    """The parsed rules. Names are compared in lower case."""

    stores: Tuple[Tuple[str, str], ...]
    classification_tags: Tuple[str, ...]
    classification_fields: Tuple[str, ...]
    owner_tags: Tuple[str, ...]
    owner_fields: Tuple[str, ...]
    owner_placeholders: Tuple[str, ...]
    tag_fields: Tuple[str, ...]
    location_fields: Tuple[str, ...]
    region_types: Tuple[str, ...]
    residency: Tuple[Tuple[str, str], ...]
    # A tag field, and the field that lists which of its keys are inherited.
    inherited_tags: Tuple[Tuple[str, str], ...] = ()
    global_locations: Tuple[str, ...] = ()
    # A resource type whose region is read from a host name, and the property
    # that holds it.
    region_hosts: Tuple[Tuple[str, str], ...] = ()
    # Where a source says a store keeps a copy of itself.
    secondary_location_fields: Tuple[str, ...] = ()
    # A region read only on the resources of the sources named.
    source_regions: Tuple[Tuple[str, Tuple[str, ...]], ...] = ()

    def store_kind(self, resource_type: str) -> Optional[str]:
        """The kind of data store a resource of ``resource_type`` is; None when it
        is not one."""
        lowered = _type_name(resource_type)
        if not lowered:
            return None
        return next(
            (kind for pattern, kind in self.stores if _matches(pattern, lowered, zones=False)),
            None,
        )

    def names_an_owner(self, value: str) -> bool:
        """Whether ``value`` names someone: it holds a letter, and is not a word
        an estate writes where it has no one to name, however it is punctuated
        or capitalised."""
        said = _said(value)
        return any(ch.isalpha() for ch in said) and said not in self.owner_placeholders

    def is_global(self, location: str) -> bool:
        """Whether ``location`` is the word a provider gives a service that is in
        no region."""
        return location.strip().lower() in self.global_locations

    def region_host_property(self, resource_type: str) -> Optional[str]:
        """The property that holds the host name a resource of ``resource_type``
        says its own region in; None for a type that is in the region it is
        listed in."""
        lowered = _type_name(resource_type)
        return next((name for kind, name in self.region_hosts if kind == lowered), None)

    def is_region(self, resource_type: str) -> bool:
        """Whether a resource of ``resource_type`` is a region of its provider,
        so that its name is one."""
        return resource_type.strip().lower() in self.region_types

    def jurisdiction(self, location: str, source: str = "") -> Optional[str]:
        """The jurisdiction the region or zone ``location`` is in, read on a
        resource of ``source``; None when no rule names it, or names it for
        other sources only."""
        lowered = location.strip().lower().replace(" ", "")
        if not lowered:
            return None
        scoped = dict(self.source_regions)
        return next(
            (
                name
                for pattern, name in self.residency
                if _matches(pattern, lowered, zones=True)
                and (pattern not in scoped or source in scoped[pattern])
            ),
            None,
        )


def region_of_host(host: str) -> str:
    """The region a bucket's regional host name states,
    ``<bucket>.s3.<region>.amazonaws.com``; empty for any other text. A bucket's
    name may hold dots, so the name is read from its end."""
    labels = host.strip().lower()[:MAX_HOST_LENGTH].split(".")
    for ending in _S3_HOST_ENDINGS:
        size = len(ending)
        if len(labels) >= size + 3 and tuple(labels[-size:]) == ending:
            region, service = labels[-size - 1], labels[-size - 2]
            if service == "s3" and _REGION.match(region):
                return region
    return ""


def _names(value: object, what: str, shape: "re.Pattern[str]", lower: bool) -> Tuple[str, ...]:
    if not is_json_array(value) or not value or len(value) > MAX_NAMES:
        raise DataRulesError(f"{what} must be a list of 1 to {MAX_NAMES} names.")
    names: List[str] = []
    for item in value:
        if not isinstance(item, str) or not shape.match(item):
            raise DataRulesError(f"{what} holds a name the rules cannot follow.")
        name = item.lower() if lower else item
        if name in names:
            raise DataRulesError(f"{what} names {item!r} twice.")
        names.append(name)
    return tuple(names)


def _section(payload: Mapping[str, Any], key: str) -> Dict[str, Any]:
    section = payload.get(key)
    if not is_json_object(section):
        raise DataRulesError(f"{key} must be an object.")
    return section


def _stores(payload: Mapping[str, Any]) -> Tuple[Tuple[str, str], ...]:
    stores: List[Tuple[str, str]] = []
    seen: Dict[str, str] = {}
    for kind, types in _section(payload, "stores").items():
        if not _LABEL.match(kind):
            raise DataRulesError("stores holds a kind the rules cannot follow.")
        for pattern in (
            _type_name(name) for name in _names(types, f"stores.{kind}", _PATTERN, True)
        ):
            if pattern in seen:
                raise DataRulesError(f"{pattern!r} is both {seen[pattern]} and {kind}.")
            seen[pattern] = kind
            stores.append((pattern, kind))
    if not stores:
        raise DataRulesError("stores names no resource type.")
    # An exact name before a pattern that would also match it.
    return tuple(sorted(stores, key=lambda rule: (rule[0].endswith(WILDCARD), rule[0])))


def _residency(payload: Mapping[str, Any]) -> Tuple[Tuple[str, str], ...]:
    rows = payload.get("residency")
    if not is_json_array(rows) or not rows or len(rows) > MAX_NAMES:
        raise DataRulesError("residency must be a list of jurisdictions.")
    rules: List[Tuple[str, str]] = []
    seen: Dict[str, str] = {}
    for row in rows:
        if not is_json_object(row):
            raise DataRulesError("residency holds a row that is not an object.")
        jurisdiction = row.get("jurisdiction")
        if not isinstance(jurisdiction, str) or not _LABEL.match(jurisdiction):
            raise DataRulesError("residency holds a jurisdiction the rules cannot follow.")
        for pattern in _names(row.get("regions"), f"residency.{jurisdiction}", _REGION, True):
            if pattern in seen:
                raise DataRulesError(f"{pattern!r} is in both {seen[pattern]} and {jurisdiction}.")
            seen[pattern] = jurisdiction
            rules.append((pattern, jurisdiction))
    return tuple(rules)


def _pairs(payload: Mapping[str, Any], key: str, shape: "re.Pattern[str]") -> Dict[str, str]:
    """An optional object of names to one name each."""
    section = payload.get(key, {})
    if not is_json_object(section) or len(section) > MAX_NAMES:
        raise DataRulesError(f"{key} must be an object.")
    pairs: Dict[str, str] = {}
    for name, value in section.items():
        if not shape.match(name) or not isinstance(value, str) or not _KEY.match(value):
            raise DataRulesError(f"{key} holds a name the rules cannot follow.")
        pairs[name] = value
    return pairs


def _source_regions(
    payload: Mapping[str, Any], residency: Tuple[Tuple[str, str], ...]
) -> Tuple[Tuple[str, Tuple[str, ...]], ...]:
    section = payload.get("sourceRegions", {})
    if not is_json_object(section) or len(section) > MAX_NAMES:
        raise DataRulesError("sourceRegions must be an object.")
    listed = {pattern for pattern, _ in residency}
    scoped: Dict[str, List[str]] = {}
    for source, regions in section.items():
        if not _KEY.match(source):
            raise DataRulesError("sourceRegions holds a source the rules cannot follow.")
        for region in _names(regions, f"sourceRegions.{source}", _REGION, True):
            if region not in listed:
                raise DataRulesError(f"sourceRegions names {region!r}, which no row lists.")
            scoped.setdefault(region, []).append(source)
    return tuple((region, tuple(sources)) for region, sources in scoped.items())


def parse_rules(payload: object) -> DataRules:
    """The rules ``payload`` holds; raises DataRulesError on anything else."""
    if not is_json_object(payload) or payload.get("version") != SCHEMA_VERSION:
        raise DataRulesError(f"The data rules must be an object of version {SCHEMA_VERSION}.")
    classification = _section(payload, "classification")
    owner = _section(payload, "owner")
    residency = _residency(payload)
    placeholders = _names(owner.get("placeholders"), "owner.placeholders", _WORD, True)
    globals_ = payload.get("globalLocations")
    copies = payload.get("secondaryLocationFields")
    worldwide = _names(globals_, "globalLocations", _REGION, True) if globals_ is not None else ()
    if any(pattern in worldwide for pattern, _ in residency):
        raise DataRulesError("A global location is in no jurisdiction, so no row may list it.")
    return DataRules(
        stores=_stores(payload),
        classification_tags=_names(classification.get("tags"), "classification.tags", _KEY, True),
        classification_fields=_names(
            classification.get("fields"), "classification.fields", _KEY, False
        ),
        owner_tags=_names(owner.get("tags"), "owner.tags", _KEY, True),
        owner_fields=_names(owner.get("fields"), "owner.fields", _KEY, False),
        owner_placeholders=tuple(dict.fromkeys(_said(word) for word in placeholders)),
        tag_fields=_names(payload.get("tagFields"), "tagFields", _KEY, False),
        location_fields=_names(payload.get("locationFields"), "locationFields", _KEY, False),
        region_types=_names(payload.get("regionTypes"), "regionTypes", _KEY, True),
        residency=residency,
        inherited_tags=tuple(_pairs(owner, "inheritedTags", _KEY).items()),
        global_locations=worldwide,
        region_hosts=tuple(
            (_type_name(kind), name)
            for kind, name in _pairs(payload, "regionHosts", _PATTERN).items()
        ),
        secondary_location_fields=(
            _names(copies, "secondaryLocationFields", _KEY, False) if copies is not None else ()
        ),
        source_regions=_source_regions(payload, residency),
    )


def read_rules(path: Path) -> DataRules:
    """The rules of the file at ``path``."""
    try:
        payload: object = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise DataRulesError(f"The data rules file cannot be read: {e}") from e
    return parse_rules(payload)


@lru_cache(maxsize=1)
def default_rules() -> DataRules:
    """The rules shipped with the package, read once."""
    return read_rules(RULES_FILE)
