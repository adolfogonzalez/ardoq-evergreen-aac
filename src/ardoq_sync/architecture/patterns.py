"""Reference architecture patterns: reusable blueprints that solutions implement.

A pattern names its building blocks by role (for example ``api_gateway``), the
relationships its roles must or may have, and a minimum resiliency profile.
Pattern files hold plain values only (booleans, bounded integers, identifiers
and values from fixed sets), so a file cannot make the engine evaluate
expressions or patterns.

A pattern file is ``{"schemaVersion": 2, "pattern": {...}}``; a pattern library
is a directory of such files. A pattern may ``extends`` one other pattern in its
library and may only tighten what it inherits, so anything that conforms to a
child conforms to every ancestor. Conformance is evaluated in conformance.py;
this module defines the contract, loads it and resolves inheritance.
"""

import json
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Set, Tuple

from ardoq_sync.architecture.c4 import (
    ELEMENT_ID_PATTERN,
    ROLE_ID_PATTERN,
    C4Error,
    reject_duplicate_json_keys,
)
from ardoq_sync.architecture.technology import is_safe_technology_name
from ardoq_sync.models import C4Level
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.security import sanitize_for_log
from ardoq_sync.utils.text import ASCII_CONTROLS

PATTERN_SCHEMA_VERSION = 2
MAX_PATTERN_FILE_BYTES = 5 * 1024 * 1024
MAX_PATTERNS = 200
MAX_LIBRARY_BYTES = 50 * 1024 * 1024
MAX_BUILDING_BLOCKS = 100
MAX_RELATIONSHIPS = 500
MAX_TECHNOLOGIES_PER_BLOCK = 50
MAX_NAME_LENGTH = 200
MAX_DESCRIPTION_LENGTH = 2000
MAX_RELATIONSHIP_TYPE_LENGTH = 256
# extends links from a pattern to its root.
MAX_INHERITANCE_DEPTH = 5

STATUS_DRAFT = "draft"
STATUS_APPROVED = "approved"
STATUS_DEPRECATED = "deprecated"
STATUS_RETIRED = "retired"
PATTERN_STATUSES = (STATUS_DRAFT, STATUS_APPROVED, STATUS_DEPRECATED, STATUS_RETIRED)

CARDINALITIES = ("1", "1..*", "0..1")
SEVERITY_ERROR = "error"
SEVERITY_WARNING = "warning"
SEVERITIES = (SEVERITY_ERROR, SEVERITY_WARNING)

# Up to three numeric parts, for example "2" or "1.4.0".
VERSION_PATTERN = re.compile(r"^(0|[1-9][0-9]{0,3})(\.(0|[1-9][0-9]{0,3})){0,2}$")
CATEGORY_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._/-]{0,63}$")
# Descriptions may span lines; other control characters are refused.
_DESCRIPTION_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")

# Same ranges as an element's nfr (c4.py), so profiles and nfr compare key by key.
RESILIENCY_INTEGER_RANGES: Dict[str, Tuple[int, int]] = {
    "tier": (1, 3),
    "minBackupRetentionDays": (0, 3650),
    "maxRtoMinutes": (0, 525600),
    "maxRpoMinutes": (0, 525600),
}
RESILIENCY_BOOLEAN_KEYS = ("multiZone", "encryptionAtRest", "encryptionInTransit", "monitored")
_RESILIENCY_KEYS: FrozenSet[str] = frozenset({*RESILIENCY_INTEGER_RANGES, *RESILIENCY_BOOLEAN_KEYS})
_BLOCK_KEYS = frozenset(
    {"role", "allowedC4Levels", "allowedTechnologies", "cardinality", "resiliencyProfile"}
)
_BLOCK_REQUIRED_KEYS = ("role", "allowedC4Levels", "cardinality")
_RELATIONSHIP_KEYS = frozenset({"sourceRole", "targetRole", "relationshipType", "required"})
_RELATIONSHIP_REQUIRED_KEYS = ("sourceRole", "targetRole", "relationshipType")
_PATTERN_KEYS = frozenset(
    {
        "id",
        "name",
        "version",
        "category",
        "description",
        "status",
        "extends",
        "buildingBlocks",
        "relationships",
        "minimumResiliency",
    }
)
_PATTERN_REQUIRED_KEYS = ("id", "name", "version", "category")
# Inherited when the pattern extends another; required otherwise.
_ROOT_REQUIRED_KEYS = ("buildingBlocks", "minimumResiliency")
# A child may narrow a role's cardinality only along these steps.
_NARROWER_CARDINALITY = {"1..*": {"1..*", "1"}, "0..1": {"0..1", "1"}, "1": {"1"}}
_FILE_KEYS = frozenset({"schemaVersion", "pattern"})
_C4_LEVEL_VALUES = tuple(level.value for level in C4Level)


class PatternError(ValueError):
    """Raised when a reference pattern breaks the contract."""


@dataclass(frozen=True)
class ResiliencyProfile:
    """Minimum resiliency a pattern, or one of its building blocks, requires."""

    tier: int
    multi_zone: bool
    encryption_at_rest: bool
    encryption_in_transit: bool
    monitored: bool
    min_backup_retention_days: int
    max_rto_minutes: int
    max_rpo_minutes: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tier": self.tier,
            "multiZone": self.multi_zone,
            "encryptionAtRest": self.encryption_at_rest,
            "encryptionInTransit": self.encryption_in_transit,
            "monitored": self.monitored,
            "minBackupRetentionDays": self.min_backup_retention_days,
            "maxRtoMinutes": self.max_rto_minutes,
            "maxRpoMinutes": self.max_rpo_minutes,
        }


def stricter(a: ResiliencyProfile, b: ResiliencyProfile) -> ResiliencyProfile:
    """The stricter value per key: lower tier number, RTO and RPO; longer retention;
    a capability required by either."""
    return ResiliencyProfile(
        tier=min(a.tier, b.tier),
        multi_zone=a.multi_zone or b.multi_zone,
        encryption_at_rest=a.encryption_at_rest or b.encryption_at_rest,
        encryption_in_transit=a.encryption_in_transit or b.encryption_in_transit,
        monitored=a.monitored or b.monitored,
        min_backup_retention_days=max(a.min_backup_retention_days, b.min_backup_retention_days),
        max_rto_minutes=min(a.max_rto_minutes, b.max_rto_minutes),
        max_rpo_minutes=min(a.max_rpo_minutes, b.max_rpo_minutes),
    )


@dataclass(frozen=True)
class PatternBuildingBlock:
    """A role in a pattern. Empty ``allowed_technologies`` means any technology."""

    role: str
    allowed_c4_levels: List[str]
    allowed_technologies: List[str]
    cardinality: str
    resiliency_profile: Optional[ResiliencyProfile] = None

    @property
    def min_count(self) -> int:
        return 0 if self.cardinality == "0..1" else 1

    @property
    def max_count(self) -> Optional[int]:
        """None means unbounded."""
        return None if self.cardinality == "1..*" else 1


@dataclass(frozen=True)
class PatternRelationship:
    """A relationship between two roles; ``required`` false means permitted, not mandatory."""

    source_role: str
    target_role: str
    relationship_type: str
    required: bool = True


@dataclass(frozen=True)
class ReferencePattern:
    """A resolved pattern: inherited blocks, relationships and profile merged in."""

    id: str
    name: str
    version: str
    category: str
    description: str
    building_blocks: Dict[str, PatternBuildingBlock]
    relationships: List[PatternRelationship]
    minimum_resiliency: ResiliencyProfile
    status: str = STATUS_APPROVED
    extends: Optional[str] = None
    # Pattern ids from the root of the extends chain to this pattern.
    lineage: Tuple[str, ...] = ()

    def profile_for(self, role: str) -> ResiliencyProfile:
        """The role's baseline: the pattern minimum, tightened by the role's own profile."""
        block = self.building_blocks[role]
        if block.resiliency_profile is None:
            return self.minimum_resiliency
        return stricter(self.minimum_resiliency, block.resiliency_profile)


@dataclass(frozen=True)
class PatternDefinition:
    """One pattern as written in its file, before inheritance is resolved."""

    id: str
    name: str
    version: str
    category: str
    description: str
    status: str
    extends: Optional[str]
    building_blocks: Dict[str, PatternBuildingBlock]
    relationships: List[PatternRelationship]
    minimum_resiliency: Optional[ResiliencyProfile]
    source: str


@dataclass(frozen=True)
class ConformanceViolation:
    pattern_id: str
    element_id: Optional[str]
    rule: str
    severity: str
    message: str
    # The resiliency capabilities the element's nodes do not provide: evidence derived
    # from the finding, so it takes no part in comparing two findings.
    capabilities: Tuple[str, ...] = field(default=(), compare=False)

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"severity must be one of {list(SEVERITIES)}.")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "patternId": self.pattern_id,
            "elementId": self.element_id,
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
        }


@dataclass(frozen=True)
class ConformanceResult:
    pattern_id: str
    solution_id: str
    is_conformant: bool
    violations: List[ConformanceViolation] = field(default_factory=list[ConformanceViolation])
    # Share of resiliency checks passed, 0-100 rounded down; None when none ran.
    resiliency_score: Optional[int] = None
    # Largest RTO stated by the nodes the bound elements run on; None when none states one.
    effective_rto_minutes: Optional[int] = None
    # The resiliency capabilities compared, passed or failed: evidence derived from the
    # checks, so it takes no part in comparing two results.
    checked_capabilities: Tuple[str, ...] = field(default=(), compare=False)

    def __post_init__(self) -> None:
        # Warnings may accompany a conformant result; errors may not.
        if self.is_conformant and any(v.severity == SEVERITY_ERROR for v in self.violations):
            raise ValueError("A conformant result cannot carry error violations.")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "patternId": self.pattern_id,
            "solutionId": self.solution_id,
            "isConformant": self.is_conformant,
            "violations": [violation.to_dict() for violation in self.violations],
            "resiliencyScore": self.resiliency_score,
            "effectiveRtoMinutes": self.effective_rto_minutes,
        }


def _require_object(
    raw: Any, keys: FrozenSet[str], required: Tuple[str, ...], where: str
) -> Mapping[str, Any]:
    if not is_json_object(raw):
        raise PatternError(f"{where} must be an object.")
    unknown = set(raw) - keys
    if unknown:
        raise PatternError(f"{where} has unsupported keys: {sorted(unknown)}.")
    missing = [key for key in required if key not in raw]
    if missing:
        raise PatternError(f"{where} is missing {missing}.")
    return raw


def _text(raw: Any, where: str, max_length: int, control: "re.Pattern[str]") -> str:
    if not isinstance(raw, str) or len(raw) > max_length or control.search(raw):
        raise PatternError(
            f"{where} must be a string of at most {max_length} printable characters."
        )
    return raw


def parse_resiliency_profile(raw: Any, where: str) -> ResiliencyProfile:
    """Every key is required: a profile is a baseline, not a partial override."""
    profile = _require_object(raw, _RESILIENCY_KEYS, tuple(sorted(_RESILIENCY_KEYS)), where)
    for key, (low, high) in RESILIENCY_INTEGER_RANGES.items():
        value = profile[key]
        # bool is an int subclass; true must not pass as 1.
        if type(value) is not int or not low <= value <= high:
            raise PatternError(f"{where}.{key} must be an integer from {low} to {high}.")
    for key in RESILIENCY_BOOLEAN_KEYS:
        if type(profile[key]) is not bool:
            raise PatternError(f"{where}.{key} must be true or false.")
    return ResiliencyProfile(
        tier=profile["tier"],
        multi_zone=profile["multiZone"],
        encryption_at_rest=profile["encryptionAtRest"],
        encryption_in_transit=profile["encryptionInTransit"],
        monitored=profile["monitored"],
        min_backup_retention_days=profile["minBackupRetentionDays"],
        max_rto_minutes=profile["maxRtoMinutes"],
        max_rpo_minutes=profile["maxRpoMinutes"],
    )


def _unique_strings(raw: Any, where: str, max_items: int, minimum: int) -> List[str]:
    if (
        not is_json_array(raw)
        or not minimum <= len(raw) <= max_items
        or not all(isinstance(item, str) for item in raw)
    ):
        raise PatternError(f"{where} must be a list of {minimum}-{max_items} strings.")
    if len(set(raw)) != len(raw):
        raise PatternError(f"{where} contains duplicates.")
    return list(raw)


def parse_building_block(raw: Any, where: str) -> PatternBuildingBlock:
    block = _require_object(raw, _BLOCK_KEYS, _BLOCK_REQUIRED_KEYS, where)
    role = block["role"]
    if not isinstance(role, str) or not ROLE_ID_PATTERN.fullmatch(role):
        raise PatternError(f"{where}.role must be a snake_case name of at most 64 characters.")
    levels = _unique_strings(
        block["allowedC4Levels"], f"{where}.allowedC4Levels", len(_C4_LEVEL_VALUES), 1
    )
    unknown_levels = [level for level in levels if level not in _C4_LEVEL_VALUES]
    if unknown_levels:
        raise PatternError(
            f"{where}.allowedC4Levels has {unknown_levels}; expected values from "
            f"{list(_C4_LEVEL_VALUES)}."
        )
    technologies = _unique_strings(
        block.get("allowedTechnologies", []),
        f"{where}.allowedTechnologies",
        MAX_TECHNOLOGIES_PER_BLOCK,
        0,
    )
    for name in technologies:
        if not is_safe_technology_name(name):
            raise PatternError(f"{where}.allowedTechnologies has an invalid name {name!r}.")
    cardinality = block["cardinality"]
    if cardinality not in CARDINALITIES:
        raise PatternError(f"{where}.cardinality must be one of {list(CARDINALITIES)}.")
    profile = None
    if "resiliencyProfile" in block:
        profile = parse_resiliency_profile(block["resiliencyProfile"], f"{where}.resiliencyProfile")
    return PatternBuildingBlock(
        role=role,
        allowed_c4_levels=levels,
        allowed_technologies=technologies,
        cardinality=cardinality,
        resiliency_profile=profile,
    )


def parse_relationship(
    raw: Any, roles: Optional[Mapping[str, PatternBuildingBlock]], where: str
) -> PatternRelationship:
    """``roles`` None defers the role check to inheritance resolution."""
    relationship = _require_object(raw, _RELATIONSHIP_KEYS, _RELATIONSHIP_REQUIRED_KEYS, where)
    for key in ("sourceRole", "targetRole"):
        value = relationship[key]
        # A list or object is unhashable; check the type before the lookup.
        if (
            not isinstance(value, str)
            or not ROLE_ID_PATTERN.fullmatch(value)
            or (roles is not None and value not in roles)
        ):
            raise PatternError(f"{where}.{key} names a role the pattern does not declare.")
    relationship_type = relationship["relationshipType"]
    if not isinstance(relationship_type, str) or not relationship_type.strip():
        raise PatternError(f"{where}.relationshipType must be a non-blank string.")
    _text(
        relationship_type, f"{where}.relationshipType", MAX_RELATIONSHIP_TYPE_LENGTH, ASCII_CONTROLS
    )
    required = relationship.get("required", True)
    if type(required) is not bool:
        raise PatternError(f"{where}.required must be true or false.")
    return PatternRelationship(
        source_role=relationship["sourceRole"],
        target_role=relationship["targetRole"],
        relationship_type=relationship_type,
        required=required,
    )


def parse_pattern_definition(raw: Any, where: str) -> PatternDefinition:
    """Validates one decoded pattern object as written; ``where`` prefixes every error."""
    pattern = _require_object(raw, _PATTERN_KEYS, _PATTERN_REQUIRED_KEYS, where)
    pattern_id = pattern["id"]
    if not isinstance(pattern_id, str) or not ELEMENT_ID_PATTERN.fullmatch(pattern_id):
        raise PatternError(f"{where}.id is not a valid pattern identifier.")
    source = where
    where = f"{where} ({pattern_id})"
    name = _text(pattern["name"], f"{where}.name", MAX_NAME_LENGTH, ASCII_CONTROLS)
    if not name.strip():
        raise PatternError(f"{where}.name must not be blank.")
    version = pattern["version"]
    if not isinstance(version, str) or not VERSION_PATTERN.fullmatch(version):
        raise PatternError(f'{where}.version must look like "1", "1.2" or "1.2.3".')
    category = pattern["category"]
    if not isinstance(category, str) or not CATEGORY_PATTERN.fullmatch(category):
        raise PatternError(
            f"{where}.category must be 1-64 letters, digits, spaces, dots, underscores, "
            "slashes or hyphens."
        )
    description = _text(
        pattern.get("description", ""),
        f"{where}.description",
        MAX_DESCRIPTION_LENGTH,
        _DESCRIPTION_CONTROL_CHARS,
    )
    status = pattern.get("status", STATUS_APPROVED)
    if status not in PATTERN_STATUSES:
        raise PatternError(f"{where}.status must be one of {list(PATTERN_STATUSES)}.")
    extends = pattern.get("extends")
    if extends is not None and (
        not isinstance(extends, str) or not ELEMENT_ID_PATTERN.fullmatch(extends)
    ):
        raise PatternError(f"{where}.extends is not a valid pattern identifier.")
    if extends == pattern_id:
        raise PatternError(f"{where}.extends names the pattern itself.")
    if extends is None:
        missing = [key for key in _ROOT_REQUIRED_KEYS if key not in pattern]
        if missing:
            raise PatternError(f"{where} is missing {missing}.")

    raw_blocks = pattern.get("buildingBlocks", [])
    smallest = 0 if extends else 1
    if not is_json_array(raw_blocks) or not smallest <= len(raw_blocks) <= MAX_BUILDING_BLOCKS:
        raise PatternError(
            f"{where}.buildingBlocks must be a list of {smallest}-{MAX_BUILDING_BLOCKS} objects."
        )
    blocks: Dict[str, PatternBuildingBlock] = {}
    for index, raw_block in enumerate(raw_blocks):
        block = parse_building_block(raw_block, f"{where}.buildingBlocks[{index}]")
        if block.role in blocks:
            raise PatternError(f"{where}.buildingBlocks declares role {block.role!r} twice.")
        blocks[block.role] = block

    raw_relationships = pattern.get("relationships", [])
    if not is_json_array(raw_relationships) or len(raw_relationships) > MAX_RELATIONSHIPS:
        raise PatternError(
            f"{where}.relationships must be a list of at most {MAX_RELATIONSHIPS} objects."
        )
    relationships: List[PatternRelationship] = []
    seen: Set[Tuple[str, str, str]] = set()
    for index, raw_relationship in enumerate(raw_relationships):
        relationship = parse_relationship(
            raw_relationship, None if extends else blocks, f"{where}.relationships[{index}]"
        )
        key = (relationship.source_role, relationship.target_role, relationship.relationship_type)
        if key in seen:
            raise PatternError(f"{where}.relationships[{index}] repeats an earlier relationship.")
        seen.add(key)
        relationships.append(relationship)

    profile = None
    if "minimumResiliency" in pattern:
        profile = parse_resiliency_profile(
            pattern["minimumResiliency"], f"{where}.minimumResiliency"
        )
    return PatternDefinition(
        id=pattern_id,
        name=name,
        version=version,
        category=category,
        description=description,
        status=status,
        extends=extends,
        building_blocks=blocks,
        relationships=relationships,
        minimum_resiliency=profile,
        source=source,
    )


def _loosened_keys(child: ResiliencyProfile, parent: ResiliencyProfile) -> List[str]:
    """Profile keys on which ``child`` is looser than ``parent``, as 'key: child vs parent'."""
    loosened: List[str] = []
    for key, value in child.to_dict().items():
        inherited = parent.to_dict()[key]
        if isinstance(value, bool):
            looser = inherited and not value
        elif key == "minBackupRetentionDays":
            looser = value < inherited
        else:
            # tier, maxRtoMinutes and maxRpoMinutes: higher is looser.
            looser = value > inherited
        if looser:
            loosened.append(f"{key} {value!r} is looser than {inherited!r}")
    return loosened


def _narrowed_block(
    child: PatternBuildingBlock, parent: PatternBuildingBlock, where: str, parent_id: str
) -> PatternBuildingBlock:
    """The child's redeclaration of an inherited role, which may only narrow it."""
    problems: List[str] = []
    widened_levels = sorted(set(child.allowed_c4_levels) - set(parent.allowed_c4_levels))
    if widened_levels:
        problems.append(f"allowedC4Levels adds {widened_levels}")
    if parent.allowed_technologies:
        allowed = {name.casefold() for name in parent.allowed_technologies}
        added = [n for n in child.allowed_technologies if n.casefold() not in allowed]
        if not child.allowed_technologies:
            problems.append("allowedTechnologies allows any technology")
        elif added:
            problems.append(f"allowedTechnologies adds {added}")
    if child.cardinality not in _NARROWER_CARDINALITY[parent.cardinality]:
        problems.append(f"cardinality {child.cardinality!r} is wider than {parent.cardinality!r}")
    profile = child.resiliency_profile or parent.resiliency_profile
    if child.resiliency_profile and parent.resiliency_profile:
        problems.extend(_loosened_keys(child.resiliency_profile, parent.resiliency_profile))
    if problems:
        raise PatternError(
            f"{where}: role {child.role!r} loosens {parent_id!r}: {'; '.join(problems)}."
        )
    return PatternBuildingBlock(
        role=child.role,
        allowed_c4_levels=child.allowed_c4_levels,
        allowed_technologies=child.allowed_technologies,
        cardinality=child.cardinality,
        resiliency_profile=profile,
    )


def _merge(definition: PatternDefinition, parent: Optional[ReferencePattern]) -> ReferencePattern:
    where = f"{definition.source} ({definition.id})"
    blocks: Dict[str, PatternBuildingBlock] = dict(parent.building_blocks) if parent else {}
    relationships: Dict[Tuple[str, str, str], PatternRelationship] = {
        (r.source_role, r.target_role, r.relationship_type): r
        for r in (parent.relationships if parent else [])
    }
    profile = definition.minimum_resiliency
    lineage: Tuple[str, ...] = (definition.id,)
    if parent is not None:
        if parent.status == STATUS_RETIRED:
            raise PatternError(f"{where} extends {parent.id!r}, which is retired.")
        lineage = (*parent.lineage, definition.id)
        if len(lineage) - 1 > MAX_INHERITANCE_DEPTH:
            raise PatternError(
                f"{where} is more than {MAX_INHERITANCE_DEPTH} extends links from its root "
                f"({' -> '.join(lineage)})."
            )
        if profile is None:
            profile = parent.minimum_resiliency
        else:
            loosened = _loosened_keys(profile, parent.minimum_resiliency)
            if loosened:
                raise PatternError(
                    f"{where}.minimumResiliency loosens {parent.id!r}: {'; '.join(loosened)}."
                )
    for role, block in definition.building_blocks.items():
        blocks[role] = (
            _narrowed_block(block, blocks[role], where, parent.id)
            if parent is not None and role in blocks
            else block
        )
    if len(blocks) > MAX_BUILDING_BLOCKS:
        raise PatternError(f"{where} has more than {MAX_BUILDING_BLOCKS} building blocks.")
    for relationship in definition.relationships:
        for role in (relationship.source_role, relationship.target_role):
            if role not in blocks:
                raise PatternError(
                    f"{where}.relationships names role {role!r}, which the pattern does not "
                    "declare."
                )
        key = (relationship.source_role, relationship.target_role, relationship.relationship_type)
        inherited = relationships.get(key)
        if inherited is not None and inherited.required and not relationship.required:
            raise PatternError(
                f"{where}: the relationship {key[0]} -> {key[1]} ({key[2]}) is required by "
                f"{parent.id if parent else definition.id!r} and cannot be made optional."
            )
        relationships[key] = relationship
    if len(relationships) > MAX_RELATIONSHIPS:
        raise PatternError(f"{where} has more than {MAX_RELATIONSHIPS} relationships.")
    if profile is None:
        raise PatternError(f"{where} has no minimumResiliency.")
    return ReferencePattern(
        id=definition.id,
        name=definition.name,
        version=definition.version,
        category=definition.category,
        description=definition.description,
        building_blocks=blocks,
        relationships=list(relationships.values()),
        minimum_resiliency=profile,
        status=definition.status,
        extends=definition.extends,
        lineage=lineage,
    )


def resolve_patterns(
    definitions: Mapping[str, PatternDefinition],
) -> Dict[str, ReferencePattern]:
    """Resolves every definition's extends chain, root first, iteratively."""
    resolved: Dict[str, ReferencePattern] = {}
    for pattern_id in sorted(definitions):
        chain: List[str] = []
        current: Optional[str] = pattern_id
        while current is not None and current not in resolved:
            if current in chain:
                raise PatternError(
                    f"Patterns extend each other in a cycle: {' -> '.join([*chain, current])}."
                )
            definition = definitions.get(current)
            if definition is None:
                raise PatternError(
                    f"{definitions[chain[-1]].source} ({chain[-1]}) extends {current!r}, "
                    "which is not in the library."
                )
            chain.append(current)
            # Any chain longer than the limit fails in _merge; stop walking early.
            if len(chain) > MAX_INHERITANCE_DEPTH + 1:
                break
            current = definition.extends
        for link in reversed(chain):
            definition = definitions[link]
            parent = resolved.get(definition.extends) if definition.extends else None
            if definition.extends and parent is None:
                raise PatternError(
                    f"{definition.source} ({link}) is more than {MAX_INHERITANCE_DEPTH} "
                    f"extends links from its root ({' -> '.join(reversed(chain))} -> ...)."
                )
            resolved[link] = _merge(definition, parent)
    return resolved


def _read_pattern_file(path: Path) -> bytes:
    """Reads at most the size limit through one descriptor, so the checks and the read
    see the same file; the final path component may not be a symlink."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    if path.is_symlink():
        raise PatternError(f"{path} is a symlink; symlinks are refused.")
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise PatternError(f"Could not open {path}: {sanitize_for_log(error)}") from error
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise PatternError(f"{path} is not a regular file.")
        if info.st_size > MAX_PATTERN_FILE_BYTES:
            raise PatternError(f"{path} exceeds the {MAX_PATTERN_FILE_BYTES}-byte size limit.")
    except BaseException:
        os.close(descriptor)
        raise
    with os.fdopen(descriptor, "rb") as handle:
        content = handle.read(MAX_PATTERN_FILE_BYTES + 1)
    # The file may have grown after fstat.
    if len(content) > MAX_PATTERN_FILE_BYTES:
        raise PatternError(f"{path} exceeds the {MAX_PATTERN_FILE_BYTES}-byte size limit.")
    return content


def _pattern_document(path: Path) -> Any:
    """The ``pattern`` object of ``{"schemaVersion": 2, "pattern": {...}}`` in ``path``."""
    content = _read_pattern_file(path)
    try:
        document = json.loads(content.decode("utf-8"), object_pairs_hook=reject_duplicate_json_keys)
    except UnicodeDecodeError as error:
        raise PatternError(f"{path} is not UTF-8: {error}") from error
    except (json.JSONDecodeError, RecursionError) as error:
        raise PatternError(f"{path} is not valid JSON: {error}") from error
    except C4Error as error:
        raise PatternError(f"{path}: {error}") from error
    if (
        not is_json_object(document)
        or type(document.get("schemaVersion")) is not int
        or document["schemaVersion"] != PATTERN_SCHEMA_VERSION
    ):
        raise PatternError(f"{path} must be an object with schemaVersion: 2.")
    unknown = set(document) - _FILE_KEYS
    if unknown or "pattern" not in document:
        raise PatternError(f"{path} must hold exactly schemaVersion and pattern.")
    return document["pattern"]


PATTERN_FOLDER_FILE = "pattern.json"


def _skipped(entry: Path) -> bool:
    return entry.name.startswith(".") or entry.name.lower() == "readme.md"


def _folder_pattern(folder: Path) -> Path:
    """The ``pattern.json`` of a pattern folder, which may hold nothing else but a README."""
    found: Optional[Path] = None
    for entry in sorted(folder.iterdir(), key=lambda item: item.name):
        if _skipped(entry):
            continue
        if entry.is_symlink():
            raise PatternError(f"{entry} is a symlink; symlinks are refused.")
        if entry.name != PATTERN_FOLDER_FILE or not entry.is_file():
            raise PatternError(
                f"{entry} is not expected in a pattern folder; it holds {PATTERN_FOLDER_FILE} "
                "and optionally a README.md."
            )
        found = entry
    if found is None:
        raise PatternError(f"{folder} has no {PATTERN_FOLDER_FILE}.")
    return found


def _library_files(directory: Path) -> List[Path]:
    files: List[Path] = []
    for entry in sorted(directory.iterdir(), key=lambda item: item.name):
        if _skipped(entry):
            continue
        if entry.is_symlink():
            raise PatternError(f"{entry} is a symlink; symlinks are refused.")
        if entry.is_dir():
            files.append(_folder_pattern(entry))
        elif entry.suffix == ".json":
            files.append(entry)
        else:
            raise PatternError(f"{entry} is not a .json pattern file or a pattern folder.")
        if len(files) > MAX_PATTERNS:
            raise PatternError(f"{directory} holds more than {MAX_PATTERNS} patterns.")
    return files


def load_pattern_library(directory: Path) -> Dict[str, ReferencePattern]:
    """Loads and resolves a pattern library: ``<id>.json`` files and ``<id>/pattern.json``
    folders.

    README files and dotfiles are skipped; any other file, a symlink, a deeper
    folder, a duplicate pattern ID, more than 200 patterns or more than 50 MiB in
    total is an error, so a pattern is never silently left out. Errors name the file
    relative to the library.
    """
    if directory.is_symlink() or not directory.is_dir():
        raise PatternError(f"{directory} is not a directory.")
    definitions: Dict[str, PatternDefinition] = {}
    total_bytes = 0
    for path in _library_files(directory):
        total_bytes += path.stat().st_size
        if total_bytes > MAX_LIBRARY_BYTES:
            raise PatternError(f"{directory} exceeds the {MAX_LIBRARY_BYTES}-byte size limit.")
        source = path.relative_to(directory).as_posix()
        definition = parse_pattern_definition(_pattern_document(path), source)
        if definition.id in definitions:
            raise PatternError(
                f"Pattern {definition.id!r} is declared in both "
                f"{definitions[definition.id].source} and {source}."
            )
        definitions[definition.id] = definition
    return resolve_patterns(definitions)
