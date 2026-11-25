"""The ``rotation`` block of an element and the ``workload-rotation`` policy rule
(ADR 0033).

An element declares how often its workload must move to another region, site or
host, how long it must stay for the move to count, and where it may move to. The
rule checks the declaration of every software system and container of the tiers a
policy names. Both are pure functions of the parsed model: they open no file and
no connection.
"""

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Dict, List, Mapping, Optional, Sequence, Tuple

from ardoq_sync.architecture.c4 import ELEMENT_ID_PATTERN, C4Error, closed_object
from ardoq_sync.models import C4Level
from ardoq_sync.utils.json_types import is_json_array, is_json_object

if TYPE_CHECKING:
    from ardoq_sync.architecture.policy_config import RuleConfig, Violation
    from ardoq_sync.architecture.policy_rules import RuleModel

COMPONENT_KEY = "rotation"
GRANULARITY_KEY = "rotationGranularity"
INTERVAL_KEY = "maxRotationIntervalDays"
SOAK_KEY = "minSoakHours"
TARGETS_KEY = "rotationTargets"
ROTATION_KEYS = frozenset({GRANULARITY_KEY, INTERVAL_KEY, SOAK_KEY, TARGETS_KEY})
REQUIRED_KEYS: Tuple[str, ...] = (GRANULARITY_KEY, INTERVAL_KEY)

REGION, SITE, HOST = "region", "site", "host"
GRANULARITIES: Tuple[str, ...] = (REGION, SITE, HOST)
MIN_INTERVAL_DAYS, MAX_INTERVAL_DAYS = 1, 3650
MIN_SOAK_HOURS, MAX_SOAK_HOURS = 0, 8760
MAX_TARGETS = 20

GRANULARITY_FIELD = "rotation_granularity"
INTERVAL_FIELD = "rotation_max_interval_days"
SOAK_FIELD = "rotation_min_soak_hours"
TARGETS_FIELD = "rotation_targets"
ROTATION_FIELDS: Tuple[str, ...] = (GRANULARITY_FIELD, INTERVAL_FIELD, SOAK_FIELD, TARGETS_FIELD)
TARGET_SEPARATOR = ","

_TARGET_LEVELS = frozenset({C4Level.DEPLOYMENT_NODE.value, C4Level.INFRASTRUCTURE_NODE.value})
_WORKLOAD_LEVELS = frozenset({C4Level.CONTEXT.value, C4Level.CONTAINER.value})

RULE_WORKLOAD_ROTATION = "workload-rotation"
TIERS: Tuple[int, ...] = (1, 2, 3)
TIER_KEYS: Tuple[str, ...] = tuple(f"tier{tier}" for tier in TIERS)
DEFAULT_INTERVAL_BY_TIER: Mapping[str, int] = {"tier1": 180, "tier2": 365, "tier3": 365}
DEFAULT_TIER_ONE_GRANULARITIES: Tuple[str, ...] = (REGION, SITE)
_TIER_ONE = 1
_ALTERNATE_TARGETS = 2


@dataclass(frozen=True)
class Rotation:
    """What an element declares of its workload's rotation."""

    granularity: str
    max_interval_days: int
    min_soak_hours: Optional[int] = None
    targets: Tuple[str, ...] = ()

    def fields(self) -> Dict[str, Any]:
        """The fields the declaration sets on the element."""
        fields: Dict[str, Any] = {
            GRANULARITY_FIELD: self.granularity,
            INTERVAL_FIELD: self.max_interval_days,
        }
        if self.min_soak_hours is not None:
            fields[SOAK_FIELD] = self.min_soak_hours
        if self.targets:
            fields[TARGETS_FIELD] = TARGET_SEPARATOR.join(self.targets)
        return fields


def _whole_number(value: Any, low: int, high: int, where: str) -> int:
    if type(value) is not int or not low <= value <= high:
        raise C4Error(f"{where} must be a whole number from {low} to {high}.")
    return value


def _targets(value: Any, levels: Mapping[str, str], where: str) -> Tuple[str, ...]:
    if not is_json_array(value) or not 1 <= len(value) <= MAX_TARGETS:
        raise C4Error(f"{where} must be a list of 1 to {MAX_TARGETS} element IDs.")
    targets: List[str] = []
    for index, target in enumerate(value):
        if not isinstance(target, str) or not ELEMENT_ID_PATTERN.fullmatch(target):
            raise C4Error(f"{where}[{index}] must be an element ID.")
        if target in targets:
            raise C4Error(f"{where} names {target!r} more than once.")
        if levels.get(target) not in _TARGET_LEVELS:
            raise C4Error(
                f"{where}[{index}] names {target!r}, which is not a DeploymentNode or an "
                "InfrastructureNode of the model."
            )
        targets.append(target)
    return tuple(targets)


def parse_rotation(value: Any, levels: Mapping[str, str], context: str) -> Rotation:
    """An element's ``rotation`` block, closed and of plain values. ``levels`` are the
    C4 levels of the model's elements, which a target must be one of."""
    where = f"{context}.{COMPONENT_KEY}"
    block = closed_object(value, ROTATION_KEYS, where)
    for key in REQUIRED_KEYS:
        if key not in block:
            raise C4Error(f"{where}.{key} is required.")
    granularity = block[GRANULARITY_KEY]
    if not isinstance(granularity, str) or granularity not in GRANULARITIES:
        raise C4Error(f"{where}.{GRANULARITY_KEY} must be one of {list(GRANULARITIES)}.")
    return Rotation(
        granularity=granularity,
        max_interval_days=_whole_number(
            block[INTERVAL_KEY], MIN_INTERVAL_DAYS, MAX_INTERVAL_DAYS, f"{where}.{INTERVAL_KEY}"
        ),
        min_soak_hours=(
            _whole_number(block[SOAK_KEY], MIN_SOAK_HOURS, MAX_SOAK_HOURS, f"{where}.{SOAK_KEY}")
            if SOAK_KEY in block
            else None
        ),
        targets=(
            _targets(block[TARGETS_KEY], levels, f"{where}.{TARGETS_KEY}")
            if TARGETS_KEY in block
            else ()
        ),
    )


def parse_rotations(
    records: Sequence[Mapping[str, Any]], levels: Mapping[str, str]
) -> Dict[str, Rotation]:
    """Each element's declaration, by element ID. An element's free-form fields may
    not set what the block sets: there is one place to declare a rotation."""
    declared: Dict[str, Rotation] = {}
    for record in records:
        context = f"Component {record['id']!r}"
        fields = record.get("fields", {})
        reserved = sorted(name for name in ROTATION_FIELDS if name in fields)
        if reserved:
            raise C4Error(
                f"{context}.fields sets {reserved}; declare them in the element's {COMPONENT_KEY}."
            )
        if COMPONENT_KEY in record:
            declared[record["id"]] = parse_rotation(record[COMPONENT_KEY], levels, context)
    return declared


def interval_by_tier(value: Any) -> Dict[str, int]:
    """The rule's ``maxRotationIntervalDaysByTier``: the defaults with the tiers a
    policy sets. A key is one of the three strings; YAML's ``1:`` is not. Raises
    ValueError, which the policy loader reports against the policy file."""
    name = "maxRotationIntervalDaysByTier"
    if not is_json_object(value) or not value:
        raise ValueError(f"{name} must be a non-empty map keyed {list(TIER_KEYS)}.")
    intervals = dict(DEFAULT_INTERVAL_BY_TIER)
    for key, days in value.items():
        # YAML reads an unquoted 1 as a number, which is none of the three keys.
        if key not in TIER_KEYS:
            raise ValueError(f"{name} keys must be drawn from {list(TIER_KEYS)}, as text.")
        if type(days) is not int or not MIN_INTERVAL_DAYS <= days <= MAX_INTERVAL_DAYS:
            raise ValueError(
                f"{name}.{key} must be an integer from {MIN_INTERVAL_DAYS} to {MAX_INTERVAL_DAYS}."
            )
        intervals[key] = days
    return intervals


def _element_violations(
    params: Mapping[str, Any], element_id: str, tier: int, declared: Optional[Rotation]
) -> List[str]:
    if declared is None:
        return [f"{element_id!r} is tier {tier} and declares no {COMPONENT_KEY}."]
    found: List[str] = []
    if declared.granularity not in params["allowedGranularities"]:
        found.append(
            f"{element_id!r} rotates by {declared.granularity}; the policy allows "
            f"{list(params['allowedGranularities'])}."
        )
    elif tier == _TIER_ONE and declared.granularity not in params["tier1Granularities"]:
        found.append(
            f"{element_id!r} is tier 1 and rotates by {declared.granularity}; a tier 1 workload "
            f"rotates by one of {list(params['tier1Granularities'])}."
        )
    longest = params["maxRotationIntervalDaysByTier"][f"tier{tier}"]
    if declared.max_interval_days > longest:
        found.append(
            f"{element_id!r} rotates every {declared.max_interval_days} days; tier {tier} "
            f"allows at most {longest}."
        )
    shortest = params["minSoakHours"]
    if (declared.min_soak_hours or 0) < shortest:
        found.append(
            f"{element_id!r} soaks {declared.min_soak_hours or 0} hours at its destination; "
            f"the policy requires at least {shortest}."
        )
    if params["requireAlternateTarget"] and len(declared.targets) < _ALTERNATE_TARGETS:
        found.append(
            f"{element_id!r} names {len(declared.targets)} rotation targets; an alternate needs "
            f"at least {_ALTERNATE_TARGETS}."
        )
    return found


def check_workload_rotation(
    model: "RuleModel", config: "RuleConfig"
) -> Tuple[List["Violation"], Optional[str]]:
    """Every software system and container of a named tier declares a rotation the
    policy accepts. Until a policy names a tier the rule checks nothing."""
    tiers = config.params["tiers"]
    if not tiers:
        return [], "no policy names the tiers it applies to"
    violations: List["Violation"] = []
    for element_id in sorted(model.records):
        tier = model.parsed.nfr.get(element_id, {}).get("tier")
        if model.level(element_id) not in _WORKLOAD_LEVELS:
            continue
        if type(tier) is not int or tier not in tiers:
            continue
        declared = model.parsed.rotation.get(element_id)
        for message in _element_violations(config.params, element_id, tier, declared):
            violations.append(model.violation(config, f"[rotation] {message}", element_id))
    return violations, None
