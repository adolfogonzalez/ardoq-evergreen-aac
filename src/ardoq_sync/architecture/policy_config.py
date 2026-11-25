"""The configuration of the architecture policy rules, and what they find.

Rules run with built-in defaults; a policy in the repository's ``policies/``
folder selects a rule by ``kind`` and overrides its severity, parameters or
``enabled`` flag. Parameters are plain values from fixed sets, never expressions
or patterns, so a policy file cannot make the engine evaluate untrusted code or
regexes.
"""

import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Sequence, Tuple

from ardoq_sync.architecture.ai_governance import HIGH, RISK_TIERS, UNACCEPTABLE
from ardoq_sync.architecture.c4 import PolicyDefinition, PolicyException
from ardoq_sync.architecture.patterns import STATUS_DEPRECATED, STATUS_DRAFT, STATUS_RETIRED
from ardoq_sync.architecture.rotation_policy import (
    DEFAULT_INTERVAL_BY_TIER,
    DEFAULT_TIER_ONE_GRANULARITIES,
    GRANULARITIES,
    MAX_SOAK_HOURS,
    MIN_SOAK_HOURS,
    RULE_WORKLOAD_ROTATION,
    interval_by_tier,
)
from ardoq_sync.architecture.rotation_policy import TIERS as ROTATION_TIERS
from ardoq_sync.utils.json_types import is_json_array

SEVERITY_ERROR = "error"
SEVERITY_WARNING = "warning"
_SEVERITIES = (SEVERITY_ERROR, SEVERITY_WARNING)

RULE_C4_STRUCTURE = "c4-structure"
RULE_NAMING = "naming-standards"
RULE_TECHNOLOGY = "approved-technology"
RULE_INTERFACES = "interface-security"
RULE_RESILIENCY = "nfr-resiliency"
RULE_ADR = "adr-completeness"
RULE_PATTERN = "pattern-conformance"
RULE_EXCEPTIONS = "policy-exceptions"
RULE_AI_GOVERNANCE = "ai-governance"
RULE_ROTATION = RULE_WORKLOAD_ROTATION

_RESILIENCY_CAPABILITIES = (
    "multiZone",
    "encryptionAtRest",
    "encryptionInTransit",
    "monitored",
    "backup",
)
_AI_STRICT_TIERS = (HIGH, UNACCEPTABLE)
_ALWAYS_ALLOWED_KEYS = frozenset({"kind", "severity", "enabled"})


class PolicyConfigError(ValueError):
    """A policy in ``policies/`` does not satisfy the rule configuration contract."""


@dataclass(frozen=True)
class Violation:
    rule: str
    severity: str
    message: str
    element_id: Optional[str] = None
    location: Optional[str] = None
    # Only an exception naming element_id may waive it; a model-wide one may not.
    element_waiver_only: bool = False
    # The FINOS CCC controls whose check failed: those of the capabilities missing.
    ccc_control_ids: Tuple[str, ...] = ()
    # The FINOS AIGF mitigations the failed check stands for (ADR 0030).
    aigf_control_ids: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
            "elementId": self.element_id,
            "location": self.location,
            "cccControlIds": list(self.ccc_control_ids),
            "aigfControlIds": list(self.aigf_control_ids),
        }


@dataclass(frozen=True)
class RuleConfig:
    kind: str
    severity: str
    enabled: bool = True
    policy_id: Optional[str] = None
    params: Dict[str, Any] = field(default_factory=dict[str, Any])


@dataclass
class RuleOutcome:
    rule: str
    policy_id: Optional[str]
    evaluated: bool
    note: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule": self.rule,
            "policyId": self.policy_id,
            "evaluated": self.evaluated,
            "note": self.note,
        }


@dataclass
class PolicyReport:
    violations: List[Violation] = field(default_factory=list[Violation])
    waived: List[Tuple[Violation, PolicyException]] = field(
        default_factory=list[Tuple[Violation, PolicyException]]
    )
    outcomes: List[RuleOutcome] = field(default_factory=list[RuleOutcome])
    # One entry per solution that declares implementsPattern, after exceptions.
    pattern_conformance: List[Dict[str, Any]] = field(default_factory=list[Dict[str, Any]])
    # The FINOS CCC controls a rule compared a capability for, passed or failed.
    ccc_control_ids: Tuple[str, ...] = ()
    # The FINOS CCC controls the model's CALM controls declare, checked or not.
    declared_ccc_control_ids: Tuple[str, ...] = ()
    # The FINOS AIGF mitigations a rule evaluated, passed or failed (ADR 0030).
    aigf_control_ids: Tuple[str, ...] = ()
    # The FINOS AIGF mitigations the model's CALM controls cite, checked or not.
    declared_aigf_control_ids: Tuple[str, ...] = ()

    @property
    def errors(self) -> List[Violation]:
        return [v for v in self.violations if v.severity == SEVERITY_ERROR]

    @property
    def warnings(self) -> List[Violation]:
        return [v for v in self.violations if v.severity == SEVERITY_WARNING]

    @property
    def passed(self) -> bool:
        return not self.errors

    def to_dict(self) -> Dict[str, Any]:
        return {
            "passed": self.passed,
            "violations": [v.to_dict() for v in self.violations],
            "waived": [
                {
                    **violation.to_dict(),
                    "exception": {
                        "reason": exception.reason,
                        "expires": exception.expires.isoformat(),
                        "approvedBy": exception.approved_by,
                    },
                }
                for violation, exception in self.waived
            ],
            "rules": [o.to_dict() for o in self.outcomes],
            "patternConformance": self.pattern_conformance,
            "cccControlIds": list(self.ccc_control_ids),
            "declaredCccControlIds": list(self.declared_ccc_control_ids),
            "aigfControlIds": list(self.aigf_control_ids),
            "declaredAigfControlIds": list(self.declared_aigf_control_ids),
        }


# Parameter validators: (default, check). Each check returns the cleaned value.
def _bool(name: str) -> Callable[[Any], bool]:
    def check(value: Any) -> bool:
        if type(value) is not bool:
            raise PolicyConfigError(f"{name} must be true or false.")
        return value

    return check


def _subset(name: str, allowed: Sequence[Any]) -> Callable[[Any], Tuple[Any, ...]]:
    def check(value: Any) -> Tuple[Any, ...]:
        if (
            not is_json_array(value)
            or not value
            or any(isinstance(v, bool) or v not in allowed for v in value)
        ):
            raise PolicyConfigError(f"{name} must be a non-empty list drawn from {list(allowed)}.")
        return tuple(dict.fromkeys(value))

    return check


_RELATIVE_DIR = re.compile(r"^[A-Za-z0-9_-][A-Za-z0-9._/-]{0,255}$")


def _relative_dir(name: str) -> Callable[[Any], str]:
    """A plain relative directory path: no absolute path, no "..", no "~" or globbing."""

    def check(value: Any) -> str:
        if (
            not isinstance(value, str)
            or not _RELATIVE_DIR.fullmatch(value)
            or any(part in ("", ".", "..") for part in value.rstrip("/").split("/"))
        ):
            raise PolicyConfigError(
                f"{name} must be a relative directory path of letters, digits, '.', '_', '-' "
                "and '/', without '..'."
            )
        return value.rstrip("/")

    return check


def _int_range(name: str, low: int, high: int) -> Callable[[Any], int]:
    def check(value: Any) -> int:
        if type(value) is not int or not low <= value <= high:
            raise PolicyConfigError(f"{name} must be an integer from {low} to {high}.")
        return value

    return check


def _interval_by_tier(value: Any) -> Dict[str, int]:
    try:
        return interval_by_tier(value)
    except ValueError as error:
        raise PolicyConfigError(str(error)) from error


_RULE_PARAMETERS: Dict[str, Dict[str, Tuple[Any, Callable[[Any], Any]]]] = {
    RULE_C4_STRUCTURE: {
        "requireContainerContext": (True, _bool("requireContainerContext")),
    },
    RULE_NAMING: {},
    RULE_TECHNOLOGY: {
        "blockStatuses": (
            ("deprecated", "prohibited"),
            _subset("blockStatuses", ("deprecated", "prohibited")),
        ),
        "requireCatalogued": (True, _bool("requireCatalogued")),
    },
    RULE_INTERFACES: {
        "exposures": (("partner", "public"), _subset("exposures", ("partner", "public"))),
        "requireAuthentication": (True, _bool("requireAuthentication")),
        "requireSpec": (True, _bool("requireSpec")),
    },
    RULE_RESILIENCY: {
        "tiers": ((1,), _subset("tiers", (1, 2, 3))),
        "riskImpacts": (("critical",), _subset("riskImpacts", ("high", "critical"))),
        "requires": (_RESILIENCY_CAPABILITIES, _subset("requires", _RESILIENCY_CAPABILITIES)),
        "minBackupRetentionDays": (1, _int_range("minBackupRetentionDays", 1, 3650)),
        "checkRecoveryObjectives": (True, _bool("checkRecoveryObjectives")),
    },
    RULE_AI_GOVERNANCE: {
        # An element of one of these risk tiers must require guardrails.
        "guardrailTiers": (_AI_STRICT_TIERS, _subset("guardrailTiers", RISK_TIERS)),
        # An element of one of these risk tiers must keep a human in the loop.
        "humanInTheLoopTiers": (_AI_STRICT_TIERS, _subset("humanInTheLoopTiers", RISK_TIERS)),
    },
    RULE_ADR: {
        "requireElements": (False, _bool("requireElements")),
    },
    RULE_ROTATION: {
        # Software systems and containers of these tiers must declare a rotation;
        # empty: the rule checks nothing (ADR 0033).
        "tiers": ((), _subset("tiers", ROTATION_TIERS)),
        "maxRotationIntervalDaysByTier": (dict(DEFAULT_INTERVAL_BY_TIER), _interval_by_tier),
        "allowedGranularities": (GRANULARITIES, _subset("allowedGranularities", GRANULARITIES)),
        "tier1Granularities": (
            DEFAULT_TIER_ONE_GRANULARITIES,
            _subset("tier1Granularities", GRANULARITIES),
        ),
        "minSoakHours": (
            MIN_SOAK_HOURS,
            _int_range("minSoakHours", MIN_SOAK_HOURS, MAX_SOAK_HOURS),
        ),
        "requireAlternateTarget": (False, _bool("requireAlternateTarget")),
    },
    RULE_PATTERN: {
        # Resolved against the working directory; --patterns or REFERENCE_PATTERNS_PATH wins.
        "patternsDir": (None, _relative_dir("patternsDir")),
        # Software systems of these tiers must declare implementsPattern; empty: none must.
        "enforceOnTiers": ((), _subset("enforceOnTiers", (1, 2, 3))),
        # Implementing a pattern in one of these lifecycle states fails; other non-approved
        # states warn.
        "blockStatuses": (
            (STATUS_RETIRED,),
            _subset("blockStatuses", (STATUS_DRAFT, STATUS_DEPRECATED, STATUS_RETIRED)),
        ),
    },
}
_DEFAULT_SEVERITY = {
    RULE_C4_STRUCTURE: SEVERITY_ERROR,
    RULE_NAMING: SEVERITY_WARNING,
    RULE_TECHNOLOGY: SEVERITY_ERROR,
    RULE_INTERFACES: SEVERITY_ERROR,
    RULE_RESILIENCY: SEVERITY_ERROR,
    RULE_ADR: SEVERITY_WARNING,
    RULE_AI_GOVERNANCE: SEVERITY_ERROR,
    RULE_PATTERN: SEVERITY_ERROR,
    RULE_ROTATION: SEVERITY_ERROR,
}
RULE_KINDS: FrozenSet[str] = frozenset(_RULE_PARAMETERS)


def resolve_rules(policies: Sequence[PolicyDefinition]) -> Dict[str, RuleConfig]:
    """Merges policy overrides onto the built-in defaults, one policy per rule kind."""
    configured: Dict[str, RuleConfig] = {
        kind: RuleConfig(
            kind=kind,
            severity=_DEFAULT_SEVERITY[kind],
            params={name: default for name, (default, _) in spec.items()},
        )
        for kind, spec in _RULE_PARAMETERS.items()
    }
    seen: Dict[str, str] = {}
    for policy in policies:
        where = f"Policy {policy.policy_id!r} ({policy.path})"
        rule = policy.rule
        kind = rule.get("kind")
        if kind not in RULE_KINDS:
            raise PolicyConfigError(f"{where}: kind must be one of {sorted(RULE_KINDS)}.")
        if kind in seen:
            raise PolicyConfigError(f"{where}: {kind} is already configured by {seen[kind]!r}.")
        seen[kind] = policy.policy_id
        spec = _RULE_PARAMETERS[kind]
        unknown = set(rule) - _ALWAYS_ALLOWED_KEYS - set(spec)
        if unknown:
            raise PolicyConfigError(
                f"{where}: unsupported keys {sorted(unknown)}; {kind} accepts {sorted(spec)}."
            )
        severity = rule.get("severity", _DEFAULT_SEVERITY[kind])
        if severity not in _SEVERITIES:
            raise PolicyConfigError(f"{where}: severity must be one of {list(_SEVERITIES)}.")
        enabled = _bool(f"{where}: enabled")(rule.get("enabled", True))
        params = dict(configured[kind].params)
        for name, (_, check) in spec.items():
            if name in rule:
                try:
                    params[name] = check(rule[name])
                except PolicyConfigError as error:
                    raise PolicyConfigError(f"{where}: {error}") from error
        configured[kind] = RuleConfig(
            kind=kind,
            severity=severity,
            enabled=enabled,
            policy_id=policy.policy_id,
            params=params,
        )
    return configured
