"""Risk records in the architecture manifest.

Policy: a risk with high or critical likelihood or impact must cite a control or
carry an unexpired exception.
"""

import re
from dataclasses import dataclass
from datetime import date
from typing import Any, Collection, Dict, List, Optional, Set, Tuple

from ardoq_sync.utils.json_types import is_json_array, is_json_object

MAX_RISKS = 1000
MAX_TEXT_LENGTH = 1000
MAX_LABEL_LENGTH = 100
MAX_CONTROL_REFS = 50

LEVELS = ("low", "medium", "high", "critical")
ELEVATED_LEVELS = frozenset({"high", "critical"})
REVIEW_CADENCES = ("monthly", "quarterly", "semi-annual", "annual")

_RISK_ID_PATTERN = re.compile(r"^[A-Z][A-Z0-9]{0,15}-[0-9]{1,6}$")
_ISO_DATE_PATTERN = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")

_REQUIRED_KEYS = (
    "id",
    "category",
    "statement",
    "likelihood",
    "impact",
    "riskOwner",
    "reviewCadence",
    "componentIds",
)
_OPTIONAL_KEYS = ("controlRefs", "exception")
_EXCEPTION_KEYS = frozenset({"reason", "expires", "approvedBy"})


class RiskError(ValueError):
    """Raised when a risk record or the risk policy is not satisfied."""


class RiskPolicyViolation(RiskError):
    """A well-formed risk that breaks the mitigation policy; audited as policy.violation."""

    def __init__(self, message: str, risk_id: str) -> None:
        super().__init__(message)
        self.risk_id = risk_id


@dataclass(frozen=True)
class RiskException:
    reason: str
    expires: date
    approved_by: str


@dataclass(frozen=True)
class Risk:
    id: str
    category: str
    statement: str
    likelihood: str
    impact: str
    risk_owner: str
    review_cadence: str
    component_ids: Tuple[str, ...]
    control_refs: Tuple[str, ...] = ()
    exception: Optional[RiskException] = None

    @property
    def is_elevated(self) -> bool:
        return self.likelihood in ELEVATED_LEVELS or self.impact in ELEVATED_LEVELS

    def fields(self) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "Risk Category": self.category,
            "Likelihood": self.likelihood,
            "Impact": self.impact,
            "Risk Owner": self.risk_owner,
            "Review Cadence": self.review_cadence,
            "Control References": "; ".join(self.control_refs),
        }
        if self.exception is not None:
            result["Exception Reason"] = self.exception.reason
            result["Exception Expires"] = self.exception.expires.isoformat()
            result["Exception Approved By"] = self.exception.approved_by
        return result


def _text(record: Dict[str, Any], key: str, where: str, max_len: int) -> str:
    value = record.get(key)
    if not isinstance(value, str) or not value.strip() or len(value) > max_len:
        raise RiskError(
            f"{where}.{key} must be a non-empty string of at most {max_len} characters."
        )
    return value


def _choice(record: Dict[str, Any], key: str, where: str, allowed: Tuple[str, ...]) -> str:
    value = record.get(key)
    if value not in allowed:
        raise RiskError(f"{where}.{key} must be one of: {', '.join(allowed)}.")
    return str(value)


def _parse_exception(raw: Any, where: str) -> RiskException:
    if not is_json_object(raw):
        raise RiskError(f"{where}.exception must be an object.")
    unknown = set(raw) - _EXCEPTION_KEYS
    missing = _EXCEPTION_KEYS - set(raw)
    if unknown or missing:
        raise RiskError(f"{where}.exception needs exactly reason, expires and approvedBy.")
    reason = _text(raw, "reason", f"{where}.exception", MAX_TEXT_LENGTH)
    approved_by = _text(raw, "approvedBy", f"{where}.exception", MAX_LABEL_LENGTH)
    expires_raw = raw.get("expires")
    if not isinstance(expires_raw, str) or not _ISO_DATE_PATTERN.fullmatch(expires_raw):
        raise RiskError(f"{where}.exception.expires must be a date in YYYY-MM-DD form.")
    try:
        expires = date.fromisoformat(expires_raw)
    except ValueError as error:
        raise RiskError(f"{where}.exception.expires is not a valid date.") from error
    return RiskException(reason=reason, expires=expires, approved_by=approved_by)


def parse_risk(record: Any, index: int) -> Risk:
    where = f"risks[{index}]"
    if not is_json_object(record):
        raise RiskError(f"{where} must be an object.")
    unknown = set(record) - set(_REQUIRED_KEYS) - set(_OPTIONAL_KEYS)
    if unknown:
        raise RiskError(f"{where} has unsupported keys: {sorted(unknown)}.")

    risk_id = record.get("id")
    if not isinstance(risk_id, str) or not _RISK_ID_PATTERN.fullmatch(risk_id):
        raise RiskError(f"{where}.id must look like RISK-0047 (uppercase prefix, hyphen, digits).")

    component_ids = record.get("componentIds")
    if (
        not is_json_array(component_ids)
        or not component_ids
        or not all(isinstance(c, str) and c for c in component_ids)
    ):
        raise RiskError(f"{where}.componentIds must be a non-empty list of component ids.")

    control_refs = record.get("controlRefs", [])
    if (
        not is_json_array(control_refs)
        or len(control_refs) > MAX_CONTROL_REFS
        or not all(
            isinstance(c, str) and c.strip() and len(c) <= MAX_LABEL_LENGTH for c in control_refs
        )
    ):
        raise RiskError(
            f"{where}.controlRefs must be a list of at most {MAX_CONTROL_REFS} non-empty strings."
        )

    exception = _parse_exception(record["exception"], where) if "exception" in record else None

    return Risk(
        id=risk_id,
        category=_text(record, "category", where, MAX_LABEL_LENGTH),
        statement=_text(record, "statement", where, MAX_TEXT_LENGTH),
        likelihood=_choice(record, "likelihood", where, LEVELS),
        impact=_choice(record, "impact", where, LEVELS),
        risk_owner=_text(record, "riskOwner", where, MAX_LABEL_LENGTH),
        review_cadence=_choice(record, "reviewCadence", where, REVIEW_CADENCES),
        component_ids=tuple(component_ids),
        control_refs=tuple(control_refs),
        exception=exception,
    )


def policy_violation(risk: Risk, today: date) -> Optional[str]:
    """Returns why ``risk`` breaks the mitigation policy, or None if it complies."""
    if not risk.is_elevated or risk.control_refs:
        return None
    if risk.exception is None:
        return (
            f"{risk.id} is {risk.likelihood} likelihood / {risk.impact} impact but cites no "
            "controlRefs and has no exception."
        )
    if risk.exception.expires < today:
        return (
            f"{risk.id} relies on an exception that expired on "
            f"{risk.exception.expires.isoformat()}."
        )
    return None


def parse_risks(
    raw: Any,
    component_ids: Collection[str],
    today: date,
    breaches: Optional[List[Tuple[str, str]]] = None,
) -> List[Risk]:
    """Parses and validates risks. A risk that breaks the mitigation policy raises
    RiskPolicyViolation, unless ``breaches`` is given: each breach is then appended
    as ``(risk ID, message)`` and the risk is kept, so a sync can publish the model
    and record the breach while the pull-request gate still fails on it."""
    if not is_json_array(raw) or len(raw) > MAX_RISKS:
        raise RiskError(f"risks must be a list of at most {MAX_RISKS} entries.")
    risks: List[Risk] = []
    seen: Set[str] = set()
    for index, record in enumerate(raw):
        risk = parse_risk(record, index)
        if risk.id in seen:
            raise RiskError(f"Duplicate risk id {risk.id!r}.")
        seen.add(risk.id)
        unknown = [c for c in risk.component_ids if c not in component_ids]
        if unknown:
            raise RiskError(f"{risk.id} references unknown component ids: {unknown}.")
        violation = policy_violation(risk, today)
        if violation:
            if breaches is None:
                raise RiskPolicyViolation(violation, risk.id)
            breaches.append((risk.id, violation))
        risks.append(risk)
    return risks
