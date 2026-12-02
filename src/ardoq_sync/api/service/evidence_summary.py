"""Figures the API derives from published evidence (ADR 0011).

Threat-intel evidence holds the intelligence objects and which components they
reach; architecture-policy evidence holds the risk summary. The dashboard and
the web overview read them from the newest envelope of each category.
"""

from collections import Counter
from typing import Any, Dict, Mapping, Optional, Tuple

from ardoq_sync.intel.gti import EXPLOITED_STATES
from ardoq_sync.utils.json_types import EMPTY_OBJECT, is_mapping

THREAT_INTEL_CATEGORY = "threat_intel"
ARCHITECTURE_POLICY_CATEGORY = "architecture_policy"
UNKNOWN_STATE = "unknown"


def _content(envelope: Optional[Mapping[str, Any]]) -> Optional[Mapping[str, Any]]:
    content = envelope.get("content") if envelope else None
    return content if is_mapping(content) else None


def _exposure_states(content: Mapping[str, Any]) -> Dict[Tuple[Any, Any], str]:
    """(component, intel key) -> exploitation state, for each recorded exposure."""
    states = {
        obj.get("key"): str((obj.get("attributes") or EMPTY_OBJECT).get("exploitation_state") or "")
        for obj in content.get("objects") or ()
        if is_mapping(obj)
    }
    return {
        (exposure.get("component"), exposure.get("intel")): states.get(exposure.get("intel"))
        or UNKNOWN_STATE
        for exposure in content.get("exposures") or ()
        if is_mapping(exposure)
    }


def exposures_by_state(envelope: Optional[Mapping[str, Any]]) -> Optional[Dict[str, int]]:
    """Exposures per exploitation state, or None without threat-intel evidence."""
    content = _content(envelope)
    if content is None:
        return None
    return dict(Counter(_exposure_states(content).values()))


def exploited_components(envelope: Optional[Mapping[str, Any]]) -> Optional[int]:
    """Components exposed to at least one exploited vulnerability, or None without evidence."""
    content = _content(envelope)
    if content is None:
        return None
    return len(
        {
            component
            for (component, _), state in _exposure_states(content).items()
            if state in EXPLOITED_STATES
        }
    )


def risk_policy(envelope: Optional[Mapping[str, Any]]) -> Optional[Dict[str, int]]:
    """Elevated risks and soon-expiring exceptions, or None without a recorded summary."""
    content = _content(envelope)
    summary = content.get("riskPolicy") if content else None
    if not is_mapping(summary):
        return None
    return {
        "elevated": int(summary.get("elevated") or 0),
        "exceptions_expiring_30d": int(summary.get("exceptionsExpiring30d") or 0),
    }
