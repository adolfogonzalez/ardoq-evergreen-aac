"""Rows of findings read out of the newest signed evidence envelopes: the same
columns the governed views ``v_evidence_drift_findings``,
``v_evidence_policy_violations`` and ``v_evidence_threat_exposures`` hold, for the
envelope the API's data source returns."""

import threading
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple, cast

from ardoq_sync.sync.evidence_views import (
    DRIFT_FINDINGS_VIEW,
    POLICY_VIOLATIONS_VIEW,
    THREAT_EXPOSURES_VIEW,
)
from ardoq_sync.utils.json_types import EMPTY_OBJECT, is_mapping

_DRIFT_COLUMNS: Tuple[str, ...] = tuple(name for name, _ in DRIFT_FINDINGS_VIEW.columns[4:])
_POLICY_COLUMNS: Tuple[str, ...] = tuple(name for name, _ in POLICY_VIOLATIONS_VIEW.columns[4:])
_EXPOSURE_COLUMNS: Tuple[str, ...] = tuple(name for name, _ in THREAT_EXPOSURES_VIEW.columns[4:])

# Evidence array -> (drift kind, {row column: finding key}).
_DRIFT_ARRAYS: Tuple[Tuple[str, str, Mapping[str, str]], ...] = (
    (
        "phantom",
        "phantom",
        {"element_id": "elementId", "provider": "provider", "resource_id": "resourceId"},
    ),
    (
        "shadow",
        "shadow",
        {
            "provider": "provider",
            "resource_id": "resourceId",
            "resource_name": "name",
            "resource_type": "resourceType",
        },
    ),
    (
        "configuration",
        "configuration",
        {
            "element_id": "elementId",
            "capability": "attribute",
            "declared_value": "declared",
            "observed_value": "actual",
            "message": "note",
        },
    ),
    (
        "resiliencyDrift",
        "resiliency",
        {
            "element_id": "elementId",
            "provider": "provider",
            "resource_id": "resourceId",
            "capability": "property",
            "declared_value": "expected",
            "observed_value": "actual",
            "severity": "severity",
            "ccc_control_ids": "cccControlIds",
            "aigf_control_ids": "aigfControlIds",
        },
    ),
    (
        "resiliencyNotObservable",
        "not_observable",
        {
            "element_id": "elementId",
            "provider": "provider",
            "resource_id": "resourceId",
            "capability": "property",
            "declared_value": "expected",
            "message": "reason",
            "ccc_control_ids": "cccControlIds",
            "aigf_control_ids": "aigfControlIds",
        },
    ),
)


def _content(envelope: Optional[Mapping[str, Any]]) -> Mapping[str, Any]:
    content = envelope.get("content") if envelope else None
    return content if is_mapping(content) else EMPTY_OBJECT


def _items(content: Mapping[str, Any], key: str) -> Iterable[Mapping[str, Any]]:
    return (item for item in content.get(key) or () if is_mapping(item))


def evidence_reference(envelope: Optional[Mapping[str, Any]]) -> Optional[Dict[str, Any]]:
    """Which envelope the rows came from, so an answer can cite it; None without one."""
    if not envelope:
        return None
    return {
        "category": envelope.get("category"),
        "created_at": envelope.get("createdAt"),
        "sha256": envelope.get("sha256"),
        # The data source keeps an envelope's HMAC-SHA256 signature only when it
        # verified at publication, so this is the read model's verdict.
        "signed": bool(envelope.get("hmacSha256")),
    }


def _blank(columns: Tuple[str, ...]) -> Dict[str, Any]:
    return dict.fromkeys(columns)


def _try_int(value: Any) -> Optional[int]:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value.strip())
        except ValueError:
            return None
    return None


def _cell_text(value: Any) -> str:
    return "" if value is None else str(value)


def drift_findings(envelope: Optional[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """One row per drift finding of an ``architecture_drift`` envelope."""
    content = _content(envelope)
    rows: List[Dict[str, Any]] = []
    for path, kind, columns in _DRIFT_ARRAYS:
        for finding in _items(content, path):
            row = _blank(_DRIFT_COLUMNS)
            row["drift_kind"] = kind
            for column, key in columns.items():
                row[column] = finding.get(key)
            rows.append(row)
    return rows


def policy_violations(envelope: Optional[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """One row per rule violation and per risk-mitigation breach of an
    ``architecture_policy`` envelope."""
    content = _content(envelope)
    risk_policy = content.get("riskPolicy")
    summary = risk_policy if is_mapping(risk_policy) else EMPTY_OBJECT
    elevated = _try_int(summary.get("elevated"))
    expiring = _try_int(summary.get("exceptionsExpiring30d"))
    rows: List[Dict[str, Any]] = []
    for violation in _items(content, "violations"):
        row = _blank(_POLICY_COLUMNS)
        row.update(
            {
                "rule": violation.get("rule"),
                "severity": violation.get("severity"),
                "element_id": violation.get("elementId"),
                "message": violation.get("message"),
                "elevated_risks": elevated,
                "exceptions_expiring_30d": expiring,
                "ccc_control_ids": violation.get("cccControlIds"),
                "aigf_control_ids": violation.get("aigfControlIds"),
            }
        )
        rows.append(row)
    for breach in _items(content, "riskPolicyViolations"):
        row = _blank(_POLICY_COLUMNS)
        row.update(
            {
                "rule": "risk-mitigation",
                "severity": "error",
                "risk_id": breach.get("riskId"),
                "message": breach.get("message"),
                "elevated_risks": elevated,
                "exceptions_expiring_30d": expiring,
            }
        )
        rows.append(row)
    return rows


def threat_exposures(envelope: Optional[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """One row per exposure of a ``threat_intel`` envelope, with the intelligence
    object it names."""
    content = _content(envelope)
    category = envelope.get("category") if envelope else None
    objects = {
        item["key"]: item for item in _items(content, "objects") if isinstance(item.get("key"), str)
    }
    rows: List[Dict[str, Any]] = []
    for exposure in _items(content, "exposures"):
        intel = objects.get(exposure.get("intel"), EMPTY_OBJECT)
        attributes = intel.get("attributes")
        row = _blank(_EXPOSURE_COLUMNS)
        row.update(
            {
                "category": category,
                "provider": intel.get("provider"),
                "cve_id": intel.get("cveId"),
                "intel_key": exposure.get("intel"),
                "exploitation_state": (attributes if is_mapping(attributes) else EMPTY_OBJECT).get(
                    "exploitation_state"
                ),
                "component_id": exposure.get("component"),
                "match_method": exposure.get("match"),
                "matched_on": exposure.get("matchedOn"),
            }
        )
        rows.append(row)
    return rows


def _holds(cell: object, value: str) -> bool:
    """Whether a list column holds ``value``; a cell that is no list holds nothing."""
    if not isinstance(cell, list):
        return False
    return value in cast(List[object], cell)


def matching(
    rows: Iterable[Mapping[str, Any]],
    wanted: Mapping[str, Optional[str]],
    limit: int,
    holding: Optional[Mapping[str, Optional[str]]] = None,
) -> Dict[str, Any]:
    """The rows whose columns equal every value given in ``wanted`` (compared without
    case) and whose list columns hold every value given in ``holding`` (compared
    exactly), cut to ``limit``, with how many matched in all. Only the rows returned
    are copied; the rest are counted."""
    filters = {column: value.lower() for column, value in wanted.items() if value}
    held = {column: value for column, value in (holding or {}).items() if value}
    found: List[Dict[str, Any]] = []
    matched = 0
    for row in rows:
        if all(
            _cell_text(row.get(column)).lower() == value for column, value in filters.items()
        ) and all(_holds(row.get(column), value) for column, value in held.items()):
            matched += 1
            if len(found) < limit:
                found.append(dict(row))
    return {"items": found, "matched": matched, "truncated": matched > limit}


class EnvelopeRows:
    """The finding rows of the newest envelope of each category, built once.

    An envelope is the same until the engine publishes the next, and every call of
    a findings tool turned the whole of it into rows again. The rows are kept under
    the envelope's SHA-256, one envelope for each category, and are shared: a
    reader copies the rows it returns (``matching``) and changes none.
    """

    def __init__(self) -> None:
        self._held: Dict[str, Tuple[str, List[Dict[str, Any]]]] = {}
        self._lock = threading.Lock()

    def rows(
        self,
        category: str,
        envelope: Optional[Mapping[str, Any]],
        build: Callable[[Optional[Mapping[str, Any]]], List[Dict[str, Any]]],
    ) -> List[Dict[str, Any]]:
        digest = envelope.get("sha256") if envelope else None
        if not isinstance(digest, str) or not digest:
            # Nothing says which envelope this is, so nothing is kept of it.
            return build(envelope)
        with self._lock:
            held = self._held.get(category)
        if held is not None and held[0] == digest:
            return held[1]
        built = build(envelope)
        with self._lock:
            self._held[category] = (digest, built)
        return built
