"""ServiceNow Vulnerability Response as the connector reads it (ADR 0032).

Vulnerable items are read whole, active ones only, by the connector's own
``sys_id`` keyset reader, a page at a time and never held, and by choice the
remediation tasks, the application vulnerable items and the deferral requests.
None of them becomes a record.

Each active item is counted on the configuration item or Business Application
it names: how many are open, critical, high, past their remediation target,
deferred, and deferred past their date; the highest risk score; the scanners;
and one remediation status. A record no active item names is CLEAN, which says
that ServiceNow records no open item for it, not that a scanner covered it. It
is said only of a kind whose items were read: with no table of application
items set, a Business Application is given no status at all.

The well-formed CVE IDs of a record's items become its ``known_vulnerabilities``,
the input threat intelligence already reads. Nothing else of an item is kept: no
description, proof or scanner output. This module creates no vulnerability
record; the threat intelligence enrichment is the only code that does.

Nothing here does I/O: the connector passes its reader in.
"""

import logging
import re
from dataclasses import dataclass, field
from datetime import date, timedelta
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from ardoq_sync.connectors.servicenow_records import (
    APPS,
    CIS,
    TableReader,
    date_of,
    display_of,
    fields_of,
    first_display,
    first_value,
    read_layer,
    stream_layer,
    upper_snake,
    value_of,
)
from ardoq_sync.csdm import (
    APPROACHING_TTR,
    CLEAN,
    DEFERRED,
    EXPIRED_DEFERRAL,
    MAX_RISK_SCORE,
    PAST_DUE_TTR,
    REMEDIATION_STATUS_ORDER,
    WITHIN_TTR,
)
from ardoq_sync.csdm import REMEDIATION_STATUSES as REMEDIATION_STATUSES
from ardoq_sync.setting_parsers import ServiceNowTables
from ardoq_sync.utils.numbers import ascii_int

logger = logging.getLogger(__name__)

STATUS_ORDER = REMEDIATION_STATUS_ORDER
APPROACHING_DAYS = 7
MAX_CVES = 200
MAX_SCANNERS = 10
MAX_SCANNER_LENGTH = 80
ACTIVE_QUERY = "active=true"
CVE_ID = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,7}$")
_CVE_BREAK = re.compile(r"[\s,;]+")

_TARGET_STATUS_FIELDS = ("ttr_status", "remediation_status", "sla_status", "u_ttr_status")
_TARGET_DATE_FIELDS = (
    "ttr_target_date",
    "remediation_target_date",
    "target_date",
    "sla_due_date",
    "due_date",
)
_DEFERRAL_FIELDS = ("defer_until", "deferral_date", "deferred_until", "until_date", "u_defer_until")
_SCANNER_FIELDS = ("source", "integration", "integration_instance", "scanner")
_CVE_FIELDS = (
    "vulnerability",
    "vulnerability.id",
    "vulnerability.cve",
    "vulnerability.cves_list",
    "cve",
    "u_cve",
)
_APPLICATION_FIELDS = ("business_application", "application", "cmdb_ci")
_TASK_ITEM_FIELDS = ("cmdb_ci", "ci", "configuration_item")
_EXCEPTION_ITEM_FIELDS = ("vulnerable_item", "vi", "source_record")
_EXCEPTION_DATE_FIELDS = ("until_date", "defer_until", "end_date", "expires")
_EXCEPTION_STATE_FIELDS = ("state", "approval")
# A request in one of these states was never granted, so it defers nothing.
_UNGRANTED_WORDS = ("REJECT", "CANCEL", "DRAFT", "REQUEST", "PENDING", "AWAIT", "NOT_", "UNAPPROV")
_GRANTED_WORDS = ("APPROV", "ACCEPT", "GRANT")
_PAST_WORDS = ("MISSED", "PAST", "OVERDUE", "BREACH")
_APPROACHING_WORDS = ("APPROACH", "AT_RISK", "NEAR")
# Whole words: Unmet is not Met.
_ON_TRACK_WORDS = frozenset({"TRACK", "WITHIN", "MET", "ACHIEVED", "PROGRESS"})
_NEGATIONS = frozenset({"NOT", "NO", "NEVER"})

# No description, proof or scanner output: only what the rollup counts.
VIT_FIELDS: Tuple[str, ...] = tuple(
    dict.fromkeys(
        (
            "sys_id",
            "sys_class_name",
            "state",
            "risk_score",
            "risk_rating",
            *_APPLICATION_FIELDS,
            *_TARGET_STATUS_FIELDS,
            *_TARGET_DATE_FIELDS,
            *_DEFERRAL_FIELDS,
            *_SCANNER_FIELDS,
            *_CVE_FIELDS,
        )
    )
)
TASK_FIELDS: Tuple[str, ...] = ("sys_id", "sys_class_name", *_TASK_ITEM_FIELDS)
EXCEPTION_FIELDS: Tuple[str, ...] = (
    "sys_id",
    "sys_class_name",
    *_EXCEPTION_ITEM_FIELDS,
    *_EXCEPTION_DATE_FIELDS,
    *_EXCEPTION_STATE_FIELDS,
)


@dataclass
class _Rollup:
    """What the active vulnerable items of one record add up to."""

    open: int = 0
    critical: int = 0
    high: int = 0
    overdue: int = 0
    deferred: int = 0
    expired: int = 0
    max_score: Optional[int] = None
    statuses: Set[str] = field(default_factory=lambda: set())
    scanners: Set[str] = field(default_factory=lambda: set())
    # Each CVE ID with the highest risk score an item gives it.
    cves: Dict[str, int] = field(default_factory=lambda: {})


@dataclass
class ExposureRollup:
    """What one read of Vulnerability Response counted."""

    records_with_items: int = 0
    items_counted: int = 0
    items_skipped: int = 0
    closed_items: int = 0
    requests_not_granted: int = 0


def _standing(row: Mapping[str, Any]) -> Optional[str]:
    """What the row's own status says of its remediation target, when it says
    something this reader knows. A negated word, as in Not Breached, says the
    opposite; any other text says nothing and the target's date decides."""
    standing = upper_snake(first_display(row, _TARGET_STATUS_FIELDS))
    negated = bool(_NEGATIONS.intersection(standing.split("_")))
    if any(word in standing for word in _PAST_WORDS):
        return WITHIN_TTR if negated else PAST_DUE_TTR
    if negated:
        return None
    if any(word in standing for word in _APPROACHING_WORDS):
        return APPROACHING_TTR
    return WITHIN_TTR if _ON_TRACK_WORDS.intersection(standing.split("_")) else None


def risk_score(row: Mapping[str, Any]) -> Optional[int]:
    """An item's risk score when it is a whole number from 0 to 100."""
    number = ascii_int(value_of(row, "risk_score") or "", 3)
    return number if number is not None and number <= MAX_RISK_SCORE else None


def cve_ids(row: Mapping[str, Any]) -> List[str]:
    """The well-formed CVE IDs an item names, from a field's value or its display
    value. Any other text is dropped here and stored nowhere."""
    found: Set[str] = set()
    for name in _CVE_FIELDS:
        for text in (value_of(row, name), display_of(row, name)):
            for part in _CVE_BREAK.split((text or "").upper()):
                if CVE_ID.fullmatch(part):
                    found.add(part)
    return sorted(found)


def item_status(row: Mapping[str, Any], today: date, deferral: Optional[str] = None) -> str:
    """One active item's standing: against its deferral when it is deferred, else
    against its remediation target, from the target's status where the row gives
    one this reader knows and from its date otherwise."""
    if "DEFER" in upper_snake(display_of(row, "state")):
        until = date_of(row, _DEFERRAL_FIELDS) or deferral
        return EXPIRED_DEFERRAL if until is not None and until < today.isoformat() else DEFERRED
    standing = _standing(row)
    if standing is not None:
        return standing
    target = date_of(row, _TARGET_DATE_FIELDS)
    if target is None:
        return WITHIN_TTR
    if target < today.isoformat():
        return PAST_DUE_TTR
    near = (today + timedelta(days=APPROACHING_DAYS)).isoformat()
    return APPROACHING_TTR if target <= near else WITHIN_TTR


def _count(rollup: _Rollup, row: Mapping[str, Any], status: str) -> None:
    rollup.open += 1
    rollup.statuses.add(status)
    rating = upper_snake(display_of(row, "risk_rating"))
    rollup.critical += "CRITICAL" in rating
    rollup.high += "HIGH" in rating
    rollup.overdue += status == PAST_DUE_TTR
    rollup.deferred += status in (DEFERRED, EXPIRED_DEFERRAL)
    rollup.expired += status == EXPIRED_DEFERRAL
    score = risk_score(row)
    if score is not None:
        rollup.max_score = max(score, rollup.max_score or 0)
    scanner = first_display(row, _SCANNER_FIELDS)
    if scanner:
        rollup.scanners.add(scanner[:MAX_SCANNER_LENGTH])
    for cve in cve_ids(row):
        rollup.cves[cve] = max(score or 0, rollup.cves.get(cve, 0))


def rollup_fields(rollup: Optional[_Rollup], items_read: bool = True) -> Dict[str, Any]:
    """A record's vulnerability response fields: CLEAN with no active item, and
    nothing at all when no table of its kind's items was read."""
    if rollup is None or not rollup.open:
        return {"vr_open_vit_count": 0, "vr_remediation_status": CLEAN} if items_read else {}
    fields: Dict[str, Any] = {
        "vr_open_vit_count": rollup.open,
        "vr_critical_vit_count": rollup.critical,
        "vr_high_vit_count": rollup.high,
        "vr_overdue_sla_count": rollup.overdue,
        "vr_deferred_vit_count": rollup.deferred,
        "vr_expired_deferral_count": rollup.expired,
        "vr_remediation_status": next(s for s in STATUS_ORDER if s in rollup.statuses),
    }
    if rollup.max_score is not None:
        fields["vr_max_risk_score"] = rollup.max_score
    if rollup.scanners:
        fields["vr_scanner_sources"] = ", ".join(sorted(rollup.scanners)[:MAX_SCANNERS])
    return fields


def known_vulnerabilities(rollup: _Rollup) -> List[str]:
    """A record's CVE IDs, those of the highest risk score first, then by ID."""
    ordered = sorted(rollup.cves, key=lambda cve: (-rollup.cves[cve], cve))
    return ordered[:MAX_CVES]


def _granted(row: Mapping[str, Any]) -> bool:
    """Whether a deferral request was granted. Its state decides where it says
    either way, and its approval only where the state does not: an approved
    request may still show an approval that was never asked for. A request
    that says neither was not refused."""
    for name in _EXCEPTION_STATE_FIELDS:
        state = upper_snake(display_of(row, name))
        if any(word in state for word in _UNGRANTED_WORDS):
            return False
        if any(word in state for word in _GRANTED_WORDS):
            return True
    return True


def _deferral_dates(
    read_table: TableReader, tables: Sequence[str], result: ExposureRollup
) -> Dict[str, str]:
    """Per vulnerable item, the latest date a granted deferral request gives it:
    an extension replaces the request it follows."""
    dates: Dict[str, str] = {}
    for row in read_layer(read_table, tables, EXCEPTION_FIELDS):
        item = first_value(row, _EXCEPTION_ITEM_FIELDS)
        until = date_of(row, _EXCEPTION_DATE_FIELDS)
        if not item or not until:
            continue
        if not _granted(row):
            result.requests_not_granted += 1
            continue
        dates[item] = max(until, dates.get(item, until))
    return dates


def _target(
    row: Mapping[str, Any],
    names: Sequence[str],
    kind: str,
    targets: Mapping[str, Mapping[str, Any]],
) -> Optional[str]:
    """The record of ``kind`` an item names, when the run read it."""
    for name in names:
        ref = value_of(row, name)
        if ref and targets.get(ref, {}).get("kind") == kind:
            return ref
    return None


def read_vulnerability_response(
    read_table: TableReader,
    tables: ServiceNowTables,
    records: Sequence[Dict[str, Any]],
    today: date,
    stream: Optional[TableReader] = None,
) -> ExposureRollup:
    """Reads Vulnerability Response whole and sets its rollup on the run's
    configuration items and Business Applications, in one pass over the items.
    ``stream`` reads the items and the tasks, a page at a time when the connector
    gives one."""
    stream = stream or read_table
    vr = tables.vr
    result = ExposureRollup()
    targets = {
        str(record["id"]): record
        for record in records
        if record.get("kind") in (CIS, APPS) and record.get("id")
    }
    deferrals = _deferral_dates(read_table, vr.exceptions, result)
    rollups: Dict[str, _Rollup] = {}
    layers = {CIS: vr.vulnerable_items, APPS: vr.app_vulnerable_items}
    for kind, names in ((CIS, ("cmdb_ci",)), (APPS, _APPLICATION_FIELDS)):
        layer = layers[kind]
        for row in stream_layer(stream, layer, VIT_FIELDS, ACTIVE_QUERY):
            state = upper_snake(display_of(row, "state"))
            if "CLOSED" in state or "RESOLVED" in state:
                result.closed_items += 1
                continue
            target = _target(row, names, kind, targets)
            if target is None:
                result.items_skipped += 1
                continue
            status = item_status(row, today, deferrals.get(value_of(row, "sys_id") or ""))
            _count(rollups.setdefault(target, _Rollup()), row, status)
            result.items_counted += 1
    tasks: Dict[str, int] = {}
    for row in stream_layer(stream, vr.tasks, TASK_FIELDS, ACTIVE_QUERY):
        item = first_value(row, _TASK_ITEM_FIELDS)
        if item and targets.get(item, {}).get("kind") == CIS:
            tasks[item] = tasks.get(item, 0) + 1
    for sys_id in sorted(targets):
        record, rollup = targets[sys_id], rollups.get(sys_id)
        fields = fields_of(record)
        items_read = bool(layers[str(record.get("kind"))])
        fields.update(rollup_fields(rollup, items_read))
        if sys_id in tasks:
            fields["vr_open_task_count"] = tasks[sys_id]
        if rollup is not None and rollup.cves:
            record["known_vulnerabilities"] = known_vulnerabilities(rollup)
    result.records_with_items = len(rollups)
    logger.info(
        "ServiceNow VR: %d active vulnerable items counted on %d records, %d skipped "
        "because they name nothing that was read, %d closed items ignored, %d deferral "
        "requests that were not granted ignored.",
        result.items_counted,
        result.records_with_items,
        result.items_skipped,
        result.closed_items,
        result.requests_not_granted,
    )
    return result
