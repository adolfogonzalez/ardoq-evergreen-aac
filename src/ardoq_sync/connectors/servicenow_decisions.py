"""ServiceNow architecture decisions as the connector reads them (ADR 0084):
the artifacts an instance marks as decisions, where each stands and what each
is related to.

ServiceNow keeps decisions, diagrams, standards and reference models in one
table, and how a decision is marked depends on the release and on the instance.
So the mark is a setting, ``ServiceNowDecisionRead.marker``, and without it
nothing is read. An instance answers a query on a column it does not have with
every row, so the mark is not part of a query: the column is asked for, and
each row is held against the mark here. Rows of which none has the column, or
none the value, mean a setting that is wrong or no longer right: whoever set the
mark had seen a decision that carries it. The decisions are then not read, and
never none. Nor are they read where a table answers no row at all: an instance
leaves out what an account may not see, so an empty table is no proof that
nothing is there.

ServiceNow holds back single rows too: who may read a decision is set on the
decision. The ones the account was given are kept, and the reason says that they
are not all, so that nobody reads "none" from what was held back.

The table names and columns are ServiceNow's own. No column that holds what a
decision says is asked for: no description, note, comment, address of a file or
attachment.

Nothing here does I/O: the connector passes its reader in.
"""

import logging
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple
from urllib.parse import quote

from ardoq_sync.architecture_decisions import (
    ADDRESS_FIELD,
    CATEGORY_FIELD,
    CHANGED_AT_FIELD,
    DOCUMENT_STATE_FIELD,
    GOVERNS,
    MAX_NOT_FOUND,
    NEWER_STATE_FIELD,
    NEWER_VERSION_FIELD,
    NOT_REPORTED,
    STANDING_UNREAD_FIELD,
    STATE_FIELD,
    TARGETS_NOT_FOUND_FIELD,
    TARGETS_NOT_FOUND_LIST_FIELD,
    VERSION_FIELD,
    VERSION_STATES,
)
from ardoq_sync.connectors.servicenow_records import (
    MissingTableError,
    TableReader,
    display_of,
    prose_of,
    record_names,
    value_of,
)
from ardoq_sync.csdm import ARCHITECTURE_DECISION, ARCHITECTURE_DECISION_TYPE, csdm_domain
from ardoq_sync.setting_parsers import ServiceNowDecisionMarker, ServiceNowDecisionRead
from ardoq_sync.utils.numbers import ascii_int
from ardoq_sync.utils.security import sanitize_for_log

logger = logging.getLogger(__name__)

DECISIONS = "architecture_decisions"
ARTIFACT_TABLE = "sn_apm_architectural_artifact"
VERSION_TABLE = "sn_apm_architectural_version"
RELATED_TABLE = "sn_apm_related_entities"
OWNER_COLUMN = "owner.email"
ARTIFACT_FIELDS: Tuple[str, ...] = (
    "sys_id",
    "sys_class_name",
    "name",
    OWNER_COLUMN,
    "state",
    "architectural_category",
    "approved_version",
    "sys_updated_on",
)
VERSION_FIELDS: Tuple[str, ...] = (
    "sys_id",
    "document",
    "version",
    "version_number",
    "state",
    "sys_created_on",
)
RELATED_FIELDS: Tuple[str, ...] = ("sys_id", "document", "target_record", "table_name")
STATE_APPROVED = "approved"
MAX_TEXT_LENGTH = 250

REASON_NO_MARKER = "SERVICENOW_DECISION_MARKER is not set"
REASON_NO_TABLE = "The instance has no table {table}"
REASON_NO_ROW = "The table {table} answered no row: it is empty, or the account may not read it"
REASON_WITHHELD = "Not every row of the table {table} is known to have been given"
REASON_NO_COLUMN = "No row has the column {column} that SERVICENOW_DECISION_MARKER names"
REASON_NO_VALUE = "No artifact carries the value that SERVICENOW_DECISION_MARKER names"

Row = Mapping[str, Any]
Link = Tuple[str, str, str]


@dataclass
class ArchitectureDecisions:
    """What one read of the decisions found. ``reason`` says why they were not
    read, or not all of them; None when they were, however few there are."""

    records: List[Dict[str, Any]] = field(default_factory=lambda: [])
    links: List[Link] = field(default_factory=lambda: [])
    reason: Optional[str] = None


class _Unread(Exception):
    """The decisions cannot be read, and why. Raised and caught here alone."""


def _rows(read_table: TableReader, table: str, columns: Sequence[str]) -> List[Dict[str, Any]]:
    try:
        return list(read_table(table, tuple(dict.fromkeys(columns)), ""))
    except MissingTableError as error:
        logger.warning(
            "ServiceNow architecture decisions: this instance has no table %s, so no "
            "decision was read: %s",
            table,
            sanitize_for_log(error),
        )
        raise _Unread(REASON_NO_TABLE.format(table=table)) from error


def _some(rows: Sequence[Row], table: str) -> None:
    """Refuses a table that answered no row."""
    if not rows:
        logger.warning(
            "ServiceNow architecture decisions: the table %s answered no row. It is "
            "empty, or the account may not read it, so the decisions are not read.",
            table,
        )
        raise _Unread(REASON_NO_ROW.format(table=table))


def _held_back(tables: Sequence[str], is_withheld: Callable[[str], bool]) -> Optional[str]:
    """The reason the decisions are not all there: the first of ``tables`` that
    the account was not given whole, if any."""
    for table in tables:
        if is_withheld(table):
            logger.warning(
                "ServiceNow architecture decisions: not every row of %s is known to have "
                "been given. The decisions that were are kept, and are not taken for all.",
                table,
            )
            return REASON_WITHHELD.format(table=table)
    return None


def _marked(rows: Sequence[Row], marker: ServiceNowDecisionMarker) -> List[Row]:
    """The rows that carry the mark, by the column's value or by what it
    displays, whatever its case."""
    if not any(marker.column in row for row in rows):
        logger.warning(
            "ServiceNow architecture decisions: no row has the column %s that "
            "SERVICENOW_DECISION_MARKER names, so no decision was read.",
            sanitize_for_log(marker.column, 170),
        )
        raise _Unread(REASON_NO_COLUMN.format(column=marker.column))
    wanted = marker.value.casefold()
    return [
        row
        for row in rows
        if wanted
        in {
            (value_of(row, marker.column) or "").casefold(),
            (display_of(row, marker.column) or "").casefold(),
        }
    ]


def _order(version: Row) -> Tuple[int, str, str]:
    """What makes one version later than another: its number, then when it was
    made. A version without a number comes before every one with one."""
    number = ascii_int(value_of(version, "version_number") or "", 9)
    return (
        -1 if number is None else number,
        value_of(version, "sys_created_on") or "",
        value_of(version, "sys_id") or "",
    )


def _state(version: Row) -> str:
    value = value_of(version, "state")
    if value is None:
        return NOT_REPORTED
    return VERSION_STATES.get(value) or display_of(version, "state") or value


def _number(version: Row) -> Optional[str]:
    return display_of(version, "version") or value_of(version, "version_number")


def _standing(artifact: Row, versions: Sequence[Row], whole: bool) -> Dict[str, Any]:
    """Where a decision stands: the version the artifact names as approved, or,
    where it names none, the latest in the state approved, with the latest of
    all beside it when that is a later one. Without either, the latest version
    and its own state. A named version that was not returned is not reported,
    and no other is taken for it. Where the account was not given the ``whole``
    table of versions, a named version it lacks is one that was held back, and
    none is picked for an artifact that names none, since the one held back can
    have taken its place: the standing is marked as not read."""
    ordered = sorted(versions, key=_order)
    named = value_of(artifact, "approved_version")
    if named:
        held = [row for row in ordered if value_of(row, "sys_id") == named]
    elif not whole:
        held = []
    else:
        held = [row for row in ordered if value_of(row, "state") == STATE_APPROVED] or ordered
    if not held:
        return {STATE_FIELD: NOT_REPORTED} if whole else {STANDING_UNREAD_FIELD: True}
    shown, latest = held[-1], ordered[-1]
    standing: Dict[str, Any] = {STATE_FIELD: _state(shown), VERSION_FIELD: _number(shown)}
    if _order(latest) > _order(shown):
        standing[NEWER_VERSION_FIELD] = _number(latest) or NOT_REPORTED
        standing[NEWER_STATE_FIELD] = _state(latest)
    return standing


def _record(
    artifact: Row, standing: Mapping[str, Any], address: str, sys_id: str
) -> Dict[str, Any]:
    owner = value_of(artifact, OWNER_COLUMN)
    fields: Dict[str, Any] = {
        "sys_id": sys_id,
        "sys_class_name": value_of(artifact, "sys_class_name"),
        "csdm_class": ARCHITECTURE_DECISION,
        "csdm_domain": csdm_domain(ARCHITECTURE_DECISION),
        "owner_email": owner.lower() if owner else None,
        **standing,
        DOCUMENT_STATE_FIELD: display_of(artifact, "state"),
        CATEGORY_FIELD: prose_of(artifact, "architectural_category", MAX_TEXT_LENGTH),
        ADDRESS_FIELD: address.replace("{sys_id}", quote(sys_id, safe="")),
        CHANGED_AT_FIELD: value_of(artifact, "sys_updated_on"),
    }
    return {
        "id": sys_id,
        **record_names(artifact, ("name",), sys_id),
        "kind": DECISIONS,
        "type": ARCHITECTURE_DECISION_TYPE,
        "fields": {name: value for name, value in fields.items() if value is not None},
    }


def _relate(
    rows: Sequence[Row], decisions: Mapping[str, Dict[str, Any]], held: Set[str]
) -> List[Link]:
    """The link from each decision to each thing it names that the run holds a
    record of, once. The rest is counted on the decision and named by table and
    ID, never by what the row displays: that can be a server's name."""
    links: Set[Link] = set()
    missing: Dict[str, Set[str]] = {}
    for row in rows:
        decision, target = value_of(row, "document"), value_of(row, "target_record")
        if decision is None or decision not in decisions or not target:
            continue
        if target in held:
            links.add((decision, target, GOVERNS))
        else:
            table = value_of(row, "table_name") or "unnamed table"
            missing.setdefault(decision, set()).add(f"{table} {target}")
    for sys_id, names in missing.items():
        fields = decisions[sys_id]["fields"]
        fields[TARGETS_NOT_FOUND_FIELD] = len(names)
        fields[TARGETS_NOT_FOUND_LIST_FIELD] = sorted(names)[:MAX_NOT_FOUND]
    return sorted(links)


def _read(
    read_table: TableReader,
    is_withheld: Callable[[str], bool],
    marker: ServiceNowDecisionMarker,
    address: str,
    records: Sequence[Mapping[str, Any]],
) -> ArchitectureDecisions:
    column = (marker.column,)
    artifacts: List[Row] = list(
        _rows(
            read_table,
            ARTIFACT_TABLE,
            (*ARTIFACT_FIELDS, *(() if marker.on_version else column)),
        )
    )
    versions: List[Row] = list(
        _rows(
            read_table,
            VERSION_TABLE,
            (*VERSION_FIELDS, *(column if marker.on_version else ())),
        )
    )
    related = _rows(read_table, RELATED_TABLE, RELATED_FIELDS)
    held_back = _held_back((ARTIFACT_TABLE, VERSION_TABLE, RELATED_TABLE), is_withheld)
    _some(artifacts, ARTIFACT_TABLE)
    if marker.on_version:
        _some(versions, VERSION_TABLE)
        marked = {value_of(row, "document") for row in _marked(versions, marker)}
        artifacts = [row for row in artifacts if value_of(row, "sys_id") in marked]
    else:
        artifacts = _marked(artifacts, marker)
    if not artifacts:
        logger.warning(
            "ServiceNow architecture decisions: no artifact carries the value that "
            "SERVICENOW_DECISION_MARKER names, so none is taken for a decision and the "
            "decisions are not read."
        )
        raise _Unread(held_back or REASON_NO_VALUE)
    if not is_withheld(RELATED_TABLE):
        _some(related, RELATED_TABLE)
    of_artifact: Dict[Optional[str], List[Row]] = {}
    for version in versions:
        of_artifact.setdefault(value_of(version, "document"), []).append(version)
    # A record the run holds is what it is, and is not made a decision.
    held = {str(record["id"]) for record in records if record.get("id")}
    whole = not is_withheld(VERSION_TABLE)
    decisions = {
        sys_id: _record(
            artifact, _standing(artifact, of_artifact.get(sys_id, ()), whole), address, sys_id
        )
        for artifact in artifacts
        if (sys_id := value_of(artifact, "sys_id")) and sys_id not in held
    }
    links = _relate(related, decisions, held)
    return ArchitectureDecisions(
        [decisions[sys_id] for sys_id in sorted(decisions)], links, held_back
    )


def read_architecture_decisions(
    read_table: TableReader,
    is_withheld: Callable[[str], bool],
    settings: ServiceNowDecisionRead,
    host: str,
    records: Sequence[Mapping[str, Any]],
) -> ArchitectureDecisions:
    """Reads the decisions and what each governs among the run's ``records``.
    ``host`` is the instance's own address, which every decision's starts with, and
    ``is_withheld`` says of a table just read whether rows of it were held back.
    A table the instance lacks or answers no row of, a mark no row has the
    column of or no artifact the value of, and no mark at all leave the decisions
    unread, with the reason; any other failed read fails the source."""
    if settings.marker is None:
        logger.warning(
            "ServiceNow architecture decisions: SERVICENOW_DECISION_MARKER is not set, "
            "so nothing says which artifacts are decisions and none was read."
        )
        return ArchitectureDecisions(reason=REASON_NO_MARKER)
    try:
        found = _read(read_table, is_withheld, settings.marker, f"{host}{settings.path}", records)
    except _Unread as unread:
        return ArchitectureDecisions(reason=str(unread))
    logger.info(
        "ServiceNow architecture decisions: %d decisions, %d links to what they govern.",
        len(found.records),
        len(found.links),
    )
    return found
