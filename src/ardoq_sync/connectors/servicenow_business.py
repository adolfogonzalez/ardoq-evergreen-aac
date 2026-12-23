"""ServiceNow business architecture as the connector reads it (ADR 0046):
business capabilities with their hierarchy and how each is delivered, value
streams, the stages of each and the capabilities that enable a stage.

ServiceNow ships the capability table. Value streams, their stages and the
columns that say who delivers a capability are an instance's own, so every
table and column name comes from ``ServiceNowBusinessTables``. An instance
without one of the tables is told so in the log and the rest is still read: a
missing table is not a failed source here. A column the instance lacks is
left out of its answer by ServiceNow, and the field it would fill is not set.

A capability is a configuration item the connector already reads, so its
record is enriched and never added a second time. A capability's level is
counted from its parents, L1 at the top, not taken from the instance's own
level column, whose first level differs between instances.

Nothing here does I/O: the connector passes its reader in.
"""

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from ardoq_sync.connectors.servicenow_records import (
    APPS,
    CI_FIELDS,
    CIS,
    RELATIONSHIP_FIELDS,
    MissingTableError,
    TableReader,
    ci_fields,
    display_of,
    fields_of,
    prose_of,
    record_names,
    value_of,
)
from ardoq_sync.csdm import (
    BUSINESS_CAPABILITY,
    BUSINESS_CAPABILITY_CLASS,
    VALUE_STREAM,
    VALUE_STREAM_STAGE,
    VALUE_STREAM_STAGE_TYPE,
    VALUE_STREAM_TYPE,
    csdm_domain,
)
from ardoq_sync.setting_parsers import ServiceNowBusinessTables
from ardoq_sync.utils.bounded_lists import joined_within
from ardoq_sync.utils.numbers import ascii_int
from ardoq_sync.utils.security import sanitize_for_log

logger = logging.getLogger(__name__)

VALUE_STREAMS = "value_streams"
VALUE_STREAM_STAGES = "value_stream_stages"
CONTAINS = "CONTAINS"
ENABLED_BY = "ENABLED_BY"
# A hierarchy deeper than this is a loop or a mistake; its records get no level.
MAX_CAPABILITY_DEPTH = 12
MAX_ID_LENGTH = 64
MAX_TEXT_LENGTH = 512
# The value streams named on one capability, at most.
MAX_NAMES = 20
MAX_SEQUENCE = 9999

CAPABILITY_ID = "business_capability_id"
CAPABILITY_LEVEL = "capability_level"
CAPABILITY_PARENT = "capability_parent"
DELIVERY_MODEL = "capability_delivery_model"
EXECUTING_ENTITIES = "capability_executing_entities"
CAPABILITY_APPLICATIONS = "capability_application_count"
CAPABILITY_STAGES = "capability_stage_count"
CAPABILITY_VALUE_STREAMS = "capability_value_streams"
VALUE_STREAM_ID = "value_stream_id"
TRIGGER_EVENT = "value_stream_trigger"
VALUE_DELIVERED = "value_stream_value_delivered"
CLIENT_SEGMENT = "value_stream_client_segment"
# On a value stream, and copied to each of its stages so they filter by it.
STREAM_TYPE = "value_stream_type"
STREAM_STAGES = "value_stream_stage_count"
STAGE_ID = "value_stream_stage_id"
STAGE_VALUE_STREAM = "value_stream_name"
STAGE_SEQUENCE = "stage_sequence"
EXECUTION_TYPE = "stage_execution_type"
PARTICIPATING_ENTITIES = "stage_participating_entities"
STAGE_CAPABILITIES = "stage_capability_count"
BUSINESS_DESCRIPTION = "business_description"

Link = Tuple[str, str, str]


@dataclass
class BusinessArchitecture:
    """What one read of the business architecture found."""

    # Value streams and stages, and a capability no class table returned.
    records: List[Dict[str, Any]] = field(default_factory=lambda: [])
    links: List[Link] = field(default_factory=lambda: [])
    capabilities: int = 0
    value_streams: int = 0
    stages: int = 0
    stage_capabilities: int = 0
    # The tables the instance does not have.
    not_read: List[str] = field(default_factory=lambda: [])
    # The tables that were read whole. A count is written only of one of these: a
    # table that was not read holds an unknown number of rows, not none.
    read: Set[str] = field(default_factory=lambda: set())


def _rows(
    read_table: TableReader,
    table: Optional[str],
    columns: Sequence[str],
    result: BusinessArchitecture,
    query: str = "",
) -> List[Dict[str, Any]]:
    """Every row of ``table``, or none when it is not configured or the instance
    does not have it, which is logged and recorded."""
    if not table:
        return []
    try:
        rows = list(read_table(table, tuple(dict.fromkeys(columns)), query))
        result.read.add(table)
        return rows
    except MissingTableError as e:
        logger.warning(
            "ServiceNow business architecture: this instance has no table %s, so it "
            "was not read: %s",
            sanitize_for_log(table, 80),
            sanitize_for_log(e),
        )
        result.not_read.append(table)
        return []


def _own_rows(
    read_table: TableReader,
    table: Optional[str],
    tables: ServiceNowBusinessTables,
    columns: Sequence[str],
    result: BusinessArchitecture,
) -> List[Dict[str, Any]]:
    """The rows of one of the three tables that are of no other of them. Where one
    table extends another, the parent's table answers with the child's rows too;
    they are asked out of the query, as the class read does, and a row that still
    says it belongs to another of the tables is dropped."""
    others = sorted(
        {name for name in (tables.capabilities, tables.value_streams, tables.stages) if name}
        - {table}
    )
    query = f"sys_class_nameNOT IN{','.join(others)}" if others else ""
    return [
        row
        for row in _rows(read_table, table, columns, result, query)
        if value_of(row, "sys_class_name") not in others
    ]


def _text(row: Mapping[str, Any], column: str) -> Optional[str]:
    """A column people write text in, cut between two words (ADR 0067)."""
    return prose_of(row, column, MAX_TEXT_LENGTH)


def _identifier(row: Mapping[str, Any], column: str) -> Optional[str]:
    """A column that holds an identifier: one word, cut where the bound falls."""
    value = display_of(row, column)
    return value[:MAX_ID_LENGTH] if value else None


def _set(fields: Dict[str, Any], values: Mapping[str, Optional[str]]) -> None:
    fields.update({name: value for name, value in values.items() if value})


def capability_levels(parents: Mapping[str, Optional[str]]) -> Dict[str, int]:
    """Each capability's level, 1 at the top, counted from its parents. A
    capability whose parents loop or run deeper than ``MAX_CAPABILITY_DEPTH`` has
    none; a parent that was not read counts as no parent."""
    levels: Dict[str, int] = {}
    for sys_id in parents:
        level, current, seen = 1, parents.get(sys_id), {sys_id}
        while current is not None and current in parents and current not in seen:
            seen.add(current)
            level += 1
            current = parents.get(current)
            if level > MAX_CAPABILITY_DEPTH:
                break
        if level <= MAX_CAPABILITY_DEPTH and (current is None or current not in seen):
            levels[sys_id] = level
    return levels


def _record(
    kind: str, resource_type: str, csdm_class: str, row: Mapping[str, Any]
) -> Dict[str, Any]:
    sys_id = value_of(row, "sys_id") or ""
    fields = {
        "sys_id": sys_id,
        "sys_class_name": value_of(row, "sys_class_name"),
        "csdm_class": csdm_class,
        "csdm_domain": csdm_domain(csdm_class),
    }
    return {
        "id": sys_id,
        **record_names(row, ("name",), sys_id),
        "kind": kind,
        "type": resource_type,
        "fields": {name: value for name, value in fields.items() if value is not None},
    }


def _keep(
    record: Dict[str, Any], by_id: Dict[str, Dict[str, Any]], result: BusinessArchitecture
) -> Dict[str, Any]:
    """The record the run holds for this ``sys_id``: the one a class table already
    returned, retyped, or else ``record``, which is added."""
    held = by_id.get(str(record["id"]))
    if held is None:
        by_id[str(record["id"])] = record
        result.records.append(record)
        return record
    held["kind"], held["type"] = record["kind"], record["type"]
    fields_of(held).update(fields_of(record))
    return held


def _read_capabilities(
    read_table: TableReader,
    tables: ServiceNowBusinessTables,
    by_id: Dict[str, Dict[str, Any]],
    result: BusinessArchitecture,
) -> Set[str]:
    columns = (
        *CI_FIELDS,
        "short_description",
        tables.capability_id,
        tables.capability_parent,
        tables.delivery_model,
        tables.executing_entities,
    )
    rows = {
        sys_id: row
        for row in _own_rows(read_table, tables.capabilities, tables, columns, result)
        if (sys_id := value_of(row, "sys_id"))
        # A record the run holds as an application or another kind is no capability.
        and by_id.get(sys_id, {}).get("kind", CIS) == CIS
    }
    parents = {sys_id: value_of(row, tables.capability_parent) for sys_id, row in rows.items()}
    # ServiceNow returns a column it has with an empty value and leaves one it
    # lacks out of the row. Without the column nothing is known of the hierarchy,
    # which is not the same as every capability being at the top.
    hierarchy_read = any(tables.capability_parent in row for row in rows.values())
    if rows and not hierarchy_read:
        logger.warning(
            "ServiceNow business architecture: no capability carries the parent column "
            "%s, so no level and no hierarchy was read.",
            sanitize_for_log(tables.capability_parent, 80),
        )
    levels = capability_levels(parents) if hierarchy_read else {}
    for sys_id in sorted(rows):
        row = rows[sys_id]
        record = by_id.get(sys_id)
        if record is None:
            record = {
                "id": sys_id,
                **record_names(row, ("name",), sys_id),
                "kind": CIS,
                "type": BUSINESS_CAPABILITY_CLASS,
                "fields": ci_fields(row, BUSINESS_CAPABILITY_CLASS),
            }
            by_id[sys_id] = record
            result.records.append(record)
        fields = fields_of(record)
        fields.setdefault("csdm_class", BUSINESS_CAPABILITY)
        fields.setdefault("csdm_domain", csdm_domain(BUSINESS_CAPABILITY))
        # A capability with no level is in a loop: its parent is not stated.
        parent = parents.get(sys_id) if sys_id in levels else None
        _set(
            fields,
            {
                CAPABILITY_ID: _identifier(row, tables.capability_id),
                CAPABILITY_LEVEL: f"L{levels[sys_id]}" if sys_id in levels else None,
                CAPABILITY_PARENT: _text(row, tables.capability_parent) if parent in rows else None,
                DELIVERY_MODEL: _text(row, tables.delivery_model),
                EXECUTING_ENTITIES: _text(row, tables.executing_entities),
                BUSINESS_DESCRIPTION: _text(row, "short_description"),
            },
        )
        if parent in rows:
            result.links.append((str(parent), sys_id, CONTAINS))
    result.capabilities = len(rows)
    return set(rows)


def _read_value_streams(
    read_table: TableReader,
    tables: ServiceNowBusinessTables,
    by_id: Dict[str, Dict[str, Any]],
    result: BusinessArchitecture,
) -> Dict[str, Dict[str, Any]]:
    columns = (
        "sys_id",
        "sys_class_name",
        "name",
        "short_description",
        tables.value_stream_id,
        tables.trigger_event,
        tables.value_delivered,
        tables.client_segment,
        tables.stream_type,
    )
    streams: Dict[str, Dict[str, Any]] = {}
    for row in _own_rows(read_table, tables.value_streams, tables, columns, result):
        sys_id = value_of(row, "sys_id")
        if not sys_id or sys_id in streams:
            continue
        record = _keep(_record(VALUE_STREAMS, VALUE_STREAM_TYPE, VALUE_STREAM, row), by_id, result)
        _set(
            fields_of(record),
            {
                VALUE_STREAM_ID: _identifier(row, tables.value_stream_id),
                TRIGGER_EVENT: _text(row, tables.trigger_event),
                VALUE_DELIVERED: _text(row, tables.value_delivered),
                CLIENT_SEGMENT: _text(row, tables.client_segment),
                STREAM_TYPE: _text(row, tables.stream_type),
                BUSINESS_DESCRIPTION: _text(row, "short_description"),
            },
        )
        streams[sys_id] = record
    result.value_streams = len(streams)
    return streams


def stage_sequence(row: Mapping[str, Any], column: str) -> Optional[int]:
    """A stage's place in its value stream when it is a whole number from 0 to
    ``MAX_SEQUENCE``."""
    number = ascii_int(value_of(row, column) or "", 4)
    return number if number is not None and number <= MAX_SEQUENCE else None


def _read_stages(
    read_table: TableReader,
    tables: ServiceNowBusinessTables,
    by_id: Dict[str, Dict[str, Any]],
    streams: Mapping[str, Dict[str, Any]],
    result: BusinessArchitecture,
) -> Dict[str, Dict[str, Any]]:
    columns = (
        "sys_id",
        "sys_class_name",
        "name",
        "short_description",
        tables.stage_id,
        tables.stage_value_stream,
        tables.stage_sequence,
        tables.execution_type,
        tables.participating_entities,
    )
    stages: Dict[str, Dict[str, Any]] = {}
    per_stream: Dict[str, int] = {}
    for row in _own_rows(read_table, tables.stages, tables, columns, result):
        sys_id = value_of(row, "sys_id")
        if not sys_id or sys_id in stages:
            continue
        record = _keep(
            _record(VALUE_STREAM_STAGES, VALUE_STREAM_STAGE_TYPE, VALUE_STREAM_STAGE, row),
            by_id,
            result,
        )
        fields = fields_of(record)
        stream = value_of(row, tables.stage_value_stream)
        _set(
            fields,
            {
                STAGE_ID: _identifier(row, tables.stage_id),
                EXECUTION_TYPE: _text(row, tables.execution_type),
                PARTICIPATING_ENTITIES: _text(row, tables.participating_entities),
                BUSINESS_DESCRIPTION: _text(row, "short_description"),
            },
        )
        sequence = stage_sequence(row, tables.stage_sequence)
        if sequence is not None:
            fields[STAGE_SEQUENCE] = sequence
        if stream in streams:
            owner = streams[str(stream)]
            # A record's name is within the bound already, cut between words.
            fields[STAGE_VALUE_STREAM] = str(owner["name"])
            _set(fields, {STREAM_TYPE: fields_of(owner).get(STREAM_TYPE)})
            result.links.append((str(stream), sys_id, CONTAINS))
            per_stream[str(stream)] = per_stream.get(str(stream), 0) + 1
        stages[sys_id] = record
    if tables.stages in result.read:
        for sys_id, record in streams.items():
            fields_of(record)[STREAM_STAGES] = per_stream.get(sys_id, 0)
    result.stages = len(stages)
    return stages


def _link_stages(
    read_table: TableReader,
    tables: ServiceNowBusinessTables,
    relationships_table: str,
    by_id: Mapping[str, Dict[str, Any]],
    capabilities: Set[str],
    stages: Mapping[str, Dict[str, Any]],
    result: BusinessArchitecture,
) -> None:
    """The capabilities that enable each stage, each pair once, and what they add
    up to on the stage and on the capability."""
    enabled: Dict[str, Set[str]] = {sys_id: set() for sys_id in stages}
    # Both ends must have been read for a count of the pairs to mean anything.
    both_read = tables.stages in result.read and tables.capabilities in result.read
    if both_read:
        query = f"type.name={tables.enables}"
        wanted = tables.enables.casefold()
        for row in _rows(read_table, relationships_table, RELATIONSHIP_FIELDS, result, query):
            stage, capability = value_of(row, "parent"), value_of(row, "child")
            # The query asks for one type; a row of another is not taken on trust.
            # ServiceNow matches the name whatever its case, so the check does too.
            if (display_of(row, "type") or "").casefold() != wanted:
                continue
            if stage in enabled and capability in capabilities:
                enabled[str(stage)].add(str(capability))
    used_by: Dict[str, Set[str]] = {}
    streams_of: Dict[str, Set[str]] = {}
    counted = both_read and relationships_table in result.read
    for stage in sorted(enabled):
        if counted:
            fields_of(stages[stage])[STAGE_CAPABILITIES] = len(enabled[stage])
        stream = fields_of(stages[stage]).get(STAGE_VALUE_STREAM)
        for capability in sorted(enabled[stage]):
            result.links.append((stage, capability, ENABLED_BY))
            used_by.setdefault(capability, set()).add(stage)
            if isinstance(stream, str):
                streams_of.setdefault(capability, set()).add(stream)
    for capability in sorted(capabilities):
        fields = fields_of(by_id[capability])
        if counted:
            fields[CAPABILITY_STAGES] = len(used_by.get(capability, ()))
        names = sorted(streams_of.get(capability, ()))
        if names:
            fields[CAPABILITY_VALUE_STREAMS] = joined_within(names, MAX_TEXT_LENGTH, most=MAX_NAMES)
    result.stage_capabilities = sum(len(found) for found in enabled.values())


def _count_applications(
    by_id: Mapping[str, Dict[str, Any]], capabilities: Set[str], relationships: Sequence[Link]
) -> None:
    """How many Business Applications the CMDB relates to each capability, in
    either direction and by any relationship the connector reads."""
    applications: Dict[str, Set[str]] = {}
    for parent, child, _ in relationships:
        for capability, other in ((parent, child), (child, parent)):
            if capability in capabilities and by_id.get(other, {}).get("kind") == APPS:
                applications.setdefault(capability, set()).add(other)
    for capability in capabilities:
        fields_of(by_id[capability])[CAPABILITY_APPLICATIONS] = len(
            applications.get(capability, ())
        )


def _distinct(tables: ServiceNowBusinessTables) -> ServiceNowBusinessTables:
    """``tables`` with a table named for more than one of the three kept for the
    first only: one table cannot hold two kinds of record, and reading it as
    both would make a capability a value stream."""
    seen: Set[str] = set()
    kept: List[Optional[str]] = []
    for kind, table in (
        ("capabilities", tables.capabilities),
        ("value streams", tables.value_streams),
        ("value stream stages", tables.stages),
    ):
        if table and table in seen:
            logger.warning(
                "ServiceNow business architecture: the table %s is configured for more "
                "than one kind of record, so it was not read as %s.",
                sanitize_for_log(table, 80),
                kind,
            )
            kept.append(None)
            continue
        if table:
            seen.add(table)
        kept.append(table)
    return tables._replace(capabilities=kept[0], value_streams=kept[1], stages=kept[2])


def read_business_architecture(
    read_table: TableReader,
    tables: ServiceNowBusinessTables,
    relationships_table: str,
    records: Sequence[Dict[str, Any]],
    relationships: Sequence[Link],
) -> BusinessArchitecture:
    """Reads the capabilities, value streams, stages and the relationships from a
    stage to the capabilities that enable it. Sets the capability fields on the
    run's ``records`` in place and returns the records and links to add.
    ``relationships`` are the CMDB relationships the run already read, from which
    a capability's applications are counted."""
    result = BusinessArchitecture()
    tables = _distinct(tables)
    by_id = {str(record["id"]): record for record in records if record.get("id")}
    capabilities = _read_capabilities(read_table, tables, by_id, result)
    streams = _read_value_streams(read_table, tables, by_id, result)
    stages = _read_stages(read_table, tables, by_id, streams, result)
    _link_stages(read_table, tables, relationships_table, by_id, capabilities, stages, result)
    _count_applications(by_id, capabilities, relationships)
    # A hierarchy an instance holds as CMDB relationships too, or a stage's
    # capabilities under a type the connector already reads, is one relationship.
    known = set(relationships)
    result.links = [link for link in dict.fromkeys(result.links) if link not in known]
    logger.info(
        "ServiceNow business architecture: %d capabilities, %d value streams, %d stages, "
        "%d stage-to-capability links; %d tables this instance does not have.",
        result.capabilities,
        result.value_streams,
        result.stages,
        result.stage_capabilities,
        len(result.not_read),
    )
    return result
