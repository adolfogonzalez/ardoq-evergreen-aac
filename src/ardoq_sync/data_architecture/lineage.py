"""Which lakehouse schema feeds which, from Unity Catalog's table lineage
(ADR 0051).

Databricks records, for each table, the tables it was last written from and
the tables written from it. The lineage is asked for one table at a time and
kept at the level the tree has: a schema that holds a table another schema's
table is written from is connected to that schema, and each schema names the
schemas upstream and downstream of it. Table names are not kept.

Lineage is an addition to the tree, so it never fails the source. A listing or
a table's lineage that cannot be read ends the reading, every schema says the
lineage was partly read or not reported, and what was read is kept. The number
of tables asked about is bounded; past the bound the lineage is partly read.
"""

import logging
from typing import Any, Dict, List, Mapping, Protocol, Sequence, Set, Tuple

from ardoq_sync.data_architecture.model import (
    DOWNSTREAM_FIELD,
    LINEAGE_FIELDS,
    LINEAGE_STATUS_FIELD,
    NOT_REPORTED,
    PARTLY_READ,
    READ,
    UPSTREAM_FIELD,
)
from ardoq_sync.data_flows.rules import FEEDS, FLOW_RELATIONSHIPS_FIELD, state_flow
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.security import sanitize_for_log

MAX_LINEAGE_TABLES = 500
# A table whose lineage cannot be read is passed over; this many end the reading.
MAX_FAILURES = 5
MAX_LIST_LENGTH = 50
_DIRECTIONS: Tuple[Tuple[str, bool], ...] = (("upstreams", True), ("downstreams", False))


class LineageSource(Protocol):
    """What the lineage is read through: the tables of a catalog by full name,
    and one table's lineage. Either raises APIError when it cannot be read."""

    def read_table_names(self, catalog: str) -> List[str]: ...

    def read_table_lineage(self, table: str) -> Dict[str, Any]: ...


def _schema_of(table: str) -> str:
    """``catalog.schema`` of a table's full name; empty when it is not one."""
    parts = table.split(".")
    return f"{parts[0]}.{parts[1]}" if len(parts) == 3 and all(parts) else ""


def _linked_schemas(payload: Mapping[str, Any], key: str) -> Set[str]:
    """The schemas of the tables ``payload`` lists under ``key``. An entry that is
    not a table, such as a file or a volume path, is passed over."""
    rows: object = payload.get(key, [])
    if not is_json_array(rows):
        raise APIError("Databricks returned a malformed table lineage.")
    schemas: Set[str] = set()
    for row in rows:
        info: object = row.get("tableInfo") if is_json_object(row) else None
        if not is_json_object(info):
            continue
        catalog, schema = info.get("catalog_name"), info.get("schema_name")
        if isinstance(catalog, str) and isinstance(schema, str) and catalog and schema:
            schemas.add(f"{catalog}.{schema}")
    return schemas


def _tables(catalogs: Sequence[str], source: LineageSource) -> List[str]:
    tables: Set[str] = set()
    for catalog in catalogs:
        tables.update(name for name in source.read_table_names(catalog) if _schema_of(name))
    return sorted(tables)


def read_schema_lineage(
    catalogs: Sequence[str], source: LineageSource, log: logging.Logger
) -> Tuple[Set[Tuple[str, str]], str]:
    """The schema-to-schema flows, each ``(from, to)``, and how completely they
    were read."""
    try:
        tables = _tables(catalogs, source)
    except APIError as e:
        log.warning("Databricks: table lineage not reported: %s", sanitize_for_log(e))
        return set(), NOT_REPORTED
    flows: Set[Tuple[str, str]] = set()
    asked, failures = 0, 0
    for table in tables[:MAX_LINEAGE_TABLES]:
        schema = _schema_of(table)
        try:
            payload = source.read_table_lineage(table)
            found = {key: _linked_schemas(payload, key) for key, _ in _DIRECTIONS}
        except APIError as e:
            failures += 1
            log.warning(
                "Databricks: the lineage of one table was not read: %s", sanitize_for_log(e)
            )
            if failures >= MAX_FAILURES or asked == 0:
                break
            continue
        asked += 1
        for key, upstream in _DIRECTIONS:
            for other in found[key]:
                if other != schema:
                    flows.add((other, schema) if upstream else (schema, other))
    if asked == 0 and tables:
        return set(), NOT_REPORTED
    complete = failures == 0 and len(tables) <= MAX_LINEAGE_TABLES
    return flows, READ if complete else PARTLY_READ


def stamp_lineage(
    schemas: Mapping[str, ResourceNode],
    catalogs: Sequence[str],
    source: LineageSource,
    log: logging.Logger,
) -> int:
    """Connects each schema of ``schemas``, keyed ``catalog.schema``, to the
    schemas its tables feed, and says on each which schemas are upstream and
    downstream of it; returns the number of connections made."""
    flows, status = read_schema_lineage(catalogs, source, log)
    upstream: Dict[str, Set[str]] = {}
    downstream: Dict[str, Set[str]] = {}
    for origin, target in flows:
        downstream.setdefault(origin, set()).add(target)
        upstream.setdefault(target, set()).add(origin)
    connections = 0
    for name, node in schemas.items():
        for field in LINEAGE_FIELDS:
            node.extra_fields.pop(field, None)
        node.extra_fields.pop(FLOW_RELATIONSHIPS_FIELD, None)
        node.extra_fields[LINEAGE_STATUS_FIELD] = status
        if name in upstream:
            node.extra_fields[UPSTREAM_FIELD] = sorted(upstream[name])[:MAX_LIST_LENGTH]
        if name in downstream:
            node.extra_fields[DOWNSTREAM_FIELD] = sorted(downstream[name])[:MAX_LIST_LENGTH]
        for target in sorted(downstream.get(name, ())):
            fed = schemas.get(target)
            if fed is None:
                continue
            if fed.id not in node.connections:
                node.connections.append(fed.id)
                connections += 1
            if fed.id != node.id:
                # The connection is lineage, and the canonical model keeps it as
                # that (ADR 0074); in Ardoq it is the reference it was.
                state_flow(node.extra_fields, fed.id, FEEDS)
    log.info(
        "Databricks: table lineage %s; %d schema connections from %d flows.",
        status.lower(),
        connections,
        len(flows),
    )
    return connections
