"""Every connection a source saw, in one shape, as SQL for the data flow views
(ADR 0074, ADR 0080).

Two kinds of source observe connections. The VMware dependencies have a view of
their own, over the 30 days Azure Migrate exports. Every other source writes
the three fields of ``ardoq_sync.data_flows.observed`` on its records, whatever
cloud it reads, so the rules file names a source and nothing here does: one is
read from those fields when its state field is theirs.

The two texts, the connections and what each record says of its own watching,
are built only from constants, the checked rules and validated names.
"""

from typing import List, Tuple

from ardoq_sync.canonical.cleanse_tables import (
    KIND_RECORDS,
    TOKEN_SOURCES,
    batch_log_table,
    clean_table,
    latest_source_batch_sql,
)
from ardoq_sync.canonical.layout import SOURCE_TABLE_TOKENS, CanonicalSchemas
from ardoq_sync.canonical.statements import quoted
from ardoq_sync.canonical.vmware_guest_views import VIEW_DEPENDENCIES_CURRENT
from ardoq_sync.data_flows import observed as contract
from ardoq_sync.data_flows.rules import STATE_REPORTED, FlowRules, StatedSource
from ardoq_sync.data_flows.stated_hosts import STATED_HOSTS_FIELD, stating_sources
from ardoq_sync.utils.exceptions import ValidationError

VMWARE_SOURCE = "VMware"
# The days of traffic the VMware dependency analysis exports: the window its
# connections were seen in, and outside which nothing is known.
VMWARE_WINDOW_DAYS = 30

# What an observed connection was seen with, as the detail shows it.
OBSERVED_COLUMNS: Tuple[str, ...] = (
    "destination_address",
    "destination_name",
    "destination_ports",
    "observed_protocols",
    "source_processes",
    "destination_processes",
    "observation_note",
)
# The columns only the VMware export has, and those only a cloud's logs have.
_VMWARE_ONLY = frozenset({"source_processes", "destination_processes"})
_CLOUD_KEYS = {
    "destination_address": contract.ADDRESS_KEY,
    "destination_name": contract.NAME_KEY,
    "destination_ports": contract.PORTS_KEY,
    "observed_protocols": contract.PROTOCOLS_KEY,
    "observation_note": contract.NOTE_KEY,
}
_CLOUD_ONLY = frozenset({"destination_name", "observed_protocols", "observation_note"})
_NO_TEXT = "CAST(NULL AS STRING)"


def token_of(source: str) -> str:
    """The table token of a source the rules name, which must be one the model reads."""
    token = SOURCE_TABLE_TOKENS.get(source)
    if token is None:
        raise ValidationError(f"The flow rules name a source the model does not read: {source}.")
    return token


def newest_batch(catalog: str, schemas: CanonicalSchemas, token: str) -> Tuple[str, str]:
    """A source's cleansed table and the condition that keeps its newest batch."""
    table = clean_table(catalog, schemas, token)
    latest = latest_source_batch_sql(
        KIND_RECORDS, table, batch_log_table(catalog, schemas), TOKEN_SOURCES[token]
    )
    return table, f"_ingest_batch_id = {latest}"


def field_text(name: str, alias: str = "") -> str:
    """A field of a cleansed record as text, or null where it holds nothing."""
    column = f"{alias}.attributes_json" if alias else "attributes_json"
    return f"nullif(trim(get_json_object({column}, '$.extra_fields.{name}')), '')"


def _reads_logs(source: StatedSource) -> bool:
    return source.state_field == contract.STATUS_FIELD


def _days(alias: str = "") -> str:
    return f"try_cast({field_text(contract.WINDOW_FIELD, alias)} AS INT)"


def _of_a_log(catalog: str, schemas: CanonicalSchemas, source: str) -> str:
    """The connections the records of one source carry, exploded."""
    table, newest = newest_batch(catalog, schemas, token_of(source))

    def read(key: str) -> str:
        return f"nullif(trim(get_json_object(connection, '$.{key}')), '')"

    listed = (
        "from_json(get_json_object(attributes_json, "
        f"'$.extra_fields.{contract.CONNECTIONS_FIELD}'), 'ARRAY<STRING>')"
    )
    columns = ", ".join(
        f"{_NO_TEXT if name in _VMWARE_ONLY else read(_CLOUD_KEYS[name])} AS {name}"
        for name in OBSERVED_COLUMNS
    )
    return (
        f"SELECT '{source}' AS source_system, source_record_id AS caller_record_id, "  # noqa: S608
        f"{read(contract.RECORD_KEY)} AS destination_record_id, "
        f"coalesce({read(contract.UNSETTLED_KEY)} = 'true', false) AS unsettled, {columns}, "
        f"try_cast({read(contract.OBSERVATIONS_KEY)} AS BIGINT) AS observations, batch_id, "
        f"coalesce(try_cast({read(contract.CONNECTION_WINDOW_KEY)} AS INT), record_days) "
        "AS window_days FROM (SELECT source_record_id, _ingest_batch_id AS batch_id, "
        f"{_days()} AS record_days, explode({listed}) AS connection FROM {table} "
        f"WHERE {newest}) WHERE connection IS NOT NULL"
    )


def connections_sql(catalog: str, schemas: CanonicalSchemas, rules: FlowRules) -> str:
    """Each connection a source saw: the record that called, the record, address
    or host name called, whether the address is one its reader knows a holder of
    and could not settle, what it was seen with and over how many days: those of
    its own where the log of its caller covers fewer."""
    vmware = ", ".join(
        f"{_NO_TEXT if name in _CLOUD_ONLY else name} AS {name}" for name in OBSERVED_COLUMNS
    )
    selects: List[str] = [
        f"SELECT '{VMWARE_SOURCE}' AS source_system, "  # noqa: S608
        "machine_source_record_id AS caller_record_id, destination_record_id, "
        f"false AS unsettled, {vmware}, observations, batch_id, "
        f"{VMWARE_WINDOW_DAYS} AS window_days "
        f"FROM {quoted(catalog, schemas.gold, VIEW_DEPENDENCIES_CURRENT)}"
    ]
    selects.extend(
        _of_a_log(catalog, schemas, source.source)
        for source in rules.observing_sources
        if _reads_logs(source)
    )
    return " UNION ALL ".join(selects)


def stated_hosts_sql(catalog: str, schemas: CanonicalSchemas) -> str:
    """The host names the providers state, each with the one record of any cloud
    that has it (ADR 0083). A name two records state names neither of them."""
    listed = (
        "from_json(get_json_object(attributes_json, "
        f"'$.extra_fields.{STATED_HOSTS_FIELD}'), 'ARRAY<STRING>')"
    )
    selects: List[str] = []
    for source in stating_sources():
        table, newest = newest_batch(catalog, schemas, token_of(source))
        selects.append(
            f"SELECT '{source}' AS source_system, source_record_id, "  # noqa: S608
            f"explode({listed}) AS host FROM {table} WHERE {newest}"
        )
    return (
        "SELECT lower(host) AS host_name, min(source_system) AS source_system, "  # noqa: S608
        f"min(source_record_id) AS source_record_id FROM ({' UNION ALL '.join(selects)}) "
        "WHERE host IS NOT NULL GROUP BY lower(host) HAVING count(1) = 1"
    )


def watched_sql(catalog: str, schemas: CanonicalSchemas, rules: FlowRules, xref: str) -> str:
    """What each record of a source that observes connections says of its own
    watching, by the entity it is of, and the days it covers. A record that says
    nothing was not looked at, and has no row."""
    selects: List[str] = []
    for stated in rules.observing_sources:
        table, newest = newest_batch(catalog, schemas, token_of(stated.source))
        state = field_text(stated.state_field, "c") if stated.state_field else f"'{STATE_REPORTED}'"
        days = _days("c") if _reads_logs(stated) else str(VMWARE_WINDOW_DAYS)
        selects.append(
            f"SELECT x.enterprise_entity_id AS entity_id, {state} AS state, {days} AS days "  # noqa: S608
            f"FROM {table} c JOIN {xref} x "
            "ON x.source_system = c.source_system AND x.source_record_id = c.source_record_id "
            f"WHERE c.{newest}"
        )
    if not selects:
        return (
            "SELECT application_id AS entity_id, CAST(NULL AS STRING) AS state, "
            "CAST(NULL AS INT) AS days FROM applications WHERE false"
        )
    listed = " UNION ALL ".join(selects)
    return f"SELECT DISTINCT entity_id, state, days FROM ({listed}) WHERE state IS NOT NULL"  # noqa: S608
