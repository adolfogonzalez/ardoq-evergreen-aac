"""Statement text and batch-file plumbing shared by the canonical data model's tasks.

Every statement a canonical task runs is built here or in its own module from
constant column tuples, so no runtime value ever enters statement text: values
are bound as named parameters, and table names reach ``IDENTIFIER(:name)`` as
backtick-quoted names of validated parts.
"""

import logging
import re
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Sequence, Set, Tuple

from ardoq_sync.canonical.ai_governance import AI_ATTRIBUTE_COMMENTS
from ardoq_sync.canonical.exposure_and_assets import ATTRIBUTE_COMMENTS
from ardoq_sync.canonical.layout import CanonicalSchemas, validate_object_name
from ardoq_sync.canonical.site_rotation_views import ATTRIBUTE_COMMENTS as ROTATION_COMMENTS
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.store.uc_semantics import (
    ADD_COLUMNS_PREFIX as ADD_COLUMNS_PREFIX,
)
from ardoq_sync.store.uc_semantics import (
    COLUMNS_READ as COLUMNS_READ,
)
from ardoq_sync.store.uc_semantics import (
    evolve_table as _evolve_uc_table,
)
from ardoq_sync.sync.unity_catalog import VOLUMES_PREFIX
from ardoq_sync.utils.exceptions import ConfigurationError, ValidationError
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.numbers import ascii_int

_log = logging.getLogger(__name__)
_audit = AuditLogger("canonical_statements")

Columns = Tuple[Tuple[str, str], ...]

# What each column of the canonical and Gold relations means, for Unity Catalog
# column comments and the Genie ontology (ardoq_sync.store.uc_semantics). One
# meaning per name: a column carries the same name wherever it means the same thing.
COLUMN_COMMENTS: Mapping[str, str] = {
    "enterprise_entity_id": (
        "Stable enterprise ID of a canonical entity, one real-world element however "
        "many sources report it. Never reused."
    ),
    "record_status": (
        "ACTIVE while a source holds the entity, STALE once all its records have been "
        "gone 7 days, MERGED once it was merged into another entity."
    ),
    "surviving_enterprise_id": (
        "For a MERGED entity, the enterprise ID it now resolves to, chains of merges "
        "collapsed; empty otherwise."
    ),
    "canonical_name": "The name of the entity, from the most trusted source that names it.",
    "entity_type": (
        "The resource or element type from the most trusted source, case-folded and single-spaced."
    ),
    "c4_level": (
        "C4 level from the declared architecture: Context (a software system), Container, "
        "Component, Code, DeploymentNode or InfrastructureNode. Empty for discovered estate."
    ),
    "region": (
        "Where the entity runs: from the discovering cloud or VMware source, else its declaration."
    ),
    "owner_email": "Owner e-mail address, from the most trusted source holding a valid one.",
    "application_criticality": (
        "Business criticality, upper-cased: TIER_1 or CRITICAL first, then TIER_2 or HIGH, "
        "TIER_3 or MEDIUM, TIER_4 or LOW. UNSPECIFIED when no source gives one."
    ),
    "data_sensitivity": (
        "Data sensitivity, upper-cased: RESTRICTED or SECRET, CONFIDENTIAL, INTERNAL, PUBLIC. "
        "UNCLASSIFIED when no source gives one."
    ),
    "inherent_risk_score": (
        "Derived risk score from 0 to 100: 40, 30, 20 or 10 by criticality, 30, 20 or 10 by "
        "sensitivity, and 30 when threat intelligence reports exploitation."
    ),
    "pattern_id": "The reference pattern the declared element implements, if any.",
    "pattern_role": "The building-block role the element plays in its reference pattern.",
    "pattern_conformance": (
        "Whether the solution conforms to its reference pattern, resiliency profile "
        "included: Compliant, Non-Compliant or Exempt."
    ),
    "exploitation_state": (
        "Most severe exploitation threat intelligence reports: Wide, Confirmed, Suspected "
        "or Reported, in that order."
    ),
    "dog_tag_apm": (
        "The APMnnnnn dog-tag: the ServiceNow Business Application the entity is, or "
        "supports, from the most trusted source that tags it."
    ),
    "dog_tag_trmp": (
        "The TRMPnnnnn dog-tag: the ServiceNow Technology Product the entity is, or is "
        "standardized on."
    ),
    "csdm_class": (
        "ServiceNow CSDM 5.0 class, such as Business Application, Application Service or "
        "Infrastructure CI: declared by the CMDB, else what the kind of entity stands for."
    ),
    "csdm_domain": (
        "CSDM 5.0 domain of the class: Foundation, Design and Planning, Build and "
        "Integration, Service Delivery or Service Consumption."
    ),
    "csdm_lifecycle_stage": "CSDM life cycle stage from the CMDB, such as Operational or Retired.",
    "csdm_lifecycle_status": (
        "CSDM life cycle stage status from the CMDB, such as In Use or Pending Retirement."
    ),
    "tbm_cost_pool": "TBM cost pool the spend of the entity falls in, such as Hardware or Labor.",
    "tbm_tower": "TBM IT tower the entity belongs to, such as Compute, Storage or Application.",
    "tbm_sub_tower": "TBM IT sub-tower within the tower, such as Servers or Databases.",
    "cost_center": "The cost center the spend of the entity is charged to.",
    **AI_ATTRIBUTE_COMMENTS,
    **ATTRIBUTE_COMMENTS,
    **ROTATION_COMMENTS,
    "contributing_sources": "The sources whose records make up the entity or relationship.",
    "_attr_provenance": (
        "Per attribute, the source that supplied it, or DEFAULT_POLICY for a default, NONE "
        "for no value, DERIVED for a computed one."
    ),
    "first_seen_at": "When a source first reported it.",
    "last_seen_batch_id": "The latest run batch in which a source reported it.",
    "updated_at": "When the row was last written.",
    "current_enterprise_entity_id": (
        "The enterprise ID this ID resolves to now: itself, or the entity a merge retired "
        "it into. Count entities as distinct values of this column."
    ),
    "current_record_status": "Record status of the current entity: ACTIVE or STALE.",
    "_row_hash": "Hash of the tracked attributes; a new version opens when it changes.",
    "__START_AT": "When this version of the entity became current.",
    "__END_AT": "When this version was superseded; empty for the current version.",
    "exposure_fact_id": "Digest that identifies the exposure fact.",
    "batch_id": "The run batch that observed it.",
    "observed_at": "When the run that observed it started, in UTC.",
    "original_enterprise_entity_id": "The enterprise ID of the exposed record when first recorded.",
    "source_system": "The source whose record is exposed.",
    "source_record_id": "The ID of the exposed record in its source.",
    "provider": "The threat intelligence provider: GTI or Sentinel.",
    "intel_key": "The threat intelligence object the record is exposed to, such as a CVE.",
    "intel_kind": (
        "Kind of threat intelligence object: vulnerability, threat-actor, intrusion-set, "
        "campaign, malware or attack-pattern."
    ),
    "cve_id": "The CVE ID, for a vulnerability.",
    "match_method": "How the exposure was matched: cpe, name or declared-cve.",
    "matched_on": "The CPE, technology name or CVE the exposure was matched on.",
    "reconciled_at": "When the current enterprise ID was last reconciled after a merge or split.",
    "relationship_id": "Digest that identifies the relationship.",
    "relationship_type": "The relationship type, such as Contains, Connects or a declared type.",
    "original_source_enterprise_entity_id": (
        "The enterprise ID the relationship first started from."
    ),
    "original_target_enterprise_entity_id": "The enterprise ID the relationship first ended at.",
    "source_enterprise_entity_id": "The entity the relationship starts from, as it is now.",
    "target_enterprise_entity_id": "The entity the relationship ends at, as it is now.",
    "run_id": "The run that reconciled Gold.",
    "history_watermark": "The newest merge history run Gold applied.",
}

TABLE_COMMENT = "COMMENT 'Written by ardoq-sync. Query the vw_ views instead.'"
CHANGE_DATA_FEED_PROPERTY = "delta.enableChangeDataFeed"
CHANGE_DATA_FEED = f"TBLPROPERTIES ('{CHANGE_DATA_FEED_PROPERTY}' = 'true')"
# One row, (key, value); a table without the property reports that instead of 'true'.
CHANGE_DATA_FEED_CHECK = f"SHOW TBLPROPERTIES IDENTIFIER(:table) ('{CHANGE_DATA_FEED_PROPERTY}')"


def quoted(*parts: str) -> str:
    """A multipart name with every part backtick-quoted. Each part must already be a
    validated name of letters, digits and underscores, which holds no backtick."""
    return ".".join(f"`{part}`" for part in parts)


def create_table(columns: Columns, not_null: FrozenSet[str], change_data_feed: bool = False) -> str:
    """``CREATE TABLE IF NOT EXISTS IDENTIFIER(:table)`` for ``columns``."""
    properties = f" {CHANGE_DATA_FEED}" if change_data_feed else ""
    return (
        "CREATE TABLE IF NOT EXISTS IDENTIFIER(:table) ("
        + ", ".join(f"{n} {t}{' NOT NULL' if n in not_null else ''}" for n, t in columns)
        + f") {TABLE_COMMENT}{properties}"
    )


def read_files_select(columns: Columns, bound: Mapping[str, str]) -> str:
    """Typed rows of the JSONL batch file at ``:path``.

    Timestamps and decimals are read as text and cast, so parsing does not depend on
    reader options and an exact amount never passes through a binary float. A column
    in ``bound`` is not read from the file: it is the named parameter ``bound[column]``.
    """

    def as_text(kind: str) -> bool:
        return kind == "TIMESTAMP" or kind.startswith("DECIMAL(")

    in_file = tuple(c for c in columns if c[0] not in bound)
    read_schema = ", ".join(f"{n} {'STRING' if as_text(t) else t}" for n, t in in_file)
    select: List[str] = []
    for name, kind in columns:
        if name in bound:
            select.append(f"CAST(:{bound[name]} AS {kind}) AS {name}")
        elif as_text(kind):
            select.append(f"CAST({name} AS {kind}) AS {name}")
        else:
            select.append(name)
    # Text comes only from the column tuples; the path and bound values are parameters.
    return (
        f"SELECT {', '.join(select)} FROM read_files(:path, format => 'json', "  # noqa: S608
        f"schema => '{read_schema}')"
    )


def affected_rows(result: Sequence[Sequence[Any]]) -> Optional[int]:
    """How many rows a DELETE, an UPDATE or a MERGE changed: the first cell of the
    one row the warehouse answers (``num_affected_rows``). None when it answered no
    count, so a caller never reports a number it was not given."""
    if len(result) != 1 or not result[0]:
        return None
    cell = result[0][0]
    if isinstance(cell, int) and not isinstance(cell, bool):
        return cell
    return ascii_int(cell) if isinstance(cell, str) else None


class CreatedTables:
    """The ``CREATE TABLE IF NOT EXISTS`` statements this process has run.

    Each step of the canonical model makes sure the tables it reads exist, and
    several steps read the same ones. The steps of one run share this, so a
    table is created by the first step that needs it and by no later one.
    """

    def __init__(self) -> None:
        self._created: Set[Tuple[str, str]] = set()

    def create(self, client: SqlWarehouseClient, statement: str, table: str) -> None:
        """Runs ``statement`` for ``table`` unless this process already has."""
        if not statement.startswith("CREATE TABLE IF NOT EXISTS "):
            # Anything else may not be skipped the second time it is asked for.
            raise ValueError("Only CREATE TABLE IF NOT EXISTS is run once.")
        if (statement, table) in self._created:
            return
        client.execute(statement, {"table": table})
        self._created.add((statement, table))


def column_list(columns: Columns, prefix: str = "") -> str:
    return ", ".join(f"{prefix}{name}" for name, _ in columns)


def changed_condition(columns: Sequence[str]) -> str:
    """True when a MERGE's source row ``s`` differs from its target ``t`` in any of
    ``columns``, nulls compared as values."""
    # Maps have no equality in Databricks SQL; their sorted entries do.
    return " OR ".join(
        "NOT (array_sort(map_entries(t._attr_provenance)) "
        "<=> array_sort(map_entries(s._attr_provenance)))"
        if name == "_attr_provenance"
        else f"NOT (t.{name} <=> s.{name})"
        for name in columns
    )


def evolve_table(
    client: SqlWarehouseClient, catalog: str, schema: str, table: str, columns: Columns
) -> Tuple[str, ...]:
    """Adds to ``catalog.schema.table`` each of ``columns`` it lacks, and returns their
    names, preserving canonical schema-readability logging and audit events."""
    return _evolve_uc_table(
        client,
        catalog,
        schema,
        table,
        columns,
        log=_log,
        audit=_audit,
        audit_event="canonical.schema.unreadable",
    )


# A named parameter marker: a colon not part of "::" or a word, then a lowercase name.
# Colons inside this package's string literals are never followed by a letter.
_PARAMETER = re.compile(r"(?<![\w:]):([a-z_][a-z0-9_]*)")


def bind(statement: str, values: Mapping[str, str]) -> Dict[str, str]:
    """The parameters ``statement`` names, taken from ``values``, and no others.

    Raises KeyError for a parameter ``values`` lacks: that is a defect in the
    caller, not a condition to recover from.
    """
    return {name: values[name] for name in sorted(set(_PARAMETER.findall(statement)))}


_IDENTIFIER_PARAMETER = re.compile(r"IDENTIFIER\(:([a-z_][a-z0-9_]*)\)")
_QUOTED_NAME = re.compile(r"`[A-Za-z0-9_]+`(?:\.`[A-Za-z0-9_]+`)*")


def inlined(statement: str, values: Mapping[str, str]) -> str:
    """``statement`` with each ``IDENTIFIER(:name)`` written out as the quoted name
    ``values`` holds for it, for a caller that cannot pass parameters: ``spark.sql``
    inside a Lakeflow pipeline takes the query text alone.

    Only a name as ``quoted`` writes it goes into the text, and a parameter used any
    other way is refused, so nothing but a validated table name reaches the query.
    Raises KeyError for a parameter ``values`` lacks, as ``bind`` does.
    """

    def name(match: "re.Match[str]") -> str:
        value = values[match.group(1)]
        if not _QUOTED_NAME.fullmatch(value):
            raise ValidationError(f"Parameter {match.group(1)} is not a quoted table name.")
        return value

    text = _IDENTIFIER_PARAMETER.sub(name, statement)
    left = _PARAMETER.search(text)
    if left is not None:
        raise ValidationError(
            f"Parameter {left.group(1)} is not a table name; it cannot be inlined."
        )
    return text


def validated_names(catalog: str, schemas: CanonicalSchemas) -> Tuple[str, CanonicalSchemas]:
    """The catalog and schemas a task may name, after checking them."""
    try:
        return validate_object_name(catalog, "Unity Catalog catalog"), schemas.validated()
    except ConfigurationError as e:
        raise ValidationError(str(e)) from e


def validated_location(
    catalog: str, schemas: CanonicalSchemas, store: DatabricksStore
) -> Tuple[str, CanonicalSchemas]:
    """``validated_names``, and that the store's base path is a volume the SQL
    warehouse can read batch files from."""
    catalog, schemas = validated_names(catalog, schemas)
    if not store.dbfs_base_path.startswith(VOLUMES_PREFIX):
        raise ValidationError(
            f"DBFS_BASE_PATH must be a Unity Catalog volume ({VOLUMES_PREFIX}...) "
            "so the SQL warehouse can read the batch files."
        )
    return catalog, schemas


def require_change_data_feed(client: SqlWarehouseClient, table: str) -> None:
    """Fails unless ``table`` has ``delta.enableChangeDataFeed`` set to true.

    ``CREATE TABLE IF NOT EXISTS`` leaves a table that already existed as it is, so
    one created without the property, or with it removed, is caught here before
    a task writes changes no consumer could read from its change feed.
    """
    rows = client.execute(CHANGE_DATA_FEED_CHECK, {"table": table})
    value = rows[0][1] if rows and len(rows[0]) > 1 else None
    if str(value).strip().lower() != "true":
        raise ValidationError(
            f"Table {table} lacks {CHANGE_DATA_FEED_PROPERTY} = true; set it with ALTER "
            "TABLE before the task runs again."
        )
