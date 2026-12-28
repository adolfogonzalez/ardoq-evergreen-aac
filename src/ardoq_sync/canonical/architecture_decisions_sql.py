"""The statement of the view of architecture decisions (ADR 0084).

A decision of ServiceNow and a decision file of a design are records of their
sources' batches (``ardoq_sync.architecture_decisions``), each related by GOVERNS
to what it is about. The statement reads both from the cleansed tables, of the
newest batch of each source alone, and ties each decision to the applications
it governs. The tie is by identifiers, in three ways, the nearest first:

1. what it governs is the application;
2. what it governs is a part of the application, by the same reading of a part
   as the findings of an architecture have (``architecture_findings_sql``);
3. what it governs is no application and is in a relationship with it, as a
   capability it realises or a product it uses.

An application a decision reaches in more than one way has one row, of the
nearest. A decision no way ties is kept, with the reason.

Statement text is built only from constants and validated names.
"""

from typing import Mapping, Sequence, Tuple

from ardoq_sync.architecture_decisions import (
    ADDRESS_FIELD,
    CATEGORY_FIELD,
    CHANGED_AT_FIELD,
    DESIGN_DECISION_TYPE,
    DESIGN_SOURCE,
    DOCUMENT_STATE_FIELD,
    FILE_FIELD,
    GOVERNS,
    NEWER_STATE_FIELD,
    NEWER_VERSION_FIELD,
    NOT_REPORTED,
    NUMBER_FIELD,
    READ,
    READ_FIELD,
    STATE_FIELD,
    TARGETS_NOT_FOUND_FIELD,
    TARGETS_NOT_FOUND_LIST_FIELD,
    VERSION_FIELD,
)
from ardoq_sync.canonical.architecture_findings_sql import members, stated_parts
from ardoq_sync.canonical.cleanse_tables import (
    KIND_RECORDS,
    TOKEN_SOURCES,
    batch_log_table,
    clean_table,
    latest_source_batch_sql,
)
from ardoq_sync.canonical.gold_reconciliation import (
    VIEW_ENTITY_CURRENT,
    VIEW_RELATIONSHIPS_CURRENT,
)
from ardoq_sync.canonical.identity_resolution import XREF_TABLE
from ardoq_sync.canonical.layout import ACTIVE, SOURCE_TABLE_TOKENS, CanonicalSchemas
from ardoq_sync.canonical.relationships import CMDB_RELATIONSHIPS_PATH, SERVICENOW
from ardoq_sync.canonical.statements import quoted
from ardoq_sync.csdm import (
    ARCHITECTURE_DECISION_TYPE,
    BUSINESS_APPLICATION,
    BUSINESS_APPLICATION_TYPE,
    BUSINESS_CAPABILITY,
    TECHNOLOGY_PRODUCT_MODEL,
)

VIEW_APPLICATION_DECISIONS_CURRENT = "vw_application_decisions_current"

GOVERNS_APPLICATION = "Governs the application"
GOVERNS_PART = "Governs a part of the application"
GOVERNS_RELATED = "Governs a thing the application is related to"
UNTIED = "Tied to no application"
# The nearest first: the place of each is how near it is.
DECISION_TIES: Tuple[str, ...] = (GOVERNS_APPLICATION, GOVERNS_PART, GOVERNS_RELATED, UNTIED)

UNTIED_NAMES_NOTHING = "The decision names nothing it governs"
UNTIED_NOT_FOUND = "Nothing the decision governs is in the data that was read"
UNTIED_NO_APPLICATION = "What the decision governs is no application, part of one or related to one"
UNTIED_REASONS: Tuple[str, ...] = (UNTIED_NAMES_NOTHING, UNTIED_NOT_FOUND, UNTIED_NO_APPLICATION)

BASIS_DECLARED = "declared"
# Whose names a row gives: neither class holds a running resource.
_NAMED_CLASSES: Tuple[str, ...] = (BUSINESS_CAPABILITY, TECHNOLOGY_PRODUCT_MODEL)
_TYPES: Mapping[str, str] = {
    SERVICENOW: ARCHITECTURE_DECISION_TYPE,
    DESIGN_SOURCE: DESIGN_DECISION_TYPE,
}
# Where a record of each source states what its decision governs.
_LINK_PATHS: Mapping[str, str] = {
    SERVICENOW: CMDB_RELATIONSHIPS_PATH,
    DESIGN_SOURCE: "$.relationships",
}
_NO_TEXT = "CAST(NULL AS STRING)"


def _field(name: str) -> str:
    """A text field of a staged record, or null."""
    return f"nullif(trim(get_json_object(attributes_json, '$.extra_fields.{name}')), '')"


_STAGED_FIELDS: Mapping[str, str] = {
    "decision_number": _field(NUMBER_FIELD),
    "decision_state": _field(STATE_FIELD),
    "decision_version": _field(VERSION_FIELD),
    "newer_version": _field(NEWER_VERSION_FIELD),
    "newer_version_state": _field(NEWER_STATE_FIELD),
    "document_state": _field(DOCUMENT_STATE_FIELD),
    "decision_category": _field(CATEGORY_FIELD),
    "owner_email": _field("owner_email"),
    "decision_address": _field(ADDRESS_FIELD),
    "decision_file": _field(FILE_FIELD),
    "changed_at": _field(CHANGED_AT_FIELD),
    "targets_not_found": f"try_cast({_field(TARGETS_NOT_FOUND_FIELD)} AS BIGINT)",
    "targets_not_found_list": (
        "from_json(get_json_object(attributes_json, "
        f"'$.extra_fields.{TARGETS_NOT_FOUND_LIST_FIELD}'), 'ARRAY<STRING>')"
    ),
}


def _present(catalog: str, schemas: CanonicalSchemas, source: str) -> str:
    """The records of the newest batch of ``source``."""
    token = SOURCE_TABLE_TOKENS[source]
    table = clean_table(catalog, schemas, token)
    latest = latest_source_batch_sql(
        KIND_RECORDS, table, batch_log_table(catalog, schemas), TOKEN_SOURCES[token]
    )
    return f"{table} WHERE _ingest_batch_id = {latest}"


def _staged(catalog: str, schemas: CanonicalSchemas) -> str:
    """Every decision of the newest batch of each source that holds them."""
    fields = ", ".join(f"{field} AS {column}" for column, field in _STAGED_FIELDS.items())
    return " UNION ALL ".join(
        "SELECT source_system, source_record_id, natural_name AS decision_title, "  # noqa: S608
        f"_ingest_batch_id AS batch_id, {fields}, "
        f"get_json_object(attributes_json, '{_LINK_PATHS[source]}') LIKE '%{GOVERNS}%' "
        f"AS states_a_link FROM {_present(catalog, schemas, source)} "
        f"AND lower(coalesce(entity_type, '')) = '{kind.lower()}'"
        for source, kind in _TYPES.items()
    )


def _near(tie: str, entity: str) -> str:
    """One text that is the smaller the nearer a tie is, with what ties."""
    return f"concat('{DECISION_TIES.index(tie)}', {entity})"


def _ties(relationship: str) -> str:
    """Each decision with each application it reaches and how."""

    def beside(own: str, other: str) -> str:
        return (
            "SELECT g.decision_id, a.application_id, "  # noqa: S608
            f"{_near(GOVERNS_RELATED, 'g.entity_id')} AS near FROM governed g "
            "LEFT JOIN applications same ON same.application_id = g.entity_id "
            f"JOIN {relationship} r ON r.{own}_enterprise_entity_id = g.entity_id "
            f"AND r.relationship_type <> '{GOVERNS}' "
            f"JOIN applications a ON a.application_id = r.{other}_enterprise_entity_id "
            "WHERE same.application_id IS NULL"
        )

    return (
        "SELECT g.decision_id, a.application_id, "  # noqa: S608
        f"{_near(GOVERNS_APPLICATION, 'g.entity_id')} AS near FROM governed g "
        "JOIN applications a ON a.application_id = g.entity_id "
        "UNION ALL SELECT g.decision_id, m.application_id, "
        f"{_near(GOVERNS_PART, 'g.entity_id')} FROM governed g "
        "LEFT JOIN applications same ON same.application_id = g.entity_id "
        "JOIN members m ON m.entity_id = g.entity_id WHERE same.application_id IS NULL "
        f"UNION ALL {beside('source', 'target')} UNION ALL {beside('target', 'source')}"
    )


def _tie() -> str:
    told = " ".join(f"WHEN '{place}' THEN '{tie}'" for place, tie in enumerate(DECISION_TIES[:-1]))
    return f"CASE left(n.near, 1) {told} ELSE '{UNTIED}' END"


def _untied_reason() -> str:
    """A link its source states and the model does not hold is to a record that
    was read and not taken in, so the decision does name what it governs."""
    return (
        f"CASE WHEN n.application_id IS NOT NULL THEN {_NO_TEXT} "
        f"WHEN w.decision_id IS NOT NULL THEN '{UNTIED_NO_APPLICATION}' "
        f"WHEN coalesce(d.targets_not_found, 0) > 0 OR d.states_a_link THEN '{UNTIED_NOT_FOUND}' "
        f"ELSE '{UNTIED_NAMES_NOTHING}' END"
    )


def decisions(catalog: str, schemas: CanonicalSchemas, columns: Sequence[str]) -> str:
    """Each decision of the newest batches, once for each application it is
    tied to and once where it is tied to none."""
    entity = quoted(catalog, schemas.gold, VIEW_ENTITY_CURRENT)
    relationship = quoted(catalog, schemas.gold, VIEW_RELATIONSHIPS_CURRENT)
    xref = quoted(catalog, schemas.silver_canonical, XREF_TABLE)
    named = ", ".join(f"'{name}'" for name in _NAMED_CLASSES)
    select: Mapping[str, str] = {
        "application_enterprise_entity_id": "n.application_id",
        "application_key": "a.application_key",
        "decision_tie": _tie(),
        "governed_enterprise_entity_id": "e.enterprise_entity_id",
        "governed_class": "e.csdm_class",
        "governed_name": f"CASE WHEN e.csdm_class IN ({named}) THEN e.canonical_name END",
        "untied_reason": _untied_reason(),
        "decision_enterprise_entity_id": "d.decision_id",
        **{
            name: f"d.{name}"
            for name in ("decision_title", *_STAGED_FIELDS, "source_system", "batch_id")
        },
        "decision_state": f"coalesce(d.decision_state, '{NOT_REPORTED}')",
        "basis": f"'{BASIS_DECLARED}'",
    }
    return (
        "WITH entities AS (SELECT enterprise_entity_id, csdm_class, "  # noqa: S608
        f"canonical_name, dog_tag_apm FROM {entity} "
        f"WHERE current_record_status = '{ACTIVE}' "
        "AND enterprise_entity_id = current_enterprise_entity_id), "
        "applications AS (SELECT enterprise_entity_id AS application_id, "
        "dog_tag_apm AS application_key FROM entities "
        f"WHERE csdm_class = '{BUSINESS_APPLICATION}'), "
        "decisions AS (SELECT x.enterprise_entity_id AS decision_id, s.* "
        f"FROM ({_staged(catalog, schemas)}) s JOIN {xref} x "
        "ON x.source_system = s.source_system AND x.source_record_id = s.source_record_id), "
        "governed AS (SELECT DISTINCT d.decision_id, r.target_enterprise_entity_id AS entity_id "
        f"FROM decisions d JOIN {relationship} r ON r.relationship_type = '{GOVERNS}' "
        "AND r.source_enterprise_entity_id = d.decision_id "
        "JOIN entities e ON e.enterprise_entity_id = r.target_enterprise_entity_id), "
        f"{stated_parts(catalog, schemas)}, members AS ({members(catalog, schemas)}), "
        f"ties AS ({_ties(relationship)}), "
        "nearest AS (SELECT decision_id, application_id, min(near) AS near FROM ties "
        "GROUP BY decision_id, application_id) "
        f"SELECT {', '.join(f'{select[name]} AS {name}' for name in columns)} "
        "FROM decisions d LEFT JOIN nearest n ON n.decision_id = d.decision_id "
        "LEFT JOIN applications a ON a.application_id = n.application_id "
        "LEFT JOIN entities e ON e.enterprise_entity_id = substr(n.near, 2) "
        "LEFT JOIN (SELECT DISTINCT decision_id FROM governed) w "
        "ON w.decision_id = d.decision_id"
    )


def asked_of_applications(catalog: str, schemas: CanonicalSchemas) -> str:
    """What the sources of decisions answer of each application: whether any
    decision is tied to it, whether the newest batch of ServiceNow says that its
    decisions were read, and whether that batch holds the application at all.
    ServiceNow relates a decision to its own record of an application, so of
    one it does not hold it can say nothing. The statement expects the
    ``applications`` of its reader."""
    listed = quoted(catalog, schemas.gold, VIEW_APPLICATION_DECISIONS_CURRENT)
    xref = quoted(catalog, schemas.silver_canonical, XREF_TABLE)
    held = (
        f"SELECT source_system, source_record_id, {_field(READ_FIELD)} AS said "  # noqa: S608
        f"FROM {_present(catalog, schemas, SERVICENOW)} "
        f"AND lower(coalesce(entity_type, '')) = '{BUSINESS_APPLICATION_TYPE.lower()}'"
    )
    return (
        "SELECT a.application_id, "  # noqa: S608
        "CASE WHEN t.application_id IS NULL THEN 0 ELSE 1 END AS has_decision, "
        "coalesce(q.was_read, 0) AS was_read, "
        "CASE WHEN h.application_id IS NULL THEN 0 ELSE 1 END AS is_recorded "
        "FROM applications a "
        f"CROSS JOIN (SELECT max(CASE WHEN said = '{READ}' THEN 1 ELSE 0 END) AS was_read "
        f"FROM ({held}) _q) q "
        "LEFT JOIN (SELECT DISTINCT application_enterprise_entity_id AS application_id "
        f"FROM {listed} WHERE application_enterprise_entity_id IS NOT NULL) t "
        "ON t.application_id = a.application_id "
        "LEFT JOIN (SELECT DISTINCT x.enterprise_entity_id AS application_id "
        f"FROM ({held}) c JOIN {xref} x ON x.source_system = c.source_system "
        "AND x.source_record_id = c.source_record_id) h "
        "ON h.application_id = a.application_id"
    )
