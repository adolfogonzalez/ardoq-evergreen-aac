"""Canonical relationships between enterprise entities (ADR 0015, ADR 0022).

``RELATIONSHIP_MERGE`` keeps ``canonical_relationship`` in step with what the
sources' present records assert:

- within one source: parent to child (``CONTAINS``), connections (``CONNECTS``),
  and typed references, such as an architecture element's; ServiceNow's CMDB
  relationships keep their own types (``RUNS_ON``, ``DEPENDS_ON``, ``CONTAINS``,
  ``CONSUMES``, ``REALIZES``, and the AI Control Tower ``DEPLOYED_AS`` and
  ``INSTANCE_OF``) instead of plain connections, and so does a flow Collibra
  records between two of its assets (``Flows To``, ADR 0073), a lakehouse
  schema whose tables feed another's (``FEEDS``) and a messaging channel that
  delivers to what takes from it (``DELIVERS_TO``, ADR 0074); an architecture
  element is ``GROUNDED_ON`` the datasets its AI governance declaration names
  (ADR 0030);
- across sources, by dog-tag: a ServiceNow Business Application is
  ``REALIZED_BY`` the software a record of any source tagged with its APMnnnnn is,
  and ``SUPPORTED_BY`` anything else so tagged; a record tagged with a Technology
  Product's TRMPnnnnn is ``STANDARDIZED_ON`` that product. The tagged record's
  source asserts the relationship.

A relationship no source asserts any more becomes ``STALE``; none is deleted.
Statement text is built only from constants; table names are parameters.
"""

from typing import List, Mapping, Tuple

from ardoq_sync.canonical import classification as classes
from ardoq_sync.canonical.ai_governance import GROUNDED_ON, GROUNDED_ON_PATH
from ardoq_sync.canonical.bronze_silver import (
    KIND_RECORDS,
    TOKEN_SOURCES,
    latest_source_batch_sql,
)
from ardoq_sync.canonical.dog_tags import APM, TRMP, all_sql, primary_sql
from ardoq_sync.canonical.layout import ACTIVE, NONE, SOURCE_TABLE_TOKENS, STALE
from ardoq_sync.canonical.statements import (
    Columns,
    changed_condition,
    column_list,
    create_table,
)
from ardoq_sync.data_flows.rules import FLOW_RELATIONSHIPS_FIELD
from ardoq_sync.source_descriptors import TRAIT_CLOUD, table_tokens_with

CANONICAL_RELATIONSHIP_TABLE = "canonical_relationship"
CANONICAL_RELATIONSHIP_COLUMNS: Columns = (
    ("relationship_id", "STRING"),
    ("source_enterprise_entity_id", "STRING"),
    ("target_enterprise_entity_id", "STRING"),
    ("relationship_type", "STRING"),
    ("record_status", "STRING"),
    ("contributing_sources", "ARRAY<STRING>"),
    ("_attr_provenance", "MAP<STRING, STRING>"),
    ("first_seen_at", "TIMESTAMP"),
    ("last_seen_batch_id", "STRING"),
    ("updated_at", "TIMESTAMP"),
)
CREATE_CANONICAL_RELATIONSHIP = create_table(
    CANONICAL_RELATIONSHIP_COLUMNS,
    frozenset(
        {
            "relationship_id",
            "source_enterprise_entity_id",
            "target_enterprise_entity_id",
            "relationship_type",
            "record_status",
        }
    ),
    change_data_feed=True,
)

CONTAINS = "CONTAINS"
CONNECTS = "CONNECTS"
# A reference recorded without a type.
REFERENCE = "REFERENCE"
SUPPORTED_BY = "SUPPORTED_BY"
REALIZED_BY = "REALIZED_BY"
STANDARDIZED_ON = "STANDARDIZED_ON"
# Which source's assertion a relationship's provenance names when several make it.
RELATIONSHIP_PRECEDENCE: Tuple[str, ...] = (
    "ArchitectureAsCode",
    *sorted(s for s in SOURCE_TABLE_TOKENS if s != "ArchitectureAsCode"),
)
SERVICENOW = "ServiceNow"
SERVICENOW_TOKEN = SOURCE_TABLE_TOKENS[SERVICENOW]
# A ServiceNow record's typed CMDB relationships, [target record ID, type] each,
# which its connections repeat untyped for Ardoq.
CMDB_RELATIONSHIPS_PATH = "$.extra_fields.cmdb_relationships"
COLLIBRA_TOKEN = SOURCE_TABLE_TOKENS["Collibra"]
# A Collibra asset's connections with the type of each, [target record ID,
# type], where its connector wrote them: a recorded flow keeps its type.
COLLIBRA_RELATIONSHIPS_PATH = "$.extra_fields.collibra_relationships"
# A record's connections that state a flow, [target record ID, type], where its
# source wrote them: lineage between lakehouse schemas, and what a messaging
# channel delivers to. The record's other connections stay plain.
FLOW_RELATIONSHIPS_PATH = f"$.extra_fields.{FLOW_RELATIONSHIPS_FIELD}"
FLOW_RELATIONSHIP_TOKENS: Tuple[str, ...] = (
    SOURCE_TABLE_TOKENS["Databricks"],
    *table_tokens_with(TRAIT_CLOUD),
)
# The classes a Business Application is realized by; anything else tagged supports it.
SOFTWARE_CLASSES: Tuple[str, ...] = (
    classes.SOFTWARE_SYSTEM,
    classes.CONTAINER,
    classes.COMPONENT,
    classes.CODE_ELEMENT,
    classes.REPOSITORY,
    classes.SDLC_COMPONENT,
    classes.APPLICATION_SERVICE,
)
# Each dog-tag kind's owners in ServiceNow, which are never tagged records of it.
# An AI product model is a product model too: its TRMPnnnnn is its own (ADR 0030).
_OWNER_CLASSES: Mapping[str, Tuple[str, ...]] = {
    APM: (classes.BUSINESS_APPLICATION,),
    TRMP: (classes.TECHNOLOGY_PRODUCT, classes.AI_PRODUCT_MODEL),
}
ARCHITECTURE_TOKEN = SOURCE_TABLE_TOKENS["ArchitectureAsCode"]
# The sources whose records state relationships. A scorecard names the application
# it scores and neither supports it nor contains anything: related to it, it would
# count as a thing the application rests on (ADR 0090).
RELATED_TOKENS: Tuple[str, ...] = tuple(
    token for token in SOURCE_TABLE_TOKENS.values() if token not in classes.STATEMENT_TOKENS
)


def _literals(values: Tuple[str, ...]) -> str:
    return ", ".join(f"'{value}'" for value in values)


def _present(token: str) -> str:
    latest = latest_source_batch_sql(
        KIND_RECORDS,
        f"IDENTIFIER(:clean_{token})",
        "IDENTIFIER(:batch_log)",
        TOKEN_SOURCES[token],
    )
    return f"FROM IDENTIFIER(:clean_{token}) WHERE _ingest_batch_id = {latest}"  # noqa: S608


def _links(token: str) -> str:
    """Links a source's present records assert between records of that source, as
    (source_system, from_system, from_record_id, to_system, to_record_id,
    relationship_type, _ingest_batch_id)."""
    present = _present(token)
    ends = (
        "source_system AS from_system, source_record_id AS from_record_id, "
        "source_system AS to_system"
    )
    connections = "from_json(get_json_object(attributes_json, '$.connections'), 'ARRAY<STRING>')"
    references = (
        "from_json(get_json_object(attributes_json, '$.relationships'), 'ARRAY<ARRAY<STRING>>')"
    )

    def typed(path: str) -> str:
        listed = f"from_json(get_json_object(attributes_json, '{path}'), 'ARRAY<ARRAY<STRING>>')"
        return (
            f"SELECT source_system, {ends}, get(relationship, 0) AS to_record_id, "  # noqa: S608
            f"coalesce(get(relationship, 1), '{CONNECTS}') AS relationship_type, "
            "_ingest_batch_id FROM (SELECT "
            f"source_system, source_record_id, _ingest_batch_id, explode({listed}) "
            f"AS relationship {present})"
        )

    selects = [
        "SELECT source_system, source_system AS from_system, "  # noqa: S608
        "parent_source_record_id AS from_record_id, source_system AS to_system, "
        f"source_record_id AS to_record_id, '{CONTAINS}' AS relationship_type, "
        f"_ingest_batch_id {present} AND parent_source_record_id IS NOT NULL",
    ]
    if token == SERVICENOW_TOKEN:
        # Its typed list states each of its links, those Ardoq gets as a
        # reference of their own type among them (ADR 0084).
        selects.append(typed(CMDB_RELATIONSHIPS_PATH))
    else:
        # get() is null, not an error, past an array's end; a reference may lack a type.
        selects.append(
            f"SELECT source_system, {ends}, get(reference, 0), "  # noqa: S608
            f"coalesce(get(reference, 1), '{REFERENCE}'), _ingest_batch_id FROM (SELECT "
            f"source_system, source_record_id, _ingest_batch_id, explode({references}) "
            f"AS reference {present})"
        )
        untyped = ""
        if token == COLLIBRA_TOKEN:
            # A record with the typed list states each connection once, there; one
            # written before the list was kept states its connections plainly.
            selects.append(typed(COLLIBRA_RELATIONSHIPS_PATH))
            untyped = (
                f" AND get_json_object(attributes_json, '{COLLIBRA_RELATIONSHIPS_PATH}') IS NULL"
            )
        plain = (
            f"SELECT source_system, {ends}, target AS to_record_id, "  # noqa: S608
            f"'{CONNECTS}' AS relationship_type, _ingest_batch_id FROM (SELECT source_system, "
            f"source_record_id, _ingest_batch_id, explode({connections}) AS target "
            f"{present}{untyped})"
        )
        if token in FLOW_RELATIONSHIP_TOKENS:
            # A connection the record also states as a flow is the flow alone:
            # the pair is never both a flow and a plain connection.
            flows = typed(FLOW_RELATIONSHIPS_PATH)
            selects.append(flows)
            plain = (
                "SELECT c.source_system, c.from_system, c.from_record_id, c.to_system, "  # noqa: S608
                f"c.to_record_id, c.relationship_type, c._ingest_batch_id FROM ({plain}) c "
                "LEFT JOIN (SELECT from_record_id, to_record_id FROM ("
                f"{flows}) GROUP BY from_record_id, to_record_id) f "
                "ON f.from_record_id = c.from_record_id AND f.to_record_id = c.to_record_id "
                "WHERE f.from_record_id IS NULL"
            )
        selects.append(plain)
    if token == ARCHITECTURE_TOKEN:
        grounding = (
            f"from_json(get_json_object(attributes_json, '{GROUNDED_ON_PATH}'), 'ARRAY<STRING>')"
        )
        # The datasets an element's AI governance declaration grounds it on.
        selects.append(
            f"SELECT source_system, {ends}, dataset, "  # noqa: S608
            f"'{GROUNDED_ON}', _ingest_batch_id FROM (SELECT source_system, source_record_id, "
            f"_ingest_batch_id, explode({grounding}) AS dataset {present})"
        )
    return " UNION ALL ".join(selects)


def _tagged(kind: str) -> str:
    """Every present record of every source that states relationships, with each
    well-formed key of ``kind`` its dog-tag names, and its entity class; ServiceNow's
    owners of the kind excepted, and the persons of a design, who neither realise nor
    support what they use (ADR 0083)."""
    selects: List[str] = []
    for token in RELATED_TOKENS:
        untagged = _OWNER_CLASSES[kind] if token == SERVICENOW_TOKEN else (classes.PERSON,)
        excluded = (
            f" AND {classes.class_sql(token)} NOT IN ({_literals(untagged)})"
            if classes.classes_of(token) & set(untagged)
            else ""
        )
        selects.append(
            "SELECT source_system, source_record_id, _ingest_batch_id, "  # noqa: S608
            f"{classes.class_sql(token)} AS entity_class, explode({all_sql(token, kind)}) "
            f"AS dog_tag {_present(token)}{excluded}"
        )
    return " UNION ALL ".join(selects)


def dog_tag_owners(kind: str) -> str:
    """ServiceNow's present owners of ``kind`` (its Business Applications or Technology
    Products) whose key is unique: a key two records share links and allocates nothing."""
    token = SERVICENOW_TOKEN
    tag = primary_sql(token, kind)
    return (
        f"SELECT min(source_record_id) AS source_record_id, {tag} AS dog_tag "  # noqa: S608
        f"{_present(token)} AND {classes.class_sql(token)} IN ({_literals(_OWNER_CLASSES[kind])}) "
        f"AND {tag} IS NOT NULL GROUP BY {tag} HAVING count(1) = 1"
    )


def _dog_tag_links() -> str:
    """The dog-tag relationships, in ``_links``' columns."""
    realized = f"t.entity_class IN ({_literals(SOFTWARE_CLASSES)})"
    return (
        f"SELECT t.source_system, '{SERVICENOW}' AS from_system, "  # noqa: S608
        "o.source_record_id AS from_record_id, t.source_system AS to_system, "
        f"t.source_record_id AS to_record_id, CASE WHEN {realized} THEN '{REALIZED_BY}' "
        f"ELSE '{SUPPORTED_BY}' END AS relationship_type, t._ingest_batch_id "
        f"FROM ({_tagged(APM)}) t JOIN ({dog_tag_owners(APM)}) o ON o.dog_tag = t.dog_tag "
        f"UNION ALL SELECT t.source_system, t.source_system, t.source_record_id, "  # noqa: S608
        f"'{SERVICENOW}', o.source_record_id, '{STANDARDIZED_ON}', t._ingest_batch_id "
        f"FROM ({_tagged(TRMP)}) t JOIN ({dog_tag_owners(TRMP)}) o ON o.dog_tag = t.dog_tag"
    )


def _relationship_merge() -> str:
    links = " UNION ALL ".join([*(_links(token) for token in RELATED_TOKENS), _dog_tag_links()])
    asserted = (
        "SELECT a.enterprise_entity_id AS source_enterprise_entity_id, "  # noqa: S608
        "b.enterprise_entity_id AS target_enterprise_entity_id, l.relationship_type, "
        "array_sort(collect_set(l.source_system)) AS contributing_sources, "
        f"max(l._ingest_batch_id) AS last_seen_batch_id FROM ({links}) l "
        "JOIN IDENTIFIER(:xref) a ON a.source_system = l.from_system "
        "AND a.source_record_id = l.from_record_id JOIN IDENTIFIER(:xref) b "
        "ON b.source_system = l.to_system AND b.source_record_id = l.to_record_id "
        # A link inside one entity, as after a merge of parent and child, joins nothing.
        "WHERE a.enterprise_entity_id <> b.enterprise_entity_id "
        "GROUP BY a.enterprise_entity_id, b.enterprise_entity_id, l.relationship_type"
    )
    first = (
        "CASE "
        + " ".join(
            f"WHEN array_contains(contributing_sources, '{s}') THEN '{s}'"
            for s in RELATIONSHIP_PRECEDENCE
        )
        + f" ELSE '{NONE}' END"
    )
    source = (
        "SELECT concat('REL-', substr(sha2(concat(source_enterprise_entity_id, '|', "  # noqa: S608
        "relationship_type, '|', target_enterprise_entity_id), 256), 1, 32)) AS relationship_id, "
        "source_enterprise_entity_id, target_enterprise_entity_id, relationship_type, "
        f"contributing_sources, map('relationship_type', {first}) AS _attr_provenance, "
        f"last_seen_batch_id FROM ({asserted})"
    )
    updated = ("contributing_sources", "_attr_provenance", "last_seen_batch_id")
    inserted = ", ".join(
        f"'{ACTIVE}'"
        if name == "record_status"
        else "CAST(:updated_at AS TIMESTAMP)"
        if name in ("first_seen_at", "updated_at")
        else f"s.{name}"
        for name, _ in CANONICAL_RELATIONSHIP_COLUMNS
    )
    return (
        f"MERGE INTO IDENTIFIER(:relationships) t USING ({source}) s "  # noqa: S608
        "ON t.relationship_id = s.relationship_id "
        f"WHEN MATCHED AND (t.record_status <> '{ACTIVE}' OR {changed_condition(updated)}) "
        f"THEN UPDATE SET record_status = '{ACTIVE}', "
        + ", ".join(f"{name} = s.{name}" for name in updated)
        + ", updated_at = CAST(:updated_at AS TIMESTAMP) "  # noqa: S608
        f"WHEN NOT MATCHED THEN INSERT ({column_list(CANONICAL_RELATIONSHIP_COLUMNS)}) "
        f"VALUES ({inserted}) "
        # A relationship no source asserts any more is stale, never deleted.
        f"WHEN NOT MATCHED BY SOURCE AND t.record_status = '{ACTIVE}' THEN UPDATE SET "
        f"record_status = '{STALE}', updated_at = CAST(:updated_at AS TIMESTAMP)"
    )


RELATIONSHIP_MERGE = _relationship_merge()
