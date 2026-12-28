"""The statements of the policy and drift findings views (ADR 0079).

The sync stages what the policy engine and the drift comparison found as
records of the architecture source's batch (``ardoq_sync.architecture_findings``).
The statements here read those records from the source's cleansed table, of its
newest batch only, and tie each finding to an application.

The tie is by identifiers alone, in three steps, and no step reads a name:

1. what the finding is on gives an entity: the record ID of an element or a
   risk through the cross-reference, or the provider and the ID the provider
   knows a resource by through the cloud record that carries the same ID;
2. a risk reaches the elements its record is related to;
3. an entity is an application's where it is the application, a component of
   it (ADR 0075), something it runs on (ADR 0076), or a part of the newest
   design that states its key, with what that part contains and is deployed on.

A finding no step ties is kept, with the step that failed as its reason. So is a
finding of a comparison made before the design was read again: one on an element
the newest batch no longer holds, or that is bound to another resource since, is
tied to nothing, because the element it was made of is not the one of today.

Statement text is built only from constants and validated names.
"""

from typing import Dict, Mapping, Sequence, Tuple

from ardoq_sync.architecture_findings import (
    BASIS_FIELD,
    DECLARED_FIELD,
    DETAIL_FIELD,
    ELEMENT_FIELD,
    ENGINE_DRIFT,
    ENGINE_FIELD,
    ENGINE_POLICY,
    ENGINES,
    EVALUATED,
    EVALUATED_AT_FIELD,
    EVALUATION_ENGINE_FIELD,
    EVALUATION_FOUND_FIELD,
    EVALUATION_ID_PREFIX,
    EVALUATION_LISTED_FIELD,
    EVALUATION_REASON_FIELD,
    EVALUATION_RULES_FIELD,
    EVALUATION_SCOPE_FIELD,
    EVALUATION_STATUS_FIELD,
    EVALUATION_TYPE,
    EVIDENCE_DIGEST_FIELD,
    EVIDENCE_ID_FIELD,
    EVIDENCE_SIGNED_FIELD,
    FINDING_ID_PREFIX,
    FINDING_TYPE,
    KIND_FIELD,
    NOT_COMPARED,
    NOT_OBSERVABLE,
    OBSERVED_FIELD,
    OPEN,
    OTHER_BINDING_FIELD,
    PROVIDER_FIELD,
    RESOURCE_FIELD,
    RESOURCE_NAME_FIELD,
    RESOURCE_TYPE_FIELD,
    RISK_FIELD,
    SEVERITY_FIELD,
    SOURCE,
    STATUS_FIELD,
    SUBJECT_RECORD_FIELD,
    WAIVED,
    WAIVED_UNTIL_FIELD,
)
from ardoq_sync.canonical import dog_tags
from ardoq_sync.canonical.application_build_views import VIEW_APPLICATION_COMPONENTS_CURRENT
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
from ardoq_sync.canonical.hosting_exposure_sql import DEPLOYED_IN, cloud_ids
from ardoq_sync.canonical.hosting_exposure_views import VIEW_HOSTING_CURRENT
from ardoq_sync.canonical.identity_resolution import XREF_TABLE
from ardoq_sync.canonical.layout import ACTIVE, SOURCE_TABLE_TOKENS, CanonicalSchemas
from ardoq_sync.canonical.statements import quoted
from ardoq_sync.csdm import BUSINESS_APPLICATION
from ardoq_sync.models import C4Level

VIEW_ARCHITECTURE_FINDINGS_CURRENT = "vw_architecture_findings_current"
VIEW_ARCHITECTURE_FINDING_RESOURCES_CURRENT = "vw_architecture_finding_resources_current"
VIEW_ARCHITECTURE_EVALUATIONS_CURRENT = "vw_architecture_evaluations_current"

TIED = "Tied"
TIED_TO_SEVERAL = "Tied to several"
UNTIED = "Untied"
TIES: Tuple[str, ...] = (TIED, TIED_TO_SEVERAL, UNTIED)

# Why a finding is tied to no application: the step of the tie that failed.
UNTIED_NAMES_NOTHING = (
    "The finding names no element, risk or resource: it is on the design as a whole"
)
UNTIED_NO_RECORD = "No record of the newest batch has the ID the finding names"
UNTIED_OTHER_BINDING = (
    "The design binds the element or the resource otherwise than when the two were compared"
)
UNTIED_NO_RESOURCE = "No cloud record of the newest read carries the ID of the resource"
UNTIED_NO_APPLICATION = "What the finding is on is part of no application"
UNTIED_REASONS: Tuple[str, ...] = (
    UNTIED_NAMES_NOTHING,
    UNTIED_NO_RECORD,
    UNTIED_OTHER_BINDING,
    UNTIED_NO_RESOURCE,
    UNTIED_NO_APPLICATION,
)

ON_APPLICATION = "application"
ON_ELEMENT = "design element"
ON_RESOURCE = "running resource"
ON_RISK = "risk"
ON_DESIGN = "design"
FINDING_SUBJECTS: Tuple[str, ...] = (ON_APPLICATION, ON_ELEMENT, ON_RESOURCE, ON_RISK, ON_DESIGN)

NOT_REPORTED = "Not reported"
NOT_READ = "Not read"
EVALUATION_WORDS: Tuple[str, ...] = (EVALUATED, NOT_READ)
REASON_NO_RECORD = "The newest batch of the architecture source holds no record of the evaluation"
REASON_DESIGNS_NOT_READ = "The newest run did not read the designs"

# The words the review coverage reads of one application and one engine.
FOUND_FINDINGS = "found"
UNREAD_EVALUATION = "unevaluated"
UNREAD_BEYOND_LIST = "cut"
UNREAD_NOT_COMPARED = "not_compared"
UNREPORTED_NOT_OBSERVABLE = "not_observable"
UNREPORTED_NO_DESIGN = "undesigned"
UNREPORTED_NO_RULE = "no_rule"
UNREPORTED_NO_BINDING = "unbound"
UNREPORTED_UNBOUND_NODE = "unbound_node"
UNREPORTED_UNBOUND_PART = "unbound_part"

_TOKEN = SOURCE_TABLE_TOKENS[SOURCE]
_NO_TEXT = "CAST(NULL AS STRING)"
_RUNTIME_RESOURCE_PATH = "$.runtime.resourceId"
# The levels of a design whose elements can be bound to a running resource.
_NODE_LEVELS: Tuple[str, ...] = (C4Level.DEPLOYMENT_NODE.value, C4Level.INFRASTRUCTURE_NODE.value)
# The levels whose elements a design deploys on a node.
_PART_LEVELS: Tuple[str, ...] = (C4Level.CONTAINER.value, C4Level.COMPONENT.value)


def _field(name: str) -> str:
    """A text field of a staged record, or null."""
    return f"nullif(trim(get_json_object(attributes_json, '$.extra_fields.{name}')), '')"


def _count(name: str) -> str:
    """A count a staged record carries, as a number or null."""
    return f"try_cast(get_json_object(attributes_json, '$.extra_fields.{name}') AS BIGINT)"


def _is(kind: str, prefix: str) -> str:
    """Whether a cleansed row is a staged record of ``kind``: by its type and
    by the start of its ID, which no element of a design can have."""
    return (
        f"lower(coalesce(entity_type, '')) = '{kind.lower()}' "
        f"AND left(source_record_id, {len(prefix)}) = '{prefix}'"
    )


def newest_design(catalog: str, schemas: CanonicalSchemas) -> Tuple[str, str]:
    """The architecture source's cleansed table and its newest batch."""
    table = clean_table(catalog, schemas, _TOKEN)
    latest = latest_source_batch_sql(
        KIND_RECORDS, table, batch_log_table(catalog, schemas), TOKEN_SOURCES[_TOKEN]
    )
    return table, latest


_STAGED_FIELDS: Mapping[str, str] = {
    "finding_engine": ENGINE_FIELD,
    "finding_kind": KIND_FIELD,
    "severity": SEVERITY_FIELD,
    "finding_status": STATUS_FIELD,
    "basis": BASIS_FIELD,
    "subject_record_id": SUBJECT_RECORD_FIELD,
    "element_id": ELEMENT_FIELD,
    "risk_id": RISK_FIELD,
    "provider": PROVIDER_FIELD,
    "resource_id": RESOURCE_FIELD,
    "resource_name": RESOURCE_NAME_FIELD,
    "resource_type": RESOURCE_TYPE_FIELD,
    "finding_detail": DETAIL_FIELD,
    "declared_value": DECLARED_FIELD,
    "observed_value": OBSERVED_FIELD,
    "other_binding": OTHER_BINDING_FIELD,
    "waived_until": WAIVED_UNTIL_FIELD,
    "evaluated_at": EVALUATED_AT_FIELD,
    "evidence_id": EVIDENCE_ID_FIELD,
    "evidence_sha256": EVIDENCE_DIGEST_FIELD,
}


def _staged(catalog: str, schemas: CanonicalSchemas) -> str:
    """The findings of the newest batch, each with what its record states."""
    table, latest = newest_design(catalog, schemas)
    fields = ", ".join(f"{_field(name)} AS {column}" for column, name in _STAGED_FIELDS.items())
    return (
        "SELECT source_system, source_record_id AS finding_id, "  # noqa: S608
        f"_ingest_batch_id AS batch_id, {fields} FROM {table} "
        f"WHERE _ingest_batch_id = {latest} AND {_is(FINDING_TYPE, FINDING_ID_PREFIX)}"
    )


def stated_parts(catalog: str, schemas: CanonicalSchemas) -> str:
    """The expression ``stated_parts``: each element of the newest design that
    states the key of an application, with what it contains. The relationships
    hold the link of a key for the applications of the CMDB alone, so that an
    application only a design declares would never hear of such a part. A node that
    states a key is no part, and an application inside a part is its own. The
    statement expects the ``applications`` of its reader."""
    table, latest = newest_design(catalog, schemas)
    xref = quoted(catalog, schemas.silver_canonical, XREF_TABLE)
    levels = ", ".join(f"'{level}'" for level in _NODE_LEVELS)

    def below(level: int) -> str:
        return (
            "SELECT e.source_record_id, e.entity_id, p.application_id "  # noqa: S608
            f"FROM stated_{level} p JOIN design_parts e "
            "ON e.parent_source_record_id = p.source_record_id"
        )

    return (
        "design_parts AS (SELECT c.source_record_id, c.parent_source_record_id, "  # noqa: S608
        f"{dog_tags.primary_sql(_TOKEN, dog_tags.APM)} AS stated_key, "
        f"x.enterprise_entity_id AS entity_id FROM {table} c "
        f"JOIN {xref} x ON x.source_system = c.source_system "
        "AND x.source_record_id = c.source_record_id "
        "LEFT JOIN applications own ON own.application_id = x.enterprise_entity_id "
        f"WHERE c._ingest_batch_id = {latest} AND c.c4_level NOT IN ({levels}) "
        "AND own.application_id IS NULL), "
        "stated_0 AS (SELECT e.source_record_id, e.entity_id, a.application_id "
        "FROM design_parts e JOIN applications a ON a.application_key = e.stated_key), "
        f"stated_1 AS ({below(0)}), stated_2 AS ({below(1)}), "
        "stated_parts AS (SELECT application_id, entity_id FROM stated_0 "
        "UNION SELECT application_id, entity_id FROM stated_1 "
        "UNION SELECT application_id, entity_id FROM stated_2)"
    )


def _deployed_on(catalog: str, schemas: CanonicalSchemas) -> str:
    """Each application with the nodes a design deploys a part of it on; the
    statement expects ``stated_parts``."""
    hosting = quoted(catalog, schemas.gold, VIEW_HOSTING_CURRENT)
    return (
        "SELECT application_enterprise_entity_id AS application_id, "  # noqa: S608
        f"resource_enterprise_entity_id AS entity_id FROM {hosting} "
        f"WHERE hosting_relation = '{DEPLOYED_IN}' "
        "AND application_enterprise_entity_id IS NOT NULL "
        "UNION SELECT s.application_id, h.resource_enterprise_entity_id FROM stated_parts s "
        f"JOIN {hosting} h ON h.hosted_enterprise_entity_id = s.entity_id "
        f"WHERE h.hosting_relation = '{DEPLOYED_IN}'"
    )


def members(catalog: str, schemas: CanonicalSchemas) -> str:
    """Each application with every entity a finding of it can be on: itself,
    its components and what it runs on, as the views of both state them, and
    the parts that state its key with the nodes they are deployed on. The
    statement expects ``stated_parts``."""
    components = quoted(catalog, schemas.gold, VIEW_APPLICATION_COMPONENTS_CURRENT)
    hosting = quoted(catalog, schemas.gold, VIEW_HOSTING_CURRENT)
    return (
        "SELECT application_id, application_id AS entity_id FROM applications "  # noqa: S608
        "UNION SELECT application_enterprise_entity_id, element_enterprise_entity_id "
        f"FROM {components} WHERE application_enterprise_entity_id IS NOT NULL "
        "UNION SELECT application_enterprise_entity_id, hosted_enterprise_entity_id "
        f"FROM {hosting} WHERE application_enterprise_entity_id IS NOT NULL "
        "AND hosted_enterprise_entity_id IS NOT NULL "
        "UNION SELECT application_enterprise_entity_id, resource_enterprise_entity_id "
        f"FROM {hosting} WHERE application_enterprise_entity_id IS NOT NULL "
        "AND resource_enterprise_entity_id IS NOT NULL "
        "UNION SELECT application_id, entity_id FROM stated_parts "
        f"UNION SELECT application_id, entity_id FROM ({_deployed_on(catalog, schemas)}) _d "
        "WHERE entity_id IS NOT NULL"
    )


def common(catalog: str, schemas: CanonicalSchemas) -> str:
    """The expressions every statement starts from: the current entities, the
    applications among them, the findings of the newest batch, the entity each
    is on and the applications each is tied to."""
    entity = quoted(catalog, schemas.gold, VIEW_ENTITY_CURRENT)
    relationship = quoted(catalog, schemas.gold, VIEW_RELATIONSHIPS_CURRENT)
    xref = quoted(catalog, schemas.silver_canonical, XREF_TABLE)
    table, latest = newest_design(catalog, schemas)
    return (
        "WITH entities AS (SELECT enterprise_entity_id, csdm_class, dog_tag_apm "  # noqa: S608
        f"FROM {entity} WHERE current_record_status = '{ACTIVE}' "
        "AND enterprise_entity_id = current_enterprise_entity_id), "
        "applications AS (SELECT enterprise_entity_id AS application_id, "
        "dog_tag_apm AS application_key FROM entities "
        f"WHERE csdm_class = '{BUSINESS_APPLICATION}'), "
        f"staged AS ({_staged(catalog, schemas)}), "
        f"{stated_parts(catalog, schemas)}, "
        f"members AS ({members(catalog, schemas)}), "
        # What the designs hold today. The cross-reference keeps the record of an
        # element that was removed, with the entity it was of.
        f"recorded AS (SELECT source_record_id FROM {table} "
        f"WHERE _ingest_batch_id = {latest} GROUP BY source_record_id), "
        # The running resource a finding names, where a cloud record of the
        # newest read carries the same ID: the provider's word and the ID, both
        # compared lower-cased as the drift comparison compares them.
        "resources AS (SELECT s.finding_id, min(x.enterprise_entity_id) AS entity_id "
        f"FROM staged s JOIN ({cloud_ids(catalog, schemas)}) c "
        "ON c.provider = lower(s.provider) AND c.provider_id = lower(s.resource_id) "
        f"JOIN {xref} x ON x.source_system = c.source_system "
        "AND x.source_record_id = c.source_record_id "
        "JOIN entities e ON e.enterprise_entity_id = x.enterprise_entity_id "
        "GROUP BY s.finding_id), "
        # What the finding is on: the element or the risk its record names, or,
        # for a finding on a resource no design claims, that resource. A finding
        # of another binding than today's is on neither.
        "subjects AS (SELECT s.finding_id, x.enterprise_entity_id AS entity_id "
        "FROM staged s JOIN recorded n ON n.source_record_id = s.subject_record_id "
        f"JOIN {xref} x ON x.source_system = s.source_system "
        "AND x.source_record_id = s.subject_record_id "
        "JOIN entities e ON e.enterprise_entity_id = x.enterprise_entity_id "
        "WHERE s.other_binding IS NULL "
        "UNION SELECT s.finding_id, r.entity_id FROM staged s "
        "JOIN resources r ON r.finding_id = s.finding_id "
        "WHERE s.subject_record_id IS NULL AND s.other_binding IS NULL), "
        # A risk is of the elements its record is related to.
        "reached AS (SELECT finding_id, entity_id FROM subjects "
        "UNION SELECT j.finding_id, r.target_enterprise_entity_id FROM subjects j "
        "JOIN staged s ON s.finding_id = j.finding_id AND s.risk_id IS NOT NULL "
        f"JOIN {relationship} r ON r.source_enterprise_entity_id = j.entity_id), "
        "ties AS (SELECT r.finding_id, m.application_id FROM reached r "
        "JOIN members m ON m.entity_id = r.entity_id GROUP BY r.finding_id, m.application_id), "
        "tied AS (SELECT finding_id, count(1) AS applications FROM ties GROUP BY finding_id)"
    )


def _finding_on() -> str:
    return (
        f"CASE WHEN s.subject_record_id IS NULL AND s.resource_id IS NOT NULL THEN '{ON_RESOURCE}' "
        f"WHEN s.risk_id IS NOT NULL THEN '{ON_RISK}' "
        f"WHEN own.application_id IS NOT NULL THEN '{ON_APPLICATION}' "
        f"WHEN s.element_id IS NOT NULL THEN '{ON_ELEMENT}' ELSE '{ON_DESIGN}' END"
    )


def _untied_reason() -> str:
    return (
        f"CASE WHEN t.application_id IS NOT NULL THEN {_NO_TEXT} "
        "WHEN s.subject_record_id IS NULL AND s.resource_id IS NULL "
        f"THEN '{UNTIED_NAMES_NOTHING}' "
        "WHEN s.subject_record_id IS NOT NULL AND n.source_record_id IS NULL "
        f"THEN '{UNTIED_NO_RECORD}' "
        f"WHEN s.other_binding IS NOT NULL THEN '{UNTIED_OTHER_BINDING}' "
        "WHEN j.entity_id IS NULL AND s.subject_record_id IS NULL "
        f"THEN '{UNTIED_NO_RESOURCE}' "
        f"WHEN j.entity_id IS NULL THEN '{UNTIED_NO_RECORD}' "
        f"ELSE '{UNTIED_NO_APPLICATION}' END"
    )


def _select() -> Dict[str, str]:
    return {
        "application_enterprise_entity_id": "t.application_id",
        "application_key": "a.application_key",
        "finding_tie": (
            f"CASE WHEN t.application_id IS NULL THEN '{UNTIED}' "
            f"WHEN k.applications > 1 THEN '{TIED_TO_SEVERAL}' ELSE '{TIED}' END"
        ),
        "untied_reason": _untied_reason(),
        "finding_id": "s.finding_id",
        "finding_engine": "s.finding_engine",
        "finding_kind": "s.finding_kind",
        "finding_on": _finding_on(),
        "subject_enterprise_entity_id": "j.entity_id",
        "element_id": "s.element_id",
        "risk_id": "s.risk_id",
        "provider": "s.provider",
        "resource_id": "s.resource_id",
        "resource_name": "s.resource_name",
        "resource_type": "s.resource_type",
        "resource_enterprise_entity_id": "o.entity_id",
        "severity": f"coalesce(s.severity, '{NOT_REPORTED}')",
        "finding_status": "s.finding_status",
        "waived_until": "s.waived_until",
        "basis": "s.basis",
        "finding_detail": "s.finding_detail",
        "declared_value": "s.declared_value",
        "observed_value": "s.observed_value",
        "source_system": "s.source_system",
        "batch_id": "s.batch_id",
        "evaluated_at": "s.evaluated_at",
        "evidence_id": "s.evidence_id",
        "evidence_sha256": "s.evidence_sha256",
    }


def findings(
    catalog: str, schemas: CanonicalSchemas, columns: Sequence[str], resources_only: bool = False
) -> str:
    """Each finding of the newest batch, once for each application it is tied
    to and once where it is tied to none. ``resources_only`` keeps the
    findings that name a running resource or hold a value of one."""
    select = _select()
    where = (
        " WHERE coalesce(s.resource_id, s.declared_value, s.observed_value) IS NOT NULL"
        if resources_only
        else ""
    )
    return (
        f"{common(catalog, schemas)}, "  # noqa: S608
        # One entity a finding is on: a record is of one entity, and of two
        # cloud records that carry one ID the first by its entity's ID.
        "subject AS (SELECT finding_id, min(entity_id) AS entity_id FROM subjects "
        "GROUP BY finding_id) "
        f"SELECT {', '.join(f'{select[name]} AS {name}' for name in columns)} "
        "FROM staged s LEFT JOIN recorded n ON n.source_record_id = s.subject_record_id "
        "LEFT JOIN subject j ON j.finding_id = s.finding_id "
        "LEFT JOIN resources o ON o.finding_id = s.finding_id "
        "LEFT JOIN ties t ON t.finding_id = s.finding_id "
        "LEFT JOIN tied k ON k.finding_id = s.finding_id "
        "LEFT JOIN applications a ON a.application_id = t.application_id "
        f"LEFT JOIN applications own ON own.application_id = j.entity_id{where}"
    )


def evaluations(catalog: str, schemas: CanonicalSchemas, columns: Sequence[str]) -> str:
    """Each engine once, whatever the batch holds: whether its results are in
    the newest batch, why not where they are not, how many findings its
    envelope holds and how many findings are tied to an application. A batch
    older than the newest run is not read: a run that did not read the designs
    has no evaluation of them."""
    table, latest = newest_design(catalog, schemas)
    log = batch_log_table(catalog, schemas)
    listed = quoted(catalog, schemas.gold, VIEW_ARCHITECTURE_FINDINGS_CURRENT)
    engines = ", ".join(f"('{engine}')" for engine in ENGINES)
    status = _field(EVALUATION_STATUS_FIELD)
    select: Mapping[str, str] = {
        "evaluation_engine": "g.engine",
        "evaluation_status": (
            f"CASE WHEN e.evaluation_status = '{EVALUATED}' THEN '{EVALUATED}' "
            f"ELSE '{NOT_READ}' END"
        ),
        "evaluation_reason": (
            f"CASE WHEN n.read = 0 THEN '{REASON_DESIGNS_NOT_READ}' "
            f"WHEN e.engine IS NULL THEN '{REASON_NO_RECORD}' ELSE e.evaluation_reason END"
        ),
        "evaluation_scope": "e.evaluation_scope",
        "rules_applied": "e.rules_applied",
        "evaluated_at": "e.evaluated_at",
        "findings_in_evidence": "e.findings_in_evidence",
        "findings_listed": "e.findings_listed",
        "findings_tied": (
            f"CASE WHEN e.evaluation_status = '{EVALUATED}' THEN coalesce(c.tied, 0) END"
        ),
        "findings_untied": (
            f"CASE WHEN e.evaluation_status = '{EVALUATED}' THEN coalesce(c.untied, 0) END"
        ),
        "evidence_id": "e.evidence_id",
        "evidence_sha256": "e.evidence_sha256",
        "evidence_signed": "e.evidence_signed",
        "source_system": f"'{TOKEN_SOURCES[_TOKEN]}'",
        "batch_id": "n.batch_id",
    }
    return (
        "WITH staged AS (SELECT "  # noqa: S608
        f"{_field(EVALUATION_ENGINE_FIELD)} AS engine, {status} AS evaluation_status, "
        f"{_field(EVALUATION_REASON_FIELD)} AS evaluation_reason, "
        f"{_field(EVALUATION_SCOPE_FIELD)} AS evaluation_scope, "
        f"{_count(EVALUATION_RULES_FIELD)} AS rules_applied, "
        f"{_field(EVALUATED_AT_FIELD)} AS evaluated_at, "
        f"{_count(EVALUATION_FOUND_FIELD)} AS findings_in_evidence, "
        f"{_count(EVALUATION_LISTED_FIELD)} AS findings_listed, "
        f"{_field(EVIDENCE_ID_FIELD)} AS evidence_id, "
        f"{_field(EVIDENCE_DIGEST_FIELD)} AS evidence_sha256, "
        f"{_field(EVIDENCE_SIGNED_FIELD)} AS evidence_signed FROM {table} "
        f"WHERE _ingest_batch_id = {latest} AND {_is(EVALUATION_TYPE, EVALUATION_ID_PREFIX)}), "
        "counted AS (SELECT finding_engine AS engine, "
        f"count(DISTINCT CASE WHEN finding_tie <> '{UNTIED}' THEN finding_id END) AS tied, "
        f"count(DISTINCT CASE WHEN finding_tie = '{UNTIED}' THEN finding_id END) AS untied "
        f"FROM {listed} GROUP BY finding_engine) "
        f"SELECT {', '.join(f'{select[name]} AS {name}' for name in columns)} "
        f"FROM (SELECT * FROM VALUES {engines} AS _g(engine)) g "
        "CROSS JOIN (SELECT b.batch_id, CASE WHEN b.batch_id = r.batch_id THEN 1 ELSE 0 END "
        f"AS read FROM (SELECT {latest} AS batch_id) b CROSS JOIN (SELECT "
        f"max(_ingest_batch_id) AS batch_id FROM {log} WHERE kind = '{KIND_RECORDS}') r) n "
        "LEFT JOIN staged e ON e.engine = g.engine AND n.read = 1 "
        "LEFT JOIN counted c ON c.engine = g.engine"
    )


def _designed(catalog: str, schemas: CanonicalSchemas) -> str:
    """Each application the newest batch of the architecture source declares an
    element of or a node for: whether it declares the application itself or a
    component of it, whether such an element or a node one is deployed on is
    bound to a resource, whether a node it runs on is bound to none, and
    whether a container or a component of it is bound to none and deployed
    nowhere. An element is the application's own where the application contains
    it, its own record states the application's key or it is in a part that does. A node alone is no
    design of the application, and neither is an element that is one entity
    with a resource of it: another design may declare either, and its binding
    is then none of the application's, although the CMDB or a tag says that
    the application runs there. A component runs where its container
    does, and a container where a component of it does. The container has to be
    the application's own: the node of any other is asked of the application
    that container belongs to, and this one would never hear of it."""
    table, latest = newest_design(catalog, schemas)
    xref = quoted(catalog, schemas.silver_canonical, XREF_TABLE)
    components = quoted(catalog, schemas.gold, VIEW_APPLICATION_COMPONENTS_CURRENT)
    hosting = quoted(catalog, schemas.gold, VIEW_HOSTING_CURRENT)
    key = dog_tags.primary_sql(_TOKEN, dog_tags.APM)
    resource = f"nullif(trim(get_json_object(c.attributes_json, '{_RUNTIME_RESOURCE_PATH}')), '')"
    levels = ", ".join(f"'{level}'" for level in _NODE_LEVELS)
    parts = ", ".join(f"'{level}'" for level in _PART_LEVELS)
    own = (
        "(o.entity_id IS NOT NULL OR t.entity_id IS NOT NULL OR (c.stated_key = a.application_key "
        f"AND c.c4_level NOT IN ({levels})))"
    )
    return (
        f"WITH {stated_parts(catalog, schemas)}, "  # noqa: S608
        "elements AS (SELECT c.source_record_id, c.parent_source_record_id, "
        f"c.c4_level, {key} AS stated_key, x.enterprise_entity_id AS entity_id, "
        f"CASE WHEN {resource} IS NOT NULL THEN 1 ELSE 0 END AS is_bound, "
        f"CASE WHEN {resource} IS NOT NULL OR h.entity_id IS NOT NULL THEN 1 ELSE 0 END "
        "AS is_placed "
        f"FROM {table} c JOIN {xref} x ON x.source_system = c.source_system "
        "AND x.source_record_id = c.source_record_id "
        "LEFT JOIN (SELECT DISTINCT hosted_enterprise_entity_id AS entity_id "
        f"FROM {hosting} WHERE hosting_relation = '{DEPLOYED_IN}') h "
        "ON h.entity_id = x.enterprise_entity_id "
        f"WHERE c._ingest_batch_id = {latest} AND c.c4_level IS NOT NULL), "
        "contained AS (SELECT DISTINCT application_enterprise_entity_id AS application_id, "
        f"element_enterprise_entity_id AS entity_id FROM {components} "
        "WHERE containment_depth IS NOT NULL), "
        "placed AS (SELECT a.application_id, c.source_record_id "
        "FROM elements c JOIN applications a ON a.application_key = c.stated_key "
        f"WHERE c.is_placed = 1 AND c.c4_level NOT IN ({levels}) "
        "UNION SELECT o.application_id, c.source_record_id "
        "FROM elements c JOIN contained o ON o.entity_id = c.entity_id WHERE c.is_placed = 1) "
        f"SELECT m.application_id, max(CASE WHEN {own} THEN 1 ELSE 0 END) AS designed, "
        f"max(CASE WHEN c.is_bound = 1 AND ({own} OR w.entity_id IS NOT NULL) "
        "THEN 1 ELSE 0 END) AS bound, "
        f"max(CASE WHEN c.is_bound = 0 AND c.c4_level IN ({levels}) THEN 1 ELSE 0 END) "
        "AS unbound_node, "
        f"max(CASE WHEN {own} AND c.c4_level IN ({parts}) AND c.is_placed = 0 "
        "AND p.source_record_id IS NULL AND i.record_id IS NULL "
        "THEN 1 ELSE 0 END) AS unbound_part "
        f"FROM elements c JOIN ({members(catalog, schemas)}) m ON m.entity_id = c.entity_id "
        "JOIN applications a ON a.application_id = m.application_id "
        "LEFT JOIN contained o ON o.entity_id = m.entity_id "
        "AND o.application_id = m.application_id "
        "LEFT JOIN stated_parts t ON t.entity_id = m.entity_id "
        "AND t.application_id = m.application_id "
        f"LEFT JOIN ({_deployed_on(catalog, schemas)}) w ON w.entity_id = m.entity_id "
        "AND w.application_id = m.application_id "
        "LEFT JOIN placed p ON p.source_record_id = c.parent_source_record_id "
        "AND p.application_id = m.application_id "
        "LEFT JOIN (SELECT DISTINCT parent_source_record_id AS record_id FROM elements "
        "WHERE is_placed = 1) i ON i.record_id = c.source_record_id "
        "GROUP BY m.application_id"
    )


def asked_of_applications(catalog: str, schemas: CanonicalSchemas) -> str:
    """What the two engines answer of each application, a row for each
    application, engine and word that holds; the statement expects the
    ``applications`` of its reader. An application of which nothing holds has
    no row: its design was evaluated and nothing was found."""
    listed = quoted(catalog, schemas.gold, VIEW_ARCHITECTURE_FINDINGS_CURRENT)
    evaluated = quoted(catalog, schemas.gold, VIEW_ARCHITECTURE_EVALUATIONS_CURRENT)

    def has(status: Sequence[str]) -> str:
        statuses = ", ".join(f"'{word}'" for word in status)
        return f"max(CASE WHEN finding_status IN ({statuses}) THEN 1 ELSE 0 END)"

    words: Mapping[str, str] = {
        FOUND_FINDINGS: "coalesce(f.has_found, 0) = 1",
        UNREAD_EVALUATION: f"v.evaluation_status <> '{EVALUATED}'",
        UNREAD_BEYOND_LIST: (
            f"v.evaluation_status = '{EVALUATED}' "
            "AND coalesce(v.findings_listed, 0) < coalesce(v.findings_in_evidence, 0)"
        ),
        UNREAD_NOT_COMPARED: "coalesce(f.has_not_compared, 0) = 1",
        UNREPORTED_NOT_OBSERVABLE: "coalesce(f.has_not_observable, 0) = 1",
        UNREPORTED_NO_DESIGN: (
            f"v.evaluation_status = '{EVALUATED}' AND coalesce(d.designed, 0) = 0"
        ),
        # An engine none of whose rules judged the design has said nothing of it.
        UNREPORTED_NO_RULE: (
            f"v.evaluation_engine = '{ENGINE_POLICY}' AND v.evaluation_status = '{EVALUATED}' "
            "AND coalesce(v.rules_applied, 0) = 0"
        ),
        # Only the comparison with what runs asks for a binding.
        UNREPORTED_NO_BINDING: (
            f"v.evaluation_engine = '{ENGINE_DRIFT}' AND v.evaluation_status = '{EVALUATED}' "
            "AND d.designed = 1 AND d.bound = 0"
        ),
        UNREPORTED_UNBOUND_NODE: (
            f"v.evaluation_engine = '{ENGINE_DRIFT}' AND v.evaluation_status = '{EVALUATED}' "
            "AND d.designed = 1 AND d.bound = 1 AND d.unbound_node = 1"
        ),
        UNREPORTED_UNBOUND_PART: (
            f"v.evaluation_engine = '{ENGINE_DRIFT}' AND v.evaluation_status = '{EVALUATED}' "
            "AND d.bound = 1 AND d.unbound_part = 1"
        ),
    }
    rows = ", ".join(f"('{word}')" for word in words)
    conditions = " ".join(f"WHEN '{word}' THEN ({condition})" for word, condition in words.items())
    return (
        "SELECT a.application_id, v.evaluation_engine AS engine, w.word "  # noqa: S608
        f"FROM applications a CROSS JOIN {evaluated} v "
        f"CROSS JOIN (SELECT * FROM VALUES {rows} AS _w(word)) w "
        "LEFT JOIN (SELECT application_enterprise_entity_id AS application_id, "
        f"finding_engine AS engine, {has((OPEN, WAIVED))} AS has_found, "
        f"{has((NOT_COMPARED,))} AS has_not_compared, "
        f"{has((NOT_OBSERVABLE,))} AS has_not_observable FROM {listed} "
        "WHERE application_enterprise_entity_id IS NOT NULL "
        "GROUP BY application_enterprise_entity_id, finding_engine) f "
        "ON f.application_id = a.application_id AND f.engine = v.evaluation_engine "
        f"LEFT JOIN ({_designed(catalog, schemas)}) d ON d.application_id = a.application_id "
        f"WHERE CASE w.word {conditions} END"
    )
