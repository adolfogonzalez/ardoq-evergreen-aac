"""The statements of the views of scorecards and product capabilities (ADR 0090).

A scorecard, a rule an application fails and the capabilities of a resource are
what a run already gives Ardoq. The statements read them from the cleansed
tables, of the newest batch of each source alone, and work out no score.

A scorecard is tied to an application by the key it was made for. A capability
is on the record of a resource, and the resource is tied to an application as
the hosting view ties it. A resource says which capabilities were looked for
beside those in use, so one that was not looked for is never told as one that is
not in use.

Statement text is built only from constants and validated names.
"""

from typing import Mapping, Sequence, Tuple

from ardoq_sync.architecture.product_capabilities import (
    CAPABILITIES_FIELD,
    LOOKED_FOR_FIELD,
)
from ardoq_sync.architecture.scorecard_fields import (
    ASSESSED_PERCENT,
    ASSESSED_RESOURCES,
    FAILING_RESOURCES,
    FAILING_SAMPLE,
    FINDING_TYPE,
    NIST_NOT_ASSESSED,
    NIST_TECHNIQUES_EVIDENCED,
    REMEDIATION,
    RESOURCES,
    RULE_ID,
    RULE_OBJECTIVES,
    RULE_PILLAR,
    RULE_TECHNIQUE,
    RULE_WEIGHT,
    RULES_FAILED,
    RULES_NOT_ASSESSED,
    RULES_PASSED,
    SCORE_FIELDS,
    SCORECARD_TYPE,
    SCORED_AT,
    SOURCE_NAME,
    WAF_NOT_ASSESSED,
)
from ardoq_sync.canonical.application_build_sql import VMWARE_SOURCE
from ardoq_sync.canonical.cleanse_tables import (
    KIND_RECORDS,
    TOKEN_SOURCES,
    batch_log_table,
    clean_table,
    latest_source_batch_sql,
)
from ardoq_sync.canonical.gold_reconciliation import VIEW_ENTITY_CURRENT
from ardoq_sync.canonical.hosting_exposure_sql import NOT_REPORTED
from ardoq_sync.canonical.hosting_exposure_views import VIEW_HOSTING_CURRENT
from ardoq_sync.canonical.identity_resolution import XREF_TABLE
from ardoq_sync.canonical.layout import ACTIVE, SOURCE_TABLE_TOKENS, CanonicalSchemas
from ardoq_sync.canonical.statements import quoted
from ardoq_sync.csdm import BUSINESS_APPLICATION
from ardoq_sync.source_descriptors import TRAIT_CLOUD, sources_with
from ardoq_sync.utils.dog_tag import DOG_TAG_APM_FIELD

VIEW_APPLICATION_SCORECARDS_CURRENT = "vw_application_scorecards_current"
VIEW_APPLICATION_SCORECARD_FINDINGS_CURRENT = "vw_application_scorecard_findings_current"
VIEW_APPLICATION_PRODUCT_CAPABILITIES_CURRENT = "vw_application_product_capabilities_current"

TIED = "Tied"
TIED_TO_SEVERAL = "Tied to several"
UNTIED = "No application holds the key"
SCORECARD_TIES: Tuple[str, ...] = (TIED, TIED_TO_SEVERAL, UNTIED)

IN_USE = "In use"
PARTLY_IN_USE = "Partly in use"
NOT_IN_USE = "Not in use"
NOT_LOOKED_FOR = "Not looked for"
CAPABILITY_STATES: Tuple[str, ...] = (IN_USE, PARTLY_IN_USE, NOT_IN_USE, NOT_LOOKED_FOR)

# A score is worked out by the rules from what the run read; a capability is read.
BASIS_COMPUTED = "computed"
BASIS_OBSERVED = "observed"
# The sources whose connector reads a resource's document for its capabilities.
CAPABILITY_SOURCES: Tuple[str, ...] = (*sources_with(TRAIT_CLOUD), VMWARE_SOURCE)
# The most resources without a capability that a row names.
MAX_WITHOUT = 20


def _text(name: str) -> str:
    """A text field of a staged record, or null."""
    return f"nullif(trim(get_json_object(attributes_json, '$.extra_fields.{name}')), '')"


def _number(name: str) -> str:
    return f"try_cast({_text(name)} AS BIGINT)"


def _list(name: str) -> str:
    """A list field of a staged record, or null where the record has none."""
    return f"from_json(get_json_object(attributes_json, '$.extra_fields.{name}'), 'ARRAY<STRING>')"


def _joined(name: str) -> str:
    return f"nullif(array_join({_list(name)}, ', '), '')"


# Each column of a scorecard and of a rule failed that is a field of the record.
SCORECARD_FIELDS: Mapping[str, str] = {
    **{name: _number(name) for name in SCORE_FIELDS},
    "waf_pillars_not_assessed": _list(WAF_NOT_ASSESSED),
    "nist_objectives_not_assessed": _list(NIST_NOT_ASSESSED),
    "nist_techniques_evidenced": _list(NIST_TECHNIQUES_EVIDENCED),
    "rules_passed": _number(RULES_PASSED),
    "rules_failed": _number(RULES_FAILED),
    "rules_not_assessed": _number(RULES_NOT_ASSESSED),
    "assessed_percent": _number(ASSESSED_PERCENT),
    "resources_scored": _number(RESOURCES),
    "scored_at": _text(SCORED_AT),
}
FINDING_FIELDS: Mapping[str, str] = {
    "rule_id": _text(RULE_ID),
    "rule_title": "natural_name",
    "waf_pillar": _text(RULE_PILLAR),
    "nist_technique": _text(RULE_TECHNIQUE),
    "nist_objectives": _list(RULE_OBJECTIVES),
    "rule_weight": _number(RULE_WEIGHT),
    "failing_resources": _number(FAILING_RESOURCES),
    "assessed_resources": _number(ASSESSED_RESOURCES),
    "failing_sample": _joined(FAILING_SAMPLE),
    "remediation": _text(REMEDIATION),
}


def _newest(catalog: str, schemas: CanonicalSchemas, source: str) -> str:
    """The records of the newest batch of ``source``."""
    token = SOURCE_TABLE_TOKENS[source]
    table = clean_table(catalog, schemas, token)
    latest = latest_source_batch_sql(
        KIND_RECORDS, table, batch_log_table(catalog, schemas), TOKEN_SOURCES[token]
    )
    return f"{table} WHERE _ingest_batch_id = {latest}"


def _staged(
    catalog: str, schemas: CanonicalSchemas, node_type: str, fields: Mapping[str, str]
) -> str:
    """The records of ``node_type`` of the newest scoring."""
    read = ", ".join(f"{field} AS {column}" for column, field in fields.items())
    return (
        "SELECT source_system, source_record_id, parent_source_record_id, "  # noqa: S608
        f"{_text(DOG_TAG_APM_FIELD)} AS application_key, _ingest_batch_id AS batch_id, {read} "
        f"FROM {_newest(catalog, schemas, SOURCE_NAME)} "
        f"AND lower(coalesce(entity_type, '')) = '{node_type.lower()}'"
    )


def _applications(catalog: str, schemas: CanonicalSchemas) -> str:
    entity = quoted(catalog, schemas.gold, VIEW_ENTITY_CURRENT)
    return (
        "applications AS (SELECT enterprise_entity_id AS application_id, "  # noqa: S608
        "dog_tag_apm AS application_key, "
        f"count(1) OVER (PARTITION BY dog_tag_apm) AS holders FROM {entity} "
        f"WHERE current_record_status = '{ACTIVE}' "
        "AND enterprise_entity_id = current_enterprise_entity_id "
        f"AND csdm_class = '{BUSINESS_APPLICATION}')"
    )


_OF_AN_APPLICATION: Mapping[str, str] = {
    "application_enterprise_entity_id": "a.application_id",
    "application_key": "c.application_key",
    "scorecard_tie": (
        f"CASE WHEN a.application_id IS NULL THEN '{UNTIED}' "
        f"WHEN a.holders > 1 THEN '{TIED_TO_SEVERAL}' ELSE '{TIED}' END"
    ),
}


def _listed(select: Mapping[str, str], columns: Sequence[str]) -> str:
    return ", ".join(f"{select[name]} AS {name}" for name in columns)


def scorecards(catalog: str, schemas: CanonicalSchemas, columns: Sequence[str]) -> str:
    """The scorecard of each application the newest scoring scored."""
    select: Mapping[str, str] = {
        **_OF_AN_APPLICATION,
        **{name: f"c.{name}" for name in (*SCORECARD_FIELDS, "source_system", "batch_id")},
        "basis": f"'{BASIS_COMPUTED}'",
    }
    return (
        f"WITH {_applications(catalog, schemas)}, "  # noqa: S608
        f"cards AS ({_staged(catalog, schemas, SCORECARD_TYPE, SCORECARD_FIELDS)}) "
        f"SELECT {_listed(select, columns)} FROM cards c "
        "LEFT JOIN applications a ON a.application_key = c.application_key"
    )


def findings(catalog: str, schemas: CanonicalSchemas, columns: Sequence[str]) -> str:
    """Each rule an application fails in the newest scoring. The record of a
    rule failed carries no key: it is of the scorecard it is under."""
    select: Mapping[str, str] = {
        **_OF_AN_APPLICATION,
        **{name: f"f.{name}" for name in (*FINDING_FIELDS, "source_system", "batch_id")},
        "basis": f"'{BASIS_COMPUTED}'",
    }
    return (
        f"WITH {_applications(catalog, schemas)}, "  # noqa: S608
        f"cards AS ({_staged(catalog, schemas, SCORECARD_TYPE, {'scored_at': _text(SCORED_AT)})}), "
        f"failed AS ({_staged(catalog, schemas, FINDING_TYPE, FINDING_FIELDS)}) "
        f"SELECT {_listed(select, columns)} FROM failed f "
        "JOIN cards c ON c.source_record_id = f.parent_source_record_id "
        "LEFT JOIN applications a ON a.application_key = c.application_key"
    )


def _looked_at(catalog: str, schemas: CanonicalSchemas) -> str:
    """Every record of a source that reads capabilities, with the two lists it
    states: neither, where none was looked for."""
    return " UNION ALL ".join(
        "SELECT source_system, source_record_id, natural_name, _ingest_batch_id AS batch_id, "  # noqa: S608
        f"{_list(LOOKED_FOR_FIELD)} AS looked_for, "
        f"{_list(CAPABILITIES_FIELD)} AS in_use "
        f"FROM {_newest(catalog, schemas, source)}"
        for source in CAPABILITY_SOURCES
    )


def capabilities(catalog: str, schemas: CanonicalSchemas, columns: Sequence[str]) -> str:
    """What the products of each application are set up to do: a row for each
    kind of resource and capability looked for, and one for the resources of a
    kind whose capabilities nobody looked for."""
    xref = quoted(catalog, schemas.silver_canonical, XREF_TABLE)
    hosting = quoted(catalog, schemas.gold, VIEW_HOSTING_CURRENT)
    grouped = "r.application_id, r.provider, r.resource_type"
    without = "CASE WHEN l.used = 0 THEN coalesce(l.resource_name, r.resource_id) END"
    select: Mapping[str, str] = {
        "application_enterprise_entity_id": "c.application_id",
        "application_key": "a.application_key",
        "provider": "c.provider",
        "resource_type": "c.resource_type",
        "capability": "c.capability",
        "capability_state": (
            f"CASE WHEN c.capability IS NULL THEN '{NOT_LOOKED_FOR}' "
            f"WHEN c.not_in_use = 0 THEN '{IN_USE}' WHEN c.in_use = 0 THEN '{NOT_IN_USE}' "
            f"ELSE '{PARTLY_IN_USE}' END"
        ),
        "resources_in_use": "c.in_use",
        "resources_not_in_use": "c.not_in_use",
        "resources_not_looked_for": "c.not_looked_for",
        "resources_without": "c.without",
        "basis": (
            f"CASE WHEN c.capability IS NULL THEN '{NOT_REPORTED}' ELSE '{BASIS_OBSERVED}' END"
        ),
        "batch_id": "c.batch_id",
    }
    return (
        f"WITH {_applications(catalog, schemas)}, "  # noqa: S608
        "running AS (SELECT application_enterprise_entity_id AS application_id, "
        "resource_enterprise_entity_id AS resource_id, min(provider) AS provider, "
        "min(resource_type) AS resource_type, min(last_seen_batch_id) AS batch_id "
        f"FROM {hosting} "
        "GROUP BY application_enterprise_entity_id, resource_enterprise_entity_id), "
        "stated AS (SELECT x.enterprise_entity_id AS resource_id, s.natural_name, s.batch_id, "
        f"s.in_use, explode(s.looked_for) AS capability FROM ({_looked_at(catalog, schemas)}) s "
        f"JOIN {xref} x ON x.source_system = s.source_system "
        "AND x.source_record_id = s.source_record_id), "
        # One thing two records report uses a capability where either says so.
        "looked AS (SELECT resource_id, capability, min(natural_name) AS resource_name, "
        "min(batch_id) AS batch_id, "
        "max(CASE WHEN array_contains(in_use, capability) THEN 1 ELSE 0 END) AS used "
        "FROM stated GROUP BY resource_id, capability), "
        f"counted AS (SELECT {grouped}, l.capability, "
        "count(CASE WHEN l.used = 1 THEN 1 END) AS in_use, "
        "count(CASE WHEN l.used = 0 THEN 1 END) AS not_in_use, 0 AS not_looked_for, "
        f"nullif(array_join(slice(array_sort(collect_set({without})), 1, {MAX_WITHOUT}), ', '), "
        "'') AS without, min(l.batch_id) AS batch_id "
        "FROM running r JOIN looked l ON l.resource_id = r.resource_id "
        f"GROUP BY {grouped}, l.capability "
        f"UNION ALL SELECT {grouped}, CAST(NULL AS STRING), 0, 0, count(1), "
        "CAST(NULL AS STRING), min(r.batch_id) FROM running r "
        "LEFT JOIN (SELECT DISTINCT resource_id FROM looked) l ON l.resource_id = r.resource_id "
        f"WHERE l.resource_id IS NULL GROUP BY {grouped}) "
        f"SELECT {_listed(select, columns)} FROM counted c "
        "JOIN applications a ON a.application_id = c.application_id"
    )


def scored_applications(catalog: str, schemas: CanonicalSchemas) -> str:
    """Of each application, whether the newest run scored at all, whether the
    application has a scorecard, whether a rule was judged for it and whether
    that leaves a pillar or an objective not assessed. The statement expects the
    ``applications``, the ``batches`` and the ``newest`` of its reader."""
    listed = quoted(catalog, schemas.gold, VIEW_APPLICATION_SCORECARDS_CURRENT)
    logged_as = TOKEN_SOURCES[SOURCE_TABLE_TOKENS[SOURCE_NAME]]
    return (
        "SELECT a.application_id, r.was_scored, "  # noqa: S608
        "CASE WHEN s.application_id IS NULL THEN 0 ELSE 1 END AS has_scorecard, "
        "s.judged AS has_judged, s.unassessed AS has_unassessed FROM applications a "
        "CROSS JOIN (SELECT count(1) AS was_scored FROM batches b "
        "JOIN newest n ON n.kind = b.kind AND n.batch_id = b.batch_id "
        f"WHERE b.kind = '{KIND_RECORDS}' AND b.source_system = '{logged_as}') r "
        "LEFT JOIN (SELECT application_enterprise_entity_id AS application_id, "
        "max(CASE WHEN rules_passed > 0 OR rules_failed > 0 THEN 1 ELSE 0 END) AS judged, "
        "max(CASE WHEN size(waf_pillars_not_assessed) > 0 "
        "OR size(nist_objectives_not_assessed) > 0 THEN 1 ELSE 0 END) AS unassessed "
        f"FROM {listed} GROUP BY application_enterprise_entity_id) s "
        "ON s.application_id = a.application_id"
    )


def capable_applications(catalog: str, schemas: CanonicalSchemas) -> str:
    """Of each application with a running resource, whether a capability was
    looked for on one and whether one was not looked at."""
    listed = quoted(catalog, schemas.gold, VIEW_APPLICATION_PRODUCT_CAPABILITIES_CURRENT)
    return (
        "SELECT application_enterprise_entity_id AS application_id, "  # noqa: S608
        "max(CASE WHEN capability IS NULL THEN 0 ELSE 1 END) AS was_looked_at, "
        "max(CASE WHEN resources_not_looked_for > 0 THEN 1 ELSE 0 END) AS was_left_out "
        f"FROM {listed} GROUP BY application_enterprise_entity_id"
    )
