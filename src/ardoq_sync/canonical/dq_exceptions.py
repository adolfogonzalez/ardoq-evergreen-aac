"""Bad-data exceptions: one actionable row per data quality finding (ADR 0023).

``vw_data_quality_exceptions`` is refreshed by Task 5 after the other data quality
views. Each row names one finding on one of the six DAMA dimensions: what is wrong
(``anomaly_code``, ``issue_summary``), where (the source, its record, the
enterprise entity and its name, the dog-tag and the field concerned), how bad it
is (``severity``) and what its owner should do (``remediation_action``). It never
holds a payload: only IDs, names, keys and the fields the checks read.

Three summaries name what the finding is about, or a figure: the dataset an
external AI system reads, the resource a CI names and the amount of an unallocated
spend. A summary is free text, which a masked deployment masks by the shapes it
holds and not by what it names (ADR 0061), so each of the three also writes
``masked_issue_summary``, the same sentence without the name, the ID or the figure,
and the name and the ID in ``subject_name`` and ``subject_id``, which are masked as
a name and an ID are. A masked reader is served the masked sentence as the summary;
every other reader reads the summary as it always was (ADR 0070).

The anomaly codes, by dimension:

- validity: ``QUARANTINED_RECORD`` (a record or TBM cost row cleansing set aside),
  ``QUARANTINED_ENTITY`` (an entity survivorship set aside), ``MALFORMED_DOG_TAG``,
  ``INVALID_CSDM_LIFECYCLE``;
- uniqueness: ``QUARANTINED_RECORD`` for a conflicting duplicate, and
  ``DUPLICATE_BUSINESS_KEY`` (two Business Applications with one APMnnnnn, or two
  Technology Products with one TRMPnnnnn);
- completeness: ``MISSING_DOG_TAG``, ``CRITICAL_COMPLETENESS_GAP`` (a tier 1 or
  critical entity missing an expected attribute, or one in the POOR band) and
  ``UNALLOCATED_FINOPS_COST``;
- consistency: ``ORPHAN_APM_DOG_TAG``, ``ORPHAN_TRMP_DOG_TAG``,
  ``DOG_TAG_CMDB_REL_CONFLICT`` and ``CROSS_SOURCE_ATTRIBUTE_CONFLICT``;
- accuracy: ``PHANTOM_CMDB_CI`` (a Discovery CI naming a resource its provider's
  connector did not discover) and ``UNTRACKED_CLOUD_RESOURCE`` (a discovered
  resource no ServiceNow CI names, reported only once ServiceNow has records);
- timeliness: ``STALE_DISCOVERY_CI``.

AI governance (ADR 0030) adds three: ``SHADOW_AI_RESOURCE`` (accuracy: a discovered
AI resource ServiceNow holds no record of), ``UNAPPROVED_AI_IN_PROD`` (validity: a
running AI system that is rejected, unapproved or of the unacceptable tier) and
``RESTRICTED_DATA_TO_EXTERNAL_AI`` (consistency: an externally hosted AI system
that reads restricted or secret data).

Asset management and Vulnerability Response (ADR 0032) add six:
``ZOMBIE_DISPOSED_HARDWARE`` (accuracy: a disposed or retired asset a discovery or
configuration source still reports), ``HARDWARE_ASSET_WITHOUT_CI`` (completeness: a
hardware asset that names no configuration item), ``UNLICENSED_SOFTWARE_EXPOSURE``
(validity: a software product with more installs than entitlements),
``EOL_ASSET_IN_PROD`` (timeliness: an asset in use past its end of life or support),
``OVERDUE_CRITICAL_VULNERABILITY`` (timeliness: an item past its remediation target
on a critical, exploited or tier 1 entity) and ``EXPIRED_VULNERABILITY_DEFERRAL``
(validity: a deferral that has run out). Their summaries are constant text.

Three more read the rotation views (ADR 0033) when Task 5 keeps the rotation
ledger: ``OVERDUE_APP_SITE_ROTATION`` (timeliness: an application in scope that has
not changed site within its interval), ``OVERDUE_ESXI_HOST_ROTATION`` (timeliness:
one with a workload on an ESXi host and no move of any kind within its interval)
and ``UNCONFIRMED_SHORT_SOAK_ROTATION`` (validity: a rotation whose soak ended
below its minimum).

Four more read the names the name normalisation stamps on the ServiceNow
records (ADR 0059): ``UNRESOLVED_NAME`` (completeness: Entrio has no answer for
the name), ``AMBIGUOUS_NAME`` (uniqueness: it has more than one),
``VENDOR_NAME_MISMATCH`` (consistency: two sources name the vendor differently)
and ``OVERDUE_NAME_CORRECTION`` (timeliness: a correction pending, refused or
not held for more than three runs).
"""

from typing import List, Mapping, Optional, Tuple

from ardoq_sync.canonical import classification as classes
from ardoq_sync.canonical.ai_governance import (
    AI_ANOMALY_CODES,
    AI_HOSTING_TYPE,
    DATA_FLOW_TYPES,
    EXTERNAL,
    RESTRICTED_DATA_TO_EXTERNAL_AI,
    SHADOW_AI_RESOURCE,
    UNAPPROVED_AI_IN_PROD,
    restricted_sensitivity_sql,
    unapproved_sql,
)
from ardoq_sync.canonical.bronze_silver import CONFLICTING_DUPLICATE
from ardoq_sync.canonical.dq_dimensions import (
    CONSISTENT_ATTRIBUTES,
    attributes_union,
    cost_batches_body,
    duplicate_keys_body,
    expected_runtime_source_sql,
    records_body,
    referential_ctes,
    sql_list,
)
from ardoq_sync.canonical.exposure_and_assets import (
    END_OF_LIFE_DATE,
    EOL_ASSET_IN_PROD,
    EXPIRED_DEFERRAL,
    EXPIRED_VULNERABILITY_DEFERRAL,
    EXPOSURE_AND_ASSET_ANOMALY_CODES,
    HARDWARE_ASSET_WITHOUT_CI,
    LICENSE_COMPLIANCE_STATUS,
    NON_COMPLIANT,
    OVERDUE_CRITICAL_VULNERABILITY,
    UNLICENSED_SOFTWARE_EXPOSURE,
    VR_REMEDIATION_STATUS,
    ZOMBIE_DISPOSED_HARDWARE,
    discovered_sql,
    disposed_sql,
    overdue_critical_sql,
    past_sql,
    past_support_sql,
)
from ardoq_sync.canonical.finops import FINOPS_SUFFIX
from ardoq_sync.canonical.name_quality import (
    AMBIGUOUS_NAME,
    AMBIGUOUS_SQL,
    MISMATCH_SQL,
    NAME_ANOMALY_CODES,
    OVERDUE_NAME_CORRECTION,
    OVERDUE_SQL,
    UNRESOLVED_NAME,
    UNRESOLVED_SQL,
    VENDOR_NAME_MISMATCH,
)
from ardoq_sync.canonical.relationships import SERVICENOW
from ardoq_sync.canonical.site_rotation_views import (
    OVERDUE_APP_SITE_ROTATION,
    OVERDUE_ESXI_HOST_ROTATION,
    OVERDUE_HOST_SQL,
    OVERDUE_SITE_SQL,
    ROTATION_ANOMALY_CODES,
    SHORT_SOAK_SQL,
    UNCONFIRMED_SHORT_SOAK_ROTATION,
)
from ardoq_sync.setting_parsers import DEFAULT_STALE_DISCOVERY_DAYS
from ardoq_sync.source_descriptors import RUNTIME_SOURCES

VIEW_DQ_EXCEPTIONS = "vw_data_quality_exceptions"
# Task 5 writes the findings here once a run; the view reads this table, so a read of
# the view scans one table instead of every cleansed table.
DQ_EXCEPTIONS_TABLE = "fact_data_quality_exceptions"

QUARANTINED_RECORD = "QUARANTINED_RECORD"
QUARANTINED_ENTITY = "QUARANTINED_ENTITY"
MALFORMED_DOG_TAG = "MALFORMED_DOG_TAG"
MISSING_DOG_TAG = "MISSING_DOG_TAG"
ORPHAN_APM_DOG_TAG = "ORPHAN_APM_DOG_TAG"
ORPHAN_TRMP_DOG_TAG = "ORPHAN_TRMP_DOG_TAG"
DOG_TAG_CMDB_REL_CONFLICT = "DOG_TAG_CMDB_REL_CONFLICT"
PHANTOM_CMDB_CI = "PHANTOM_CMDB_CI"
UNTRACKED_CLOUD_RESOURCE = "UNTRACKED_CLOUD_RESOURCE"
INVALID_CSDM_LIFECYCLE = "INVALID_CSDM_LIFECYCLE"
UNALLOCATED_FINOPS_COST = "UNALLOCATED_FINOPS_COST"
STALE_DISCOVERY_CI = "STALE_DISCOVERY_CI"
DUPLICATE_BUSINESS_KEY = "DUPLICATE_BUSINESS_KEY"
CROSS_SOURCE_ATTRIBUTE_CONFLICT = "CROSS_SOURCE_ATTRIBUTE_CONFLICT"
CRITICAL_COMPLETENESS_GAP = "CRITICAL_COMPLETENESS_GAP"
ANOMALY_CODES: Tuple[str, ...] = (
    QUARANTINED_RECORD,
    QUARANTINED_ENTITY,
    MALFORMED_DOG_TAG,
    MISSING_DOG_TAG,
    ORPHAN_APM_DOG_TAG,
    ORPHAN_TRMP_DOG_TAG,
    DOG_TAG_CMDB_REL_CONFLICT,
    PHANTOM_CMDB_CI,
    UNTRACKED_CLOUD_RESOURCE,
    INVALID_CSDM_LIFECYCLE,
    UNALLOCATED_FINOPS_COST,
    STALE_DISCOVERY_CI,
    DUPLICATE_BUSINESS_KEY,
    CROSS_SOURCE_ATTRIBUTE_CONFLICT,
    CRITICAL_COMPLETENESS_GAP,
    *AI_ANOMALY_CODES,
    *EXPOSURE_AND_ASSET_ANOMALY_CODES,
    *ROTATION_ANOMALY_CODES,
    *NAME_ANOMALY_CODES,
)
HIGH, MEDIUM, LOW = "HIGH", "MEDIUM", "LOW"

EXCEPTION_COLUMNS: Tuple[str, ...] = (
    "exception_id",
    "run_id",
    "dama_dimension",
    "severity",
    "anomaly_code",
    "source_system",
    "source_record_id",
    "enterprise_entity_id",
    "canonical_name",
    "dog_tag",
    "field_name",
    "issue_summary",
    "remediation_action",
    "masked_issue_summary",
    "subject_id",
    "subject_name",
)
EXCEPTION_COLUMN_COMMENTS: Mapping[str, str] = {
    "exception_id": (
        "Digest that identifies the finding: its code, source, record, entity and field."
    ),
    "run_id": "The run batch the finding was observed in.",
    "dama_dimension": (
        "The DAMA dimension the finding lowers: completeness, validity, uniqueness, "
        "consistency, accuracy or timeliness."
    ),
    "severity": "HIGH, MEDIUM or LOW: how much the finding misleads the estate view.",
    "anomaly_code": "What is wrong, such as MALFORMED_DOG_TAG or PHANTOM_CMDB_CI.",
    "source_system": (
        "The source whose record is at fault, or the sources of the entity, comma separated."
    ),
    "source_record_id": "The ID of the record at fault in its source, when one record is.",
    "enterprise_entity_id": "The enterprise entity the finding concerns, as it is now.",
    "canonical_name": "The name of that entity.",
    "dog_tag": "The APMnnnnn or TRMPnnnnn concerned, or the malformed tokens.",
    "field_name": "The attribute or check concerned, such as dog_tag_apm or owner_email.",
    "issue_summary": "What is wrong, in a sentence.",
    "remediation_action": "What the owner of the record should do about it.",
    "masked_issue_summary": (
        "The summary as a masked reader is served it: the same sentence without the "
        "name, the ID or the figure it holds, which are in columns of their own."
    ),
    "subject_id": (
        "The ID of what the summary names, when it names one: the enterprise entity "
        "read by an AI system, or the resource a CI names."
    ),
    "subject_name": "The name of what the summary names, when it names an entity.",
}
EXCEPTIONS_READ = (
    "SELECT anomaly_code, dama_dimension, count(1) FROM IDENTIFIER(:view) "
    "GROUP BY anomaly_code, dama_dimension ORDER BY anomaly_code, dama_dimension"
)
CREATE_EXCEPTIONS_TABLE = (
    "CREATE TABLE IF NOT EXISTS IDENTIFIER(:table) ("
    + ", ".join(f"{name} STRING" for name in EXCEPTION_COLUMNS)
    + ")"
)


# The rewrite of ``fact_data_quality_exceptions`` around the findings query: the
# target columns and the selected ones are both named, so a table whose columns are
# in another order, or that holds one the query lacks, is written by name.
EXCEPTIONS_REFRESH_OPENING = (
    f"INSERT OVERWRITE IDENTIFIER(:table) ({', '.join(EXCEPTION_COLUMNS)}) "  # noqa: S608
    f"SELECT {', '.join(EXCEPTION_COLUMNS)} FROM ("
)
EXCEPTIONS_REFRESH_CLOSING = ") findings"


def exceptions_refresh(body: str) -> str:
    """Replaces every finding in ``fact_data_quality_exceptions`` with those ``body``
    finds now. INSERT OVERWRITE keeps the table, its grants and its comments."""
    return f"{EXCEPTIONS_REFRESH_OPENING}{body}{EXCEPTIONS_REFRESH_CLOSING}"


def exceptions_view_body(table: str) -> str:
    """The body of ``vw_data_quality_exceptions`` over the table Task 5 writes."""
    return f"SELECT {', '.join(EXCEPTION_COLUMNS)} FROM {table}"  # noqa: S608


# (code, dimension, severity, remediation); remediation is constant text.
_REMEDIATION: Mapping[str, str] = {
    QUARANTINED_RECORD: "Correct the record in its source; the next run cleanses it.",
    QUARANTINED_ENTITY: "Correct the attribute the rule names in the most trusted source.",
    MALFORMED_DOG_TAG: "Rewrite the dog-tag as APMnnnnn or TRMPnnnnn keys in the source.",
    MISSING_DOG_TAG: "Tag the resource with the APMnnnnn or TRMPnnnnn it belongs to.",
    ORPHAN_APM_DOG_TAG: "Register the Business Application in ServiceNow or fix the tag.",
    ORPHAN_TRMP_DOG_TAG: "Register the Technology Product in ServiceNow or fix the tag.",
    DOG_TAG_CMDB_REL_CONFLICT: "Align the CI dog-tag and its cmdb_rel_ci relationships.",
    PHANTOM_CMDB_CI: "Retire the CI in ServiceNow or restore discovery of the resource.",
    UNTRACKED_CLOUD_RESOURCE: "Run ServiceNow Discovery for the resource or register it.",
    INVALID_CSDM_LIFECYCLE: "Set a valid CSDM life cycle stage and status pair.",
    UNALLOCATED_FINOPS_COST: "Tag the spend with its CI, resource or dog-tag at the source.",
    STALE_DISCOVERY_CI: "Rediscover the CI or retire it in ServiceNow.",
    DUPLICATE_BUSINESS_KEY: "Keep one ServiceNow record per business key and retire the rest.",
    CROSS_SOURCE_ATTRIBUTE_CONFLICT: "Correct the field in the sources that disagree.",
    CRITICAL_COMPLETENESS_GAP: "Supply the missing attributes in the most trusted source.",
    SHADOW_AI_RESOURCE: "Register the AI system in ServiceNow AI Control Tower or remove it.",
    UNAPPROVED_AI_IN_PROD: "Stop the AI system or complete its approval in AI Control Tower.",
    RESTRICTED_DATA_TO_EXTERNAL_AI: (
        "Remove the restricted data from the AI system or host the system internally."
    ),
    ZOMBIE_DISPOSED_HARDWARE: "Stop the running machine or correct the asset state in ServiceNow.",
    HARDWARE_ASSET_WITHOUT_CI: "Link the hardware asset to its configuration item in ServiceNow.",
    UNLICENSED_SOFTWARE_EXPOSURE: "Buy the entitlements the installs need or remove the excess.",
    EOL_ASSET_IN_PROD: "Upgrade or replace the asset, or record extended support in ServiceNow.",
    OVERDUE_CRITICAL_VULNERABILITY: (
        "Remediate the overdue vulnerable items or record an approved exception."
    ),
    EXPIRED_VULNERABILITY_DEFERRAL: (
        "Remediate the vulnerable items or renew the deferral in Vulnerability Response."
    ),
    OVERDUE_APP_SITE_ROTATION: (
        "Switch the application to another region or datacenter and sync after the cutover."
    ),
    OVERDUE_ESXI_HOST_ROTATION: (
        "Move the virtual machines of the application to another ESXi host, zone or site."
    ),
    UNCONFIRMED_SHORT_SOAK_ROTATION: (
        "Repeat the rotation and keep the application at its destination for the minimum soak."
    ),
    UNRESOLVED_NAME: (
        "Correct the name in ServiceNow, add an override or ask Entrio to add the solution."
    ),
    AMBIGUOUS_NAME: (
        "Set the name to use in the override file or remove the duplicate from the portfolio."
    ),
    VENDOR_NAME_MISMATCH: (
        "Agree one vendor name and correct the override or the normalisation that differs."
    ),
    OVERDUE_NAME_CORRECTION: (
        "Apply the correction through the import set, mend the transform map where it is "
        "refused or not held, or correct the record in ServiceNow."
    ),
}


def _row(
    code: str,
    dimension: str,
    severity: str,
    source: str = "a.source_system",
    record: str = "a.source_record_id",
    entity: str = "a.enterprise_entity_id",
    name: str = "a.canonical_name",
    dog_tag: str = "CAST(NULL AS STRING)",
    field: str = "CAST(NULL AS STRING)",
    summary: str = "CAST(NULL AS STRING)",
    run: str = "a.batch_id",
    identity_key: str = "CAST(NULL AS STRING)",
    masked_summary: str = "CAST(NULL AS STRING)",
    subject_id: str = "CAST(NULL AS STRING)",
    subject_name: str = "CAST(NULL AS STRING)",
) -> str:
    """The finding's columns, in EXCEPTION_COLUMNS order after exception_id, then
    ``identity_key``: what tells apart two findings that agree on every column the ID
    is made of. It is part of the ID and of nothing a reader sees.

    ``masked_summary`` is the sentence a masked reader is served where ``summary``
    holds a name, an ID or a figure, which free text is not masked for; without one
    the summary is served, masked as text. ``subject_id`` and ``subject_name`` are
    what the summary names, in columns masked as an ID and a name are."""
    return (
        f"{run} AS run_id, '{dimension}' AS dama_dimension, '{severity}' AS severity, "
        f"'{code}' AS anomaly_code, {source} AS source_system, {record} AS source_record_id, "
        f"{entity} AS enterprise_entity_id, {name} AS canonical_name, {dog_tag} AS dog_tag, "
        f"{field} AS field_name, {summary} AS issue_summary, "
        f"'{_REMEDIATION[code]}' AS remediation_action, "
        f"{masked_summary} AS masked_issue_summary, {subject_id} AS subject_id, "
        f"{subject_name} AS subject_name, {identity_key} AS identity_key"
    )


_NULL = "CAST(NULL AS STRING)"
# A finding whose summary holds nothing to leave out is served that summary.
_PUBLISHED = {
    "masked_issue_summary": (
        "coalesce(masked_issue_summary, issue_summary) AS masked_issue_summary"
    ),
}
_SOURCES = "array_join(e.contributing_sources, ', ')"
# An entity-level finding: the entity's sources, no single record.
_ENTITY = {
    "source": _SOURCES,
    "record": _NULL,
    "entity": "e.enterprise_entity_id",
    "name": "e.canonical_name",
    "run": "(SELECT run_id FROM evaluated)",
}
_LATEST_QUARANTINE = "q.run_id = (SELECT max(run_id) FROM {q} r WHERE r.source_id = q.source_id)"


def _quarantine_findings(quarantine: str, survivorship_quarantine: str) -> List[str]:
    latest = _LATEST_QUARANTINE.format(q=quarantine)
    record = _row(
        QUARANTINED_RECORD,
        "validity",
        MEDIUM,
        source="q.source_id",
        record="q.raw_record_id",
        entity="x.enterprise_entity_id",
        name="v.canonical_name",
        field="q.failure_reason",
        summary=_concat(
            _lit("Set aside at cleansing: "),
            "q.failure_reason",
            _lit(" ("),
            "q.failure_detail",
            _lit(")"),
        ),
        run="q.run_id",
    )
    duplicate = _row(
        QUARANTINED_RECORD,
        "uniqueness",
        MEDIUM,
        source="q.source_id",
        record="q.raw_record_id",
        entity=_NULL,
        name=_NULL,
        field="q.failure_reason",
        summary=_concat(_lit("Several records share this ID: "), "q.failure_detail"),
        run="q.run_id",
    )
    entity = _row(
        QUARANTINED_ENTITY,
        "validity",
        HIGH,
        source="array_join(s.contributing_sources, ', ')",
        record=_NULL,
        entity="s.enterprise_entity_id",
        name="s.canonical_name",
        field="s.failure_reason",
        summary=_concat(_lit("Survivorship set the entity aside: "), "s.failure_reason"),
        run="coalesce(s.last_seen_batch_id, (SELECT run_id FROM evaluated))",
    )
    return [
        # Each source's latest set-aside batch, its TBM cost rows included.
        # A cost row's ID is no record's, so a cost row names no entity.
        f"SELECT {record} FROM {quarantine} q LEFT JOIN located x "  # noqa: S608
        f"ON x.source_system = q.source_id AND NOT endswith(q.source_id, '{FINOPS_SUFFIX}') "
        "AND x.source_record_id = q.raw_record_id "
        "LEFT JOIN active v ON v.enterprise_entity_id = x.enterprise_entity_id "
        f"WHERE q.failure_reason <> '{CONFLICTING_DUPLICATE}' AND {latest}",
        f"SELECT {duplicate} FROM {quarantine} q "  # noqa: S608
        f"WHERE q.failure_reason = '{CONFLICTING_DUPLICATE}' AND {latest}",
        f"SELECT {entity} FROM {survivorship_quarantine} s",  # noqa: S608
    ]


def _record_findings(stale_discovery_days: int) -> List[str]:
    malformed = _row(
        MALFORMED_DOG_TAG,
        "validity",
        MEDIUM,
        dog_tag="array_join(a.invalid_dog_tags, ', ')",
        field="'dog_tag'",
        summary=_lit("The dog-tag holds tokens that are no APMnnnnn or TRMPnnnnn key."),
    )
    lifecycle = _row(
        INVALID_CSDM_LIFECYCLE,
        "validity",
        MEDIUM,
        field="'csdm_lifecycle_stage'",
        summary=_concat(_lit("The CSDM life cycle is invalid: "), "a.invalid_lifecycle"),
    )
    duplicate = _row(
        DUPLICATE_BUSINESS_KEY,
        "uniqueness",
        HIGH,
        source="d.source_system",
        record="d.source_record_id",
        entity="x.enterprise_entity_id",
        name="x.canonical_name",
        dog_tag="d.own_key",
        field="CASE d.kind WHEN 'APM' THEN 'dog_tag_apm' ELSE 'dog_tag_trmp' END",
        summary=_concat(_lit("Another record of its kind holds the key "), "d.own_key"),
        run="d.batch_id",
    )
    phantom = _row(
        PHANTOM_CMDB_CI,
        "accuracy",
        HIGH,
        field="'runtime_resource_id'",
        summary=_concat(
            _lit("The CI names "),
            "a.runtime_provider",
            _lit(" resource "),
            "a.runtime_resource_id",
            _lit(", which its connector did not discover."),
        ),
        masked_summary=_concat(
            _lit("The CI names the "),
            "a.runtime_provider",
            _lit(" resource in subject_id, which its connector did not discover."),
        ),
        subject_id="a.runtime_resource_id",
    )
    untracked = _row(
        UNTRACKED_CLOUD_RESOURCE,
        "accuracy",
        LOW,
        field="'cmdb_ci'",
        summary=_lit("No ServiceNow Discovery CI names this discovered resource."),
    )
    stale = _row(
        STALE_DISCOVERY_CI,
        "timeliness",
        LOW,
        field="'last_discovered'",
        summary=_concat(
            _lit("Discovery last saw the CI on "), "CAST(to_date(a.last_discovered) AS STRING)"
        ),
    )
    runtime = sql_list(RUNTIME_SOURCES)
    expected_runtime = expected_runtime_source_sql("a.runtime_provider")
    return [
        f"SELECT {malformed} FROM located a WHERE coalesce(size(a.invalid_dog_tags) > 0, false)",  # noqa: S608
        f"SELECT {lifecycle} FROM located a WHERE a.invalid_lifecycle IS NOT NULL",  # noqa: S608
        f"SELECT {duplicate} FROM ({duplicate_keys_body()}) d LEFT JOIN located x "  # noqa: S608
        "ON x.source_system = d.source_system AND x.source_record_id = d.source_record_id",
        f"SELECT {phantom} FROM located a WHERE a.source_system = '{SERVICENOW}' "  # noqa: S608
        "AND a.runtime_resource_id IS NOT NULL "
        f"AND NOT coalesce(array_contains(a.contributing_sources, {expected_runtime}), false)",
        # Reported only once ServiceNow has records: before that every resource is one.
        f"SELECT {untracked} FROM located a WHERE a.source_system IN ({runtime}) "  # noqa: S608
        f"AND a.entity_class = '{classes.CLOUD_RESOURCE}' "
        f"AND NOT coalesce(array_contains(a.contributing_sources, '{SERVICENOW}'), false) "
        f"AND EXISTS (SELECT 1 FROM located s WHERE s.source_system = '{SERVICENOW}')",
        f"SELECT {stale} FROM located a WHERE a.last_discovered IS NOT NULL AND "  # noqa: S608
        f"datediff(current_date(), to_date(a.last_discovered)) > {int(stale_discovery_days)}",
    ]


def _entity_findings(scorecard: str, finops_view: str) -> List[str]:
    missing = _row(
        MISSING_DOG_TAG,
        "completeness",
        MEDIUM,
        **_ENTITY,
        field="m.field",
        summary=_concat(
            _lit("The entity has no "), "m.field", _lit(", which its CSDM class needs.")
        ),
    )
    gap = _row(
        CRITICAL_COMPLETENESS_GAP,
        "completeness",
        HIGH,
        **_ENTITY,
        field="array_join(concat(s.missing_attributes, s.defaulted_attributes), ', ')",
        summary=_concat(
            _lit("Completeness is "),
            "CAST(s.completeness_score AS STRING)",
            _lit(", with attributes missing or defaulted."),
        ),
    )
    unallocated = _row(
        UNALLOCATED_FINOPS_COST,
        "completeness",
        MEDIUM,
        source="f.source_system",
        record="f.cost_record_id",
        entity=_NULL,
        name=_NULL,
        dog_tag="coalesce(f.dog_tag_apm, f.dog_tag_trmp)",
        field="'allocation_method'",
        summary=_concat(
            _lit("Unallocated spend of "),
            "CAST(f.actual_cost AS STRING)",
            _lit(" "),
            "f.currency_code",
            _lit(" in "),
            "f.fiscal_period",
        ),
        # A figure in a sentence cannot be scaled as a cost column is, so the
        # masked sentence holds none; the record it names holds the amount.
        masked_summary=_concat(
            _lit("Unallocated spend in "),
            "f.currency_code",
            _lit(" in "),
            "f.fiscal_period",
            _lit("; the cost record in source_record_id holds the amount."),
        ),
        run="f.batch_id",
    )
    orphan_apm = _row(
        ORPHAN_APM_DOG_TAG,
        "consistency",
        HIGH,
        **_ENTITY,
        dog_tag="e.dog_tag_apm",
        field="'dog_tag_apm'",
        summary=_lit("The APMnnnnn names no active Business Application."),
    )
    orphan_trmp = _row(
        ORPHAN_TRMP_DOG_TAG,
        "consistency",
        HIGH,
        **_ENTITY,
        dog_tag="e.dog_tag_trmp",
        field="'dog_tag_trmp'",
        summary=_lit("The TRMPnnnnn names no active Technology Product."),
    )
    conflict = _row(
        DOG_TAG_CMDB_REL_CONFLICT,
        "consistency",
        HIGH,
        **_ENTITY,
        dog_tag="c.dog_tag_apm",
        field="'dog_tag_apm'",
        summary=_lit(
            "The cmdb_rel_ci relationships of the CI reach other Business Applications "
            "than its dog-tag names."
        ),
    )
    disagreement = _row(
        CROSS_SOURCE_ATTRIBUTE_CONFLICT,
        "consistency",
        MEDIUM,
        **_ENTITY,
        field="k.field",
        summary=_concat(_lit("The sources of the entity disagree on "), "k.field"),
    )
    names = sql_list(CONSISTENT_ATTRIBUTES)
    value = "CASE field " + " ".join(f"WHEN '{n}' THEN {n}" for n in CONSISTENT_ATTRIBUTES) + " END"
    critical = sql_list(("TIER_1", "CRITICAL"))
    return [
        f"SELECT {missing} FROM (SELECT enterprise_entity_id, explode(filter("  # noqa: S608
        "missing_attributes, f -> f IN ('dog_tag_apm', 'dog_tag_trmp'))) AS field "
        f"FROM {scorecard}) m JOIN active e ON e.enterprise_entity_id = m.enterprise_entity_id",
        f"SELECT {gap} FROM {scorecard} s "  # noqa: S608
        "JOIN active e ON e.enterprise_entity_id = s.enterprise_entity_id "
        "WHERE size(s.missing_attributes) + size(s.defaulted_attributes) > 0 "
        f"AND (s.data_quality_band = 'POOR' OR e.application_criticality IN ({critical}))",
        f"SELECT {unallocated} FROM {finops_view} f JOIN cost_batches b "  # noqa: S608
        "ON b.source_system = f.source_system AND b.batch_id = f.batch_id WHERE f.is_unallocated",
        f"SELECT {orphan_apm} FROM active e WHERE e.dog_tag_apm IS NOT NULL "  # noqa: S608
        "AND e.dog_tag_apm NOT IN (SELECT dog_tag_apm FROM apps)",
        f"SELECT {orphan_trmp} FROM active e WHERE e.dog_tag_trmp IS NOT NULL "  # noqa: S608
        "AND e.dog_tag_trmp NOT IN (SELECT dog_tag_trmp FROM products)",
        f"SELECT {conflict} FROM conflicts c "  # noqa: S608
        "JOIN active e ON e.enterprise_entity_id = c.enterprise_entity_id",
        f"SELECT {disagreement} FROM (SELECT enterprise_entity_id, field FROM records "  # noqa: S608
        f"LATERAL VIEW explode(array({names})) f AS field GROUP BY enterprise_entity_id, field "
        f"HAVING count(DISTINCT {value}) > 1) k "
        "JOIN active e ON e.enterprise_entity_id = k.enterprise_entity_id",
    ]


def _ai_findings(relationships: str) -> List[str]:
    """The AI governance findings (ADR 0030). Each names identifiers, names and field
    names only: never a record's payload."""
    shadow = _row(
        SHADOW_AI_RESOURCE,
        "accuracy",
        HIGH,
        field="'cmdb_ci'",
        summary=_lit("ServiceNow holds no record of this discovered AI resource."),
    )
    unapproved = _row(
        UNAPPROVED_AI_IN_PROD,
        "validity",
        HIGH,
        **_ENTITY,
        field="CASE WHEN e.ai_risk_tier = 'UNACCEPTABLE' THEN 'ai_risk_tier' "
        "ELSE 'ai_approval_status' END",
        summary=_concat(
            _lit("The AI system runs although its approval is "),
            "e.ai_approval_status",
            _lit(" and its risk tier "),
            "e.ai_risk_tier",
        ),
    )
    restricted = _row(
        RESTRICTED_DATA_TO_EXTERNAL_AI,
        "consistency",
        HIGH,
        **_ENTITY,
        field="'data_sensitivity'",
        summary=_concat(
            _lit("The externally hosted AI system reads "),
            "d.data_sensitivity",
            _lit(" data of "),
            "d.canonical_name",
            _lit(" ("),
            "d.enterprise_entity_id",
            _lit(")"),
        ),
        masked_summary=_concat(
            _lit("The externally hosted AI system reads "),
            "d.data_sensitivity",
            _lit(" data of the entity in subject_id and subject_name."),
        ),
        subject_id="d.enterprise_entity_id",
        subject_name="d.canonical_name",
        # One system may read several restricted datasets: each is its own finding.
        identity_key="d.enterprise_entity_id",
    )
    return [
        # Reported only once ServiceNow has records: before that every resource is one.
        f"SELECT {shadow} FROM ai_runtime a "  # noqa: S608
        f"WHERE a.source_system <> '{SERVICENOW}' AND a.enterprise_entity_id IS NOT NULL "
        f"AND NOT coalesce(array_contains(a.contributing_sources, '{SERVICENOW}'), false) "
        f"AND EXISTS (SELECT 1 FROM located s WHERE s.source_system = '{SERVICENOW}')",
        f"SELECT {unapproved} FROM active e WHERE ({unapproved_sql('e.')}) "  # noqa: S608
        "AND e.enterprise_entity_id IN (SELECT enterprise_entity_id FROM ai_runtime)",
        f"SELECT DISTINCT {restricted} FROM active e JOIN {relationships} r "  # noqa: S608
        "ON r.source_enterprise_entity_id = e.enterprise_entity_id "
        f"AND r.relationship_type IN ({sql_list(DATA_FLOW_TYPES)}) "
        "JOIN active d ON d.enterprise_entity_id = r.target_enterprise_entity_id "
        f"WHERE e.{AI_HOSTING_TYPE} = '{EXTERNAL}' "
        f"AND {restricted_sensitivity_sql('d.')}",
    ]


def _asset_findings() -> List[str]:
    """The asset management and Vulnerability Response findings (ADR 0032). Each
    summary is constant text: no CVE ID, count, score, serial number or licence."""
    zombie = _row(
        ZOMBIE_DISPOSED_HARDWARE,
        "accuracy",
        HIGH,
        **_ENTITY,
        field="'asset_lifecycle_state'",
        summary=_lit(
            "ServiceNow holds the asset as disposed or retired, yet a cloud, VMware or "
            "Ansible source still reports it."
        ),
    )
    without_ci = _row(
        HARDWARE_ASSET_WITHOUT_CI,
        "completeness",
        MEDIUM,
        field="'cmdb_ci'",
        summary=_lit("The hardware asset names no configuration item."),
    )
    unlicensed = _row(
        UNLICENSED_SOFTWARE_EXPOSURE,
        "validity",
        HIGH,
        **_ENTITY,
        field=f"'{LICENSE_COMPLIANCE_STATUS}'",
        summary=_lit("The software product has more installs than its entitlements cover."),
    )
    end_of_life = _row(
        EOL_ASSET_IN_PROD,
        "timeliness",
        HIGH,
        **_ENTITY,
        field=f"CASE WHEN {past_sql('e.' + END_OF_LIFE_DATE)} THEN 'end_of_life_date' "
        "ELSE 'end_of_support_date' END",
        summary=_lit("The asset is in use past its end of life or end of support."),
    )
    overdue = _row(
        OVERDUE_CRITICAL_VULNERABILITY,
        "timeliness",
        HIGH,
        **_ENTITY,
        field="'vr_overdue_sla_count'",
        summary=_lit(
            "Vulnerable items are past their remediation target on a critical, exploited "
            "or tier 1 entity."
        ),
    )
    deferral = _row(
        EXPIRED_VULNERABILITY_DEFERRAL,
        "validity",
        HIGH,
        **_ENTITY,
        field=f"'{VR_REMEDIATION_STATUS}'",
        summary=_lit("A deferral of a vulnerable item has expired."),
    )
    return [
        f"SELECT {zombie} FROM active e "  # noqa: S608
        f"WHERE {disposed_sql('e.')} AND {discovered_sql('e.')}",
        # Only an asset that names no configuration item is a record of its own.
        f"SELECT {without_ci} FROM located a LEFT JOIN active s "  # noqa: S608
        "ON s.enterprise_entity_id = a.enterprise_entity_id "
        f"WHERE a.source_system = '{SERVICENOW}' "
        f"AND a.entity_class = '{classes.HARDWARE_ASSET}' AND NOT {disposed_sql('s.')}",
        f"SELECT {unlicensed} FROM active e "  # noqa: S608
        f"WHERE e.{LICENSE_COMPLIANCE_STATUS} = '{NON_COMPLIANT}'",
        f"SELECT {end_of_life} FROM active e "  # noqa: S608
        f"WHERE {past_support_sql('e.')} AND NOT {disposed_sql('e.')}",
        f"SELECT {overdue} FROM active e WHERE {overdue_critical_sql('e.')}",  # noqa: S608
        f"SELECT {deferral} FROM active e "  # noqa: S608
        f"WHERE e.{VR_REMEDIATION_STATUS} = '{EXPIRED_DEFERRAL}'",
    ]


def _rotation_findings(compliance: str, rotations: str) -> List[str]:
    """The rotation findings (ADR 0033) over the two views, quoted names. Each names
    the application and a field; its summary is constant text, with no site, host
    or date."""
    application = {
        "source": _NULL,
        "record": _NULL,
        "name": "c.canonical_name",
        "run": "(SELECT run_id FROM evaluated)",
    }
    of_view = {**application, "entity": "c.enterprise_entity_id", "dog_tag": "c.dog_tag_apm"}
    site = _row(
        OVERDUE_APP_SITE_ROTATION,
        "timeliness",
        HIGH,
        **of_view,
        field="'days_since_last_rotation'",
        summary=_lit("The application has not moved to another site within its interval."),
    )
    host = _row(
        OVERDUE_ESXI_HOST_ROTATION,
        "timeliness",
        MEDIUM,
        **of_view,
        field="'days_since_last_host_rotation'",
        summary=_lit(
            "The application runs on an ESXi host and none of its workloads has moved "
            "host, zone or site within its interval."
        ),
    )
    soak = _row(
        UNCONFIRMED_SHORT_SOAK_ROTATION,
        "validity",
        MEDIUM,
        **application,
        entity="r.app_enterprise_entity_id",
        dog_tag="r.dog_tag_apm",
        field="'soak_duration_hours'",
        summary=_lit("A rotation ended before the application had run its minimum soak."),
        # An application may have several: each rotation is its own finding.
        identity_key="r.rotation_id",
    )
    return [
        f"SELECT {site} FROM {compliance} c WHERE {OVERDUE_SITE_SQL}",  # noqa: S608
        f"SELECT {host} FROM {compliance} c WHERE {OVERDUE_HOST_SQL}",  # noqa: S608
        f"SELECT {soak} FROM {rotations} r LEFT JOIN {compliance} c "  # noqa: S608
        f"ON c.dog_tag_apm = r.dog_tag_apm WHERE {SHORT_SOAK_SQL}",
    ]


def _name_findings() -> List[str]:
    """The findings on names (ADR 0059) over ``name_records``, the stamped
    ServiceNow records. Each names the record and a field; its summary is constant
    text, with no vendor or product name."""
    record = {
        "source": f"'{SERVICENOW}'",
        "record": "n.source_record_id",
        "name": "coalesce(a.canonical_name, n.record_name)",
        "run": "n.batch_id",
    }
    rows = (
        (
            UNRESOLVED_NAME,
            "completeness",
            LOW,
            "name_match_status",
            "Entrio holds no normalised name for the names of the record.",
            UNRESOLVED_SQL,
        ),
        (
            AMBIGUOUS_NAME,
            "uniqueness",
            MEDIUM,
            "name_match_candidates",
            "Entrio holds more than one answer for the names of the record.",
            AMBIGUOUS_SQL,
        ),
        (
            VENDOR_NAME_MISMATCH,
            "consistency",
            MEDIUM,
            "vendor_name_comparison",
            "Two sources give the vendor of the record different names.",
            MISMATCH_SQL,
        ),
        (
            OVERDUE_NAME_CORRECTION,
            "timeliness",
            LOW,
            "name_correction",
            "A corrected name or date has waited more than three runs for ServiceNow.",
            OVERDUE_SQL,
        ),
    )
    located = (
        f"FROM name_records n LEFT JOIN located a ON a.source_system = '{SERVICENOW}' "
        "AND a.source_record_id = n.source_record_id"
    )
    findings: List[str] = []
    for code, dimension, severity, field, summary, condition in rows:
        row = _row(code, dimension, severity, **record, field=_lit(field), summary=_lit(summary))
        findings.append(f"SELECT {row} {located} WHERE {condition}")  # noqa: S608
    return findings


def _lit(text: str) -> str:
    """A text literal of constant prose; it may hold no quote or backslash."""
    if "'" in text or "\\" in text:
        raise ValueError(f"Literal {text!r} may not hold a quote or a backslash.")
    return f"'{text}'"


def _concat(*parts: str) -> str:
    """concat() of literals (``_lit``) and column expressions, coalescing nullable parts."""
    safe = [
        part if (part.startswith("'") and part.endswith("'")) else f"coalesce({part}, '')"
        for part in parts
    ]
    return f"concat({', '.join(safe)})"


def exceptions_body(
    entity: str,
    scorecard: str,
    xref: str,
    quarantine: str,
    survivorship_quarantine: str,
    clean: Mapping[str, str],
    finops: str,
    finops_view: str,
    relationships: str,
    stale_discovery_days: int = DEFAULT_STALE_DISCOVERY_DAYS,
    batch_log: Optional[str] = None,
    rotation: Optional[Tuple[str, str]] = None,
    names: Optional[str] = None,
) -> str:
    """The body of ``vw_data_quality_exceptions``; every name is quoted. ``rotation``
    is the compliance view and the rotation view, when Task 5 keeps the ledger;
    ``names`` is the query of the ServiceNow records that carry a name."""
    logged_run = f"(SELECT max(_ingest_batch_id) FROM {batch_log}), " if batch_log else ""  # noqa: S608
    ctes = {
        "attributes": attributes_union(clean, batch_log),
        "records": records_body(xref, entity),
        **referential_ctes(entity, relationships),
        # Each present record with the entity it is now and the sources of that entity.
        "located": (
            "SELECT a.*, v.current_enterprise_entity_id AS enterprise_entity_id, "  # noqa: S608
            "c.canonical_name, c.contributing_sources FROM attributes a "
            f"LEFT JOIN {xref} x ON x.source_system = a.source_system "
            "AND x.source_record_id = a.source_record_id "
            f"LEFT JOIN {entity} v ON v.enterprise_entity_id = x.enterprise_entity_id "
            "LEFT JOIN active c ON c.enterprise_entity_id = v.current_enterprise_entity_id "
            "WHERE a._is_present"
        ),
        # The present records that are running AI systems.
        "ai_runtime": "SELECT * FROM located WHERE is_ai_runtime",  # noqa: S608
        "evaluated": (
            f"SELECT coalesce({logged_run}max(batch_id), "  # noqa: S608
            f"(SELECT max(run_id) FROM {quarantine}), "
            f"(SELECT max(last_seen_batch_id) FROM {survivorship_quarantine}), "
            "'initial') AS run_id FROM attributes"
        ),
        "cost_batches": cost_batches_body(finops, quarantine, batch_log),
        # The newest ServiceNow batch's records that carry a kind of name.
        **({"name_records": names} if names else {}),
    }
    findings = " UNION ALL ".join(
        (
            *_quarantine_findings(quarantine, survivorship_quarantine),
            *_record_findings(stale_discovery_days),
            *_entity_findings(scorecard, finops_view),
            *_ai_findings(relationships),
            *_asset_findings(),
            *(_rotation_findings(*rotation) if rotation else ()),
            *(_name_findings() if names else ()),
        )
    )
    parts = (
        "anomaly_code, coalesce(source_system, ''), "
        "coalesce(source_record_id, ''), coalesce(enterprise_entity_id, ''), "
        "coalesce(field_name, ''), coalesce(dog_tag, '')"
    )
    # Two findings can agree on every part, as two quarantined records without an ID
    # do; each after the first adds its ordinal, so no two share an ID and a cursor
    # page never skips one. The first keeps the ID it always had.
    # concat_ws skips a null, so a finding with no identity key keeps the ID it had.
    identity = (
        f"CASE WHEN ordinal = 1 THEN sha2(concat_ws('|', {parts}, identity_key), 256) "
        f"ELSE sha2(concat_ws('|', {parts}, identity_key, CAST(ordinal AS STRING)), 256) END"
    )
    numbered = (
        f"SELECT *, row_number() OVER (PARTITION BY {parts}, identity_key "  # noqa: S608
        f"ORDER BY issue_summary, run_id) AS ordinal FROM ({findings}) f"
    )
    return (
        "WITH "  # noqa: S608
        + ", ".join(f"{name} AS ({body})" for name, body in ctes.items())
        + f" SELECT {identity} AS exception_id, "
        + ", ".join(_PUBLISHED.get(name, name) for name in EXCEPTION_COLUMNS[1:])
        + f" FROM ({numbered}) findings"
    )
