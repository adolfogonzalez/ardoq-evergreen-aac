"""The cloud security findings as Gold views (ADR 0048).

Two views over the cleansed tables of the clouds that publish findings: each open
finding with the resource it is on, and each resource's finding counts. A finding
is an entity of a class that is matched to nothing and is outside the estate, and
its entity outlives it for a while, so the views read the cleansed rows themselves
and name the resource by its source record ID, with the dog-tag keys an entity holds.
The findings view holds the findings the sync publishes as records, by default the
critical and high ones; the counts view counts every open finding.

A cleansed row outlives its record until retention removes it, so both views read
each source's newest batch only: a finding that closed, or one on a resource that
went, is in no later batch and is not shown. A source whose read was held back
stages nothing, so its newest batch is its last whole read.

The views are refreshed with the other Gold views whatever the sync's feature
flags say; while the findings are off the sync stages none, and both are empty.
Statement text is built only from constants and validated names.
"""

from typing import List, Mapping, Tuple

from ardoq_sync.canonical import dog_tags
from ardoq_sync.canonical.classification import SECURITY_FINDING_TYPE
from ardoq_sync.canonical.cleanse_tables import (
    KIND_RECORDS,
    TOKEN_SOURCES,
    batch_log_table,
    clean_table,
    latest_source_batch_sql,
)
from ardoq_sync.canonical.layout import CanonicalSchemas
from ardoq_sync.canonical.statements import validated_names
from ardoq_sync.security_findings import catalog as findings
from ardoq_sync.source_descriptors import TRAIT_CLOUD, table_tokens_with
from ardoq_sync.store.uc_semantics import Relation, Semantics, semantics_for
from ardoq_sync.utils.dog_tag import DOG_TAG_APM_FIELD, DOG_TAG_TRMP_FIELD

VIEW_FINDINGS_CURRENT = "vw_security_findings_current"
VIEW_FINDING_COUNTS_CURRENT = "vw_security_finding_counts_current"
SECURITY_FINDINGS_VIEWS: Tuple[str, ...] = (VIEW_FINDINGS_CURRENT, VIEW_FINDING_COUNTS_CURRENT)

# The clouds whose trees carry findings, by the token of their cleansed table.
FINDING_SOURCE_TOKENS: Tuple[str, ...] = table_tokens_with(TRAIT_CLOUD)

_TEXT = "STRING"
_COUNT = "BIGINT"
_DAY = "DATE"
_PERCENT = "DOUBLE"
# Each published field of a finding and of a resource, with the type it is read as.
_FINDING_FIELDS: Mapping[str, str] = {
    findings.SEVERITY_FIELD: _TEXT,
    findings.FINDING_STATUS_FIELD: _TEXT,
    findings.STANDARD_FIELD: _TEXT,
    findings.CONTROL_FIELD: _TEXT,
    findings.FIRST_SEEN_FIELD: _DAY,
    findings.LAST_SEEN_FIELD: _DAY,
    findings.AGE_FIELD: _COUNT,
    findings.SERVICE_FIELD: _TEXT,
}
_RESOURCE_FIELDS: Mapping[str, str] = {
    findings.STATUS_FIELD: _TEXT,
    findings.SERVICE_FIELD: _TEXT,
    findings.OPEN_FIELD: _COUNT,
    findings.CRITICAL_FIELD: _COUNT,
    findings.HIGH_FIELD: _COUNT,
    findings.MEDIUM_FIELD: _COUNT,
    findings.LOW_FIELD: _COUNT,
    findings.UNKNOWN_FIELD: _COUNT,
    findings.HIGHEST_FIELD: _TEXT,
    findings.OLDEST_FIELD: _COUNT,
    findings.UNMATCHED_FIELD: _COUNT,
    findings.SCORE_FIELD: _PERCENT,
}
_RESOURCE_COLUMNS: Tuple[str, ...] = (
    "provider",
    "resource_source_record_id",
    "resource_name",
    "resource_type",
    DOG_TAG_APM_FIELD,
    DOG_TAG_TRMP_FIELD,
)
VIEW_FINDINGS_COLUMNS: Tuple[str, ...] = (
    "finding_source_record_id",
    "finding_name",
    *_FINDING_FIELDS,
    *_RESOURCE_COLUMNS,
    findings.STATUS_FIELD,
    "batch_id",
)
VIEW_FINDING_COUNTS_COLUMNS: Tuple[str, ...] = (*_RESOURCE_COLUMNS, *_RESOURCE_FIELDS, "batch_id")

_COMMENTS: Mapping[str, str] = {
    "finding_source_record_id": "The record ID of the finding in the cleansed table of its cloud.",
    "finding_name": "The name of the finding: its title and the resource it is on.",
    findings.SEVERITY_FIELD: "Critical, High, Medium, Low or Unknown.",
    findings.FINDING_STATUS_FIELD: "The status of the finding; the sync publishes open findings.",
    findings.STANDARD_FIELD: "The standard the failed control belongs to, when one is named.",
    findings.CONTROL_FIELD: "The control or check that failed.",
    findings.FIRST_SEEN_FIELD: "The UTC day the service first reported the finding.",
    findings.LAST_SEEN_FIELD: "The UTC day the service last reported the finding.",
    findings.AGE_FIELD: "Days from the day first seen to the day of the read.",
    findings.SERVICE_FIELD: "The security service the findings were read from.",
    "provider": "The cloud the resource is in: the source system of its record.",
    "resource_source_record_id": (
        "The record ID of the resource in the cleansed table of its cloud; joins the two "
        "views, and the entity through the cross-reference of source records."
    ),
    "resource_name": "The name of the resource as its cloud gives it.",
    "resource_type": "The type of the resource, case-folded as the cleansed table holds it.",
    DOG_TAG_APM_FIELD: "The application key (APMnnnnn) the resource is tagged with, or null.",
    DOG_TAG_TRMP_FIELD: "The product key (TRMPnnnnn) the resource is tagged with, or null.",
    "batch_id": "The run the row was read in: the newest batch of its source.",
    findings.STATUS_FIELD: (
        "The findings status of the resource. "
        "Reported when the service answered whole for the resource; Partly reported when "
        "an AWS region read has no hub, the counts then being those of the regions read; "
        "Service not enabled when the cloud said the service is not enabled or not "
        "permitted; else Not reported. Only Reported is a full count."
    ),
    findings.OPEN_FIELD: "Open findings on the resource.",
    findings.CRITICAL_FIELD: "Open findings of critical severity.",
    findings.HIGH_FIELD: "Open findings of high severity.",
    findings.MEDIUM_FIELD: "Open findings of medium severity.",
    findings.LOW_FIELD: "Open findings of low severity.",
    findings.UNKNOWN_FIELD: "Open findings whose severity the mapping does not name.",
    findings.HIGHEST_FIELD: "The highest severity among the open findings of the resource.",
    findings.OLDEST_FIELD: "The age in days of the oldest open finding of the resource.",
    findings.UNMATCHED_FIELD: (
        "On the root of a tree: findings that named no resource the inventory holds."
    ),
    findings.SCORE_FIELD: "On the root of a tree: the secure score, as a percentage.",
}

VIEW_SEMANTICS: Mapping[str, Semantics] = {
    VIEW_FINDINGS_CURRENT: semantics_for(
        "Each open cloud security finding the sync publishes as a record (by default the "
        "critical and high ones) in the newest batch of each cloud, once, with the resource "
        "it is on and the findings status of that resource. The list is every open finding only "
        "where the status is Reported; under Partly reported it is what the AWS regions "
        "read hold, and a cloud whose resources say Service not enabled or Not reported "
        "has no row here, which is not the same as no finding. Count findings as rows; "
        "every severity is counted in vw_security_finding_counts_current. Metadata only.",
        VIEW_FINDINGS_COLUMNS,
        _COMMENTS,
    ),
    VIEW_FINDING_COUNTS_CURRENT: semantics_for(
        "Each cloud resource the findings were asked for in the newest batch of its cloud, "
        "once, with its open finding counts. Only Reported is a full count; a resource with "
        "any other status holds the counts of what was read, or none at all.",
        VIEW_FINDING_COUNTS_COLUMNS,
        _COMMENTS,
    ),
}

_IS_FINDING = f"lower(coalesce(entity_type, '')) = '{SECURITY_FINDING_TYPE}'"


def _field(name: str, kind: str) -> str:
    """A published field of a cleansed row, read from its extra fields as ``kind``."""
    text = f"nullif(trim(get_json_object(attributes_json, '$.extra_fields.{name}')), '')"
    return text if kind == _TEXT else f"try_cast({text} AS {kind})"


def _fields(fields: Mapping[str, str]) -> str:
    return ", ".join(f"{_field(name, kind)} AS {name}" for name, kind in fields.items())


def _keys(token: str) -> str:
    return (
        f"{dog_tags.primary_sql(token, dog_tags.APM)} AS {DOG_TAG_APM_FIELD}, "
        f"{dog_tags.primary_sql(token, dog_tags.TRMP)} AS {DOG_TAG_TRMP_FIELD}"
    )


def _resources(token: str, table: str, latest: str) -> str:
    """A cloud's records of its newest batch that are no finding, with their keys."""
    return (
        "SELECT source_system, source_record_id, natural_name, entity_type, "  # noqa: S608
        f"_ingest_batch_id, {_keys(token)}, {_fields(_RESOURCE_FIELDS)} FROM {table} "
        f"WHERE _ingest_batch_id = {latest} AND NOT ({_IS_FINDING})"
    )


def _findings_of(token: str, table: str, latest: str) -> str:
    own = (
        "SELECT source_system, source_record_id, natural_name, parent_source_record_id, "  # noqa: S608
        f"_ingest_batch_id, {_keys(token)}, {_fields(_FINDING_FIELDS)} FROM {table} "
        f"WHERE _ingest_batch_id = {latest} AND {_IS_FINDING}"
    )
    fields = ", ".join(f"f.{name}" for name in _FINDING_FIELDS)
    # The finding carries its resource's keys from the read; the resource's own
    # row is preferred, and a finding is shown even when that row was set aside.
    return (
        "SELECT f.source_record_id AS finding_source_record_id, "  # noqa: S608
        f"f.natural_name AS finding_name, {fields}, f.source_system AS provider, "
        "f.parent_source_record_id AS resource_source_record_id, "
        "r.natural_name AS resource_name, r.entity_type AS resource_type, "
        f"coalesce(r.{DOG_TAG_APM_FIELD}, f.{DOG_TAG_APM_FIELD}) AS {DOG_TAG_APM_FIELD}, "
        f"coalesce(r.{DOG_TAG_TRMP_FIELD}, f.{DOG_TAG_TRMP_FIELD}) AS {DOG_TAG_TRMP_FIELD}, "
        f"r.{findings.STATUS_FIELD} AS {findings.STATUS_FIELD}, "
        f"f._ingest_batch_id AS batch_id FROM ({own}) f "
        f"LEFT JOIN ({_resources(token, table, latest)}) r "
        "ON r.source_record_id = f.parent_source_record_id"
    )


def _counts_of(token: str, table: str, latest: str) -> str:
    fields = ", ".join(f"r.{name}" for name in _RESOURCE_FIELDS)
    asked = " OR ".join(
        f"r.{name} IS NOT NULL"
        for name in (findings.STATUS_FIELD, findings.UNMATCHED_FIELD, findings.SCORE_FIELD)
    )
    return (
        "SELECT r.source_system AS provider, "  # noqa: S608
        "r.source_record_id AS resource_source_record_id, r.natural_name AS resource_name, "
        f"r.entity_type AS resource_type, r.{DOG_TAG_APM_FIELD}, r.{DOG_TAG_TRMP_FIELD}, "
        f"{fields}, r._ingest_batch_id AS batch_id "
        f"FROM ({_resources(token, table, latest)}) r WHERE {asked}"
    )


def view_bodies(catalog: str, schemas: CanonicalSchemas) -> Mapping[str, str]:
    """The two views' bodies: one SELECT for each cloud, as one set of rows."""
    catalog, schemas = validated_names(catalog, schemas)
    log = batch_log_table(catalog, schemas)
    findings_parts: List[str] = []
    counts_parts: List[str] = []
    for token in FINDING_SOURCE_TOKENS:
        table = clean_table(catalog, schemas, token)
        latest = latest_source_batch_sql(KIND_RECORDS, table, log, TOKEN_SOURCES[token])
        findings_parts.append(_findings_of(token, table, latest))
        counts_parts.append(_counts_of(token, table, latest))
    return {
        VIEW_FINDINGS_CURRENT: " UNION ALL ".join(findings_parts),
        VIEW_FINDING_COUNTS_CURRENT: " UNION ALL ".join(counts_parts),
    }


class SecurityFindingsViews:
    """The two views as a set of derived views Task 5 refreshes. They own no table
    and record nothing of a batch."""

    def __init__(self, catalog: str, schemas: CanonicalSchemas) -> None:
        self._catalog, self._schemas = validated_names(catalog, schemas)

    def tables(self) -> Tuple[Tuple[Relation, str, Semantics], ...]:
        return ()

    def views(self) -> Tuple[Tuple[Relation, str, Semantics], ...]:
        bodies = view_bodies(self._catalog, self._schemas)
        return tuple(
            (Relation(self._catalog, self._schemas.gold, name), bodies[name], VIEW_SEMANTICS[name])
            for name in SECURITY_FINDINGS_VIEWS
        )

    def materialise(self) -> None:
        """Nothing: the views read the cleansed tables as they are."""

    def evaluate(self, run_id: str) -> None:
        """Nothing: the views say nothing of a batch that is audited."""
