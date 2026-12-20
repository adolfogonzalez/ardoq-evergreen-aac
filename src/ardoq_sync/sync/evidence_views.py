"""The typed evidence views of the read model (ADR 0011).

Evidence envelopes are published as typed views, one row per finding, so drift
findings, policy violations, threat exposures, data quality, Ardoq readiness and
site rotations can be queried without parsing JSON: ``v_evidence_drift_findings``,
``v_evidence_policy_violations``, ``v_evidence_threat_exposures``,
``v_evidence_data_quality``, ``v_evidence_ardoq_readiness`` and
``v_evidence_site_rotations``. Each is declared
as data (``EvidenceView``): which content array of which category it reads, the
fields of its elements and the column each field becomes.
``ardoq_sync.sync.read_model`` creates them beside the ``evidence`` table.
"""

from dataclasses import dataclass
from typing import List, Mapping, Optional, Tuple

from ardoq_sync.architecture.aigf_controls import AIGF_ID_RANGE
from ardoq_sync.architecture.ardoq_judgement import EVIDENCE_CATEGORY, READINESS_VIEW
from ardoq_sync.store.uc_semantics import Semantics, semantics_for
from ardoq_sync.sync.unity_catalog import READ_SURFACE_COLUMN_COMMENTS
from ardoq_sync.utils.json_types import EMPTY_OBJECT, is_json_array, is_json_object

Columns = Tuple[Tuple[str, str], ...]

VIEW_DRIFT_FINDINGS = "v_evidence_drift_findings"
VIEW_POLICY_VIOLATIONS = "v_evidence_policy_violations"
VIEW_THREAT_EXPOSURES = "v_evidence_threat_exposures"
VIEW_DATA_QUALITY = "v_evidence_data_quality"
DRIFT_CATEGORY = "architecture_drift"
POLICY_CATEGORY = "architecture_policy"
THREAT_CATEGORIES = ("threat_intel", "threat_intel_partial")
DATA_QUALITY_CATEGORY = "data_quality"
CANONICAL_DATA_QUALITY_CATEGORY = "canonical_data_quality"
VIEW_ARDOQ_READINESS = READINESS_VIEW
VIEW_SITE_ROTATIONS = "v_evidence_site_rotations"
# What Task 5 of the canonical model files its rotation envelopes under (ADR 0033).
SITE_ROTATION_CATEGORY = "site_rotation"
ARDOQ_READINESS_CATEGORY = EVIDENCE_CATEGORY
# Every typed view starts with the envelope columns.
_ENVELOPE_COLUMNS: Columns = (
    ("evidence_id", "STRING"),
    ("created_at", "TIMESTAMP"),
    ("sha256", "STRING"),
    ("signed", "BOOLEAN"),
)
_INTEL_OBJECT_FIELDS: Columns = (
    ("key", "STRING"),
    ("provider", "STRING"),
    ("cveId", "STRING"),
    ("attributes", "MAP<STRING, STRING>"),
)


# The envelope's intel objects by key, built once for each envelope: looked up in
# the array, every exposure scanned every object, three times over. An object
# with no key names nothing an exposure can refer to. Two objects with one key
# would fail the map, so an envelope that has them is not published
# (``intel_key_fault``).
_INTEL_OBJECT_TYPE = ", ".join(f"{name}: {kind}" for name, kind in _INTEL_OBJECT_FIELDS)
_INTEL_OBJECTS_SQL = (
    "map_from_entries(transform(filter(from_json(get_json_object(content, "
    f"'$.content.objects'), 'ARRAY<STRUCT<{_INTEL_OBJECT_TYPE}>>'), "
    "o -> o.key IS NOT NULL), o -> struct(o.key, o)))"
)


def _intel_object(field: str) -> str:
    """``field`` of the envelope's intel object the exposure ``f`` names, or NULL."""
    return f"try_element_at(e.intel_objects, f.intel).{field}"


def intel_key_fault(envelope: Mapping[str, object]) -> Optional[str]:
    """Why the threat exposures view could not read a threat envelope's intel
    objects, or None: ``DuplicateIntelKey`` when two share a key, which fails the
    map, and ``IntelKeyNotText`` when a key is not text, since the view reads it
    as text and what a number or a list becomes there is not what it is here.
    None for an envelope of another category, and for one with no objects."""
    if envelope.get("category") not in THREAT_CATEGORIES:
        return None
    content = envelope.get("content")
    objects = content.get("objects") if is_json_object(content) else None
    keys = [
        item.get("key")
        for item in (objects if is_json_array(objects) else ())
        if is_json_object(item) and item.get("key") is not None
    ]
    if not all(isinstance(key, str) for key in keys):
        return "IntelKeyNotText"
    return None if len(keys) == len(set(map(str, keys))) else "DuplicateIntelKey"


@dataclass(frozen=True)
class EvidenceArray:
    """One array of an evidence envelope's content, as typed rows: ``path`` under
    ``content``, the fields of its elements with their types, and, for each view
    column the array supplies, its SQL over the element ``f`` and the row ``e``.
    Columns it does not supply are NULL."""

    categories: Tuple[str, ...]
    path: str
    fields: Columns
    select: Mapping[str, str]
    envelope_select: Mapping[str, str] = EMPTY_OBJECT


@dataclass(frozen=True)
class EvidenceView:
    """A typed view over ``evidence``: the union of its arrays' rows."""

    name: str
    comment: str
    columns: Columns
    arrays: Tuple[EvidenceArray, ...]

    def body(self, evidence: str) -> str:
        parts: List[str] = []
        for array in self.arrays:
            schema = ", ".join(f"{n}: {t}" for n, t in array.fields)
            select = ", ".join(
                f"{array.select.get(name, f'CAST(NULL AS {kind})')} AS {name}"
                for name, kind in self.columns[len(_ENVELOPE_COLUMNS) :]
            )
            categories = ", ".join(f"'{c}'" for c in array.categories)
            if array.envelope_select:
                extra = ", ".join(
                    f"{expr} AS {alias}" for alias, expr in array.envelope_select.items()
                )
                source = (
                    "(SELECT evidence_id, created_at, sha256, signed, category, content, "  # noqa: S608
                    f"{extra} FROM {evidence} WHERE category IN ({categories}))"
                )
            else:
                source = evidence
            # Text comes only from the declarations in this module; views take no values.
            parts.append(
                f"SELECT e.evidence_id, e.created_at, e.sha256, e.signed, {select} "  # noqa: S608
                f"FROM {source} e LATERAL VIEW explode(from_json(get_json_object("
                f"e.content, '$.content.{array.path}'), 'ARRAY<STRUCT<{schema}>>')) x AS f "
                f"WHERE e.category IN ({categories})"
            )
        return " UNION ALL ".join(parts)

    def semantics(self) -> Semantics:
        return semantics_for(
            self.comment, [n for n, _ in self.columns], EVIDENCE_VIEW_COLUMN_COMMENTS
        )


EVIDENCE_VIEW_COLUMN_COMMENTS: Mapping[str, str] = {
    **{name: READ_SURFACE_COLUMN_COMMENTS[name] for name, _ in _ENVELOPE_COLUMNS},
    "category": READ_SURFACE_COLUMN_COMMENTS["category"],
    "drift_kind": (
        "phantom (declared, not discovered), shadow (discovered, not declared), "
        "configuration, resiliency, or not_observable (no verified field shows it)."
    ),
    "severity": (
        "As the finding states it: high or medium for resiliency drift, error or warning for "
        "a policy finding."
    ),
    "element_id": "The declared architecture element the finding is about.",
    "provider": "The cloud or VMware provider, or the threat intelligence provider.",
    "resource_id": "The provider ID of the resource.",
    "resource_name": "The name of a discovered resource no element declares.",
    "resource_type": "The type of a discovered resource no element declares.",
    "capability": "The property or resiliency capability compared, such as multiZone.",
    "declared_value": "What the declaration or its pattern requires.",
    "observed_value": "What the provider reports.",
    "message": "The explanation the finding gives.",
    "rule": "The policy rule, such as approved-technology, or risk-mitigation for a risk.",
    "risk_id": "The declared risk the finding is about.",
    "elevated_risks": "High or critical risks in the evaluated model.",
    "exceptions_expiring_30d": "Risk and policy exceptions that expire within 30 days.",
    "cve_id": "The CVE ID, for a vulnerability.",
    "intel_key": "The threat intelligence object the component is exposed to.",
    "exploitation_state": (
        "Exploitation the provider reports: Wide, Confirmed, Suspected or Reported."
    ),
    "component_id": "The tree node ID of the exposed component.",
    "match_method": "How the exposure was matched: cpe, name or declared-cve.",
    "matched_on": "The CPE, technology name or CVE the exposure was matched on.",
    "source_id": READ_SURFACE_COLUMN_COMMENTS["source_id"],
    "scored_nodes": (
        "Nodes of the source the run scored for data quality; risks, patterns and the "
        "technology catalogue are not scored."
    ),
    "average_score": "Mean data_quality_score of the scored nodes, 0 to 100.",
    "complete_nodes": "Scored nodes with every expected attribute (Complete).",
    "incomplete_nodes": "Scored nodes with a score from 50 to 99 (Incomplete).",
    "critical_gap_nodes": "Scored nodes with a score below 50 (Critical Gap).",
    "missing_owner_count": (
        "Scored nodes (data_quality) or active entities (canonical_data_quality) without a "
        "valid owner e-mail address."
    ),
    "unclassified_sensitivity_count": (
        "Scored nodes (data_quality) or active entities (canonical_data_quality) without a "
        "data sensitivity."
    ),
    "active_entities": "Active canonical entities the source contributes to.",
    "defaulted_entities": "Of those, entities with at least one attribute only a default fills.",
    "quarantined_records": (
        "Records of the latest cleansed batch of the source that Task 1 set aside."
    ),
    "completeness_pct": "Mean completeness of the active entities of the source, 0 to 100.",
    "validity_pct": "Share of the latest batch of the source that passed cleansing, 0 to 100.",
    "uniqueness_pct": "Share of the latest batch of the source that was no duplicate, 0 to 100.",
    "consistency_pct": (
        "Share of the multi-source entities of the source whose records agree, 0 to 100."
    ),
    "accuracy_pct": "Share of the declared runtime bindings of the source that were discovered.",
    "timeliness_pct": "Share of the entities of the source that are active, not stale.",
    "overall_dq_score": "Mean of the dimensions that apply to the source.",
    "anomaly_code": (
        "For a canonical_data_quality exception count, what is wrong, such as "
        "MALFORMED_DOG_TAG or PHANTOM_CMDB_CI; empty on a source row."
    ),
    "dama_dimension": "The DAMA dimension the counted exceptions lower; empty on a source row.",
    "exception_count": (
        "How many rows of vw_data_quality_exceptions have this anomaly code and dimension."
    ),
    "unresolved_links": (
        "Cross-workspace link declarations the run could not resolve to a component."
    ),
    "ccc_control_ids": (
        "The FINOS Common Cloud Controls the finding is evidence for: those of the capability "
        "compared (drift) or of the capabilities found missing (policy); empty when none."
    ),
    "environment": "The Ardoq environment checked: production, uat, qa or development.",
    "workspace_role": (
        "The workspace role the check is about, such as architecture or servicenow; empty "
        "for a report, which belongs to no workspace."
    ),
    "check_kind": (
        "What was looked for: workspace, component_type, field, survey_field, "
        "reference_type or report."
    ),
    "name": "The name of what was looked for.",
    "status": "present, missing, ambiguous, unreachable or not_configured.",
    "required": (
        "Whether a use case needs it. A field no use case names is sent where the workspace "
        "has it and left out where it has not. Every expected report is required, also one "
        "that ARDOQ_EXPECTED_REPORTS adds and no use case names."
    ),
    "use_cases": "The IDs of the use cases that need it; empty when none does.",
    "check_position": (
        "A number of its own for each check of an envelope, from 1. Never null, so with "
        "evidence_id it is the key of a copy of the view; it says nothing of the check."
    ),
    "batch_id": "The sync run in which the rotation was observed.",
    "observed_at": "When that run started, in UTC.",
    "rotation_id": "The rotation, as fact_app_site_rotations names it.",
    "rotation_type": (
        "REGION_FAILOVER, DATACENTER_SWITCHOVER, ZONE_ROTATION or ESXI_HOST_ROTATION."
    ),
    "dog_tag_apm": "The application that moved, by its APMnnnnn.",
    "app_enterprise_entity_id": "The Business Application entity of that application.",
    "from_site": "The region or datacenter its workloads left, or stayed in for a zone or host.",
    "to_site": "The region or datacenter they became active in.",
    "from_unit": "The zone or the ESXi host they left; empty for a move between sites.",
    "to_unit": "The zone or the ESXi host they became active in; empty for a move between sites.",
    "site_kind": "REGION when a cloud source said so, DATACENTER otherwise.",
    "prior_batch_id": "The earlier run whose placement this one was compared with.",
    "active_workload_count": (
        "Workloads read active at the destination when the move was observed; one kept there "
        "while its state was unknown is not counted."
    ),
    "min_soak_hours": "The minimum soak that applied when the move was recorded.",
    "aigf_control_ids": (
        f"The FINOS AI Governance Framework mitigations, {AIGF_ID_RANGE}, the finding is "
        "evidence for; empty when none."
    ),
}

_RESILIENCY_BASE = {
    "element_id": "f.elementId",
    "provider": "f.provider",
    "resource_id": "f.resourceId",
    "capability": "f.property",
    "declared_value": "f.expected",
    "ccc_control_ids": "f.cccControlIds",
    "aigf_control_ids": "f.aigfControlIds",
}
_RESILIENCY_FIELDS: Columns = (
    ("elementId", "STRING"),
    ("provider", "STRING"),
    ("resourceId", "STRING"),
    ("property", "STRING"),
    ("expected", "STRING"),
    ("cccControlIds", "ARRAY<STRING>"),
    ("aigfControlIds", "ARRAY<STRING>"),
)
DRIFT_FINDINGS_VIEW = EvidenceView(
    VIEW_DRIFT_FINDINGS,
    "One row per drift finding of each architecture_drift envelope: declared runtime "
    "bindings compared with the discovered estate.",
    (
        *_ENVELOPE_COLUMNS,
        ("drift_kind", "STRING"),
        ("severity", "STRING"),
        ("element_id", "STRING"),
        ("provider", "STRING"),
        ("resource_id", "STRING"),
        ("resource_name", "STRING"),
        ("resource_type", "STRING"),
        ("capability", "STRING"),
        ("declared_value", "STRING"),
        ("observed_value", "STRING"),
        ("message", "STRING"),
        ("ccc_control_ids", "ARRAY<STRING>"),
        ("aigf_control_ids", "ARRAY<STRING>"),
    ),
    (
        EvidenceArray(
            (DRIFT_CATEGORY,),
            "phantom",
            (("elementId", "STRING"), ("provider", "STRING"), ("resourceId", "STRING")),
            {
                "drift_kind": "'phantom'",
                "element_id": "f.elementId",
                "provider": "f.provider",
                "resource_id": "f.resourceId",
            },
        ),
        EvidenceArray(
            (DRIFT_CATEGORY,),
            "shadow",
            (
                ("provider", "STRING"),
                ("resourceId", "STRING"),
                ("name", "STRING"),
                ("resourceType", "STRING"),
            ),
            {
                "drift_kind": "'shadow'",
                "provider": "f.provider",
                "resource_id": "f.resourceId",
                "resource_name": "f.name",
                "resource_type": "f.resourceType",
            },
        ),
        EvidenceArray(
            (DRIFT_CATEGORY,),
            "configuration",
            (
                ("elementId", "STRING"),
                ("attribute", "STRING"),
                ("declared", "STRING"),
                ("actual", "STRING"),
                ("note", "STRING"),
            ),
            {
                "drift_kind": "'configuration'",
                "element_id": "f.elementId",
                "capability": "f.attribute",
                "declared_value": "f.declared",
                "observed_value": "f.actual",
                "message": "f.note",
            },
        ),
        EvidenceArray(
            (DRIFT_CATEGORY,),
            "resiliencyDrift",
            (*_RESILIENCY_FIELDS, ("actual", "STRING"), ("severity", "STRING")),
            {
                "drift_kind": "'resiliency'",
                "severity": "f.severity",
                "observed_value": "f.actual",
                **_RESILIENCY_BASE,
            },
        ),
        EvidenceArray(
            (DRIFT_CATEGORY,),
            "resiliencyNotObservable",
            (*_RESILIENCY_FIELDS, ("reason", "STRING")),
            {"drift_kind": "'not_observable'", "message": "f.reason", **_RESILIENCY_BASE},
        ),
    ),
)
# try_cast: evidence content is JSON text, and ANSI mode fails the view on a value
# that is not a number.
_RISK_POLICY = {
    "elevated_risks": (
        "try_cast(get_json_object(e.content, '$.content.riskPolicy.elevated') AS BIGINT)"
    ),
    "exceptions_expiring_30d": (
        "try_cast(get_json_object(e.content, "
        "'$.content.riskPolicy.exceptionsExpiring30d') AS BIGINT)"
    ),
}
POLICY_VIOLATIONS_VIEW = EvidenceView(
    VIEW_POLICY_VIOLATIONS,
    "One row per unwaived policy finding, and per risk that breaks the mitigation policy, "
    "of each architecture_policy envelope a sync wrote.",
    (
        *_ENVELOPE_COLUMNS,
        ("rule", "STRING"),
        ("severity", "STRING"),
        ("element_id", "STRING"),
        ("risk_id", "STRING"),
        ("message", "STRING"),
        ("elevated_risks", "BIGINT"),
        ("exceptions_expiring_30d", "BIGINT"),
        ("ccc_control_ids", "ARRAY<STRING>"),
        ("aigf_control_ids", "ARRAY<STRING>"),
    ),
    (
        EvidenceArray(
            (POLICY_CATEGORY,),
            "violations",
            (
                ("rule", "STRING"),
                ("severity", "STRING"),
                ("message", "STRING"),
                ("elementId", "STRING"),
                ("cccControlIds", "ARRAY<STRING>"),
                ("aigfControlIds", "ARRAY<STRING>"),
            ),
            {
                "rule": "f.rule",
                "severity": "f.severity",
                "element_id": "f.elementId",
                "message": "f.message",
                "ccc_control_ids": "f.cccControlIds",
                "aigf_control_ids": "f.aigfControlIds",
                **_RISK_POLICY,
            },
        ),
        EvidenceArray(
            (POLICY_CATEGORY,),
            "riskPolicyViolations",
            (("riskId", "STRING"), ("message", "STRING")),
            {
                "rule": "'risk-mitigation'",
                "severity": "'error'",
                "risk_id": "f.riskId",
                "message": "f.message",
                **_RISK_POLICY,
            },
        ),
    ),
)
THREAT_EXPOSURES_VIEW = EvidenceView(
    VIEW_THREAT_EXPOSURES,
    "One row per component exposure of each threat_intel envelope, with the CVE and "
    "exploitation state of what it is exposed to.",
    (
        *_ENVELOPE_COLUMNS,
        ("category", "STRING"),
        ("provider", "STRING"),
        ("cve_id", "STRING"),
        ("intel_key", "STRING"),
        ("exploitation_state", "STRING"),
        ("component_id", "STRING"),
        ("match_method", "STRING"),
        ("matched_on", "STRING"),
    ),
    (
        EvidenceArray(
            THREAT_CATEGORIES,
            "exposures",
            (
                ("component", "STRING"),
                ("intel", "STRING"),
                ("match", "STRING"),
                ("matchedOn", "STRING"),
            ),
            {
                "category": "e.category",
                "provider": _intel_object("provider"),
                "cve_id": _intel_object("cveId"),
                "intel_key": "f.intel",
                "exploitation_state": f"{_intel_object('attributes')}['exploitation_state']",
                "component_id": "f.component",
                "match_method": "f.match",
                "matched_on": "f.matchedOn",
            },
            envelope_select={"intel_objects": _INTEL_OBJECTS_SQL},
        ),
    ),
)
_DIMENSION_PCTS = (
    "completeness_pct",
    "validity_pct",
    "uniqueness_pct",
    "consistency_pct",
    "accuracy_pct",
    "timeliness_pct",
    "overall_dq_score",
)
DATA_QUALITY_VIEW = EvidenceView(
    VIEW_DATA_QUALITY,
    "One row per source of each data_quality envelope a sync wrote (how complete the nodes "
    "it pushed to Ardoq were) and of each canonical_data_quality envelope Task 5 signed (the "
    "six dimensions of the canonical model, and its exceptions by anomaly code and "
    "dimension).",
    (
        *_ENVELOPE_COLUMNS,
        ("category", "STRING"),
        ("source_id", "STRING"),
        ("scored_nodes", "BIGINT"),
        ("average_score", "DOUBLE"),
        ("complete_nodes", "BIGINT"),
        ("incomplete_nodes", "BIGINT"),
        ("critical_gap_nodes", "BIGINT"),
        ("missing_owner_count", "BIGINT"),
        ("unclassified_sensitivity_count", "BIGINT"),
        ("unresolved_links", "BIGINT"),
        ("active_entities", "BIGINT"),
        ("defaulted_entities", "BIGINT"),
        ("quarantined_records", "BIGINT"),
        *((name, "DOUBLE") for name in _DIMENSION_PCTS),
        ("anomaly_code", "STRING"),
        ("dama_dimension", "STRING"),
        ("exception_count", "BIGINT"),
    ),
    (
        EvidenceArray(
            (DATA_QUALITY_CATEGORY,),
            "sources",
            (
                ("source", "STRING"),
                ("scoredNodes", "BIGINT"),
                ("averageScore", "DOUBLE"),
                ("completeNodes", "BIGINT"),
                ("incompleteNodes", "BIGINT"),
                ("criticalGapNodes", "BIGINT"),
                ("missingOwner", "BIGINT"),
                ("unclassifiedSensitivity", "BIGINT"),
            ),
            {
                "category": "e.category",
                "source_id": "f.source",
                "scored_nodes": "f.scoredNodes",
                "average_score": "f.averageScore",
                "complete_nodes": "f.completeNodes",
                "incomplete_nodes": "f.incompleteNodes",
                "critical_gap_nodes": "f.criticalGapNodes",
                "missing_owner_count": "f.missingOwner",
                "unclassified_sensitivity_count": "f.unclassifiedSensitivity",
                "unresolved_links": (
                    "try_cast(get_json_object(e.content, '$.content.unresolvedLinks') AS BIGINT)"
                ),
            },
        ),
        EvidenceArray(
            (CANONICAL_DATA_QUALITY_CATEGORY,),
            "sources",
            (
                ("source_system", "STRING"),
                ("active_entities", "BIGINT"),
                ("missing_owner_entities", "BIGINT"),
                ("unclassified_entities", "BIGINT"),
                ("defaulted_entities", "BIGINT"),
                ("quarantined_records", "BIGINT"),
                *((name, "DOUBLE") for name in _DIMENSION_PCTS),
            ),
            {
                "category": "e.category",
                "source_id": "f.source_system",
                "missing_owner_count": "f.missing_owner_entities",
                "unclassified_sensitivity_count": "f.unclassified_entities",
                "active_entities": "f.active_entities",
                "defaulted_entities": "f.defaulted_entities",
                "quarantined_records": "f.quarantined_records",
                **{name: f"f.{name}" for name in _DIMENSION_PCTS},
            },
        ),
        # One row per anomaly code and dimension of vw_data_quality_exceptions (ADR 0023).
        EvidenceArray(
            (CANONICAL_DATA_QUALITY_CATEGORY,),
            "exceptions",
            (
                ("anomaly_code", "STRING"),
                ("dama_dimension", "STRING"),
                ("count", "BIGINT"),
            ),
            {
                "category": "e.category",
                "anomaly_code": "f.anomaly_code",
                "dama_dimension": "f.dama_dimension",
                "exception_count": "f.count",
            },
        ),
    ),
)
# One row per check of each readiness envelope (ADR 0031). The read-only API and
# the MCP tool read the latest envelope's rows through it.
ARDOQ_READINESS_VIEW = EvidenceView(
    VIEW_ARDOQ_READINESS,
    "One row per check of each ardoq_readiness envelope: whether an Ardoq environment has "
    "a workspace, component type, field, survey field, reference type or report that the "
    "use-case blueprint asks for.",
    (
        *_ENVELOPE_COLUMNS,
        ("environment", "STRING"),
        ("workspace_role", "STRING"),
        ("check_kind", "STRING"),
        ("name", "STRING"),
        ("status", "STRING"),
        ("required", "BOOLEAN"),
        ("use_cases", "ARRAY<STRING>"),
        ("message", "STRING"),
        ("check_position", "INT"),
    ),
    (
        EvidenceArray(
            (ARDOQ_READINESS_CATEGORY,),
            "checks",
            (
                ("environment", "STRING"),
                ("workspace_role", "STRING"),
                ("kind", "STRING"),
                ("name", "STRING"),
                ("status", "STRING"),
                ("required", "BOOLEAN"),
                ("use_cases", "ARRAY<STRING>"),
                ("message", "STRING"),
            ),
            {
                "environment": "f.environment",
                "workspace_role": "f.workspace_role",
                "check_kind": "f.kind",
                "name": "f.name",
                "status": "f.status",
                "required": "f.required",
                "use_cases": "f.use_cases",
                "message": "f.message",
                # A number of its own for each check of an envelope. Any of a
                # check's own fields may be null and two checks may be alike, so
                # with the envelope's ID it is the one key a copy of the view
                # can have (ADR 0057).
                "check_position": (
                    "row_number() OVER (PARTITION BY e.evidence_id ORDER BY f.environment, "
                    "f.workspace_role, f.kind, f.name, f.status, f.message)"
                ),
            },
        ),
    ),
)
_ROTATION_FIELDS: Columns = (
    ("rotation_id", "STRING"),
    ("rotation_type", "STRING"),
    ("dog_tag_apm", "STRING"),
    ("app_enterprise_entity_id", "STRING"),
    ("from_site", "STRING"),
    ("to_site", "STRING"),
    ("from_unit", "STRING"),
    ("to_unit", "STRING"),
    ("site_kind", "STRING"),
    ("prior_batch_id", "STRING"),
    ("active_workload_count", "BIGINT"),
    ("min_soak_hours", "BIGINT"),
)
# One row per move of each site_rotation envelope (ADR 0033): the signed copy of
# what fact_app_site_rotations holds, for whoever checks the ledger against it.
SITE_ROTATIONS_VIEW = EvidenceView(
    VIEW_SITE_ROTATIONS,
    "One row per rotation of each site_rotation envelope: an application that moved "
    "between sites, zones or ESXi hosts, as Task 5 of the canonical model signed it "
    "before writing its ledger row.",
    (
        *_ENVELOPE_COLUMNS,
        ("batch_id", "STRING"),
        ("observed_at", "TIMESTAMP"),
        *_ROTATION_FIELDS,
    ),
    (
        EvidenceArray(
            (SITE_ROTATION_CATEGORY,),
            "rotations",
            _ROTATION_FIELDS,
            {
                "batch_id": "get_json_object(e.content, '$.content.batch_id')",
                "observed_at": (
                    "try_to_timestamp(get_json_object(e.content, '$.content.observed_at'))"
                ),
                **{name: f"f.{name}" for name, _ in _ROTATION_FIELDS},
            },
        ),
    ),
)
EVIDENCE_VIEWS: Tuple[EvidenceView, ...] = (
    DRIFT_FINDINGS_VIEW,
    POLICY_VIOLATIONS_VIEW,
    THREAT_EXPOSURES_VIEW,
    DATA_QUALITY_VIEW,
    ARDOQ_READINESS_VIEW,
    SITE_ROTATIONS_VIEW,
)
