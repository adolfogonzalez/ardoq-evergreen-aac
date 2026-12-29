"""Seeded rows of the review pack's sections (ADR 0078), for development and
tests: one application, ``APM00042``, with an answer, a gap or nothing in each
part, so a pack built from them shows every state a section can be in. A
section not named here holds no row.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping

SEEDED_KEY = "APM00042"
SEEDED_APPLICATION = "ENT-customer-platform"
_PART = "ENT-customer-api"
_RISK = "ENT-risk-0301"
_THREAT = "ENT-threat-0401"
_BATCH = "20261201T000000Z-0123abcd"
_READ_AT = datetime(2026, 12, 1, tzinfo=timezone.utc)
# The envelope of the policy results: its ID and the hash of its content.
_DIGEST = "5f2d" * 16
_EVIDENCE = f"20261201T000000000000Z_{_DIGEST[:12]}"
# Each area of a review with the status the seeded data gives it.
_AREAS: Mapping[str, str] = {
    "composition": "Answered",
    "technology": "Partly answered",
    "infrastructure": "Answered",
    "exposure": "None found",
    "data flows": "Not reported",
    "ownership": "Answered",
    "recovery targets": "Not reported",
    "cost": "Not read",
    "policy findings": "Answered",
    "drift findings": "Not read",
    "decisions": "Partly answered",
    "scorecard": "Partly answered",
    "product capabilities": "Partly answered",
}


def _coverage() -> List[Dict[str, Any]]:
    return [
        {
            "application_enterprise_entity_id": SEEDED_APPLICATION,
            "application_key": SEEDED_KEY,
            "review_area": area,
            "coverage_status": status,
            "answered_by": ["ArchitectureAsCode"] if status == "Answered" else [],
            "not_reported": [area] if status in ("Not reported", "Partly answered") else [],
            "not_read": ["every source of the area"] if status == "Not read" else [],
            "sources_read": [] if status == "Not read" else ["ArchitectureAsCode", "AWS"],
            "sources_not_read": [],
            "oldest_read_at": None if status == "Not read" else _READ_AT,
            "data_age_days": None if status == "Not read" else 0,
            "ardoq_publishing": "Not reported",
        }
        for area, status in _AREAS.items()
    ]


def _technology(where: str, basis: str, source: str, version: str, differs: str) -> Dict[str, Any]:
    return {
        "application_enterprise_entity_id": SEEDED_APPLICATION,
        "application_key": SEEDED_KEY,
        "application_attribution": "Attributed",
        "element_enterprise_entity_id": _PART,
        "technology": "PostgreSQL",
        "technology_kind": "database engine",
        "technology_version": version,
        "where_found": where,
        "basis": basis,
        "source_system": source,
        "version_comparison": "DIFFERS",
        "differs_from": differs,
        "catalogue_status": "approved",
        "batch_id": _BATCH,
    }


def _risk_link() -> Dict[str, Any]:
    return {
        "relationship_id": "REL-0301",
        "relationship_type": "Connects",
        "source_enterprise_entity_id": _RISK,
        "target_enterprise_entity_id": _PART,
        "contributing_sources": ["ArchitectureAsCode"],
        "first_seen_at": _READ_AT,
        "last_seen_batch_id": _BATCH,
    }


def _risk() -> Dict[str, Any]:
    return {
        "enterprise_entity_id": _RISK,
        "current_record_status": "ACTIVE",
        "canonical_name": "RISK-0301 Customer data leaves the region",
        "entity_type": "risk",
        "owner_email": None,
        "contributing_sources": ["ArchitectureAsCode"],
        "_attr_provenance": {
            "canonical_name": "ArchitectureAsCode",
            "inherent_risk_score": "ArchitectureAsCode",
        },
    }


def _threat_link() -> Dict[str, Any]:
    return {
        "relationship_id": "REL-0401",
        "relationship_type": "CONTAINS",
        "source_enterprise_entity_id": _PART,
        "target_enterprise_entity_id": _THREAT,
        "contributing_sources": ["IriusRisk"],
        "first_seen_at": _READ_AT,
        "last_seen_batch_id": _BATCH,
    }


def _evaluation(engine: str, status: str, reason: Any, found: Any) -> Dict[str, Any]:
    evaluated = status == "Evaluated"
    return {
        "evaluation_engine": engine,
        "evaluation_status": status,
        "evaluation_reason": reason,
        "evaluation_scope": "9 of 9 rules applied" if evaluated else None,
        "rules_applied": 9 if evaluated else None,
        "evaluated_at": _READ_AT if evaluated else None,
        "findings_in_evidence": found,
        "findings_listed": found,
        "findings_tied": found,
        "findings_untied": 0 if evaluated else None,
        "evidence_id": _EVIDENCE if evaluated else None,
        "evidence_sha256": _DIGEST if evaluated else None,
        "evidence_signed": "Yes" if evaluated else None,
        "source_system": "ArchitectureAsCode",
        "batch_id": _BATCH,
    }


def _architecture_findings() -> Dict[str, List[Dict[str, Any]]]:
    """A violation of a policy on a design element, the results of the policy
    engine, and a drift comparison that was not read (ADR 0079)."""
    return {
        "architecture_evaluations": [
            _evaluation(
                "drift", "Not read", "No evidence of a drift comparison has been written", None
            ),
            _evaluation("policy", "Evaluated", None, 1),
        ],
        "policy_findings": [
            {
                "application_enterprise_entity_id": SEEDED_APPLICATION,
                "application_key": SEEDED_KEY,
                "finding_tie": "Tied",
                "untied_reason": None,
                "finding_id": "architecture-as-code-_finding-0123456789abcdef",
                "finding_engine": "policy",
                "finding_kind": "encryption-at-rest",
                "finding_on": "design element",
                "subject_enterprise_entity_id": _PART,
                "element_id": "customer-api",
                "risk_id": None,
                "provider": None,
                "resource_type": None,
                "severity": "high",
                "finding_status": "Open",
                "waived_until": None,
                "basis": "declared",
                "finding_detail": "The element stores data and declares no encryption at rest.",
                "source_system": "ArchitectureAsCode",
                "batch_id": _BATCH,
                "evaluated_at": _READ_AT,
                "evidence_id": _EVIDENCE,
                "evidence_sha256": _DIGEST,
            }
        ],
    }


def _decisions() -> Dict[str, List[Dict[str, Any]]]:
    """A decision file of the design that governs the application, and one that
    names nothing (ADR 0084)."""
    row: Dict[str, Any] = {
        "application_enterprise_entity_id": SEEDED_APPLICATION,
        "application_key": SEEDED_KEY,
        "decision_tie": "Governs the application",
        "governed_enterprise_entity_id": SEEDED_APPLICATION,
        "governed_class": "Business Application",
        "governed_name": None,
        "untied_reason": None,
        "decision_enterprise_entity_id": "ENT-decision-0001",
        "decision_number": "0001",
        "decision_title": "Keep customer data in one region",
        "decision_state": "Accepted",
        "decision_version": None,
        "newer_version": None,
        "newer_version_state": None,
        "document_state": None,
        "decision_category": None,
        "owner_email": None,
        "decision_address": None,
        "decision_file": "09-decisions/adr-0001.md",
        "changed_at": None,
        "targets_not_found": None,
        "targets_not_found_list": None,
        "basis": "declared",
        "source_system": "ArchitectureAsCode",
        "batch_id": _BATCH,
    }
    untied: Dict[str, Any] = {
        **row,
        "application_enterprise_entity_id": None,
        "application_key": None,
        "decision_tie": "Tied to no application",
        "governed_enterprise_entity_id": None,
        "governed_class": None,
        "untied_reason": "The decision names nothing it governs",
        "decision_enterprise_entity_id": "ENT-decision-0002",
        "decision_number": "0002",
        "decision_title": "Record decisions beside the design",
        "decision_file": "09-decisions/adr-0002.md",
    }
    return {"decisions": [row], "untied_decisions": [untied]}


def _scorecard() -> Dict[str, List[Dict[str, Any]]]:
    """A scorecard with a pillar nothing could judge, the rule the application
    fails, and a service whose capabilities nobody looked for (ADR 0090)."""
    scored: Dict[str, Any] = {
        "application_enterprise_entity_id": SEEDED_APPLICATION,
        "application_key": SEEDED_KEY,
        "scorecard_tie": "Tied",
    }
    read_in: Dict[str, Any] = {
        "basis": "computed",
        "source_system": "ArchitectureScorecard",
        "batch_id": _BATCH,
    }
    card: Dict[str, Any] = {
        **scored,
        "waf_reliability_score": 0,
        "waf_security_score": 100,
        "waf_cost_optimization_score": 100,
        "waf_operational_excellence_score": 100,
        "waf_performance_efficiency_score": None,
        "waf_overall_score": 75,
        "nist_prevent_or_avoid_score": 100,
        "nist_prepare_score": None,
        "nist_continue_score": 0,
        "nist_constrain_score": 100,
        "nist_reconstitute_score": 0,
        "nist_understand_score": 100,
        "nist_transform_score": None,
        "nist_re_architect_score": None,
        "nist_overall_score": 60,
        "waf_pillars_not_assessed": ["Performance Efficiency"],
        "nist_objectives_not_assessed": ["Prepare", "Transform", "Re-Architect"],
        "nist_techniques_evidenced": ["Privilege Restriction"],
        "rules_passed": 3,
        "rules_failed": 1,
        "rules_not_assessed": 12,
        "assessed_percent": 25,
        "resources_scored": 1,
        "scored_at": "2026-12-01T00:00:00Z",
        **read_in,
    }
    failed: Dict[str, Any] = {
        **scored,
        "rule_id": "REL-01",
        "rule_title": "REL-01 Each kind of running resource spans more than one zone",
        "waf_pillar": "Reliability",
        "nist_technique": "Redundancy",
        "nist_objectives": ["Continue", "Reconstitute"],
        "rule_weight": 3,
        "failing_resources": 1,
        "assessed_resources": 1,
        "failing_sample": "customer-api",
        "remediation": "Run each kind of resource in at least two availability zones.",
        **read_in,
    }
    capability: Dict[str, Any] = {
        "application_enterprise_entity_id": SEEDED_APPLICATION,
        "application_key": SEEDED_KEY,
        "provider": "AWS",
        "resource_type": "aws-ecs-service",
        "capability": None,
        "capability_state": "Not looked for",
        "resources_in_use": 0,
        "resources_not_in_use": 0,
        "resources_not_looked_for": 1,
        "resources_without": None,
        "basis": "observed",
        "batch_id": _BATCH,
    }
    return {
        "scorecard": [card],
        "scorecard_findings": [failed],
        "product_capabilities": [capability],
    }


def _findings() -> Dict[str, List[Dict[str, Any]]]:
    """The rows of the sections found by IDs: a finding on a design element,
    a risk tied to it, a threat of the threat model of the element, and the
    score of the application."""
    return {
        "entity_findings": [
            {
                "exception_id": "DQX-0001",
                "run_id": _BATCH,
                "dama_dimension": "completeness",
                "severity": "MEDIUM",
                "anomaly_code": "CRITICAL_COMPLETENESS_GAP",
                "source_system": "ArchitectureAsCode",
                "source_record_id": "architecture-as-code-customer-api",
                "enterprise_entity_id": _PART,
                "canonical_name": "Customer API",
                "dog_tag": None,
                "field_name": "owner_email",
                "issue_summary": "A field the model needs is not filled.",
                "remediation_action": "Fill the field in the source.",
            }
        ],
        "risks_of_estate": [_risk()],
        "declared_risks": [_risk()],
        "risk_links": [_risk_link()],
        "contained_by_elements": [_threat_link()],
        "threat_model": [
            {
                "enterprise_entity_id": _THREAT,
                "current_record_status": "ACTIVE",
                "canonical_name": "Customer records are read through an unauthenticated route",
                "entity_type": "iriusriskthreat",
                "contributing_sources": ["IriusRisk"],
                "_attr_provenance": {"canonical_name": "IriusRisk"},
            }
        ],
        "threat_model_links": [_threat_link()],
        "risk_scores": [
            {
                "enterprise_entity_id": SEEDED_APPLICATION,
                "canonical_name": "Customer Platform",
                "entity_type": "businessapplication",
                "inherent_risk_score": 12,
                "exploitation_state": None,
                "vr_remediation_status": None,
                "vr_open_vit_count": None,
                "vr_critical_vit_count": None,
                "vr_overdue_sla_count": None,
                "vr_max_risk_score": None,
            },
            {
                "enterprise_entity_id": _RISK,
                "canonical_name": "RISK-0301 Customer data leaves the region",
                "entity_type": "risk",
                "inherent_risk_score": 16,
                "exploitation_state": None,
                "vr_remediation_status": None,
                "vr_open_vit_count": None,
                "vr_critical_vit_count": None,
                "vr_overdue_sla_count": None,
                "vr_max_risk_score": None,
            },
        ],
    }


def seeded_sections() -> Dict[str, List[Dict[str, Any]]]:
    """The rows of each seeded section, by the section's name."""
    return {
        **_findings(),
        **_architecture_findings(),
        **_decisions(),
        **_scorecard(),
        "review_coverage": _coverage(),
        "application": [
            {
                "enterprise_entity_id": SEEDED_APPLICATION,
                "current_record_status": "ACTIVE",
                "canonical_name": "Customer Platform",
                "entity_type": "BusinessApplication",
                "csdm_class": "Business Application",
                "owner_email": "platform@example.com",
                "application_criticality": "HIGH",
                "data_sensitivity": "CONFIDENTIAL",
                "dog_tag_apm": SEEDED_KEY,
                "contributing_sources": ["ServiceNow", "ArchitectureAsCode"],
                "_attr_provenance": {
                    "canonical_name": "ServiceNow",
                    "owner_email": "ArchitectureAsCode",
                },
            }
        ],
        "sources": [
            {
                "source_system": source,
                "read_status": "Read",
                "last_read_batch_id": _BATCH,
                "last_read_at": _READ_AT,
                "data_age_days": 0,
                "records_read": records,
                "running_resources": running,
                "resources_without_application_key": 0,
            }
            for source, records, running in (("ArchitectureAsCode", 2, 0), ("AWS", 1, 1))
        ],
        "components": [
            {
                "application_enterprise_entity_id": SEEDED_APPLICATION,
                "application_key": SEEDED_KEY,
                "application_attribution": "Attributed",
                "element_enterprise_entity_id": _PART,
                "parent_enterprise_entity_id": SEEDED_APPLICATION,
                "c4_level": "Container",
                "entity_type": "Container",
                "containment_depth": 1,
                "basis": "declared",
                "contributing_sources": ["ArchitectureAsCode", "AWS"],
                "last_seen_batch_id": _BATCH,
            }
        ],
        "technologies": [
            _technology(
                "declared", "declared", "ArchitectureAsCode", "16.4", "15 (cloud service, AWS)"
            ),
            _technology("cloud service", "discovered", "AWS", "15", "16.4 (declared)"),
        ],
        "hosting_and_exposure": [
            {
                "application_enterprise_entity_id": SEEDED_APPLICATION,
                "hosting_status": "Found",
                "hosting_sources_read": ["AWS"],
                "running_resources": 1,
                "declared_resources": 0,
                "providers": ["AWS"],
                "regions": ["eu-west-1"],
                "exposure_status": "None found",
                "exposed_resources": 0,
                "none_found_resources": 1,
                "not_reported_resources": 0,
                "not_read_resources": 0,
                "exposure_reasons": [],
                "evidence_words": [],
                "basis": "observed",
                "contributing_sources": ["AWS"],
                "last_seen_batch_id": _BATCH,
            }
        ],
        "hosting": [
            {
                "application_enterprise_entity_id": SEEDED_APPLICATION,
                "hosted_enterprise_entity_id": SEEDED_APPLICATION,
                "resource_enterprise_entity_id": _PART,
                "hosting_relation": "SUPPORTED_BY",
                "basis": "observed",
                "resource_type": "aws-ecs-service",
                "provider": "AWS",
                "account_scope_kind": "Account",
                "account_scope": "Not reported",
                "region": "eu-west-1",
                "contributing_sources": ["AWS"],
                "last_seen_batch_id": _BATCH,
            }
        ],
        "impact_summary": [
            {
                "application_enterprise_entity_id": SEEDED_APPLICATION,
                "application_key": SEEDED_KEY,
                "impact_status": "Not read",
                "directly_affected": 0,
                "indirectly_affected": 0,
                "possibly_affected": 0,
                "applications_affected": 0,
                "applications_possibly_affected": 0,
                "criticalities_affected": [],
                "walk_status": "Walked without a source of dependencies",
                "sources_read": [],
                "sources_not_read": ["ServiceNow"],
                "basis": None,
                "last_seen_batch_id": None,
            }
        ],
    }
