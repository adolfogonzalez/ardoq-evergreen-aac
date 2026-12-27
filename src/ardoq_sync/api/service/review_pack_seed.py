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
