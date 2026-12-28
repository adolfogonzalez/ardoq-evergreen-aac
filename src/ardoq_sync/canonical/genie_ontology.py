"""Governed metric views and the Databricks Genie ontology of the canonical model.

Genie answers questions in plain words with SQL over Unity Catalog. It answers
well when it is told which objects are certified, what their columns mean, which
words name which values, how the objects join and which measures are governed.
This module states all of that once, from the same declarations the platform
publishes:

- The governed metric views (``ardoq_sync.canonical.genie_metric_views``).
- ``build_genie_ontology_spec``: the certified objects, the vocabulary (C4 levels,
  the canonical model's entity classes, drift kinds and exploitation states, each
  with its synonyms and the filter it means), the join graph and the SQL
  guardrails, and one Genie space per persona (Architecture Review Board, product
  owners, business owners, the C-suite) as the ``serialized_space`` (version 2)
  that ``databricks genie create-space`` takes, with the grants its readers need.

Nothing here calls Databricks: ``python -m ardoq_sync.canonical.genie_ontology``
prints the specification, a persona's space or a metric view's YAML, for an
operator to create the spaces with.
"""

import argparse
import hashlib
import json
import sys
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from ardoq_sync.canonical.application_build_views import (
    APPLICATION_BUILD_SHARED_VIEWS,
    VIEW_APPLICATION_BUILD_COVERAGE_CURRENT,
    VIEW_APPLICATION_COMPONENTS_CURRENT,
    VIEW_APPLICATION_INTERFACES_CURRENT,
    VIEW_APPLICATION_REPOSITORIES_CURRENT,
    VIEW_APPLICATION_TECHNOLOGIES_CURRENT,
)
from ardoq_sync.canonical.application_build_views import (
    VIEW_SEMANTICS as APPLICATION_BUILD_VIEW_SEMANTICS,
)
from ardoq_sync.canonical.classification import CLASS_RULES, PERSON, SOFTWARE_SYSTEM
from ardoq_sync.canonical.data_flow_views import (
    DATA_FLOW_SHARED_VIEWS,
    VIEW_APPLICATION_DATA_FLOWS_CURRENT,
    VIEW_APPLICATION_FLOW_COVERAGE_CURRENT,
    VIEW_PERMITTED_ACCESS_CURRENT,
)
from ardoq_sync.canonical.data_flow_views import VIEW_SEMANTICS as DATA_FLOW_VIEW_SEMANTICS
from ardoq_sync.canonical.data_quality import (
    DATA_QUALITY_VIEW_SEMANTICS,
    DATA_QUALITY_VIEWS,
    METRIC_VIEW_DATA_QUALITY,
    VIEW_DQ_DIMENSIONS,
    VIEW_DQ_QUARANTINE,
    VIEW_DQ_SCORECARD,
)
from ardoq_sync.canonical.dq_exceptions import VIEW_DQ_EXCEPTIONS
from ardoq_sync.canonical.finops import VIEW_FINOPS_CURRENT
from ardoq_sync.canonical.genie_metric_views import (
    METRIC_VIEW_AI_GOVERNANCE,
    METRIC_VIEW_CONFORMANCE,
    METRIC_VIEW_ESTATE_HEALTH,
    METRIC_VIEW_FINOPS,
    METRIC_VIEW_IT_ASSET_LIFECYCLE,
    METRIC_VIEW_RISK_POSTURE,
    METRIC_VIEW_SITE_ROTATION,
    METRIC_VIEW_VR_EXPOSURE,
    METRIC_VIEWS,
    canonical_metric_views,
)
from ardoq_sync.canonical.gold_reconciliation import (
    VIEW_ENTITY_CURRENT,
    VIEW_EXPOSURES_CURRENT,
    VIEW_RELATIONSHIPS_CURRENT,
    VIEW_SEMANTICS,
)
from ardoq_sync.canonical.hosting_exposure_views import (
    HOSTING_EXPOSURE_SHARED_VIEWS,
    VIEW_APPLICATION_HOSTING_EXPOSURE_CURRENT,
    VIEW_HOSTING_LINKS_CURRENT,
)
from ardoq_sync.canonical.hosting_exposure_views import (
    VIEW_SEMANTICS as HOSTING_EXPOSURE_VIEW_SEMANTICS,
)
from ardoq_sync.canonical.impact_coverage_views import (
    IMPACT_COVERAGE_BOARD_VIEWS,
    VIEW_IMPACT_CURRENT,
    VIEW_RECOVERY_OBJECTIVES_CURRENT,
    VIEW_REVIEW_COVERAGE_CURRENT,
)
from ardoq_sync.canonical.impact_coverage_views import (
    VIEW_SEMANTICS as IMPACT_COVERAGE_VIEW_SEMANTICS,
)
from ardoq_sync.canonical.layout import ACTIVE, CanonicalSchemas
from ardoq_sync.canonical.site_rotation import VIEW_SEMANTICS as ROTATION_VIEW_SEMANTICS
from ardoq_sync.canonical.site_rotation_views import (
    ROTATION_VIEWS,
    VIEW_COMPLIANCE,
    VIEW_ROTATIONS_CURRENT,
)
from ardoq_sync.csdm import (
    AI_APPLICATION,
    AI_DIGITAL_ASSET,
    AI_FUNCTION,
    AI_PRODUCT_MODEL,
    APPLICATION_SERVICE,
    ARCHITECTURE_DECISION,
    BUSINESS_APPLICATION,
    BUSINESS_CAPABILITY,
    BUSINESS_SERVICE,
    BUSINESS_SERVICE_OFFERING,
    CSDM_CLASSES,
    CSDM_DOMAINS,
    HARDWARE_ASSET,
    HARDWARE_PRODUCT_MODEL,
    INFORMATION_OBJECT,
    INFRASTRUCTURE_CI,
    SAAS_SUBSCRIPTION,
    SDLC_COMPONENT,
    SOFTWARE_ENTITLEMENT,
    TECHNICAL_SERVICE,
    TECHNICAL_SERVICE_OFFERING,
    TECHNOLOGY_PRODUCT_MODEL,
    VALUE_STREAM,
    VALUE_STREAM_STAGE,
)
from ardoq_sync.models import C4Level
from ardoq_sync.read_surface import (
    METRIC_VIEW_SYNC_SLO,
    TABLE_ENVIRONMENTS,
    TABLE_RUN_RESULTS,
    VIEW_DRIFT_FINDINGS,
    VIEW_ENVIRONMENTS,
    VIEW_POLICY_VIOLATIONS,
    VIEW_RUN_RESULTS,
    VIEW_THREAT_EXPOSURES,
)
from ardoq_sync.store.evidence_views import EVIDENCE_VIEWS
from ardoq_sync.store.read_model_tables import TABLES, platform_sync_slo, view_semantics
from ardoq_sync.store.uc_semantics import MetricView, Relation, checked_name
from ardoq_sync.utils.exceptions import ConfigurationError

ONTOLOGY_VERSION = 1
SERIALIZED_SPACE_VERSION = 2
# serialized_space holds at most 30 data sources, fewer than the 50 objects a space
# can hold through the UI. It takes one text instruction, of strings of at most
# 25,000 characters each ("Use the Genie Agents API", size and length limits, in
# the Azure Databricks documentation). The bound below is this module's own and
# far under that: the same documentation asks for instructions that are few and
# concise, and counts their tokens against the space.
MAX_SPACE_TABLES = 30
MAX_TEXT_INSTRUCTIONS = 3000

PERSONA_ARB = "arb"
PERSONA_PRODUCT_OWNER = "product_owner"
PERSONA_BUSINESS_OWNER = "business_owner"
PERSONA_C_SUITE = "c_suite"
PERSONAS: Tuple[str, ...] = (
    PERSONA_ARB,
    PERSONA_PRODUCT_OWNER,
    PERSONA_BUSINESS_OWNER,
    PERSONA_C_SUITE,
)


def _in(values: Sequence[str]) -> str:
    return ", ".join(f"'{value}'" for value in values)


# --- Vocabulary --------------------------------------------------------------

C4_SYNONYMS: Mapping[str, Tuple[str, ...]] = {
    C4Level.CONTEXT.value: ("software system", "system", "system context"),
    C4Level.CONTAINER.value: ("application", "service", "deployable unit"),
    C4Level.COMPONENT.value: ("module", "component"),
    C4Level.CODE.value: ("code element", "class"),
    C4Level.DEPLOYMENT_NODE.value: ("deployment node", "hosting environment", "runtime platform"),
    C4Level.INFRASTRUCTURE_NODE.value: ("infrastructure node", "infrastructure", "server"),
}
DRIFT_SYNONYMS: Mapping[str, Tuple[str, ...]] = {
    "phantom": ("phantom resource", "declared but missing", "ghost resource"),
    "shadow": ("shadow resource", "undeclared resource", "unmanaged infrastructure"),
    "configuration": ("configuration drift", "misconfiguration"),
    "resiliency": ("resiliency drift", "resiliency gap"),
    "not_observable": ("not observable", "unverifiable"),
}
# CSDM 5.0 (ADR 0022): the words that name each class and domain.
CSDM_SYNONYMS: Mapping[str, Tuple[str, ...]] = {
    BUSINESS_CAPABILITY: ("capability", "business capability"),
    BUSINESS_APPLICATION: ("business application", "application portfolio", "APM application"),
    INFORMATION_OBJECT: ("information object", "data object"),
    SDLC_COMPONENT: ("SDLC component", "code repository", "build component"),
    APPLICATION_SERVICE: ("application service", "running application"),
    TECHNICAL_SERVICE: ("technical service", "platform service"),
    TECHNICAL_SERVICE_OFFERING: ("technical service offering", "platform offering"),
    BUSINESS_SERVICE: ("business service",),
    BUSINESS_SERVICE_OFFERING: ("business service offering", "service offering"),
    TECHNOLOGY_PRODUCT_MODEL: ("technology product", "product model", "TRM product"),
    INFRASTRUCTURE_CI: ("infrastructure CI", "configuration item", "CI"),
    AI_PRODUCT_MODEL: ("AI product model", "AI model", "foundation model"),
    AI_DIGITAL_ASSET: ("AI digital asset", "AI asset", "AI system"),
    AI_FUNCTION: ("AI function", "external AI", "AI service"),
    AI_APPLICATION: ("AI application", "self-hosted AI"),
    HARDWARE_PRODUCT_MODEL: ("hardware model", "hardware product model"),
    HARDWARE_ASSET: ("hardware asset", "physical asset"),
    SOFTWARE_ENTITLEMENT: ("software entitlement", "software licence", "license entitlement"),
    SAAS_SUBSCRIPTION: ("SaaS subscription", "software subscription"),
    VALUE_STREAM: ("value stream", "end-to-end value stream"),
    VALUE_STREAM_STAGE: ("value stream stage", "value stage"),
    ARCHITECTURE_DECISION: ("architecture decision", "ADR", "decision record"),
}
CSDM_DOMAIN_SYNONYMS: Mapping[str, Tuple[str, ...]] = {
    "Foundation": ("foundation data",),
    "Design and Planning": ("design and planning", "portfolio planning"),
    "Build and Integration": ("build and integration", "delivery pipeline"),
    "Service Delivery": ("service delivery", "operations"),
    "Service Consumption": ("service consumption", "service catalog"),
}
EXPLOITATION_SYNONYMS: Mapping[str, Tuple[str, ...]] = {
    "Wide": ("widely exploited", "exploited in the wild", "mass exploitation"),
    "Confirmed": ("actively exploited", "confirmed exploitation"),
    "Suspected": ("suspected exploitation", "possibly exploited"),
    "Reported": ("reported exploitation",),
}


def entity_class_filters() -> Dict[str, str]:
    """Each entity class the Gold views can tell apart, as a filter over
    ``vw_canonical_entity_current``: by C4 level or by cleansed type, as the
    classification rules decide it. Classes that only a tree depth or a record ID
    tells apart (cloud accounts and groupings) are left out. A person of a design
    stands at the C4 level of the systems and has no CSDM class, which every system
    has: that tells the two apart, whichever source draws them."""
    terms: Dict[str, List[str]] = {}
    view = VIEW_ENTITY_CURRENT
    for rules in CLASS_RULES.values():
        for rule in rules:
            if rule.entity_class == PERSON:
                term = f"{view}.c4_level IS NOT NULL AND {view}.csdm_class IS NULL"
            elif rule.entity_class == SOFTWARE_SYSTEM and rule.c4_level:
                term = f"{view}.c4_level = '{rule.c4_level}' AND {view}.csdm_class IS NOT NULL"
            elif rule.c4_level:
                term = f"{view}.c4_level = '{rule.c4_level}'"
            elif rule.types:
                term = f"{view}.entity_type IN ({_in(rule.types)})"
            else:
                continue
            terms.setdefault(rule.entity_class, [])
            if term not in terms[rule.entity_class]:
                terms[rule.entity_class].append(term)
    return {
        entity_class: " OR ".join(f"({term})" for term in parts) if len(parts) > 1 else parts[0]
        for entity_class, parts in sorted(terms.items())
    }


def _humanized(code: str) -> str:
    return code.replace("_", " ").lower()


# --- Specification -----------------------------------------------------------


def _identifier(relation: Relation) -> str:
    return f"{relation.catalog}.{relation.schema}.{relation.name}"


def _id(*parts: str) -> str:
    """A stable 32-hex ID, as serialized_space requires, from what the item says."""
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()[:32]


class _Objects:
    """The certified relations of one deployment, by name."""

    def __init__(self, catalog: str, schemas: CanonicalSchemas, read_schema: str) -> None:
        self.catalog = checked_name(catalog)
        self.read_schema = checked_name(read_schema)
        self.schemas = schemas.validated(read_schema)

    def gold(self, name: str) -> Relation:
        return Relation(self.catalog, self.schemas.gold, name)

    def read(self, name: str) -> Relation:
        return Relation(self.catalog, self.read_schema, name)

    def metric_views(self) -> Dict[str, Tuple[Relation, MetricView]]:
        views = {
            view.name: (relation, view)
            for relation, view in canonical_metric_views(self.catalog, self.schemas)
        }
        views[METRIC_VIEW_SYNC_SLO] = (
            self.read(METRIC_VIEW_SYNC_SLO),
            platform_sync_slo(self.catalog, self.read_schema),
        )
        return views

    def views(self) -> Dict[str, Tuple[Relation, str, Sequence[Tuple[str, str]]]]:
        """Certified views: relation, comment and (column, comment) pairs."""
        found: Dict[str, Tuple[Relation, str, Sequence[Tuple[str, str]]]] = {}
        for name in (
            VIEW_ENTITY_CURRENT,
            VIEW_EXPOSURES_CURRENT,
            VIEW_RELATIONSHIPS_CURRENT,
            VIEW_FINOPS_CURRENT,
        ):
            semantics = VIEW_SEMANTICS[name]
            found[name] = (self.gold(name), semantics.comment, semantics.columns)
        for name in DATA_QUALITY_VIEWS:
            semantics = DATA_QUALITY_VIEW_SEMANTICS[name]
            found[name] = (self.gold(name), semantics.comment, semantics.columns)
        # The views of flows that hold no address, port or process (ADR 0074).
        for name in DATA_FLOW_SHARED_VIEWS:
            semantics = DATA_FLOW_VIEW_SEMANTICS[name]
            found[name] = (self.gold(name), semantics.comment, semantics.columns)
        # The views of how an application is built that say nothing of what is
        # installed on which machine (ADR 0075).
        for name in APPLICATION_BUILD_SHARED_VIEWS:
            semantics = APPLICATION_BUILD_VIEW_SEMANTICS[name]
            found[name] = (self.gold(name), semantics.comment, semantics.columns)
        # Where an application runs and what is exposed, without an address,
        # a host name, an account or an identity (ADR 0076).
        for name in HOSTING_EXPOSURE_SHARED_VIEWS:
            semantics = HOSTING_EXPOSURE_VIEW_SEMANTICS[name]
            found[name] = (self.gold(name), semantics.comment, semantics.columns)
        # What a failure reaches and what the data answers of a review (ADR 0077).
        for name in IMPACT_COVERAGE_BOARD_VIEWS:
            semantics = IMPACT_COVERAGE_VIEW_SEMANTICS[name]
            found[name] = (self.gold(name), semantics.comment, semantics.columns)
        for name in ROTATION_VIEWS:
            semantics = ROTATION_VIEW_SEMANTICS[name]
            found[name] = (self.gold(name), semantics.comment, semantics.columns)
        for typed in EVIDENCE_VIEWS:
            semantics = typed.semantics()
            found[typed.name] = (self.read(typed.name), semantics.comment, semantics.columns)
        for table in (TABLE_RUN_RESULTS, TABLE_ENVIRONMENTS):
            name = TABLES[table][1]
            semantics = view_semantics(table)
            found[name] = (self.read(name), semantics.comment, semantics.columns)
        return found


_COLUMN_SYNONYMS: Mapping[str, Tuple[str, ...]] = {
    "canonical_name": ("name", "asset name", "system name"),
    "owner_email": ("owner", "accountable owner"),
    "application_criticality": ("criticality", "business criticality", "tier"),
    "data_sensitivity": ("sensitivity", "classification", "data classification"),
    "ai_risk_tier": ("AI risk tier", "AI risk", "AI tier"),
    "ai_approval_status": ("AI approval", "AI approval status"),
    "ai_model_family": ("model family", "foundation model", "LLM"),
    "ai_hosting_type": ("AI hosting", "external or self-hosted"),
    "inherent_risk_score": ("risk score", "inherent risk"),
    "c4_level": ("architecture level", "C4 level"),
    "exploitation_state": ("exploitation", "exploit status"),
    "drift_kind": ("drift type", "kind of drift"),
    "pattern_conformance": ("conformance", "compliance with the pattern"),
    "csdm_class": ("CSDM class", "CMDB class"),
    "csdm_domain": ("CSDM domain",),
    "csdm_lifecycle_stage": ("life cycle stage", "lifecycle"),
    "dog_tag_apm": ("APM number", "application ID", "dog-tag"),
    "dog_tag_trmp": ("TRMP number", "technology product ID"),
    "tbm_tower": ("TBM tower", "IT tower"),
    "tbm_cost_pool": ("TBM cost pool", "cost pool"),
    "cost_center": ("cost centre", "chargeback code"),
    "actual_cost": ("spend", "actual spend", "run cost"),
    "is_unallocated": ("unallocated", "untagged spend"),
    # Asset management and Vulnerability Response (ADR 0032).
    "asset_tag": ("asset tag", "asset number"),
    "serial_number": ("serial", "serial number", "hardware serial"),
    "asset_lifecycle_state": ("asset state", "asset status", "install status"),
    "end_of_life_date": ("EOL", "end of life"),
    "end_of_support_date": ("EOS", "end of support", "end of maintenance"),
    "warranty_expiration_date": ("warranty", "warranty end"),
    "license_compliance_status": ("licence compliance", "license position", "true-up"),
    "vr_remediation_status": ("remediation status", "TTR status", "vulnerability SLA"),
    "vr_open_vit_count": ("open vulnerabilities", "open vulnerable items"),
    "vr_critical_vit_count": ("critical vulnerabilities", "critical vulnerable items"),
    "vr_overdue_sla_count": ("overdue vulnerabilities", "SLA breaches"),
    "vr_max_risk_score": ("vulnerability risk score", "VR risk score"),
}


def _column_configs(columns: Sequence[Tuple[str, str]]) -> List[Dict[str, Any]]:
    configs: List[Dict[str, Any]] = []
    for column, comment in sorted(columns):
        config: Dict[str, Any] = {"column_name": column, "description": [comment]}
        if column in _COLUMN_SYNONYMS:
            config["synonyms"] = list(_COLUMN_SYNONYMS[column])
        configs.append(config)
    return configs


_PERSONA_OBJECTS: Mapping[str, Tuple[Tuple[str, ...], Tuple[str, ...]]] = {
    PERSONA_ARB: (
        (
            VIEW_ENTITY_CURRENT,
            # What a reviewed application is made of, runs on and depends on (ADR 0071).
            VIEW_RELATIONSHIPS_CURRENT,
            # What an application exchanges with which, and how that is known (ADR 0074).
            *DATA_FLOW_SHARED_VIEWS,
            # What an application is built from, declared beside discovered (ADR 0075).
            *APPLICATION_BUILD_SHARED_VIEWS,
            # Where an application runs and whether the internet reaches it (ADR 0076).
            *HOSTING_EXPOSURE_SHARED_VIEWS,
            # What a failure reaches, the recovery objectives declared and what
            # the data answers of each area of a review (ADR 0077).
            *IMPACT_COVERAGE_BOARD_VIEWS,
            VIEW_DRIFT_FINDINGS,
            VIEW_POLICY_VIOLATIONS,
            VIEW_DQ_SCORECARD,
            VIEW_DQ_QUARANTINE,
            VIEW_DQ_DIMENSIONS,
            VIEW_DQ_EXCEPTIONS,
            VIEW_COMPLIANCE,
            VIEW_ROTATIONS_CURRENT,
        ),
        (
            METRIC_VIEW_CONFORMANCE,
            METRIC_VIEW_ESTATE_HEALTH,
            METRIC_VIEW_DATA_QUALITY,
            METRIC_VIEW_FINOPS,
            METRIC_VIEW_AI_GOVERNANCE,
            METRIC_VIEW_IT_ASSET_LIFECYCLE,
            METRIC_VIEW_SITE_ROTATION,
        ),
    ),
    PERSONA_PRODUCT_OWNER: (
        (
            VIEW_ENTITY_CURRENT,
            VIEW_EXPOSURES_CURRENT,
            VIEW_RELATIONSHIPS_CURRENT,
            VIEW_THREAT_EXPOSURES,
            VIEW_FINOPS_CURRENT,
            VIEW_DRIFT_FINDINGS,
            VIEW_POLICY_VIOLATIONS,
            VIEW_DQ_EXCEPTIONS,
            VIEW_COMPLIANCE,
            VIEW_ROTATIONS_CURRENT,
        ),
        (
            METRIC_VIEW_RISK_POSTURE,
            METRIC_VIEW_CONFORMANCE,
            METRIC_VIEW_FINOPS,
            METRIC_VIEW_AI_GOVERNANCE,
            METRIC_VIEW_IT_ASSET_LIFECYCLE,
            # Vulnerability exposure goes where the exposure facts go (ADR 0032).
            METRIC_VIEW_VR_EXPOSURE,
            METRIC_VIEW_SITE_ROTATION,
        ),
    ),
    PERSONA_BUSINESS_OWNER: (
        (
            VIEW_ENTITY_CURRENT,
            VIEW_POLICY_VIOLATIONS,
            VIEW_DQ_SCORECARD,
            VIEW_FINOPS_CURRENT,
            VIEW_COMPLIANCE,
        ),
        (
            METRIC_VIEW_RISK_POSTURE,
            METRIC_VIEW_ESTATE_HEALTH,
            METRIC_VIEW_DATA_QUALITY,
            METRIC_VIEW_FINOPS,
            METRIC_VIEW_AI_GOVERNANCE,
            METRIC_VIEW_IT_ASSET_LIFECYCLE,
            METRIC_VIEW_SITE_ROTATION,
        ),
    ),
    PERSONA_C_SUITE: (
        (
            VIEW_ENTITY_CURRENT,
            VIEW_ENVIRONMENTS,
            VIEW_RUN_RESULTS,
            VIEW_FINOPS_CURRENT,
            VIEW_DRIFT_FINDINGS,
            VIEW_POLICY_VIOLATIONS,
        ),
        METRIC_VIEWS,
    ),
}
_PERSONA_TITLES: Mapping[str, Tuple[str, str]] = {
    PERSONA_ARB: (
        "Architecture Review Board",
        "Reference pattern conformance, drift between the declared and running estate, "
        "and policy findings, for the board that reviews architecture.",
    ),
    PERSONA_PRODUCT_OWNER: (
        "Product owners",
        "What a product is made of, how it connects across C4 and CSDM dog-tags, and its "
        "exploited vulnerabilities, drift, policy findings, spend and data quality exceptions.",
    ),
    PERSONA_BUSINESS_OWNER: (
        "Business owners",
        "Business criticality, data sensitivity and risk of the applications a business "
        "owner is accountable for, and the policy findings against them.",
    ),
    PERSONA_C_SUITE: (
        "C-suite",
        "Enterprise risk posture, conformance, estate health and platform reliability in "
        "governed measures, for the CIO, CTO and CISO.",
    ),
}
_PERSONA_FOCUS: Mapping[str, str] = {
    PERSONA_ARB: (
        "- Conformance: mv_pattern_and_resiliency_conformance. Drift and policy findings: "
        "the newest v_evidence_ envelope per category. A shadow finding has no element_id: "
        "name its resource.\n"
        "- What an application is made of, runs on and depends on is in "
        "vw_fact_entity_relationships_current; name the contributing_sources of each answer. "
        "A relationship_type of CONNECTS, in any letter case, means connected, nature not "
        "recorded: never report it as a data flow, a dependency or a deployment.\n"
        "- Flows between applications: vw_application_data_flows_current; give the "
        "comparison and contributing_sources. An observed connection never says what data "
        "moved or which way; suggested_sensitivity is a suggestion. No row is no answer: "
        "read vw_application_flow_coverage_current. RECORDED AND SHARED SERVICE OBSERVED "
        "neither confirms nor denies a flow; DECLARED CONNECTION is none. "
        "vw_permitted_access_current lists grants, never data flows.\n"
        "- What an application is built from is in vw_application_technologies_current. "
        "version_comparison alone says whether a declared and a discovered version differ: "
        "report both, neither is taken for the right one.\n"
        "- Where an application runs and whether the internet reaches it: "
        "vw_application_hosting_exposure_current. None found says every resource was "
        "assessed and found closed; Not reported and Not read say nothing was assessed: "
        "never call an application closed on either.\n"
        "- Impact and review coverage: Not read and Not reported are never None found; "
        "Possibly affected is never Affected. impact_certainty says how sure a row is; "
        "basis does not."
    ),
    PERSONA_PRODUCT_OWNER: (
        "- A product is a software system or ServiceNow Business Application (dog_tag_apm) or "
        "Technology Product (dog_tag_trmp): follow vw_fact_entity_relationships_current for C4 "
        "containment and REALIZED_BY, SUPPORTED_BY and STANDARDIZED_ON links."
    ),
    PERSONA_BUSINESS_OWNER: (
        "- Risk questions use mv_enterprise_risk_posture; name the owner, criticality and "
        "sensitivity behind each answer."
    ),
    PERSONA_C_SUITE: (
        "- Answer with the governed measures of the metric views; give rates as "
        "percentages and say which view each figure comes from."
    ),
}
_SHARED_RULES = (
    "## RULES",
    "- Use only the certified views and metric views of this space.",
    "- vw_canonical_entity_current holds every enterprise ID ever issued; a merged ID "
    "repeats its survivor. Count an entity once, by its current enterprise ID, and only "
    "active ones unless asked about stale or merged ones.",
    "- UNSPECIFIED criticality and UNCLASSIFIED sensitivity are defaults no source gave; "
    "_attr_provenance names DEFAULT_POLICY for them. Say so: neither is an answer.",
    "- The v_evidence_ views hold one row per finding of each evidence envelope; the "
    "current state is the envelope with the newest created_at. An envelope without a "
    "finding has no row, so give the created_at you read.",
    "- An answer without rows says that the data read holds none, never that there is none.",
    "- Prefer a metric view measure over a hand-written count or rate.",
    "- Cost amounts are in their row's currency_code: sum them per currency, never across "
    "currencies. Report unallocated spend (is_unallocated); never drop it. "
    "csdm_class and csdm_domain follow ServiceNow CSDM 5.0; TBM towers and cost pools "
    "follow the TBM taxonomy in use.",
)
# A sample question that an example query answers is asked in the same words.
_DRIFT_QUESTION = (
    "Which declared elements were not found (phantom drift), and which discovered resources "
    "does no element declare (shadow drift), in the newest drift report?"
)
_VERSION_QUESTION = "Where does a declared version differ from the one a source discovered?"
_OBSERVED_QUESTION = (
    "Which connections between applications were observed and are recorded nowhere, and "
    "for each application, were its connections looked for?"
)
_UNREAD_EXPOSURE_QUESTION = "For which applications was the exposure of a resource never read?"
_EXCEPTIONS_QUESTION = "Which high-severity data quality exceptions are open, by anomaly code?"
_DECLARED_ONLY_QUESTION = (
    "Which technologies are DECLARED ONLY, which means that no discovering source read in "
    "the newest run names them, and which sources does "
    "vw_application_build_coverage_current say were not read?"
)
_SAMPLE_QUESTIONS: Mapping[str, Tuple[str, ...]] = {
    PERSONA_ARB: (
        "Which reference patterns have the lowest conformance rate?",
        _DRIFT_QUESTION,
        "Which policy rules fail most often?",
        "Which sources have the lowest data quality, and on which dimension?",
        "Which TBM towers carry the most unallocated spend?",
        _EXCEPTIONS_QUESTION,
        "What is an application made of, and which repositories and resources realise it?",
        "Which applications depend on a given application, and which source says so?",
        "Which relationships of an application are recorded only as connected?",
        "Which applications exchange data with a given application, and how is each known?",
        _OBSERVED_QUESTION,
        "For which applications were connections never looked for?",
        "Which technologies is an application built from, and where was each found?",
        _VERSION_QUESTION,
        "Which interfaces of an application do not report how a caller authenticates?",
        _DECLARED_ONLY_QUESTION,
        "Where does a given application run, and is any of it reachable from the internet?",
        _UNREAD_EXPOSURE_QUESTION,
        "What is affected if a given application fails, and how sure is each answer?",
        "Which areas of a review does the data answer for a given application?",
    ),
    PERSONA_PRODUCT_OWNER: (
        "Which components of my system are exposed to actively exploited vulnerabilities?",
        "What does my software system or APM application contain and depend on?",
        "Which of my containers do not conform to their reference pattern?",
        "Which drift findings, policy violations or data quality exceptions affect my product?",
        "What does my application cost per month, against its budget?",
    ),
    PERSONA_BUSINESS_OWNER: (
        "Which tier 1 applications hold restricted data?",
        "Which applications have no owner?",
        "What is the average risk score by criticality?",
        "Which of my applications are missing an owner or a classification?",
        "Which of my Business Applications spend most over budget?",
    ),
    PERSONA_C_SUITE: (
        "What share of our active estate is exploited in the wild?",
        "What is our reference pattern conformance rate?",
        "Did every scheduled sync run this week?",
        "How complete and consistent is our architecture data?",
        "What is our IT spend by TBM tower, and how much of it is unallocated?",
    ),
}


def _measure_sql(relation: Relation, measure: str, by: str) -> str:
    """An example query of a governed measure: MEASURE() grouped by a dimension.

    The view name is delimited, as in every statement the platform writes, so the
    query parses whatever validated names the deployment chose.
    """
    return (
        f"SELECT {by}, MEASURE({measure}) AS {measure} FROM {relation.quoted} "  # noqa: S608
        f"GROUP BY {by} ORDER BY {measure} DESC"
    )


_EXAMPLES: Mapping[str, Tuple[Tuple[str, str, str, str], ...]] = {
    # (question, metric view, measure, dimension)
    PERSONA_ARB: (
        (
            "What is the conformance rate per pattern?",
            METRIC_VIEW_CONFORMANCE,
            "conformance_rate",
            "pattern_id",
        ),
        (
            "What is the overall data quality per source?",
            METRIC_VIEW_DATA_QUALITY,
            "overall_data_quality",
            "source_system",
        ),
    ),
    PERSONA_PRODUCT_OWNER: (
        (
            "How many entities are exploited, by entity type?",
            METRIC_VIEW_RISK_POSTURE,
            "exploited_entities",
            "entity_type",
        ),
    ),
    PERSONA_BUSINESS_OWNER: (
        (
            "What is the average inherent risk by criticality?",
            METRIC_VIEW_RISK_POSTURE,
            "average_inherent_risk",
            "application_criticality",
        ),
    ),
    PERSONA_C_SUITE: (
        ("How many runs did the platform make per day?", METRIC_VIEW_SYNC_SLO, "runs", "run_date"),
        (
            "What is actual spend against budget by TBM tower?",
            METRIC_VIEW_FINOPS,
            "budget_variance",
            "currency_code, tbm_tower",
        ),
        (
            "What share of entities is reported exploited, by criticality?",
            METRIC_VIEW_RISK_POSTURE,
            "exploited_share",
            "application_criticality",
        ),
    ),
}


# Questions whose first answer from a live space was wrong or left out what the
# view says beside its rows, each with the query that answers it: the views it
# reads, in the order the query names them. The key is one of the reference
# application; Genie puts the one asked about in its place.
_QUERIES: Mapping[str, Tuple[Tuple[str, Tuple[str, ...], str], ...]] = {
    PERSONA_ARB: (
        (
            _DRIFT_QUESTION,
            (VIEW_DRIFT_FINDINGS,),
            "SELECT drift_kind, element_id, provider, resource_type, resource_name, "
            "resource_id, created_at FROM {0} WHERE drift_kind IN ('phantom', 'shadow') "
            "AND created_at = (SELECT max(created_at) FROM {0}) "
            "ORDER BY drift_kind, provider, resource_type, resource_name",
        ),
        (
            _VERSION_QUESTION,
            (VIEW_APPLICATION_TECHNOLOGIES_CURRENT,),
            # The rows that agree come too: from no row the space went on to compare
            # the versions itself.
            "SELECT application_key, technology, technology_version, where_found, basis, "
            "source_system, version_comparison, differs_from FROM {0} "
            "WHERE version_comparison IN ('DIFFERS', 'AGREES', 'NOT COMPARED', 'NOT READ') "
            "ORDER BY version_comparison = 'DIFFERS' DESC, application_key, "
            "lower(technology), basis, where_found",
        ),
        (
            _DECLARED_ONLY_QUESTION,
            (
                VIEW_APPLICATION_TECHNOLOGIES_CURRENT,
                VIEW_APPLICATION_BUILD_COVERAGE_CURRENT,
                VIEW_ENTITY_CURRENT,
            ),
            # An application with sources not read has a row without such a
            # technology too: the question asks for both.
            "SELECT a.canonical_name AS application, "
            "coalesce(t.application_key, n.application_key) AS application_key, "
            "t.technology, t.technology_version, t.source_system, t.version_comparison, "
            "n.sources_not_read FROM (SELECT * FROM {0} WHERE basis = 'declared' "
            "AND version_comparison IN ('DECLARED ONLY', 'NOT READ')) t "
            "FULL OUTER JOIN (SELECT application_enterprise_entity_id, "
            "max(application_key) AS application_key, "
            "array_sort(collect_set(source_system)) AS sources_not_read FROM {1} "
            "WHERE build_status = 'Not read' GROUP BY application_enterprise_entity_id) n "
            "ON n.application_enterprise_entity_id = t.application_enterprise_entity_id "
            "LEFT JOIN {2} a ON a.enterprise_entity_id = coalesce("
            "t.application_enterprise_entity_id, n.application_enterprise_entity_id) "
            "ORDER BY t.technology IS NULL, t.version_comparison, application_key, "
            "application, t.technology",
        ),
        (
            _OBSERVED_QUESTION,
            (
                VIEW_APPLICATION_FLOW_COVERAGE_CURRENT,
                VIEW_APPLICATION_DATA_FLOWS_CURRENT,
                VIEW_ENTITY_CURRENT,
            ),
            # In words of its own, as the space called a status of Not read looked for.
            "SELECT a.canonical_name AS application, c.observation_status, "
            "CASE c.observation_status WHEN 'Reported' THEN 'Yes' "
            "WHEN 'Partly reported' THEN 'In part' "
            "WHEN 'Not reported' THEN 'No: none was analysed' "
            "ELSE 'No: nothing was read' END AS looked_for, "
            "o.canonical_name AS connected_to, f.observed_connections, "
            "coalesce(f.observed_window_days, c.observed_window_days) AS observed_window_days "
            "FROM {0} c JOIN {2} a ON a.enterprise_entity_id = "
            "c.application_enterprise_entity_id LEFT JOIN {1} f "
            "ON f.application_enterprise_entity_id = c.application_enterprise_entity_id "
            # The comparison is of flows: a dependency the CMDB holds is a record too.
            "AND f.comparison = 'OBSERVED ONLY' AND f.recorded_dependencies = 0 "
            "LEFT JOIN {2} o "
            "ON o.enterprise_entity_id = f.counterpart_enterprise_entity_id "
            "ORDER BY f.observed_connections DESC NULLS LAST, application, connected_to",
        ),
        (
            _EXCEPTIONS_QUESTION,
            (VIEW_DQ_EXCEPTIONS,),
            "SELECT anomaly_code, count(*) AS open_exceptions FROM {0} "
            "WHERE severity = 'HIGH' GROUP BY anomaly_code "
            "ORDER BY open_exceptions DESC, anomaly_code",
        ),
        (
            "Which areas of a review does the data answer for application APM00042?",
            (VIEW_REVIEW_COVERAGE_CURRENT,),
            "SELECT review_area, coverage_status, answered_by, not_reported, not_read, "
            "data_age_days FROM {0} WHERE application_key = 'APM00042' ORDER BY review_area",
        ),
        (
            "Where does application APM00042 run, and is any of it reachable from the internet?",
            (VIEW_APPLICATION_HOSTING_EXPOSURE_CURRENT, VIEW_ENTITY_CURRENT),
            "SELECT a.canonical_name AS application, h.exposure_status, h.exposed_resources, "
            "h.exposure_reasons, h.none_found_resources, h.not_reported_resources, "
            "h.not_read_resources, h.hosting_status, h.running_resources, "
            "h.declared_resources, h.providers, h.regions, h.hosting_sources_read FROM {0} h "
            "JOIN {1} a ON a.enterprise_entity_id = h.application_enterprise_entity_id "
            "WHERE a.dog_tag_apm = 'APM00042' AND a.csdm_class = 'Business Application'",
        ),
        (
            _UNREAD_EXPOSURE_QUESTION,
            (VIEW_APPLICATION_HOSTING_EXPOSURE_CURRENT, VIEW_ENTITY_CURRENT),
            # An application the internet reaches by one resource may have others
            # nothing was read of: its status alone does not say so.
            "SELECT a.canonical_name AS application, a.dog_tag_apm, h.exposure_status, "
            "h.not_read_resources, h.running_resources, h.hosting_status FROM {0} h "
            "JOIN {1} a ON a.enterprise_entity_id = h.application_enterprise_entity_id "
            "WHERE h.not_read_resources > 0 OR h.exposure_status = 'Not read' "
            "ORDER BY h.not_read_resources DESC, application, a.dog_tag_apm",
        ),
        (
            "What is affected if application APM00042 fails, and how sure is each answer?",
            (VIEW_IMPACT_CURRENT, VIEW_ENTITY_CURRENT),
            "SELECT a.canonical_name AS affected, i.entity_type, i.application_criticality, "
            "i.impact_certainty, i.steps, i.path_relationships, i.walk_status FROM {0} i "
            "JOIN {1} f ON f.enterprise_entity_id = i.failed_enterprise_entity_id "
            "JOIN {1} a ON a.enterprise_entity_id = i.affected_enterprise_entity_id "
            "WHERE f.dog_tag_apm = 'APM00042' AND f.csdm_class = 'Business Application' "
            "ORDER BY i.impact_certainty, i.steps, affected",
        ),
        (
            "What is application APM00042 made of, and which repositories and resources "
            "realise it?",
            (
                VIEW_APPLICATION_COMPONENTS_CURRENT,
                VIEW_RELATIONSHIPS_CURRENT,
                VIEW_ENTITY_CURRENT,
            ),
            "SELECT s.canonical_name AS element, c.c4_level, r.relationship_type, "
            "t.canonical_name AS made_of, t.entity_type, r.contributing_sources FROM {0} c "
            "JOIN {1} r ON r.source_enterprise_entity_id = c.element_enterprise_entity_id "
            "JOIN {2} s ON s.enterprise_entity_id = r.source_enterprise_entity_id "
            "JOIN {2} t ON t.enterprise_entity_id = r.target_enterprise_entity_id "
            "WHERE c.application_key = 'APM00042' AND upper(r.relationship_type) IN "
            "('CONTAINS', 'REALIZED_BY', 'SUPPORTED_BY', 'RUNS_ON') "
            "ORDER BY element, r.relationship_type, made_of",
        ),
        (
            "Which relationships of application APM00042 are recorded only as connected?",
            (
                VIEW_APPLICATION_COMPONENTS_CURRENT,
                VIEW_RELATIONSHIPS_CURRENT,
                VIEW_ENTITY_CURRENT,
            ),
            # What the application is made of, not what carries its tag: a tagged
            # stack or repository is no element of it.
            "SELECT DISTINCT s.canonical_name AS connected_from, r.relationship_type, "
            "t.canonical_name AS connected_to, r.contributing_sources FROM {1} r "
            "JOIN {0} c ON c.element_enterprise_entity_id IN "
            "(r.source_enterprise_entity_id, r.target_enterprise_entity_id) "
            "JOIN {2} s ON s.enterprise_entity_id = r.source_enterprise_entity_id "
            "JOIN {2} t ON t.enterprise_entity_id = r.target_enterprise_entity_id "
            "WHERE c.application_key = 'APM00042' "
            "AND upper(r.relationship_type) = 'CONNECTS' "
            "ORDER BY connected_from, connected_to",
        ),
        (
            "Which interfaces of application APM00042 do not report how a caller authenticates?",
            (VIEW_APPLICATION_INTERFACES_CURRENT, VIEW_ENTITY_CURRENT),
            "SELECT e.canonical_name AS element, i.interface_id, i.interface_kind, "
            "i.interface_protocol, i.interface_authentication, i.source_system FROM {0} i "
            "JOIN {1} e ON e.enterprise_entity_id = i.element_enterprise_entity_id "
            "WHERE i.application_key = 'APM00042' "
            "AND i.interface_authentication = 'Not reported' "
            "ORDER BY element, i.interface_id",
        ),
    ),
}


# Each view of flows with the columns of it that name an entity, less their
# suffix, and the alias the entity is joined under: one of its own for each.
_DATA_FLOW_ENDS: Mapping[str, Tuple[Tuple[str, str], ...]] = {
    VIEW_APPLICATION_DATA_FLOWS_CURRENT: (
        ("application", "flow_application"),
        ("counterpart", "flow_counterpart"),
    ),
    VIEW_APPLICATION_FLOW_COVERAGE_CURRENT: (("application", "coverage_application"),),
    VIEW_PERMITTED_ACCESS_CURRENT: (("from", "permitted_from"), ("to", "permitted_to")),
}


# The same for each view of how an application is built.
_APPLICATION_BUILD_ENDS: Mapping[str, Tuple[Tuple[str, str], ...]] = {
    VIEW_APPLICATION_COMPONENTS_CURRENT: (
        ("application", "component_application"),
        ("element", "component_element"),
        ("parent", "component_parent"),
    ),
    VIEW_APPLICATION_TECHNOLOGIES_CURRENT: (
        ("application", "technology_application"),
        ("element", "technology_element"),
    ),
    VIEW_APPLICATION_INTERFACES_CURRENT: (
        ("application", "interface_application"),
        ("element", "interface_element"),
    ),
    VIEW_APPLICATION_REPOSITORIES_CURRENT: (
        ("application", "repository_application"),
        ("element", "repository_element"),
        ("repository", "repository_entity"),
    ),
    VIEW_APPLICATION_BUILD_COVERAGE_CURRENT: (("application", "build_application"),),
}

# The same for the views of hosting a board reads (ADR 0076).
_HOSTING_ENDS: Mapping[str, Tuple[Tuple[str, str], ...]] = {
    VIEW_HOSTING_LINKS_CURRENT: (("from", "link_from"), ("to", "link_to")),
    VIEW_APPLICATION_HOSTING_EXPOSURE_CURRENT: (("application", "hosting_application"),),
}

# The same for the views of impact and review coverage a board reads (ADR 0077).
_IMPACT_ENDS: Mapping[str, Tuple[Tuple[str, str], ...]] = {
    VIEW_IMPACT_CURRENT: (("failed", "impact_failed"), ("affected", "impact_affected")),
    VIEW_RECOVERY_OBJECTIVES_CURRENT: (
        ("application", "recovery_application"),
        ("element", "recovery_element"),
    ),
    VIEW_REVIEW_COVERAGE_CURRENT: (("application", "review_application"),),
}


def _joins(objects: "_Objects", included: Sequence[str]) -> List[Dict[str, Any]]:
    entity = objects.gold(VIEW_ENTITY_CURRENT)
    specs: List[Dict[str, Any]] = []
    if VIEW_EXPOSURES_CURRENT in included:
        exposures = objects.gold(VIEW_EXPOSURES_CURRENT)
        specs.append(
            {
                "left": {"identifier": _identifier(exposures), "alias": exposures.name},
                "right": {"identifier": _identifier(entity), "alias": entity.name},
                "sql": [
                    f"`{exposures.name}`.`enterprise_entity_id` = "
                    f"`{entity.name}`.`enterprise_entity_id`",
                    "--rt=FROM_RELATIONSHIP_TYPE_MANY_TO_ONE--",
                ],
            }
        )
    if VIEW_RELATIONSHIPS_CURRENT in included:
        relationships = objects.gold(VIEW_RELATIONSHIPS_CURRENT)
        for end in ("source", "target"):
            alias = f"{end}_entity"
            specs.append(
                {
                    "left": {
                        "identifier": _identifier(relationships),
                        "alias": relationships.name,
                    },
                    "right": {"identifier": _identifier(entity), "alias": alias},
                    "sql": [
                        f"`{relationships.name}`.`{end}_enterprise_entity_id` = "
                        f"`{alias}`.`enterprise_entity_id`",
                        "--rt=FROM_RELATIONSHIP_TYPE_MANY_TO_ONE--",
                    ],
                }
            )
    ends_of = {**_DATA_FLOW_ENDS, **_APPLICATION_BUILD_ENDS, **_HOSTING_ENDS, **_IMPACT_ENDS}
    for name, ends in ends_of.items():
        if name not in included:
            continue
        flows = objects.gold(name)
        for end, alias in ends:
            specs.append(
                {
                    "left": {"identifier": _identifier(flows), "alias": flows.name},
                    "right": {"identifier": _identifier(entity), "alias": alias},
                    "sql": [
                        f"`{flows.name}`.`{end}_enterprise_entity_id` = "
                        f"`{alias}`.`enterprise_entity_id`",
                        "--rt=FROM_RELATIONSHIP_TYPE_MANY_TO_ONE--",
                    ],
                }
            )
    if VIEW_FINOPS_CURRENT in included:
        costs = objects.gold(VIEW_FINOPS_CURRENT)
        specs.append(
            {
                "left": {"identifier": _identifier(costs), "alias": costs.name},
                "right": {"identifier": _identifier(entity), "alias": entity.name},
                "sql": [
                    f"`{costs.name}`.`enterprise_entity_id` = "
                    f"`{entity.name}`.`enterprise_entity_id`",
                    "--rt=FROM_RELATIONSHIP_TYPE_MANY_TO_ONE--",
                ],
            }
        )
    for spec in specs:
        spec["id"] = _id("join", *spec["sql"])
    return sorted(specs, key=lambda s: s["id"])


# Conditions over the scorecard; {t} is its name, so every column is qualified.
_DATA_QUALITY_FILTERS: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
    ("Incomplete data", "{t}.data_quality_band <> 'COMPLETE'", ("incomplete data", "data gaps")),
    (
        "Missing owner",
        "array_contains({t}.missing_attributes, 'owner_email')",
        ("missing owner", "no owner"),
    ),
    (
        "Unclassified data",
        "array_contains({t}.defaulted_attributes, 'data_sensitivity')",
        ("unclassified data", "no classification"),
    ),
    ("Defaulted attributes", "size({t}.defaulted_attributes) > 0", ("defaulted attributes",)),
)


class _Filters:
    """Genie filters, one per condition. A condition declared twice (C4 Container is
    also the CONTAINER class) is one filter with both sets of synonyms, and a
    synonym that already names one condition is not given a second meaning."""

    def __init__(self) -> None:
        self._by_sql: Dict[str, Dict[str, Any]] = {}
        self._meaning: Dict[str, str] = {}

    def add(self, display_name: str, sql: str, synonyms: Sequence[str]) -> None:
        item = self._by_sql.setdefault(
            sql, {"display_name": display_name, "sql": [sql], "synonyms": []}
        )
        for word in synonyms:
            if self._meaning.setdefault(word.lower(), sql) == sql and word not in item["synonyms"]:
                item["synonyms"].append(word)

    def items(self) -> List[Dict[str, Any]]:
        return list(self._by_sql.values())


def _snippets(included: Sequence[str]) -> Dict[str, List[Dict[str, Any]]]:
    """The SQL guardrails and the vocabulary, as Genie measures and filters."""
    entity = VIEW_ENTITY_CURRENT
    measures: List[Dict[str, Any]] = [
        {
            "alias": "active_entities",
            "display_name": "Active Entities",
            "sql": [
                f"COUNT(DISTINCT CASE WHEN {entity}.current_record_status = '{ACTIVE}' "
                f"THEN {entity}.current_enterprise_entity_id END)"
            ],
            "synonyms": ["number of entities", "how many assets", "how many systems"],
        }
    ]
    filters = _Filters()
    filters.add(
        "Active entities", f"{entity}.current_record_status = '{ACTIVE}'", ("active", "current")
    )
    filters.add(
        "One row per current entity",
        f"{entity}.enterprise_entity_id = {entity}.current_enterprise_entity_id",
        ("deduplicated", "current entities only"),
    )
    # The canonical model's classes first: where a C4 level is narrower than the
    # class of the same name (AWX hosts are infrastructure nodes too), the class wins.
    for entity_class, condition in entity_class_filters().items():
        filters.add(f"Entity class {entity_class}", condition, (_humanized(entity_class),))
    for level, synonyms in C4_SYNONYMS.items():
        filters.add(f"C4 {level}", f"{entity}.c4_level = '{level}'", synonyms)
    for state, synonyms in EXPLOITATION_SYNONYMS.items():
        filters.add(f"Exploitation {state}", f"{entity}.exploitation_state = '{state}'", synonyms)
    # "CSDM <name>" first: a class's plain name may already mean the entity class.
    for csdm_class in CSDM_CLASSES:
        filters.add(
            f"CSDM {csdm_class}",
            f"{entity}.csdm_class = '{csdm_class}'",
            (f"CSDM {csdm_class}", *CSDM_SYNONYMS[csdm_class]),
        )
    for domain in CSDM_DOMAINS:
        filters.add(
            f"CSDM domain {domain}",
            f"{entity}.csdm_domain = '{domain}'",
            (f"CSDM {domain} domain", *CSDM_DOMAIN_SYNONYMS[domain]),
        )
    if VIEW_FINOPS_CURRENT in included:
        filters.add(
            "Unallocated spend",
            f"{VIEW_FINOPS_CURRENT}.is_unallocated",
            ("unallocated spend", "untagged spend", "orphaned spend"),
        )
    if VIEW_DQ_SCORECARD in included:
        for display_name, condition, synonyms in _DATA_QUALITY_FILTERS:
            filters.add(display_name, condition.format(t=VIEW_DQ_SCORECARD), synonyms)
    if VIEW_DRIFT_FINDINGS in included:
        for kind, synonyms in DRIFT_SYNONYMS.items():
            filters.add(f"Drift {kind}", f"{VIEW_DRIFT_FINDINGS}.drift_kind = '{kind}'", synonyms)
    items = filters.items()
    for item in (*measures, *items):
        item["id"] = _id("snippet", item["display_name"], *item["sql"])
    return {
        "measures": sorted(measures, key=lambda i: i["id"]),
        "filters": sorted(items, key=lambda i: i["id"]),
    }


def genie_space(
    persona: str, catalog: str, schemas: CanonicalSchemas, read_schema: str
) -> Dict[str, Any]:
    """The persona's Genie space as ``serialized_space`` version 2: its certified
    views and metric views, its column descriptions and synonyms, one text
    instruction, its join specs, the guardrail and vocabulary snippets, example
    queries of the governed measures and of the questions that need one, and
    sample questions."""
    if persona not in _PERSONA_OBJECTS:
        raise ValueError(f"Unknown persona {persona!r}; expected one of {list(PERSONAS)}.")
    objects = _Objects(catalog, schemas, read_schema)
    views, metric_views = _PERSONA_OBJECTS[persona]
    known_views, known_metrics = objects.views(), objects.metric_views()
    tables = [
        {
            "identifier": _identifier(known_views[name][0]),
            "description": [known_views[name][1]],
            "column_configs": _column_configs(known_views[name][2]),
        }
        for name in views
    ]
    metrics = [{"identifier": _identifier(known_metrics[name][0])} for name in metric_views]
    if len(tables) + len(metrics) > MAX_SPACE_TABLES:
        raise ValueError(f"A Genie space holds at most {MAX_SPACE_TABLES} data sources.")
    description = _PERSONA_TITLES[persona][1]
    text = "\n".join((f"## PURPOSE\n- {description}", *_SHARED_RULES, _PERSONA_FOCUS[persona]))
    if len(text) > MAX_TEXT_INSTRUCTIONS:
        raise ValueError(f"Genie text instructions must stay under {MAX_TEXT_INSTRUCTIONS}.")
    examples = [
        {
            "id": _id(persona, "example", question),
            "question": [question],
            "sql": [_measure_sql(known_metrics[view][0], measure, by)],
        }
        for question, view, measure, by in _EXAMPLES[persona]
    ] + [
        {
            "id": _id(persona, "example", question),
            "question": [question],
            "sql": [sql.format(*(known_views[name][0].quoted for name in read))],
        }
        for question, read, sql in _QUERIES.get(persona, ())
    ]
    samples = [
        {"id": _id(persona, "question", question), "question": [question]}
        for question in _SAMPLE_QUESTIONS[persona]
    ]
    return {
        "version": SERIALIZED_SPACE_VERSION,
        "config": {"sample_questions": sorted(samples, key=lambda s: s["id"])},
        "data_sources": {
            "tables": sorted(tables, key=lambda t: t["identifier"]),
            "metric_views": sorted(metrics, key=lambda m: m["identifier"]),
        },
        "instructions": {
            "text_instructions": [{"id": _id(persona, "instructions"), "content": [text]}],
            "example_question_sqls": sorted(examples, key=lambda e: e["id"]),
            "join_specs": _joins(objects, views),
            "sql_snippets": _snippets(views),
        },
    }


# Exposures are readable only by exposure reader groups, so a persona group reads
# them only if it is one too.
_RESTRICTED = frozenset({VIEW_EXPOSURES_CURRENT, VIEW_THREAT_EXPOSURES})


def space_grants(document: Mapping[str, Any]) -> Dict[str, List[str]]:
    """The Unity Catalog privileges a group needs to use a space: Genie runs every
    query with the asking user's own permissions, so ``SELECT`` on each source and
    ``USE CATALOG`` and ``USE SCHEMA`` above it. ``restricted`` names the sources
    that only exposure reader groups may be granted."""
    sources = sorted(
        source["identifier"]
        for kind in ("tables", "metric_views")
        for source in document["data_sources"][kind]
    )
    return {
        "useCatalog": sorted({source.split(".")[0] for source in sources}),
        "useSchema": sorted({source.rsplit(".", 1)[0] for source in sources}),
        "select": sources,
        "restricted": [s for s in sources if s.rsplit(".", 1)[1] in _RESTRICTED],
    }


def build_genie_ontology_spec(
    catalog: str, schemas: CanonicalSchemas, read_schema: str
) -> Dict[str, Any]:
    """The whole ontology: certified objects, vocabulary, guardrails and one Genie
    space per persona, for the catalog, canonical schemas and read schema given."""
    objects = _Objects(catalog, schemas, read_schema)
    certified = [
        {"identifier": _identifier(relation), "kind": "view", "description": comment}
        for relation, comment, _ in objects.views().values()
    ] + [
        {"identifier": _identifier(relation), "kind": "metric_view", "description": view.comment}
        for relation, view in objects.metric_views().values()
    ]
    return {
        "version": ONTOLOGY_VERSION,
        "certifiedObjects": sorted(certified, key=lambda o: o["identifier"]),
        "vocabulary": {
            "c4Levels": {level: list(words) for level, words in C4_SYNONYMS.items()},
            "entityClasses": entity_class_filters(),
            "driftKinds": {kind: list(words) for kind, words in DRIFT_SYNONYMS.items()},
            "exploitationStates": {
                state: list(words) for state, words in EXPLOITATION_SYNONYMS.items()
            },
            "csdmClasses": {name: list(words) for name, words in CSDM_SYNONYMS.items()},
            "csdmDomains": {name: list(words) for name, words in CSDM_DOMAIN_SYNONYMS.items()},
        },
        "guardrails": list(_SHARED_RULES[1:]),
        "spaces": {
            persona: _space_entry(persona, catalog, schemas, read_schema) for persona in PERSONAS
        },
    }


def _space_entry(
    persona: str, catalog: str, schemas: CanonicalSchemas, read_schema: str
) -> Dict[str, Any]:
    document = genie_space(persona, catalog, schemas, read_schema)
    return {
        "title": _PERSONA_TITLES[persona][0],
        "description": _PERSONA_TITLES[persona][1],
        "grants": space_grants(document),
        "serialized_space": document,
    }


def metric_view_yaml(name: str, catalog: str, schemas: CanonicalSchemas, read_schema: str) -> str:
    """The YAML of one governed metric view, as CREATE VIEW ... WITH METRICS takes it."""
    views = _Objects(catalog, schemas, read_schema).metric_views()
    if name not in views:
        raise ValueError(f"Unknown metric view {name!r}; expected one of {list(METRIC_VIEWS)}.")
    return views[name][1].yaml()


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Print the Genie ontology, a persona's Genie space or a metric view."
    )
    parser.add_argument("--catalog", required=True, help="Unity Catalog catalog")
    parser.add_argument("--read-schema", required=True, help="UNITY_CATALOG_SCHEMA")
    parser.add_argument("--gold-schema", default=CanonicalSchemas().gold)
    parser.add_argument("--silver-canonical-schema", default=CanonicalSchemas().silver_canonical)
    choice = parser.add_mutually_exclusive_group()
    choice.add_argument("--persona", choices=PERSONAS, help="print one serialized_space")
    choice.add_argument("--metric-view", choices=METRIC_VIEWS, help="print one YAML definition")
    args = parser.parse_args(argv)
    schemas = CanonicalSchemas(gold=args.gold_schema, silver_canonical=args.silver_canonical_schema)
    try:
        if args.metric_view:
            sys.stdout.write(
                metric_view_yaml(args.metric_view, args.catalog, schemas, args.read_schema)
            )
            return 0
        document = (
            genie_space(args.persona, args.catalog, schemas, args.read_schema)
            if args.persona
            else build_genie_ontology_spec(args.catalog, schemas, args.read_schema)
        )
    except (ValueError, ConfigurationError) as error:
        parser.error(str(error))
    sys.stdout.write(json.dumps(document, indent=2, sort_keys=False) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
