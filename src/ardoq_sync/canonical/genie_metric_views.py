"""The governed metric views of the canonical model (``WITH METRICS LANGUAGE YAML``).

Six are over Gold views Task 5 refreshes (``GoldReconciler``):
``mv_enterprise_risk_posture``, ``mv_pattern_and_resiliency_conformance`` and
``mv_estate_and_provenance_health`` over ``vw_canonical_entity_current``,
``mv_data_quality_six_dimensions`` over the data quality dimension scores, and
``mv_finops_tbm_posture`` over ``vw_fact_entity_finops_current`` (ADR 0023), and
``mv_ai_governance_posture`` over ``vw_ai_governance_current`` (ADR 0030), and
``mv_it_asset_lifecycle_posture`` and ``mv_vr_exposure_posture`` over
``vw_it_asset_lifecycle_current`` and ``vw_vr_exposure_current`` (ADR 0032).
``mv_app_site_rotation_posture`` is over ``vw_app_site_rotation_compliance`` (ADR
0033). ``mv_platform_sync_slo`` is over the run results, and the read model publisher
refreshes it (``ardoq_sync.sync.read_model``). The Genie ontology
(``ardoq_sync.canonical.genie_ontology``) certifies them all.
"""

from typing import Sequence, Tuple

from ardoq_sync.canonical.ai_governance import (
    AI_APPROVAL_STATUS,
    AI_RISK_TIER,
    HIGH_RISK_TIERS,
    VIEW_AI_GOVERNANCE_CURRENT,
    unapproved_sql,
)
from ardoq_sync.canonical.classification import estate_entity_sql, not_a_finding_sql
from ardoq_sync.canonical.data_quality import METRIC_VIEW_DATA_QUALITY, data_quality_metric_view
from ardoq_sync.canonical.exposure_and_assets import (
    ASSET_LIFECYCLE_STATE,
    EXPIRED_DEFERRAL,
    LICENSE_COMPLIANCE_STATUS,
    NON_COMPLIANT,
    VIEW_IT_ASSET_LIFECYCLE_CURRENT,
    VIEW_VR_EXPOSURE_CURRENT,
    VR_CRITICAL_VIT_COUNT,
    VR_OPEN_VIT_COUNT,
    VR_OVERDUE_SLA_COUNT,
    VR_REMEDIATION_STATUS,
)
from ardoq_sync.canonical.finops import FINOPS_COLUMN_COMMENTS, VIEW_FINOPS_CURRENT
from ardoq_sync.canonical.gold_reconciliation import VIEW_ENTITY_CURRENT, VIEW_SEMANTICS
from ardoq_sync.canonical.layout import ACTIVE, CanonicalSchemas
from ardoq_sync.canonical.site_rotation import VIEW_SEMANTICS as ROTATION_VIEW_SEMANTICS
from ardoq_sync.canonical.site_rotation_views import (
    COMPLIANT,
    NEVER_ROTATED,
    OVERDUE,
    VIEW_COMPLIANCE,
)
from ardoq_sync.canonical.statements import COLUMN_COMMENTS
from ardoq_sync.intel.gti import EXPLOITATION_SEVERITY
from ardoq_sync.store.uc_semantics import Dimension, Measure, MetricView, Relation
from ardoq_sync.sync.read_model import METRIC_VIEW_SYNC_SLO

METRIC_VIEW_RISK_POSTURE = "mv_enterprise_risk_posture"
METRIC_VIEW_CONFORMANCE = "mv_pattern_and_resiliency_conformance"
METRIC_VIEW_ESTATE_HEALTH = "mv_estate_and_provenance_health"
METRIC_VIEW_FINOPS = "mv_finops_tbm_posture"
METRIC_VIEW_AI_GOVERNANCE = "mv_ai_governance_posture"
METRIC_VIEW_IT_ASSET_LIFECYCLE = "mv_it_asset_lifecycle_posture"
METRIC_VIEW_VR_EXPOSURE = "mv_vr_exposure_posture"
METRIC_VIEW_SITE_ROTATION = "mv_app_site_rotation_posture"
METRIC_VIEWS: Tuple[str, ...] = (
    METRIC_VIEW_RISK_POSTURE,
    METRIC_VIEW_CONFORMANCE,
    METRIC_VIEW_ESTATE_HEALTH,
    METRIC_VIEW_DATA_QUALITY,
    METRIC_VIEW_FINOPS,
    METRIC_VIEW_AI_GOVERNANCE,
    METRIC_VIEW_IT_ASSET_LIFECYCLE,
    METRIC_VIEW_VR_EXPOSURE,
    METRIC_VIEW_SITE_ROTATION,
    METRIC_VIEW_SYNC_SLO,
)

# One row per current entity: a retired ID repeats its survivor's row.
_CURRENT_ROW = "enterprise_entity_id = current_enterprise_entity_id"
_CURRENT_COLUMNS = ("enterprise_entity_id", "current_enterprise_entity_id")
_ACTIVE_ROW = f"{_CURRENT_ROW} AND current_record_status = '{ACTIVE}'"
_ACTIVE_COLUMNS = (*_CURRENT_COLUMNS, "current_record_status")
# Exploitation confirmed or widespread, the two most severe states. The risk score
# counts every reported state (intel.gti.EXPLOITED_STATES); these measures do not.
ACTIVE_EXPLOITATION_STATES = EXPLOITATION_SEVERITY[-2:]
TIER_ONE_VALUES = ("TIER_1", "CRITICAL")
RESTRICTED_VALUES = ("RESTRICTED", "SECRET")


def _in(values: Sequence[str]) -> str:
    return ", ".join(f"'{value}'" for value in values)


_ACTIVELY_EXPLOITED = _in(ACTIVE_EXPLOITATION_STATES)


def _column_dimension(column: str, display_name: str, synonyms: Tuple[str, ...] = ()) -> Dimension:
    return Dimension(column, column, COLUMN_COMMENTS[column], display_name, (column,), synonyms)


def _rate(name: str, numerator: str, denominator: str, comment: str, display: str) -> Measure:
    return Measure(
        name,
        # try_divide: a warehouse in ANSI mode refuses a division by a count of zero.
        f"try_divide(MEASURE({numerator}), MEASURE({denominator}))",
        comment,
        display,
        measures=(numerator, denominator),
    )


def canonical_metric_views(
    catalog: str, schemas: CanonicalSchemas
) -> Tuple[Tuple[Relation, MetricView], ...]:
    """The Gold metric views, each with the relation it is published as: three over
    the current canonical entities, and the data quality dimensions per source."""
    source = Relation(catalog, schemas.gold, VIEW_ENTITY_CURRENT)
    risk = MetricView(
        METRIC_VIEW_RISK_POSTURE,
        "Enterprise risk posture of the active canonical entities: one per real-world "
        "element, with its criticality, sensitivity, derived risk score and exploitation. "
        "The pages and shapes of drawings are left out.",
        source,
        dimensions=(
            _column_dimension("entity_type", "Entity Type", ("resource type", "element type")),
            _column_dimension("c4_level", "C4 Level", ("architecture level",)),
            _column_dimension(
                "application_criticality", "Criticality", ("business criticality", "tier")
            ),
            _column_dimension("data_sensitivity", "Data Sensitivity", ("classification",)),
            _column_dimension("exploitation_state", "Exploitation State", ("exploitation",)),
            _column_dimension("region", "Region", ("location",)),
            _column_dimension("owner_email", "Owner", ("owner", "accountable person")),
            _column_dimension("dog_tag_apm", "Business Application", ("APM", "application ID")),
            _column_dimension(
                "dog_tag_trmp", "Technology Product", ("TRMP", "technology product ID")
            ),
            _column_dimension("csdm_class", "CSDM Class", ("CMDB class",)),
            _column_dimension("csdm_domain", "CSDM Domain", ("architecture domain",)),
        ),
        measures=(
            Measure(
                "active_entities",
                "COUNT(1)",
                "Active canonical entities, each counted once.",
                "Active Entities",
                synonyms=("entities", "assets", "elements"),
            ),
            Measure(
                "average_inherent_risk",
                "AVG(inherent_risk_score)",
                "Average derived risk score, from 0 to 100.",
                "Average Inherent Risk",
                ("inherent_risk_score",),
                synonyms=("average risk", "mean risk score"),
            ),
            Measure(
                "highest_inherent_risk",
                "MAX(inherent_risk_score)",
                "Highest derived risk score, from 0 to 100.",
                "Highest Inherent Risk",
                ("inherent_risk_score",),
                synonyms=("maximum risk", "worst risk"),
            ),
            Measure(
                "exploited_entities",
                f"COUNT(1) FILTER (WHERE exploitation_state IN ({_ACTIVELY_EXPLOITED}))",
                "Entities threat intelligence reports as exploited Wide or Confirmed.",
                "Exploited Entities",
                ("exploitation_state",),
                synonyms=("actively exploited", "exploited assets"),
            ),
            Measure(
                "tier_one_entities",
                f"COUNT(1) FILTER (WHERE application_criticality IN ({_in(TIER_ONE_VALUES)}))",
                "Entities of the highest business criticality, TIER_1 or CRITICAL.",
                "Tier 1 Entities",
                ("application_criticality",),
                synonyms=("mission critical", "crown jewels"),
            ),
            Measure(
                "restricted_data_entities",
                f"COUNT(1) FILTER (WHERE data_sensitivity IN ({_in(RESTRICTED_VALUES)}))",
                "Entities holding restricted or secret data.",
                "Restricted Data Entities",
                ("data_sensitivity",),
                synonyms=("sensitive data", "restricted data"),
            ),
            _rate(
                "exploited_share",
                "exploited_entities",
                "active_entities",
                "Share of active entities reported exploited Wide or Confirmed.",
                "Exploited Share",
            ),
        ),
        filter=f"{_ACTIVE_ROW} AND {estate_entity_sql()}",
        filter_columns=(*_ACTIVE_COLUMNS, "contributing_sources", "c4_level", "entity_type"),
    )
    conformance = MetricView(
        METRIC_VIEW_CONFORMANCE,
        "Reference pattern conformance of the active elements bound to a pattern; a "
        "solution conforms only when its hosting nodes meet the pattern resiliency profile.",
        source,
        dimensions=(
            _column_dimension("pattern_id", "Pattern", ("reference architecture", "blueprint")),
            _column_dimension("pattern_role", "Pattern Role", ("building block",)),
            _column_dimension("pattern_conformance", "Conformance", ("compliance",)),
            _column_dimension("c4_level", "C4 Level", ("architecture level",)),
            _column_dimension("application_criticality", "Criticality", ("tier",)),
            _column_dimension("owner_email", "Owner", ("owner", "accountable person")),
            _column_dimension("dog_tag_apm", "Business Application", ("APM", "application ID")),
            _column_dimension(
                "dog_tag_trmp", "Technology Product", ("TRMP", "technology product ID")
            ),
            _column_dimension("csdm_class", "CSDM Class", ("CMDB class",)),
            _column_dimension("csdm_domain", "CSDM Domain", ("architecture domain",)),
        ),
        measures=(
            Measure(
                "bound_elements",
                "COUNT(1)",
                "Active elements bound to a reference pattern.",
                "Bound Elements",
                synonyms=("pattern-bound elements",),
            ),
            Measure(
                "compliant_elements",
                "COUNT(1) FILTER (WHERE pattern_conformance = 'Compliant')",
                "Bound elements whose solution conforms.",
                "Compliant Elements",
                ("pattern_conformance",),
                synonyms=("conforming",),
            ),
            Measure(
                "non_compliant_elements",
                "COUNT(1) FILTER (WHERE pattern_conformance = 'Non-Compliant')",
                "Bound elements whose solution does not conform.",
                "Non-Compliant Elements",
                ("pattern_conformance",),
                synonyms=("non-conforming", "violations"),
            ),
            Measure(
                "exempt_elements",
                "COUNT(1) FILTER (WHERE pattern_conformance = 'Exempt')",
                "Bound elements whose failures an unexpired exception waives.",
                "Exempt Elements",
                ("pattern_conformance",),
                synonyms=("waived",),
            ),
            _rate(
                "conformance_rate",
                "compliant_elements",
                "bound_elements",
                "Share of bound elements whose solution conforms.",
                "Conformance Rate",
            ),
        ),
        filter=f"{_ACTIVE_ROW} AND pattern_id IS NOT NULL",
        filter_columns=(*_ACTIVE_COLUMNS, "pattern_id"),
    )
    estate = MetricView(
        METRIC_VIEW_ESTATE_HEALTH,
        "Health of the canonical estate: how many sources agree on each entity, what has "
        "gone stale, and which attributes are defaults rather than a source answer.",
        source,
        dimensions=(
            _column_dimension("entity_type", "Entity Type", ("resource type",)),
            _column_dimension("c4_level", "C4 Level", ("architecture level",)),
            _column_dimension("current_record_status", "Record Status", ("status",)),
            _column_dimension("csdm_class", "CSDM Class", ("CMDB class",)),
            _column_dimension("csdm_domain", "CSDM Domain", ("architecture domain",)),
            _column_dimension("csdm_lifecycle_stage", "Lifecycle Stage", ("life cycle stage",)),
            Dimension(
                "owner_provenance",
                "_attr_provenance['owner_email']",
                "The source that supplied the owner, or DEFAULT_POLICY or NONE.",
                "Owner Provenance",
                ("_attr_provenance",),
                ("owner source",),
            ),
            Dimension(
                "sensitivity_provenance",
                "_attr_provenance['data_sensitivity']",
                "The source that supplied the data sensitivity, or DEFAULT_POLICY or NONE.",
                "Sensitivity Provenance",
                ("_attr_provenance",),
                ("classification source",),
            ),
        ),
        measures=(
            Measure(
                "entities",
                "COUNT(1)",
                "Current canonical entities, active or stale, each counted once.",
                "Entities",
            ),
            Measure(
                "stale_entities",
                "COUNT(1) FILTER (WHERE current_record_status = 'STALE')",
                "Entities whose records have all been gone 7 days.",
                "Stale Entities",
                ("current_record_status",),
                synonyms=("stale", "disappeared"),
            ),
            Measure(
                "multi_source_entities",
                "COUNT(1) FILTER (WHERE size(contributing_sources) > 1)",
                "Entities more than one source reports.",
                "Multi-Source Entities",
                ("contributing_sources",),
                synonyms=("corroborated", "matched across sources"),
            ),
            Measure(
                "entities_without_owner",
                "COUNT(1) FILTER (WHERE owner_email IS NULL)",
                "Entities no source gives an owner for.",
                "Entities Without Owner",
                ("owner_email",),
                synonyms=("unowned", "missing owner"),
            ),
            Measure(
                "unclassified_entities",
                "COUNT(1) FILTER (WHERE data_sensitivity = 'UNCLASSIFIED')",
                "Entities no source classifies.",
                "Unclassified Entities",
                ("data_sensitivity",),
                synonyms=("unclassified", "missing classification"),
            ),
            _rate(
                "multi_source_share",
                "multi_source_entities",
                "entities",
                "Share of entities more than one source reports.",
                "Multi-Source Share",
            ),
            _rate(
                "stale_share",
                "stale_entities",
                "entities",
                "Share of entities that have gone stale.",
                "Stale Share",
            ),
        ),
        # A security finding is an entity under its resource, many to a resource:
        # counted here it would outnumber the estate whose health this measures.
        filter=f"{_CURRENT_ROW} AND {not_a_finding_sql()}",
        filter_columns=(*_CURRENT_COLUMNS, "entity_type"),
    )
    return (
        *(
            (Relation(catalog, schemas.gold, view.name), view)
            for view in (risk, conformance, estate)
        ),
        data_quality_metric_view(catalog, schemas),
        finops_metric_view(catalog, schemas),
        ai_governance_metric_view(catalog, schemas),
        it_asset_lifecycle_metric_view(catalog, schemas),
        vr_exposure_metric_view(catalog, schemas),
        site_rotation_metric_view(catalog, schemas),
    )


def _finops_dimension(column: str, display_name: str, synonyms: Tuple[str, ...]) -> Dimension:
    return Dimension(
        column, column, FINOPS_COLUMN_COMMENTS[column], display_name, (column,), synonyms
    )


def finops_metric_view(catalog: str, schemas: CanonicalSchemas) -> Tuple[Relation, MetricView]:
    """``mv_finops_tbm_posture`` over the current TBM cost records: spend against
    budget and forecast, unallocated spend, savings and commitment coverage, by TBM
    tower, cost pool, cost center and period. Every amount is in its row's currency,
    so the currency is a dimension and answers name it."""
    measures = (
        Measure(
            "cost_records",
            "COUNT(1)",
            "TBM cost records.",
            "Cost Records",
        ),
        Measure(
            "actual_spend",
            "SUM(actual_cost)",
            "Actual spend; sum within one currency_code.",
            "Actual Spend",
            ("actual_cost",),
            synonyms=("spend", "actual cost", "run cost", "IT spend"),
        ),
        Measure(
            "budget",
            "SUM(budget_cost)",
            "Budgeted spend; sum within one currency_code.",
            "Budget",
            ("budget_cost",),
            synonyms=("budget", "planned spend"),
        ),
        Measure(
            "forecast",
            "SUM(forecast_cost)",
            "Forecast spend; sum within one currency_code.",
            "Forecast",
            ("forecast_cost",),
            synonyms=("forecast", "projected spend"),
        ),
        Measure(
            "budget_variance",
            "MEASURE(actual_spend) - MEASURE(budget)",
            "Actual spend above budget; negative when under budget.",
            "Budget Variance",
            measures=("actual_spend", "budget"),
            synonyms=("variance", "overspend", "over budget"),
        ),
        Measure(
            "unallocated_spend",
            "SUM(actual_cost) FILTER (WHERE is_unallocated)",
            "Actual spend no CI, cloud resource or dog-tag allocates to an entity.",
            "Unallocated Spend",
            ("actual_cost", "is_unallocated"),
            synonyms=("unallocated cost", "untagged spend", "orphaned spend"),
        ),
        Measure(
            "unallocated_share",
            "try_divide(MEASURE(unallocated_spend), MEASURE(actual_spend))",
            "Share of actual spend that is unallocated.",
            "Unallocated Share",
            measures=("unallocated_spend", "actual_spend"),
            synonyms=("allocation gap",),
        ),
        Measure(
            "rightsizing_savings",
            "SUM(rightsizing_savings_opportunity)",
            "Saving rightsizing could make; sum within one currency_code.",
            "Rightsizing Savings",
            ("rightsizing_savings_opportunity",),
            synonyms=("savings opportunity", "rightsizing", "waste"),
        ),
        Measure(
            "average_commitment_coverage",
            "AVG(commitment_coverage_pct)",
            "Mean share of usage covered by reservations or savings plans, 0 to 100.",
            "Average Commitment Coverage",
            ("commitment_coverage_pct",),
            synonyms=("commitment coverage", "reservation coverage", "savings plan coverage"),
        ),
    )
    view = MetricView(
        METRIC_VIEW_FINOPS,
        "TBM spend posture of the estate from Apptio or Cloudability: spend against budget, "
        "unallocated spend, savings and commitment coverage. Amounts are in currency_code.",
        Relation(catalog, schemas.gold, VIEW_FINOPS_CURRENT),
        dimensions=(
            _finops_dimension("currency_code", "Currency", ("currency",)),
            _finops_dimension("fiscal_period", "Fiscal Period", ("period", "month", "quarter")),
            _finops_dimension("tbm_tower", "TBM Tower", ("IT tower", "tower")),
            _finops_dimension("tbm_sub_tower", "TBM Sub-Tower", ("sub-tower",)),
            _finops_dimension("tbm_cost_pool", "TBM Cost Pool", ("cost pool",)),
            _finops_dimension("cost_center", "Cost Center", ("cost centre", "chargeback")),
            _finops_dimension("business_unit", "Business Unit", ("BU", "division")),
            _finops_dimension("source_platform", "FinOps Platform", ("Apptio", "Cloudability")),
            _finops_dimension("allocation_method", "Allocation Method", ("allocated by",)),
            _finops_dimension("dog_tag_apm", "Business Application", ("APM", "application ID")),
            _finops_dimension(
                "dog_tag_trmp", "Technology Product", ("TRMP", "technology product ID")
            ),
        ),
        measures=measures,
    )
    return Relation(catalog, schemas.gold, METRIC_VIEW_FINOPS), view


_AI_COMMENTS = dict(VIEW_SEMANTICS[VIEW_AI_GOVERNANCE_CURRENT].columns)
_AI_ENTITIES = "COUNT(DISTINCT enterprise_entity_id)"


def _ai_dimension(column: str, display_name: str, synonyms: Tuple[str, ...]) -> Dimension:
    return Dimension(column, column, _AI_COMMENTS[column], display_name, (column,), synonyms)


def ai_governance_metric_view(
    catalog: str, schemas: CanonicalSchemas
) -> Tuple[Relation, MetricView]:
    """``mv_ai_governance_posture`` over the active AI entities (ADR 0030): how many
    there are, how many ServiceNow holds no record of, how many may not run, how
    many are high risk, and what they cost. An entity with cost in several periods
    or currencies has a row for each, so entities are counted distinct."""
    measures = (
        Measure(
            "active_ai_entities",
            _AI_ENTITIES,
            "Active AI entities, each counted once.",
            "Active AI Entities",
            ("enterprise_entity_id",),
            synonyms=("AI systems", "AI assets", "AI inventory"),
        ),
        Measure(
            "shadow_ai_entities",
            f"{_AI_ENTITIES} FILTER (WHERE is_shadow_ai)",
            "Discovered cloud AI resources ServiceNow holds no record of: what the "
            "SHADOW_AI_RESOURCE finding reports. Zero until ServiceNow has records.",
            "Shadow AI Entities",
            ("enterprise_entity_id", "is_shadow_ai"),
            synonyms=("shadow AI", "unregistered AI", "ungoverned AI"),
        ),
        Measure(
            "unapproved_ai_entities",
            f"{_AI_ENTITIES} FILTER (WHERE is_ai_runtime AND ({unapproved_sql()}))",
            "Running AI systems that are rejected, unapproved or of the unacceptable "
            "tier: what the UNAPPROVED_AI_IN_PROD finding reports.",
            "Unapproved AI Entities",
            ("enterprise_entity_id", "is_ai_runtime", AI_APPROVAL_STATUS, AI_RISK_TIER),
            synonyms=("unapproved AI", "rejected AI", "prohibited AI"),
        ),
        Measure(
            "high_risk_ai_entities",
            f"{_AI_ENTITIES} FILTER (WHERE {AI_RISK_TIER} IN ({_in(HIGH_RISK_TIERS)}))",
            "Active AI entities of the high or unacceptable risk tier.",
            "High Risk AI Entities",
            ("enterprise_entity_id", AI_RISK_TIER),
            synonyms=("high risk AI", "high-risk AI systems"),
        ),
        Measure(
            "ai_actual_spend",
            "SUM(actual_cost)",
            "Actual cost allocated to the AI entities; sum within one currency_code.",
            "AI Actual Spend",
            ("actual_cost",),
            synonyms=("AI spend", "AI cost", "cost of AI"),
        ),
    )
    view = MetricView(
        METRIC_VIEW_AI_GOVERNANCE,
        "AI governance posture of the estate: the active AI systems by risk tier and "
        "approval, those ServiceNow AI Control Tower holds no record of, and their cost. "
        "Amounts are in currency_code.",
        Relation(catalog, schemas.gold, VIEW_AI_GOVERNANCE_CURRENT),
        dimensions=(
            _ai_dimension("ai_risk_tier", "AI Risk Tier", ("AI risk", "risk tier")),
            _ai_dimension("ai_approval_status", "AI Approval Status", ("AI approval",)),
            _ai_dimension("ai_model_family", "Model Family", ("foundation model", "LLM")),
            _ai_dimension("ai_hosting_type", "AI Hosting Type", ("hosting", "external AI")),
            _ai_dimension("csdm_class", "CSDM Class", ("CMDB class",)),
            _ai_dimension("owner_email", "Owner", ("owner", "accountable person")),
            _ai_dimension("dog_tag_apm", "Business Application", ("APM", "application ID")),
            _ai_dimension("dog_tag_trmp", "Technology Product", ("TRMP", "AI product model")),
            _ai_dimension("fiscal_period", "Fiscal Period", ("period", "month")),
            _ai_dimension("currency_code", "Currency", ("currency",)),
        ),
        measures=measures,
    )
    return Relation(catalog, schemas.gold, METRIC_VIEW_AI_GOVERNANCE), view


def _view_dimension(
    view: str, column: str, display_name: str, synonyms: Tuple[str, ...]
) -> Dimension:
    comment = dict(VIEW_SEMANTICS[view].columns)[column]
    return Dimension(column, column, comment, display_name, (column,), synonyms)


def _count(
    name: str,
    condition: str,
    columns: Tuple[str, ...],
    comment: str,
    display: str,
    synonyms: Tuple[str, ...],
) -> Measure:
    return Measure(
        name, f"COUNT(1) FILTER (WHERE {condition})", comment, display, columns, synonyms=synonyms
    )


def it_asset_lifecycle_metric_view(
    catalog: str, schemas: CanonicalSchemas
) -> Tuple[Relation, MetricView]:
    """``mv_it_asset_lifecycle_posture`` over the active entities with an asset
    attribute (ADR 0032): how many are tracked, past end of life or support, out of
    warranty, disposed yet still discovered, and non-compliant on licences. The
    source view holds one row per entity, so rows are counted."""
    view = VIEW_IT_ASSET_LIFECYCLE_CURRENT
    measures = (
        Measure(
            "tracked_assets",
            "COUNT(1)",
            "Active entities that hold an asset attribute, each counted once.",
            "Tracked Assets",
            synonyms=("assets", "asset inventory", "hardware and software assets"),
        ),
        _count(
            "assets_past_end_of_life",
            "is_past_end_of_life",
            ("is_past_end_of_life",),
            "Assets whose end of life date is past.",
            "Assets Past End of Life",
            ("end of life", "EOL assets"),
        ),
        _count(
            "assets_past_end_of_support",
            "is_past_end_of_support",
            ("is_past_end_of_support",),
            "Assets whose end of support date is past.",
            "Assets Past End of Support",
            ("end of support", "EOS assets", "unsupported assets"),
        ),
        _count(
            "assets_with_expired_warranty",
            "is_warranty_expired",
            ("is_warranty_expired",),
            "Assets whose warranty has expired.",
            "Assets With Expired Warranty",
            ("out of warranty", "expired warranty"),
        ),
        _count(
            "disposed_assets_still_discovered",
            "is_disposed_discovered",
            ("is_disposed_discovered",),
            "Assets disposed of or retired that a cloud, VMware or Ansible source still "
            "reports: what the ZOMBIE_DISPOSED_HARDWARE finding reports.",
            "Disposed Assets Still Discovered",
            ("zombie hardware", "zombie assets"),
        ),
        _count(
            "non_compliant_software_products",
            f"{LICENSE_COMPLIANCE_STATUS} = '{NON_COMPLIANT}'",
            (LICENSE_COMPLIANCE_STATUS,),
            "Software products with more installs than entitlements: what the "
            "UNLICENSED_SOFTWARE_EXPOSURE finding reports.",
            "Non-Compliant Software Products",
            ("unlicensed software", "licence shortfall", "license compliance"),
        ),
    )
    metric = MetricView(
        METRIC_VIEW_IT_ASSET_LIFECYCLE,
        "IT asset life cycle posture of the estate from ServiceNow asset management: "
        "assets past end of life or support, out of warranty, disposed yet running, and "
        "software products short of licences.",
        Relation(catalog, schemas.gold, view),
        dimensions=(
            _view_dimension(view, ASSET_LIFECYCLE_STATE, "Asset Life Cycle State", ("state",)),
            _view_dimension(
                view, LICENSE_COMPLIANCE_STATUS, "Licence Compliance Status", ("licence",)
            ),
            _view_dimension(view, "csdm_class", "CSDM Class", ("CMDB class",)),
            _view_dimension(view, "owner_email", "Owner", ("owner", "accountable person")),
            _view_dimension(view, "dog_tag_apm", "Business Application", ("APM",)),
            _view_dimension(view, "dog_tag_trmp", "Technology Product", ("TRMP",)),
        ),
        measures=measures,
    )
    return Relation(catalog, schemas.gold, METRIC_VIEW_IT_ASSET_LIFECYCLE), metric


def vr_exposure_metric_view(catalog: str, schemas: CanonicalSchemas) -> Tuple[Relation, MetricView]:
    """``mv_vr_exposure_posture`` over the active entities Vulnerability Response
    reports on (ADR 0032): open and critical items, entities past their remediation
    target or with an expired deferral, and critical exposures no patch may come
    for. The source view holds one row per entity."""
    view = VIEW_VR_EXPOSURE_CURRENT
    measures = (
        _count(
            "entities_with_open_vulnerable_items",
            f"{VR_OPEN_VIT_COUNT} > 0",
            (VR_OPEN_VIT_COUNT,),
            "Active entities with an open vulnerable item.",
            "Entities With Open Vulnerable Items",
            ("vulnerable assets", "exposed entities"),
        ),
        Measure(
            "open_vulnerable_items",
            f"SUM({VR_OPEN_VIT_COUNT})",
            "Open vulnerable items across the entities.",
            "Open Vulnerable Items",
            (VR_OPEN_VIT_COUNT,),
            synonyms=("open vulnerabilities", "open VITs"),
        ),
        Measure(
            "critical_vulnerable_items",
            f"SUM({VR_CRITICAL_VIT_COUNT})",
            "Open vulnerable items rated critical.",
            "Critical Vulnerable Items",
            (VR_CRITICAL_VIT_COUNT,),
            synonyms=("critical vulnerabilities", "critical VITs"),
        ),
        _count(
            "entities_past_remediation_target",
            f"{VR_OVERDUE_SLA_COUNT} > 0",
            (VR_OVERDUE_SLA_COUNT,),
            "Entities with an open vulnerable item past its remediation target.",
            "Entities Past Remediation Target",
            ("SLA breaches", "overdue remediation", "past TTR"),
        ),
        _count(
            "entities_with_expired_deferral",
            f"{VR_REMEDIATION_STATUS} = '{EXPIRED_DEFERRAL}'",
            (VR_REMEDIATION_STATUS,),
            "Entities with a vulnerability deferral that has expired: what the "
            "EXPIRED_VULNERABILITY_DEFERRAL finding reports.",
            "Entities With Expired Deferral",
            ("expired exceptions", "expired deferrals"),
        ),
        _count(
            "unpatchable_exposures",
            "is_unpatchable",
            ("is_unpatchable",),
            "Entities with an open critical vulnerable item past their end of life or "
            "end of support.",
            "Unpatchable Exposures",
            ("unpatchable", "unsupported and vulnerable"),
        ),
    )
    metric = MetricView(
        METRIC_VIEW_VR_EXPOSURE,
        "Vulnerability exposure posture from ServiceNow Vulnerability Response: open and "
        "critical vulnerable items, remediation past target, expired deferrals and "
        "critical exposures on unsupported assets.",
        Relation(catalog, schemas.gold, view),
        dimensions=(
            _view_dimension(
                view, VR_REMEDIATION_STATUS, "Remediation Status", ("TTR status", "SLA status")
            ),
            _view_dimension(view, "csdm_class", "CSDM Class", ("CMDB class",)),
            _view_dimension(view, "owner_email", "Owner", ("owner", "accountable person")),
            _view_dimension(view, "dog_tag_apm", "Business Application", ("APM",)),
            _view_dimension(view, "exploitation_state", "Exploitation State", ("exploitation",)),
        ),
        measures=measures,
    )
    return Relation(catalog, schemas.gold, METRIC_VIEW_VR_EXPOSURE), metric


def site_rotation_metric_view(
    catalog: str, schemas: CanonicalSchemas
) -> Tuple[Relation, MetricView]:
    """``mv_app_site_rotation_posture`` over the rotation compliance of the Business
    Applications the ledger places (ADR 0033): how many there are, and how many are
    overdue, compliant or have never rotated. The source view holds one row per
    application, so rows are counted."""
    comments = dict(ROTATION_VIEW_SEMANTICS[VIEW_COMPLIANCE].columns)
    status = "rotation_compliance_status"

    def dimension(column: str, display_name: str, synonyms: Tuple[str, ...]) -> Dimension:
        return Dimension(column, column, comments[column], display_name, (column,), synonyms)

    def status_count(name: str, value: str, comment: str, display: str, *synonyms: str) -> Measure:
        return _count(name, f"{status} = '{value}'", (status,), comment, display, synonyms)

    measures = (
        Measure(
            "applications",
            "COUNT(1)",
            "Business Applications with a placement in the ledger, each counted once.",
            "Applications",
            synonyms=("placed applications", "applications with a placement"),
        ),
        status_count(
            "overdue_applications",
            OVERDUE,
            "Applications past their rotation interval: what the OVERDUE_APP_SITE_ROTATION "
            "finding reports for those in scope.",
            "Overdue Applications",
            "overdue rotations",
            "rotation overdue",
        ),
        status_count(
            "compliant_applications",
            COMPLIANT,
            "Applications that rotated site within their interval and ran their soak.",
            "Compliant Applications",
            "rotated applications",
            "rotation compliant",
        ),
        status_count(
            "never_rotated_applications",
            NEVER_ROTATED,
            "Applications still within their interval that no site rotation is recorded for.",
            "Never Rotated Applications",
            "never rotated",
            "no rotation",
        ),
        Measure(
            "average_days_since_last_rotation",
            "AVG(days_since_last_rotation)",
            "Mean days since the last site rotation, or since the first placement.",
            "Average Days Since Last Rotation",
            ("days_since_last_rotation",),
            synonyms=("rotation age", "days since rotation"),
        ),
    )
    metric = MetricView(
        METRIC_VIEW_SITE_ROTATION,
        "Site rotation posture of the Business Applications: where each runs, when it "
        "last moved to another region or datacenter and whether that is within its "
        "interval.",
        Relation(catalog, schemas.gold, VIEW_COMPLIANCE),
        dimensions=(
            dimension(status, "Rotation Compliance Status", ("rotation status",)),
            dimension("application_criticality", "Application Criticality", ("tier",)),
            dimension("active_site_kind", "Active Site Kind", ("site kind", "hosting")),
        ),
        measures=measures,
    )
    return Relation(catalog, schemas.gold, METRIC_VIEW_SITE_ROTATION), metric
