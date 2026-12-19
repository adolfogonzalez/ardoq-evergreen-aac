"""The names an application scorecard is published under (ADR 0050): its source,
its node types and fields, and the Ardoq component types and fields they become.

Kept apart from the scoring and from the connector, and importing nothing of
the package, so the registries and the blueprint can read the names without
loading either.
"""

from typing import Dict, Mapping, Tuple

SOURCE_NAME = "ArchitectureScorecard"

# The five pillars, as "What is the Azure Well-Architected Framework?" names them.
WAF_PILLARS: Tuple[str, ...] = (
    "Reliability",
    "Security",
    "Cost Optimization",
    "Operational Excellence",
    "Performance Efficiency",
)
# The cyber resiliency objectives and techniques of NIST SP 800-160 Vol. 2 Rev. 1.
NIST_OBJECTIVES: Tuple[str, ...] = (
    "Prevent or Avoid",
    "Prepare",
    "Continue",
    "Constrain",
    "Reconstitute",
    "Understand",
    "Transform",
    "Re-Architect",
)
NIST_TECHNIQUES: Tuple[str, ...] = (
    "Adaptive Response",
    "Analytic Monitoring",
    "Contextual Awareness",
    "Coordinated Protection",
    "Deception",
    "Diversity",
    "Dynamic Positioning",
    "Non-Persistence",
    "Privilege Restriction",
    "Realignment",
    "Redundancy",
    "Segmentation",
    "Substantiated Integrity",
    "Unpredictability",
)
# The objectives each technique helps achieve: Table D-13 of the publication,
# its rows for the techniques. A rule may claim no other pairing.
_PREVENT, _PREPARE, _CONTINUE, _CONSTRAIN = "Prevent or Avoid", "Prepare", "Continue", "Constrain"
_RECONSTITUTE, _UNDERSTAND = "Reconstitute", "Understand"
_TRANSFORM, _RE_ARCHITECT = "Transform", "Re-Architect"
TECHNIQUE_OBJECTIVES: Mapping[str, Tuple[str, ...]] = {
    "Adaptive Response": (_PREVENT, _PREPARE, _CONTINUE, _CONSTRAIN, _RECONSTITUTE, _UNDERSTAND),
    "Analytic Monitoring": (_CONTINUE, _CONSTRAIN, _RECONSTITUTE, _UNDERSTAND),
    "Contextual Awareness": (_PREPARE, _CONTINUE, _RECONSTITUTE, _UNDERSTAND),
    "Coordinated Protection": (
        _PREVENT,
        _PREPARE,
        _CONTINUE,
        _RECONSTITUTE,
        _UNDERSTAND,
        _TRANSFORM,
        _RE_ARCHITECT,
    ),
    "Deception": (_PREVENT, _UNDERSTAND),
    "Diversity": (_PREVENT, _PREPARE, _CONTINUE, _CONSTRAIN, _RE_ARCHITECT),
    "Dynamic Positioning": (_PREVENT, _CONTINUE, _CONSTRAIN, _RECONSTITUTE, _UNDERSTAND),
    "Non-Persistence": (_PREVENT, _CONSTRAIN, _TRANSFORM, _RE_ARCHITECT),
    "Privilege Restriction": (_PREVENT, _CONSTRAIN, _RECONSTITUTE),
    "Realignment": (_PREVENT, _TRANSFORM, _RE_ARCHITECT),
    "Redundancy": (_PREVENT, _PREPARE, _CONTINUE, _RECONSTITUTE, _TRANSFORM, _RE_ARCHITECT),
    "Segmentation": (_PREVENT, _CONSTRAIN, _RECONSTITUTE, _RE_ARCHITECT),
    "Substantiated Integrity": (_CONTINUE, _CONSTRAIN, _RECONSTITUTE, _UNDERSTAND),
    "Unpredictability": (_PREVENT, _CONSTRAIN),
}

ROOT_TYPE = "ScorecardSet"
SCORECARD_TYPE = "ApplicationScorecard"
FINDING_TYPE = "ScorecardFinding"

WAF_OVERALL = "waf_overall_score"
WAF_NOT_ASSESSED = "waf_pillars_not_assessed"
NIST_OVERALL = "nist_overall_score"
NIST_NOT_ASSESSED = "nist_objectives_not_assessed"
NIST_TECHNIQUES_EVIDENCED = "nist_techniques_evidenced"
RULES_PASSED = "scorecard_rules_passed"
RULES_FAILED = "scorecard_rules_failed"
RULES_NOT_ASSESSED = "scorecard_rules_not_assessed"
ASSESSED_PERCENT = "scorecard_assessed_percent"
RESOURCES = "scorecard_resources"
# When the run that scored the application started, in UTC: a scorecard a
# later run could not rebuild keeps the time of the run that built it.
SCORED_AT = "scorecard_scored_at"
FAILED_RULES = "scorecard_failed_rules"

RULE_ID = "scorecard_rule_id"
RULE_PILLAR = "scorecard_waf_pillar"
RULE_TECHNIQUE = "scorecard_nist_technique"
RULE_OBJECTIVES = "scorecard_nist_objectives"
RULE_WEIGHT = "scorecard_rule_weight"
FAILING_RESOURCES = "scorecard_failing_resources"
ASSESSED_RESOURCES = "scorecard_assessed_resources"
FAILING_SAMPLE = "scorecard_failing_sample"
REMEDIATION = "scorecard_remediation"

_UPPER_WORDS = frozenset({"waf", "nist"})


def ardoq_field(name: str) -> str:
    """The Ardoq field a node field is published as: ``waf_overall_score`` is
    ``WAF_Overall_Score``."""
    return "_".join(
        part.upper() if part in _UPPER_WORDS else part.capitalize() for part in name.split("_")
    )


# Written out, so a search for a field's name finds where it is defined.
PILLAR_FIELDS: Mapping[str, str] = {
    "Reliability": "waf_reliability_score",
    "Security": "waf_security_score",
    "Cost Optimization": "waf_cost_optimization_score",
    "Operational Excellence": "waf_operational_excellence_score",
    "Performance Efficiency": "waf_performance_efficiency_score",
}
OBJECTIVE_FIELDS: Mapping[str, str] = {
    "Prevent or Avoid": "nist_prevent_or_avoid_score",
    "Prepare": "nist_prepare_score",
    "Continue": "nist_continue_score",
    "Constrain": "nist_constrain_score",
    "Reconstitute": "nist_reconstitute_score",
    "Understand": "nist_understand_score",
    "Transform": "nist_transform_score",
    "Re-Architect": "nist_re_architect_score",
}
SCORE_FIELDS: Tuple[str, ...] = (
    *PILLAR_FIELDS.values(),
    WAF_OVERALL,
    *OBJECTIVE_FIELDS.values(),
    NIST_OVERALL,
)
COUNT_FIELDS: Tuple[str, ...] = (
    RULES_PASSED,
    RULES_FAILED,
    RULES_NOT_ASSESSED,
    ASSESSED_PERCENT,
    RESOURCES,
    RULE_WEIGHT,
    FAILING_RESOURCES,
    ASSESSED_RESOURCES,
)
SCORECARD_ATTRIBUTES: Tuple[str, ...] = (
    *SCORE_FIELDS,
    WAF_NOT_ASSESSED,
    NIST_NOT_ASSESSED,
    NIST_TECHNIQUES_EVIDENCED,
    RULES_PASSED,
    RULES_FAILED,
    RULES_NOT_ASSESSED,
    ASSESSED_PERCENT,
    RESOURCES,
    FAILED_RULES,
    SCORED_AT,
)
FINDING_ATTRIBUTES: Tuple[str, ...] = (
    RULE_ID,
    RULE_PILLAR,
    RULE_TECHNIQUE,
    RULE_OBJECTIVES,
    RULE_WEIGHT,
    FAILING_RESOURCES,
    ASSESSED_RESOURCES,
    FAILING_SAMPLE,
    REMEDIATION,
)
ALL_ATTRIBUTES: Tuple[str, ...] = (*SCORECARD_ATTRIBUTES, *FINDING_ATTRIBUTES)

# What the default registries take: each node type's Ardoq component type, and
# each node field's Ardoq field.
TYPE_REGISTRY: Dict[str, str] = {
    f"{SOURCE_NAME}_{ROOT_TYPE}_0": "Scorecard Set",
    f"{SOURCE_NAME}_{SCORECARD_TYPE}_1": "Application Scorecard",
    f"{SOURCE_NAME}_{FINDING_TYPE}_2": "Scorecard Finding",
}
ATTRIBUTE_REGISTRY: Dict[str, str] = {name: ardoq_field(name) for name in ALL_ATTRIBUTES}
# The Ardoq field type of each field that is not text.
FIELD_TYPES: Dict[str, str] = {
    **{ardoq_field(name): "Number" for name in (*SCORE_FIELDS, *COUNT_FIELDS)},
    ardoq_field(RULE_PILLAR): "List",
    ardoq_field(RULE_TECHNIQUE): "List",
    ardoq_field(SCORED_AT): "Date",
}

# --- The Unity Catalog read model ---------------------------------------------

READ_MODEL_SCORECARDS = "architecture_scorecards"
READ_MODEL_FINDINGS = "architecture_scorecard_findings"
READ_MODEL_SCORECARDS_VIEW = "v_architecture_scorecards"
READ_MODEL_FINDINGS_VIEW = "v_architecture_scorecard_findings"
APPLICATION = "application"
# The application of the one row a run writes when it read every source whole
# and found no application to score. The row makes that run the newest, so the
# views show no scorecard and no finding; the scorecards view leaves it out.
READ_MODEL_NO_APPLICATION = ""
_TEXT_COLUMNS = (
    WAF_NOT_ASSESSED,
    NIST_NOT_ASSESSED,
    NIST_TECHNIQUES_EVIDENCED,
    FAILED_RULES,
    SCORED_AT,
)
# One row per application per run, then one per rule it fails: the node's fields
# under their own names, a list as its values joined by ", ".
READ_MODEL_SCORECARD_COLUMNS: Tuple[Tuple[str, str], ...] = (
    ("run_id", "STRING"),
    (APPLICATION, "STRING"),
    ("name", "STRING"),
    *((name, "STRING" if name in _TEXT_COLUMNS else "BIGINT") for name in SCORECARD_ATTRIBUTES),
    ("published_at", "TIMESTAMP"),
)
READ_MODEL_FINDING_COLUMNS: Tuple[Tuple[str, str], ...] = (
    ("run_id", "STRING"),
    (APPLICATION, "STRING"),
    ("name", "STRING"),
    *((name, "BIGINT" if name in COUNT_FIELDS else "STRING") for name in FINDING_ATTRIBUTES),
    ("published_at", "TIMESTAMP"),
)
_SCORE = "from 0 to 100; empty when no rule of it could be judged."
READ_MODEL_COLUMN_COMMENTS: Dict[str, str] = {
    APPLICATION: "The application the row scores, by its APM key.",
    **{
        name: f"Score against the {pillar} pillar of the Azure Well-Architected Framework, {_SCORE}"
        for pillar, name in PILLAR_FIELDS.items()
    },
    WAF_OVERALL: f"Score over every Well-Architected rule that could be judged, {_SCORE}",
    **{
        name: f"Score against the cyber resiliency objective {objective} "
        f"(NIST SP 800-160 Vol. 2), {_SCORE}"
        for objective, name in OBJECTIVE_FIELDS.items()
    },
    NIST_OVERALL: f"Score over every rule that names a cyber resiliency objective, {_SCORE}",
    WAF_NOT_ASSESSED: "The pillars no rule could be judged for: not assessed, which is not zero.",
    NIST_NOT_ASSESSED: "The cyber resiliency objectives no rule could be judged for.",
    NIST_TECHNIQUES_EVIDENCED: "The cyber resiliency techniques a rule the application passes "
    "is evidence of.",
    RULES_PASSED: "Rules every judged resource of the application passes.",
    RULES_FAILED: "Rules at least one judged resource of the application fails.",
    RULES_NOT_ASSESSED: "Rules no resource of the application carries the field of.",
    ASSESSED_PERCENT: "The share of the rules that could be judged, from 0 to 100.",
    RESOURCES: "Resources that carry the dog-tag of the application.",
    FAILED_RULES: "The rules the application fails, by ID and title.",
    SCORED_AT: "When the run that scored the application started, in UTC.",
    RULE_ID: "The rule, by its ID in the rule file.",
    RULE_PILLAR: "The Well-Architected pillar the rule counts towards.",
    RULE_TECHNIQUE: "The cyber resiliency technique the rule gives evidence of, if any.",
    RULE_OBJECTIVES: "The cyber resiliency objectives the rule counts towards.",
    RULE_WEIGHT: "The weight of the rule in a score, from 1 to 10.",
    FAILING_RESOURCES: "Judged resources of the application that fail the rule.",
    ASSESSED_RESOURCES: "Resources of the application the rule could be judged on.",
    FAILING_SAMPLE: "The names of up to ten failing resources.",
    REMEDIATION: "What to change so the rule passes.",
}
