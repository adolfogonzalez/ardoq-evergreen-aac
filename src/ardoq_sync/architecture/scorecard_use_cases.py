"""What the architecture scorecards add to the Ardoq use-case catalogue, as data
(ADR 0050): the use case, its reports, its heat maps and the charts it puts on
the dashboards.

The catalogue reads these rows and builds its own records from them. This
module imports only the standard library, so both sides of the trust boundary
and the bootstrap script can read it.
"""

from typing import Mapping, NamedTuple, Tuple

# The product that switches all of this on, as the readiness audit and the
# bootstrap name it.
PRODUCT = "scorecard"
WORKSPACE = "architecture_scorecard"

# The use case's place in the catalogue: its ID is UC-<number>.
USE_CASE_NUMBER = 22
USE_CASE_ID = f"UC-{USE_CASE_NUMBER:02d}"


class ReportRow(NamedTuple):
    name: str
    workspace: str
    columns: Tuple[str, ...]


class UseCaseRow(NamedTuple):
    name: str
    solution: str
    workspaces: Tuple[str, ...]
    report: str
    more_fields: Tuple[str, ...]
    more_reports: Tuple[str, ...]


class ViewpointRow(NamedTuple):
    name: str
    component_types: Tuple[str, ...]
    reference_types: Tuple[str, ...]


class WidgetRow(NamedTuple):
    workspace: str
    field: str
    chart: str


# Each application's score against the Azure Well-Architected Framework and
# NIST SP 800-160 Vol. 2, lowest first, and the rules applications fail.
REPORTS: Tuple[ReportRow, ...] = (
    ReportRow(
        "Well-Architected Scorecard",
        WORKSPACE,
        (
            "WAF_Overall_Score",
            "WAF_Reliability_Score",
            "WAF_Security_Score",
            "WAF_Cost_Optimization_Score",
            "WAF_Operational_Excellence_Score",
            "WAF_Performance_Efficiency_Score",
            "WAF_Pillars_Not_Assessed",
            "Scorecard_Assessed_Percent",
        ),
    ),
    ReportRow(
        "Cyber Resiliency Scorecard",
        WORKSPACE,
        (
            "NIST_Overall_Score",
            "NIST_Prevent_Or_Avoid_Score",
            "NIST_Prepare_Score",
            "NIST_Continue_Score",
            "NIST_Constrain_Score",
            "NIST_Reconstitute_Score",
            "NIST_Understand_Score",
            "NIST_Transform_Score",
            "NIST_Re_Architect_Score",
            "NIST_Techniques_Evidenced",
            "NIST_Objectives_Not_Assessed",
            "Scorecard_Assessed_Percent",
        ),
    ),
    ReportRow(
        "Scorecard Findings by Pillar",
        WORKSPACE,
        (
            "Scorecard_WAF_Pillar",
            "Scorecard_NIST_Technique",
            "Scorecard_Rule_Id",
            "Scorecard_Failing_Resources",
            "Scorecard_Rule_Weight",
            "Scorecard_Remediation",
        ),
    ),
)

# Each application's score against the five Well-Architected pillars and the
# cyber resiliency objectives, and the rules it fails.
USE_CASE = UseCaseRow(
    "Well-Architected and Cyber Resiliency Scorecards",
    "Application Risk and Compliance",
    (WORKSPACE,),
    "Well-Architected Scorecard",
    (
        "Dog_Tag_APM",
        "Scorecard_Rules_Failed",
        "Scorecard_Rules_Not_Assessed",
        "Scorecard_NIST_Objectives",
        "Scorecard_Failing_Sample",
        "Scorecard_Scored_At",
    ),
    ("Cyber Resiliency Scorecard", "Scorecard Findings by Pillar"),
)

# A heat map of each application's scorecard: colour the scorecards by a
# pillar's or an objective's score, with the rules each fails beneath it.
_HEAT_MAP_TYPES = ("Business Application", "Application Scorecard", "Scorecard Finding")
_HEAT_MAP_REFERENCES = ("contains", "servicenowDogTagAppLink")
VIEWPOINTS: Tuple[ViewpointRow, ...] = (
    ViewpointRow("Well-Architected Heat Map", _HEAT_MAP_TYPES, _HEAT_MAP_REFERENCES),
    ViewpointRow("Cyber Resiliency Heat Map", _HEAT_MAP_TYPES, _HEAT_MAP_REFERENCES),
)

# The charts the use case adds, by the name of the dashboard that takes them.
# Beside the scores of each dashboard is the share of the rules that could be
# judged: a score that rests on one rule reads as what it is.
_ASSESSED = WidgetRow(WORKSPACE, "Scorecard_Assessed_Percent", "bar")
DASHBOARD_WIDGETS: Mapping[str, Tuple[WidgetRow, ...]] = {
    "Architecture Review Board": (
        WidgetRow(WORKSPACE, "WAF_Overall_Score", "bar"),
        _ASSESSED,
        WidgetRow(WORKSPACE, "Scorecard_WAF_Pillar", "pie"),
    ),
    "CTO Technology": (
        WidgetRow(WORKSPACE, "WAF_Reliability_Score", "bar"),
        WidgetRow(WORKSPACE, "WAF_Operational_Excellence_Score", "bar"),
        WidgetRow(WORKSPACE, "WAF_Performance_Efficiency_Score", "bar"),
        _ASSESSED,
    ),
    "CISO Risk and Threat": (
        WidgetRow(WORKSPACE, "WAF_Security_Score", "bar"),
        WidgetRow(WORKSPACE, "NIST_Overall_Score", "bar"),
        _ASSESSED,
        WidgetRow(WORKSPACE, "Scorecard_NIST_Technique", "pie"),
    ),
    "FinOps Cost": (WidgetRow(WORKSPACE, "WAF_Cost_Optimization_Score", "bar"), _ASSESSED),
}
