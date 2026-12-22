"""What the cloud security findings give the model, as data (ADR 0048).

The names of the fields a resource and a finding carry, the Ardoq field each is
sent to, and the reports, viewpoint, broadcasts and widgets an administrator
builds from them. The registries, the blueprint and the use-case catalogue each
take their part from here with one line, so the feature is described in one
place. Of the package this module imports only the source descriptions
(``ardoq_sync.source_descriptors``), which import the standard library alone,
so both sides of the trust boundary can read it.
"""

from typing import Dict, Mapping, Tuple

from ardoq_sync.source_descriptors import TRAIT_CLOUD, sources_with, workspaces_with

# The sources whose resources a findings service speaks of, and the workspace
# role of each: the public clouds, in the order described.
SOURCES: Tuple[str, ...] = sources_with(TRAIT_CLOUD)
WORKSPACES: Tuple[str, ...] = workspaces_with(TRAIT_CLOUD)
USE_CASE = "UC-20"
USE_CASE_NAME = "Cloud Security Posture Findings"

# The resource type of a finding's node and the Ardoq component type it takes.
FINDING_TYPE = "SecurityFinding"
FINDING_COMPONENT_TYPE = "Security Finding"
# A finding hangs under its resource, which every cloud tree holds at depth 2.
FINDING_DEPTH = 3
# The feature's key among the products a flag switches on, as the blueprint and
# the readiness check gate what only it needs.
PRODUCT = "findings"


def findings_owner(source: str) -> str:
    """The owner of a cloud's finding components. They are kept apart from the
    cloud's resources, so a findings service that stops answering never counts
    as resources going missing."""
    return f"{source} security findings"


TYPE_REGISTRY: Dict[str, str] = {
    f"{source}_{FINDING_TYPE}_{FINDING_DEPTH}": FINDING_COMPONENT_TYPE for source in SOURCES
}

# On every resource of a cloud whose findings were asked for.
STATUS_FIELD = "security_findings_status"
SERVICE_FIELD = "security_findings_service"
OPEN_FIELD = "security_findings_open"
CRITICAL_FIELD = "security_findings_critical"
HIGH_FIELD = "security_findings_high"
MEDIUM_FIELD = "security_findings_medium"
LOW_FIELD = "security_findings_low"
UNKNOWN_FIELD = "security_findings_unknown"
HIGHEST_FIELD = "security_highest_severity"
OLDEST_FIELD = "security_oldest_open_finding_days"
# On the root of the cloud's tree: the open findings that name no resource the
# inventory holds.
UNMATCHED_FIELD = "security_findings_unmatched"
# On the root of the Azure tree: the subscription's secure score, as a percentage.
SCORE_FIELD = "security_secure_score_percent"
RESOURCE_ATTRIBUTES: Tuple[str, ...] = (
    STATUS_FIELD,
    SERVICE_FIELD,
    OPEN_FIELD,
    CRITICAL_FIELD,
    HIGH_FIELD,
    MEDIUM_FIELD,
    LOW_FIELD,
    UNKNOWN_FIELD,
    HIGHEST_FIELD,
    OLDEST_FIELD,
    UNMATCHED_FIELD,
    SCORE_FIELD,
)

# On a finding's own node.
SEVERITY_FIELD = "finding_severity"
FINDING_STATUS_FIELD = "finding_status"
STANDARD_FIELD = "finding_standard"
CONTROL_FIELD = "finding_control"
FIRST_SEEN_FIELD = "finding_first_seen"
LAST_SEEN_FIELD = "finding_last_seen"
AGE_FIELD = "finding_age_days"
FINDING_ATTRIBUTES: Tuple[str, ...] = (
    SEVERITY_FIELD,
    FINDING_STATUS_FIELD,
    STANDARD_FIELD,
    CONTROL_FIELD,
    FIRST_SEEN_FIELD,
    LAST_SEEN_FIELD,
    AGE_FIELD,
    SERVICE_FIELD,
)
ATTRIBUTES: Tuple[str, ...] = tuple(dict.fromkeys((*RESOURCE_ATTRIBUTES, *FINDING_ATTRIBUTES)))

ATTRIBUTE_REGISTRY: Dict[str, str] = {
    STATUS_FIELD: "Security_Findings_Status",
    SERVICE_FIELD: "Security_Findings_Service",
    OPEN_FIELD: "Security_Findings_Open",
    CRITICAL_FIELD: "Security_Findings_Critical",
    HIGH_FIELD: "Security_Findings_High",
    MEDIUM_FIELD: "Security_Findings_Medium",
    LOW_FIELD: "Security_Findings_Low",
    UNKNOWN_FIELD: "Security_Findings_Unknown",
    HIGHEST_FIELD: "Security_Highest_Severity",
    OLDEST_FIELD: "Security_Oldest_Open_Finding_Days",
    UNMATCHED_FIELD: "Security_Findings_Unmatched",
    SCORE_FIELD: "Security_Secure_Score_Percent",
    SEVERITY_FIELD: "Finding_Severity",
    FINDING_STATUS_FIELD: "Finding_Status",
    STANDARD_FIELD: "Finding_Standard",
    CONTROL_FIELD: "Finding_Control",
    FIRST_SEEN_FIELD: "Finding_First_Seen",
    LAST_SEEN_FIELD: "Finding_Last_Seen",
    AGE_FIELD: "Finding_Age_Days",
}
# The Ardoq field type of each field that is not Text.
FIELD_TYPES: Mapping[str, str] = {
    "Security_Findings_Status": "List",
    "Security_Highest_Severity": "List",
    "Finding_Severity": "List",
    "Finding_Status": "List",
    "Security_Findings_Open": "Number",
    "Security_Findings_Critical": "Number",
    "Security_Findings_High": "Number",
    "Security_Findings_Medium": "Number",
    "Security_Findings_Low": "Number",
    "Security_Findings_Unknown": "Number",
    "Security_Oldest_Open_Finding_Days": "Number",
    "Security_Findings_Unmatched": "Number",
    "Security_Secure_Score_Percent": "Number",
    "Finding_Age_Days": "Number",
    "Finding_First_Seen": "Date",
    "Finding_Last_Seen": "Date",
}

# The severities, worst first, as every cloud's own words are read into them.
CRITICAL = "Critical"
HIGH = "High"
MEDIUM = "Medium"
LOW = "Low"
INFORMATIONAL = "Informational"
# A severity word the mapping file does not name: the finding is still open.
UNKNOWN = "Unknown"
SEVERITIES: Tuple[str, ...] = (CRITICAL, HIGH, MEDIUM, LOW, INFORMATIONAL, UNKNOWN)
NO_FINDINGS = "None"
# Every part of the cloud that can hold a finding on the resource was read
# whole: its counts are all of them, and "None" is a clean bill.
REPORTED = "Reported"
# The service did not answer this run: a failed read.
NOT_REPORTED = "Not reported"
# The cloud answered that the service is not there for the account: not
# enabled, not activated, not permitted, or holding nothing it assessed.
NOT_ENABLED = "Service not enabled"
# AWS only: a region read whole spoke for the resource, or a finding names
# it, while another region read has no hub. What it carries is what the
# regions read hold, and is never a clean bill; with no finding read on it,
# it carries no count and no severity.
PARTLY_REPORTED = "Partly reported"
OPEN = "Open"


def says_reported(fields: Mapping[str, object]) -> bool:
    """Whether a resource's fields say its cloud's findings were read for it."""
    return fields.get(STATUS_FIELD) == REPORTED


# The report of each cloud's open findings, grouped in Ardoq by the application
# its dog-tag names: one report for each cloud workspace.
REPORT_COLUMNS: Tuple[str, ...] = (
    "Dog_Tag_APM",
    "Security_Highest_Severity",
    "Security_Findings_Critical",
    "Security_Findings_High",
    "Security_Findings_Open",
    "Security_Oldest_Open_Finding_Days",
    "Security_Findings_Status",
)
REPORTS: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = tuple(
    (f"Open Security Findings by Application ({source})", workspace, REPORT_COLUMNS)
    for source, workspace in zip(SOURCES, WORKSPACES, strict=True)
)
# What the use case needs beyond its reports' columns.
USE_CASE_FIELDS: Tuple[str, ...] = (
    *REPORT_COLUMNS,
    "Finding_Severity",
    "Finding_Standard",
    "Finding_Control",
    "Finding_Age_Days",
)
# From an application through the resource that runs it to the finding open on it.
VIEWPOINT_NAME = "Cloud Security Findings"
VIEWPOINT_COMPONENT_TYPES: Tuple[str, ...] = (
    "Business Application",
    "Infrastructure CI",
    FINDING_COMPONENT_TYPE,
)
VIEWPOINT_REFERENCE_TYPES: Tuple[str, ...] = (
    "contains",
    "servicenowDogTagAppLink",
    "servicenowDiscoveryRuntimeLink",
)
# A broadcast for each cloud: name, workspace, field, operator, value, cadence.
BROADCASTS: Tuple[Tuple[str, str, str, str, str, str], ...] = tuple(
    (
        f"Critical security finding open ({source})",
        workspace,
        "Security_Highest_Severity",
        "is",
        CRITICAL,
        "daily",
    )
    for source, workspace in zip(SOURCES, WORKSPACES, strict=True)
)
# The CISO dashboard's widgets: workspace, field, chart.
WIDGETS: Tuple[Tuple[str, str, str], ...] = tuple(
    (workspace, "Security_Highest_Severity", "pie") for workspace in WORKSPACES
)
