"""The names the data architecture stamps use and what they need in Ardoq: the
fields, the sources whose components carry them and the reports, viewpoints,
broadcasts and widgets that show them (ADR 0051).

Plain data that imports nothing, so the registries and the use-case blueprint
take it with one line each on either side of the trust boundary. A row is the
positional arguments of the blueprint's record of the same name.
"""

from typing import Dict, Mapping, Tuple

STORE_KIND_FIELD = "data_store_kind"
CLASSIFICATION_FIELD = "data_classification_level"
CLASSIFICATION_ORIGIN_FIELD = "data_classification_origin"
OWNER_STATUS_FIELD = "data_owner_status"
REGION_FIELD = "data_region"
SECONDARY_REGION_FIELD = "data_secondary_region"
RESIDENCY_FIELD = "data_residency"
ATTENTION_FIELD = "data_attention"
GAPS_FIELD = "data_governance_gaps"
HIGHEST_FIELD = "data_highest_classification"
STORE_COUNT_FIELD = "data_store_count"
UNCLASSIFIED_COUNT_FIELD = "data_stores_not_classified"
JURISDICTIONS_FIELD = "data_jurisdictions"
SPREAD_FIELD = "data_residency_spread"
APPLICATION_SPREAD_FIELD = "data_application_spread"
CROSS_BORDER_FIELD = "data_cross_border_flows"
STORE_FIELDS: Tuple[str, ...] = (
    STORE_KIND_FIELD,
    CLASSIFICATION_FIELD,
    CLASSIFICATION_ORIGIN_FIELD,
    OWNER_STATUS_FIELD,
    REGION_FIELD,
    SECONDARY_REGION_FIELD,
    RESIDENCY_FIELD,
    ATTENTION_FIELD,
    GAPS_FIELD,
    APPLICATION_SPREAD_FIELD,
    CROSS_BORDER_FIELD,
)
HOLDER_FIELDS: Tuple[str, ...] = (
    HIGHEST_FIELD,
    STORE_COUNT_FIELD,
    UNCLASSIFIED_COUNT_FIELD,
    JURISDICTIONS_FIELD,
    SPREAD_FIELD,
)

# Least sensitive first: the index is the rank the Collibra source reads a
# sensitivity word as, so one vocabulary serves every source.
LEVELS: Tuple[str, ...] = ("Public", "Internal", "Confidential", "Restricted")
NOT_CLASSIFIED = "Not classified"
SENSITIVE_RANK = 2
OWNER_NAMED = "Owner named"
NO_OWNER = "No owner"
UNKNOWN = "Unknown"
# A service that is in no region: a place, and no jurisdiction.
GLOBAL = "Global"
SENSITIVE_UNOWNED = "Sensitive data without an owner"
RESIDENCY_UNKNOWN = "Residency unknown"
# The store keeps a copy in a region of another jurisdiction than its own.
REPLICATED_ABROAD = "Replicated to another jurisdiction"
NOTHING = "None"
ONE_JURISDICTION = "One jurisdiction"
SEVERAL_JURISDICTIONS = "Several jurisdictions"
# One of the stores has no known jurisdiction, so one cannot be claimed.
NOT_ALL_KNOWN = "Not all known"
CLASSIFICATION_DISAGREES = "Classification disagrees"
UNRECOGNISED = "unrecognised value"

LINEAGE_STATUS_FIELD = "data_lineage_status"
UPSTREAM_FIELD = "data_lineage_upstream"
DOWNSTREAM_FIELD = "data_lineage_downstream"
LINEAGE_FIELDS: Tuple[str, ...] = (LINEAGE_STATUS_FIELD, UPSTREAM_FIELD, DOWNSTREAM_FIELD)

READ = "Read"
PARTLY_READ = "Partly read"
NOT_REPORTED = "Not reported"

# The attribute a node carries, and the Ardoq field it is written to.
DATA_ARCHITECTURE_REGISTRY: Dict[str, str] = {
    STORE_KIND_FIELD: "Data_Store_Kind",
    CLASSIFICATION_FIELD: "Data_Classification_Level",
    CLASSIFICATION_ORIGIN_FIELD: "Data_Classification_Origin",
    OWNER_STATUS_FIELD: "Data_Owner_Status",
    REGION_FIELD: "Data_Region",
    SECONDARY_REGION_FIELD: "Data_Secondary_Region",
    RESIDENCY_FIELD: "Data_Residency",
    ATTENTION_FIELD: "Data_Attention",
    GAPS_FIELD: "Data_Governance_Gaps",
    APPLICATION_SPREAD_FIELD: "Data_Application_Spread",
    CROSS_BORDER_FIELD: "Data_Cross_Border_Flows",
    HIGHEST_FIELD: "Highest_Data_Classification",
    STORE_COUNT_FIELD: "Data_Store_Count",
    UNCLASSIFIED_COUNT_FIELD: "Data_Stores_Not_Classified",
    JURISDICTIONS_FIELD: "Data_Jurisdictions",
    SPREAD_FIELD: "Data_Residency_Spread",
    LINEAGE_STATUS_FIELD: "Data_Lineage_Status",
    UPSTREAM_FIELD: "Data_Lineage_Upstream",
    DOWNSTREAM_FIELD: "Data_Lineage_Downstream",
}

# The sources whose resources the rules name as data stores, and the one whose
# schemas say their lineage.
DATA_STORE_SOURCES: Tuple[str, ...] = (
    "AWS",
    "Azure",
    "GCP",
    "OCI",
    "Databricks",
    "Collibra",
    "ServiceNow",
)
DATA_ATTRIBUTE_SOURCES: Tuple[Tuple[Tuple[str, ...], Tuple[str, ...]], ...] = (
    (DATA_STORE_SOURCES, (*STORE_FIELDS, *HOLDER_FIELDS)),
    (("Databricks",), LINEAGE_FIELDS),
)

# Fields that are not Text.
DATA_FIELD_TYPES: Mapping[str, str] = {
    "Data_Store_Kind": "List",
    "Data_Classification_Level": "List",
    "Data_Owner_Status": "List",
    "Data_Residency": "List",
    "Data_Attention": "List",
    "Data_Application_Spread": "List",
    "Highest_Data_Classification": "List",
    "Data_Residency_Spread": "List",
    "Data_Lineage_Status": "List",
    "Data_Store_Count": "Number",
    "Data_Stores_Not_Classified": "Number",
}

# The workspace roles that hold data stores, with the name a report says them by.
_STORE_ROLES: Tuple[Tuple[str, str], ...] = (
    ("aws", "AWS"),
    ("azure", "Azure"),
    ("gcp", "Google Cloud"),
    ("oci", "OCI"),
    ("databricks", "Databricks"),
)
_GOVERNANCE_COLUMNS: Tuple[str, ...] = (
    "Data_Store_Kind",
    "Data_Classification_Level",
    "Data_Owner_Status",
    "Data_Residency",
    "Data_Attention",
    "Data_Governance_Gaps",
    "Highest_Data_Classification",
    "Data_Stores_Not_Classified",
    "Data_Residency_Spread",
    "Data_Application_Spread",
)
LINEAGE_REPORT = "Lakehouse Data Lineage"
UC_DATA = "UC-08"
# The stamps are switched on like a ServiceNow product (ADR 0032): with the flag
# off the blueprint and the readiness check ask for none of what follows.
DATA_PRODUCT = "data"
_GATED: Tuple[str, ...] = (DATA_PRODUCT,)


def governance_report(label: str) -> str:
    """The name of the data store report of the workspace called ``label``."""
    return f"Data Store Governance ({label})"


# (name, workspace role, columns, products)
DATA_REPORT_ROWS: Tuple[Tuple[str, str, Tuple[str, ...], Tuple[str, ...]], ...] = (
    *(
        (governance_report(label), role, _GOVERNANCE_COLUMNS, _GATED)
        for role, label in _STORE_ROLES
    ),
    (
        LINEAGE_REPORT,
        "databricks",
        (
            "Data_Lineage_Status",
            "Data_Lineage_Upstream",
            "Data_Lineage_Downstream",
            "Data_Cross_Border_Flows",
        ),
        _GATED,
    ),
)

# (name, use case, workspace role, field, operator, value, cadence, products)
DATA_BROADCAST_ROWS: Tuple[Tuple[str, str, str, str, str, str, str, Tuple[str, ...]], ...] = (
    *(
        (
            f"Sensitive data without an owner ({label})",
            UC_DATA,
            role,
            "Data_Attention",
            "is",
            SENSITIVE_UNOWNED,
            "weekly",
            _GATED,
        )
        for role, label in _STORE_ROLES
    ),
    *(
        (
            f"Application data in several jurisdictions ({label})",
            UC_DATA,
            role,
            "Data_Application_Spread",
            "is",
            SEVERAL_JURISDICTIONS,
            "weekly",
            _GATED,
        )
        for role, label in _STORE_ROLES
        if role != "databricks"
    ),
)

# (name, use case, component types, reference types, products)
DATA_VIEWPOINT_ROWS: Tuple[
    Tuple[str, str, Tuple[str, ...], Tuple[str, ...], Tuple[str, ...]], ...
] = (
    # From what the business calls its data to where it is held and what runs it.
    (
        "Data Domain to Data Store",
        UC_DATA,
        (
            "Data Community",
            "Data Domain",
            "Data Object",
            "Data Store",
            "Information Object",
            "Business Application",
            "Infrastructure CI",
        ),
        ("contains", "connects"),
        _GATED,
    ),
    # Which lakehouse schema feeds which.
    (
        "Lakehouse Lineage",
        UC_DATA,
        ("Data Platform", "Data Catalog", "Data Schema"),
        ("contains", "connects"),
        _GATED,
    ),
)

# (workspace role, field, chart), for the data officer's dashboard.
DATA_WIDGET_ROWS: Tuple[Tuple[str, str, str], ...] = (
    *((role, "Data_Classification_Level", "pie") for role, _ in _STORE_ROLES),
    *((role, "Data_Attention", "bar") for role, _ in _STORE_ROLES),
    *((role, "Data_Residency", "bar") for role, _ in _STORE_ROLES if role != "databricks"),
    ("databricks", "Data_Lineage_Status", "pie"),
)

# What the data use case gains while the stamps are on: the roles, the reports
# and the fields.
DATA_USE_CASE_ROLES: Tuple[str, ...] = tuple(role for role, _ in _STORE_ROLES)
DATA_USE_CASE_FIELDS: Tuple[str, ...] = tuple(DATA_ARCHITECTURE_REGISTRY.values())
DATA_USE_CASE_REPORTS: Tuple[str, ...] = tuple(row[0] for row in DATA_REPORT_ROWS)
