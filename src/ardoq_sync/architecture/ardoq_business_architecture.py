"""What Ardoq needs for the business architecture ServiceNow holds (ADR 0046):
the use case, its reports, viewpoints, broadcast and dashboard widgets, and the
type of each field that is not text.

Plain rows, so the use-case catalogue and the blueprint take them with one
line each and this module imports nothing of either.
"""

from typing import Dict, Tuple

# Switched on like a ServiceNow product, as ardoq_sync.default_registries names it.
PRODUCT = "business"
WORKSPACE = "servicenow"
USE_CASE_NUMBER = 18
USE_CASE_ID = f"UC-{USE_CASE_NUMBER:02d}"
USE_CASE_NAME = "Business Architecture: Capabilities and Value Streams"
SOLUTION = "Business Capability Realization"

# (name, workspace, columns). The first is the use case's own report: what the
# business does, at each level, with who delivers it and what supports it. The
# last lists the capabilities and stages another party delivers or shares.
REPORTS: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
    (
        "Business Capability Map",
        WORKSPACE,
        (
            "Capability_Level",
            "Capability_Parent",
            "Capability_Delivery_Model",
            "Capability_Application_Count",
            "Capability_Stage_Count",
        ),
    ),
    (
        "Value Stream Stages",
        WORKSPACE,
        (
            "Value_Stream",
            "Value_Stream_Type",
            "Stage_Sequence",
            "Stage_Execution_Type",
            "Stage_Participating_Entities",
            "Stage_Capability_Count",
        ),
    ),
    (
        "Partner Dependent Capabilities and Stages",
        WORKSPACE,
        (
            "Capability_Delivery_Model",
            "Capability_Executing_Entities",
            "Stage_Execution_Type",
            "Stage_Participating_Entities",
            "Capability_Value_Streams",
        ),
    ),
)
REPORT_NAMES: Tuple[str, ...] = tuple(name for name, _, _ in REPORTS)

# The fields the use case needs beyond its reports' columns.
MORE_FIELDS: Tuple[str, ...] = (
    "Business_Capability_ID",
    "Capability_Executing_Entities",
    "Capability_Value_Streams",
    "Business_Description",
    "Value_Stream_ID",
    "Value_Stream_Trigger",
    "Value_Stream_Value_Delivered",
    "Value_Stream_Client_Segment",
    "Value_Stream_Stage_Count",
    "Value_Stream_Stage_ID",
)

# (name, use case, workspace, field, operator, value, cadence)
BROADCAST: Tuple[str, str, str, str, str, str, str] = (
    "Capability with no supporting application",
    USE_CASE_ID,
    WORKSPACE,
    "Capability_Application_Count",
    "is",
    "0",
    "monthly",
)

# (name, use case, component types, reference types). The capability hierarchy,
# coloured by Capability_Delivery_Model, then each value stream through its
# stages to the capabilities that enable them and on to the applications and
# infrastructure under those. ServiceNow's relationships between its own records
# are Connects references.
VIEWPOINTS: Tuple[Tuple[str, str, Tuple[str, ...], Tuple[str, ...]], ...] = (
    ("Business Capability Map", USE_CASE_ID, ("Business Capability",), ("connects",)),
    (
        "Value Stream to Capability",
        USE_CASE_ID,
        ("Value Stream", "Value Stream Stage", "Business Capability"),
        ("connects",),
    ),
    (
        "Value Stream to Runtime",
        USE_CASE_ID,
        (
            "Value Stream",
            "Value Stream Stage",
            "Business Capability",
            "Business Application",
            "Application Service",
            "Infrastructure CI",
        ),
        ("connects", "servicenowDogTagAppLink", "servicenowDiscoveryRuntimeLink"),
    ),
)

# (workspace, field, chart), on the Business Owner dashboard.
WIDGETS: Tuple[Tuple[str, str, str], ...] = (
    (WORKSPACE, "Capability_Delivery_Model", "pie"),
    (WORKSPACE, "Stage_Execution_Type", "pie"),
    (WORKSPACE, "Value_Stream_Type", "pie"),
)

# The fields that are not text.
FIELD_TYPES: Dict[str, str] = {
    "Capability_Level": "List",
    "Capability_Delivery_Model": "List",
    "Capability_Application_Count": "Number",
    "Capability_Stage_Count": "Number",
    "Value_Stream_Client_Segment": "List",
    "Value_Stream_Type": "List",
    "Value_Stream_Stage_Count": "Number",
    "Stage_Sequence": "Number",
    "Stage_Execution_Type": "List",
    "Stage_Capability_Count": "Number",
}
