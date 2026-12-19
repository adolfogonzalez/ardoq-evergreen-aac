"""What the CMDB first adds to Ardoq, as the default registries, the blueprint and
the use cases take it (ADR 0045).

Kept in one module so the fields, their Ardoq types and the reports, broadcasts,
viewpoint and charts that show them are read, and changed, together. All of it
belongs to one feature, switched on like a ServiceNow product: with it off no
workspace needs any of it and the sync owns none of the fields.
"""

from typing import Dict, Mapping, Tuple

# The product the feature's flag switches on, as the blueprint names it.
PRODUCT_CMDB = "cmdb"

# What a configuration item and the resource discovered for it say of each other:
# on both, whether the CMDB holds it and where the two disagree; on the item, what
# discovered it and what the resource holds that the item does not; on the
# resource, the item and what the item holds that the resource does not.
CMDB_COVERAGE_ATTRIBUTES: Tuple[str, ...] = (
    "cmdb_status",
    "cmdb_differences",
    "cmdb_difference_count",
)
CMDB_ITEM_ATTRIBUTES: Tuple[str, ...] = ("cmdb_discovered_by", "cmdb_enriched_fields")
CMDB_RESOURCE_ATTRIBUTES: Tuple[str, ...] = (
    "cmdb_ci_name",
    "cmdb_ci_class",
    "cmdb_supplied_fields",
)
# A column of a configuration item the ServiceNow connector reads only with the
# CMDB first, so only then does the sync own its field.
CMDB_READ_ATTRIBUTES: Tuple[str, ...] = ("support_group",)

# Each attribute with its field in Ardoq.
CMDB_FIRST_FIELDS: Dict[str, str] = {
    "cmdb_status": "CMDB_Status",
    "cmdb_differences": "CMDB_Differences",
    "cmdb_difference_count": "CMDB_Difference_Count",
    "cmdb_discovered_by": "CMDB_Discovered_By",
    "cmdb_enriched_fields": "CMDB_Enriched_Fields",
    "cmdb_ci_name": "CMDB_CI_Name",
    "cmdb_ci_class": "CMDB_CI_Class",
    "cmdb_supplied_fields": "CMDB_Supplied_Fields",
    "support_group": "Support_Group",
}
CMDB_FIELD_TYPES: Mapping[str, str] = {
    "CMDB_Status": "List",
    "CMDB_Difference_Count": "Number",
}
# Every attribute of the CMDB first, and those of them its comparison stamps: a
# run that could not compare marks the stamped ones unsettled.
CMDB_FIRST_ATTRIBUTES: Tuple[str, ...] = tuple(CMDB_FIRST_FIELDS)
CMDB_STAMPED_ATTRIBUTES: Tuple[str, ...] = (
    *CMDB_COVERAGE_ATTRIBUTES,
    *CMDB_ITEM_ATTRIBUTES,
    *CMDB_RESOURCE_ATTRIBUTES,
)

# (name, workspace role, columns): each configuration item with whether this run
# discovered it, and each with what the discovered resource says differently.
CMDB_REPORTS: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
    (
        "CMDB Coverage",
        "servicenow",
        ("CMDB_Status", "CMDB_Discovered_By", "CMDB_Enriched_Fields", "Support_Group"),
    ),
    (
        "CMDB Versus Discovered",
        "servicenow",
        ("CMDB_Differences", "CMDB_Difference_Count", "CMDB_Discovered_By"),
    ),
)

# (name, use case, workspace role, field, operator, value, cadence).
CMDB_BROADCASTS: Tuple[Tuple[str, str, str, str, str, str, str], ...] = (
    (
        "Configuration item not discovered",
        "UC-06",
        "servicenow",
        "CMDB_Status",
        "is",
        "CMDB only, not discovered",
        "weekly",
    ),
    (
        "Configuration item differs from what was discovered",
        "UC-06",
        "servicenow",
        "CMDB_Difference_Count",
        "greater than",
        "0",
        "weekly",
    ),
)

# (name, use case, component types, reference types): an application, the items
# the CMDB holds for it and the resources discovered for them. An item no resource
# reaches was not discovered; a resource no item reaches is missing from the CMDB.
CMDB_VIEWPOINTS: Tuple[Tuple[str, str, Tuple[str, ...], Tuple[str, ...]], ...] = (
    (
        "CMDB Coverage",
        "UC-06",
        ("Business Application", "Application Service", "Infrastructure CI"),
        ("servicenowDogTagAppLink", "servicenowDiscoveryRuntimeLink"),
    ),
)

# The workspace roles whose share of `CMDB_Status` the CTO dashboard charts.
CMDB_STATUS_CHARTS: Tuple[str, ...] = ("servicenow", "azure", "aws", "gcp", "oci", "vmware")
