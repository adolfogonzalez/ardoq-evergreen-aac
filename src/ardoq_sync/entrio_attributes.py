"""The names Entrio and an operator's overrides give the ServiceNow records, and
what Entrio publishes of their vendors, as the default registries, the
blueprint and the use cases take them (ADR 0059).

Kept in one module so the fields, their Ardoq types and the reports, viewpoint
and charts that show them are read, and changed, together. All of it belongs to
one feature, switched on like a ServiceNow product: with it off no workspace
needs the type, the fields or the reports, and the sync writes none of them.

Names only: this module imports nothing of the package, so the registries, the
blueprint and the bootstrap can each take it. The keys are the ones the name
exchange stamps (``ardoq_sync.entrio``); a test holds the two together.
"""

from typing import Dict, Mapping, Tuple

# The product the name normalisation's flag switches on, as the blueprint names it.
PRODUCT_NAMES = "names"
WORKSPACE = "servicenow"
USE_CASE_NUMBER = 24
USE_CASE_ID = f"UC-{USE_CASE_NUMBER:02d}"
USE_CASE_NAME = "Vendor and Name Normalisation"
SOLUTION = "Application Portfolio Management"

# The source's name and the type of the vendor it adds beside its records.
SOURCE = "ServiceNow"
VENDOR_TYPE = "Vendor"
# Its Ardoq type is the CMDB's own: the product reference has a Vendor of its own.
VENDOR_COMPONENT_TYPE = "CMDB Vendor"
VENDOR_TYPES: Dict[str, str] = {f"{SOURCE}_{VENDOR_TYPE}_2": VENDOR_COMPONENT_TYPE}
VENDOR_TYPE_NAMES: Tuple[str, ...] = tuple(VENDOR_TYPES.values())
# A software title as discovery found it: the discovery models of one publisher
# and product, as the connector writes its type and as Ardoq shows it.
DISCOVERED_TYPE = "DiscoveredSoftware"
DISCOVERED_COMPONENT_TYPE = "Discovered Software"
DISCOVERED_TYPES: Dict[str, str] = {f"{SOURCE}_{DISCOVERED_TYPE}_2": DISCOVERED_COMPONENT_TYPE}
NAME_TYPES: Dict[str, str] = {**VENDOR_TYPES, **DISCOVERED_TYPES}
NAME_TYPE_NAMES: Tuple[str, ...] = tuple(NAME_TYPES.values())

NAME_CORRECTION = "name_correction"
NAME_CORRECTION_RUNS = "name_correction_runs"
NAME_CORRECTION_REASON = "name_correction_reason"
# The stamped fields the data quality findings on names read.
NAME_MATCH_STATUS = "name_match_status"
NAME_MATCH_CANDIDATES = "name_match_candidates"
VENDOR_NAME_COMPARISON = "vendor_name_comparison"
# The values two reports list by.
IN_HOUSE = "In-House"
NO_MATCH = "No match"
PENDING = "Pending"
# What a correction says while ServiceNow does not hold it: not sent or not yet
# taken up, not taken by ServiceNow, or taken and not found in the record.
REFUSED = "Refused"
NOT_HELD = "Not held"
WAITING_CORRECTIONS: Tuple[str, ...] = (PENDING, REFUSED, NOT_HELD)
DIFFER = "Differ"
NOT_NORMALISED = "Not normalised"
FROM_ENTRIO = "Entrio"
VENDOR_APPLICATIONS = "vendor_application_count"
VENDOR_PRODUCTS = "vendor_product_count"
VENDOR_DISCOVERED = "vendor_discovered_software_count"

# What an application and a product are told of their names, with the name
# normalisation on.
NAME_ATTRIBUTE_FIELDS: Dict[str, str] = {
    "application_sourcing": "Application_Sourcing",
    "normalised_vendor_name": "Normalised_Vendor_Name",
    "normalised_product_name": "Normalised_Product_Name",
    "name_match_status": "Name_Match_Status",
    "name_match_reason": "Name_Match_Reason",
    "name_match_source": "Name_Match_Source",
    "entrio_id": "Entrio_ID",
    NAME_CORRECTION: "Name_Correction",
    NAME_CORRECTION_RUNS: "Name_Correction_Runs",
    NAME_CORRECTION_REASON: "Name_Correction_Reason",
    # When the answer was given, what it replaced, and whether it is the only one.
    "name_answered_on": "Name_Answered_On",
    "previous_normalised_vendor_name": "Previous_Normalised_Vendor_Name",
    "previous_normalised_product_name": "Previous_Normalised_Product_Name",
    "name_match_candidates": "Name_Match_Candidates",
    "vendor_name_comparison": "Vendor_Name_Comparison",
    # A discovered software title and how far SAM got with its names.
    "discovery_model_count": "Discovery_Model_Count",
    "discovery_version_count": "Discovery_Version_Count",
    "sam_normalisation": "SAM_Normalisation",
    "sam_publisher_name": "SAM_Publisher_Name",
    "sam_product_name": "SAM_Product_Name",
    # The dates Entrio holds for a product's version, and whose date it shows.
    "entrio_release_date": "Entrio_Release_Date",
    "entrio_end_of_support_date": "Entrio_End_Of_Support_Date",
    "entrio_end_of_life_date": "Entrio_End_Of_Life_Date",
    "entrio_domain": "Entrio_Domain",
    "entrio_lifecycle_note": "Entrio_Lifecycle_Note",
    "end_of_life_date_source": "End_Of_Life_Date_Source",
    "end_of_support_date_source": "End_Of_Support_Date_Source",
    "lifecycle_date_comparison": "Lifecycle_Date_Comparison",
}
# What a vendor, and a record it supplies, is told of that vendor, with the
# vendor profile on as well.
VENDOR_ATTRIBUTE_FIELDS: Dict[str, str] = {
    "vendor_hq_location": "Vendor_HQ_Location",
    "vendor_website": "Vendor_Website",
    "vendor_asset_types": "Vendor_Asset_Types",
    "vendor_engagement": "Vendor_Engagement",
    "vendor_categories": "Vendor_Categories",
    "vendor_latest_event_type": "Vendor_Latest_Event_Type",
    "vendor_latest_event_date": "Vendor_Latest_Event_Date",
    VENDOR_APPLICATIONS: "Vendor_Application_Count",
    VENDOR_PRODUCTS: "Vendor_Product_Count",
    VENDOR_DISCOVERED: "Vendor_Discovered_Software_Count",
    # How the vendor's solutions are hosted and classed, and the same of the
    # one solution a record is.
    "vendor_hosting_models": "Vendor_Hosting_Models",
    "vendor_cloud_providers": "Vendor_Cloud_Providers",
    "vendor_taxonomy": "Vendor_Taxonomy",
    "product_hosting_model": "Product_Hosting_Model",
    "product_cloud_providers": "Product_Cloud_Providers",
    "product_categories": "Product_Categories",
    "product_taxonomy": "Product_Taxonomy",
}
ENTRIO_ATTRIBUTE_FIELDS: Dict[str, str] = {**NAME_ATTRIBUTE_FIELDS, **VENDOR_ATTRIBUTE_FIELDS}
NAME_ATTRIBUTES: Tuple[str, ...] = tuple(NAME_ATTRIBUTE_FIELDS)
VENDOR_ATTRIBUTES: Tuple[str, ...] = tuple(VENDOR_ATTRIBUTE_FIELDS)
ENTRIO_ATTRIBUTES: Tuple[str, ...] = (*NAME_ATTRIBUTES, *VENDOR_ATTRIBUTES)
# The fields that are not text in Ardoq.
ENTRIO_FIELD_TYPES: Mapping[str, str] = {
    "Application_Sourcing": "List",
    "Name_Match_Status": "List",
    "Name_Match_Source": "List",
    "Name_Correction": "List",
    "Vendor_Latest_Event_Type": "List",
    "Vendor_Latest_Event_Date": "Date",
    "Vendor_Application_Count": "Number",
    "Vendor_Product_Count": "Number",
    "Vendor_Discovered_Software_Count": "Number",
    "Name_Correction_Runs": "Number",
    "Name_Answered_On": "Date",
    "Name_Match_Candidates": "Number",
    "Vendor_Name_Comparison": "List",
    "Discovery_Model_Count": "Number",
    "Discovery_Version_Count": "Number",
    "SAM_Normalisation": "List",
    "Entrio_Release_Date": "Date",
    "Entrio_End_Of_Support_Date": "Date",
    "Entrio_End_Of_Life_Date": "Date",
    "Entrio_Lifecycle_Note": "List",
    "End_Of_Life_Date_Source": "List",
    "End_Of_Support_Date_Source": "List",
    "Lifecycle_Date_Comparison": "List",
}

# (name, workspace, columns, scope). The first is the use case's own report:
# how each name stands. Then the applications the organisation built itself,
# the names Entrio has no answer for, the corrections ServiceNow does not hold
# yet (one report for each thing a correction can say, each listing the records
# that say it: a filter on what a record does not say would be left to how
# Ardoq reads a component without the field), how much each vendor supplies,
# where two sources of a vendor's name differ,
# the software discovery found that nothing has named, the products whose dates
# are Entrio's or differ from it, and how each product is hosted and classed.
REPORTS: Tuple[Tuple[str, str, Tuple[str, ...], Tuple[str, ...]], ...] = (
    (
        "Name Normalisation Status",
        WORKSPACE,
        (
            "Name_Match_Status",
            "Normalised_Vendor_Name",
            "Normalised_Product_Name",
            "Name_Match_Reason",
            "Name_Match_Source",
            "Name_Correction",
            "Name_Answered_On",
            "Name_Match_Candidates",
        ),
        (),
    ),
    (
        "In-House Applications",
        WORKSPACE,
        ("Application_Sourcing", "Name_Match_Status", "Application_Criticality", "Dog_Tag_APM"),
        ("Application_Sourcing", "is", IN_HOUSE),
    ),
    (
        "Unmatched Names",
        WORKSPACE,
        ("Name_Match_Status", "Application_Sourcing", "Vendor"),
        ("Name_Match_Status", "is", NO_MATCH),
    ),
    *(
        (
            f"Name Corrections {state.title()}",
            WORKSPACE,
            (
                "Name_Correction",
                "Normalised_Vendor_Name",
                "Normalised_Product_Name",
                "Name_Match_Reason",
                "Name_Match_Source",
                "Name_Correction_Runs",
                "Name_Correction_Reason",
            ),
            ("Name_Correction", "is", state),
        )
        for state in WAITING_CORRECTIONS
    ),
    (
        "Vendor Concentration",
        WORKSPACE,
        (
            "Vendor_Application_Count",
            "Vendor_Product_Count",
            "Vendor_HQ_Location",
            "Vendor_Categories",
            "Vendor_Latest_Event_Type",
            "Vendor_Latest_Event_Date",
            "Vendor_Discovered_Software_Count",
            "Vendor_Hosting_Models",
            "Vendor_Cloud_Providers",
            "Vendor_Taxonomy",
        ),
        (),
    ),
    (
        "Vendor Name Differences",
        WORKSPACE,
        ("Vendor_Name_Comparison", "Normalised_Vendor_Name", "SAM_Publisher_Name", "Vendor"),
        ("Vendor_Name_Comparison", "is", DIFFER),
    ),
    (
        "Unnormalised Discovered Software",
        WORKSPACE,
        (
            "SAM_Normalisation",
            "Vendor",
            "Normalised_Vendor_Name",
            "Normalised_Product_Name",
            "Name_Match_Status",
            "Discovery_Model_Count",
        ),
        ("SAM_Normalisation", "is", NOT_NORMALISED),
    ),
    (
        "Lifecycle Dates From Entrio",
        WORKSPACE,
        (
            "End_Of_Life_Date_Source",
            "End_Of_Life_Date",
            "End_Of_Support_Date",
            "Entrio_End_Of_Life_Date",
            "Entrio_End_Of_Support_Date",
            "Entrio_Lifecycle_Note",
        ),
        ("End_Of_Life_Date_Source", "is", FROM_ENTRIO),
    ),
    (
        "Lifecycle Date Differences",
        WORKSPACE,
        (
            "Lifecycle_Date_Comparison",
            "End_Of_Life_Date",
            "Entrio_End_Of_Life_Date",
            "End_Of_Support_Date",
            "Entrio_End_Of_Support_Date",
        ),
        ("Lifecycle_Date_Comparison", "is", DIFFER),
    ),
    (
        "Product Hosting and Category",
        WORKSPACE,
        (
            "Product_Hosting_Model",
            "Product_Cloud_Providers",
            "Product_Categories",
            "Product_Taxonomy",
        ),
        (),
    ),
)
REPORT_NAMES: Tuple[str, ...] = tuple(name for name, _, _, _ in REPORTS)
# The fields the use case needs beyond its reports' columns.
MORE_FIELDS: Tuple[str, ...] = (
    "Entrio_ID",
    "Vendor_Website",
    "Vendor_Asset_Types",
    "Vendor_Engagement",
    "Previous_Normalised_Vendor_Name",
    "Previous_Normalised_Product_Name",
    "Discovery_Version_Count",
    "SAM_Product_Name",
    "Entrio_Release_Date",
    "Entrio_Domain",
    "End_Of_Support_Date_Source",
)

# (name, use case, component types, reference types): each application and
# product with the vendor that supplies it.
VIEWPOINTS: Tuple[Tuple[str, str, Tuple[str, ...], Tuple[str, ...]], ...] = (
    (
        "Application to Vendor",
        USE_CASE_ID,
        (
            "Business Application",
            "Technology Product Model",
            DISCOVERED_COMPONENT_TYPE,
            VENDOR_COMPONENT_TYPE,
        ),
        ("connects",),
    ),
)

# (workspace, field, chart), on the CIO's dashboard.
WIDGETS: Tuple[Tuple[str, str, str], ...] = (
    (WORKSPACE, "Application_Sourcing", "pie"),
    (WORKSPACE, "Name_Match_Status", "pie"),
    (WORKSPACE, "Name_Correction", "pie"),
    (WORKSPACE, "SAM_Normalisation", "pie"),
)
