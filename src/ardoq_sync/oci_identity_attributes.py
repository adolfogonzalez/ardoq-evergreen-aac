"""What Oracle Cloud says of the identities of a tenancy, as the default
registries, the blueprint and the use cases take it (ADR 0056).

Kept in one module so the fields, their Ardoq types and the reports, viewpoint,
alert and chart that show them are read, and changed, together. All of it
belongs to one feature, switched on like a ServiceNow product: with it off no
workspace needs the types, the fields or the reports, and the sync writes none
of them.

Who owns an identity, how its credentials stand, what it may do and whether it
is used are said in the fields every identity source writes
(``ardoq_sync.identity_attributes``), with the same values, so one report lists
every cloud. Only what Oracle Cloud alone says has a field here.
"""

from typing import Dict, Mapping, Tuple

from ardoq_sync.identity_attributes import (
    IDENTITY_ROLE,
    IDENTITY_USE_CASE_ID,
    SHARED_IDENTITY_FIELDS,
)

# The source's name, as its connector publishes under it.
SOURCE = "OCIIdentity"
# The product the source's flag switches on, as the blueprint names it. It is
# not another identity source's: a tenancy that reads one cloud is asked for
# that cloud's types and fields alone.
PRODUCT_OCI_IDENTITY = "oci_identity"
# The workspace role every row below is read from: the one every identity
# source pushes to.
_ROLE = IDENTITY_ROLE
# The use case the rows below widen: application identity and access governance.
_USE_CASE_ID = IDENTITY_USE_CASE_ID

TENANCY_TYPE = "OciIdentityTenancy"
DOMAIN_TYPE = "OciIdentityDomain"
USER_TYPE = "OciUser"
GROUP_TYPE = "OciGroup"
DYNAMIC_GROUP_TYPE = "OciDynamicGroup"
POLICY_TYPE = "OciPolicy"

# Node type and depth to the component type its nodes take.
OCI_IDENTITY_TYPES: Dict[str, str] = {
    f"{SOURCE}_{TENANCY_TYPE}_0": "OCI Tenancy",
    f"{SOURCE}_{DOMAIN_TYPE}_1": "OCI Identity Domain",
    f"{SOURCE}_{USER_TYPE}_1": "OCI User",
    f"{SOURCE}_{GROUP_TYPE}_1": "OCI Group",
    f"{SOURCE}_{DYNAMIC_GROUP_TYPE}_1": "OCI Dynamic Group",
    f"{SOURCE}_{POLICY_TYPE}_1": "OCI Policy",
}
OCI_IDENTITY_TYPE_NAMES: Tuple[str, ...] = tuple(OCI_IDENTITY_TYPES.values())

# The attributes every identity source writes, which an Oracle Cloud identity
# carries with the same values.
SHARED_ATTRIBUTES: Tuple[str, ...] = tuple(SHARED_IDENTITY_FIELDS)

# What Oracle Cloud alone says: whether a console user has a second factor, how
# old a credential is, which resources a dynamic group's rule admits and where a
# policy is attached.
OCI_IDENTITY_ATTRIBUTE_FIELDS: Dict[str, str] = {
    "oci_identity_mfa": "OCI_Identity_MFA",
    "oci_identity_credential_rotation": "OCI_Identity_Credential_Rotation",
    "oci_identity_oldest_credential": "OCI_Identity_Oldest_Credential",
    "oci_identity_inactive_credentials": "OCI_Identity_Inactive_Credentials",
    "oci_identity_groups": "OCI_Identity_Groups",
    "oci_identity_member_count": "OCI_Identity_Member_Count",
    "oci_identity_matching_rule": "OCI_Identity_Matching_Rule",
    "oci_identity_rule_resolution": "OCI_Identity_Rule_Resolution",
    "oci_identity_matched_resources": "OCI_Identity_Matched_Resources",
    "oci_identity_matched_count": "OCI_Identity_Matched_Count",
    "oci_identity_resource_link_status": "OCI_Identity_Resource_Link_Status",
    "oci_identity_resource_applications": "OCI_Identity_Resource_Applications",
    "oci_identity_compartment": "OCI_Identity_Compartment",
    "oci_identity_domain_type": "OCI_Identity_Domain_Type",
    "oci_identity_domain_license": "OCI_Identity_Domain_License",
    "oci_identity_coverage": "OCI_Identity_Coverage",
}
OCI_IDENTITY_OWN_ATTRIBUTES: Tuple[str, ...] = tuple(OCI_IDENTITY_ATTRIBUTE_FIELDS)
# Everything the source writes: the gate withholds a shared attribute only while
# every source that writes it is off.
OCI_IDENTITY_ATTRIBUTES: Tuple[str, ...] = (*OCI_IDENTITY_OWN_ATTRIBUTES, *SHARED_ATTRIBUTES)
# The fields that are not text in Ardoq.
OCI_IDENTITY_FIELD_TYPES: Mapping[str, str] = {
    "OCI_Identity_MFA": "List",
    "OCI_Identity_Credential_Rotation": "List",
    "OCI_Identity_Oldest_Credential": "Date",
    "OCI_Identity_Inactive_Credentials": "Number",
    "OCI_Identity_Member_Count": "Number",
    "OCI_Identity_Rule_Resolution": "List",
    "OCI_Identity_Matched_Count": "Number",
    "OCI_Identity_Resource_Link_Status": "List",
    "OCI_Identity_Domain_Type": "List",
    "OCI_Identity_Coverage": "List",
}

# (name, workspace role, columns): the console users with no second factor, the
# credentials older than the rotation period and what each dynamic group admits.
OCI_IDENTITY_REPORTS: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
    (
        "OCI Users Without MFA",
        _ROLE,
        ("OCI_Identity_MFA", "Identity_Activity", "Identity_Last_Used", "Identity_Privilege"),
    ),
    (
        "Credentials Due for Rotation",
        _ROLE,
        (
            "OCI_Identity_Credential_Rotation",
            "OCI_Identity_Oldest_Credential",
            "Identity_Credential_Status",
            "Identity_Privilege",
        ),
    ),
    (
        "Dynamic Group Members",
        _ROLE,
        (
            "OCI_Identity_Rule_Resolution",
            "OCI_Identity_Matched_Count",
            "OCI_Identity_Matched_Resources",
            "OCI_Identity_Resource_Link_Status",
            "OCI_Identity_Resource_Applications",
            "Identity_Privilege",
            "Dog_Tag_APM",
        ),
    ),
)
OCI_IDENTITY_REPORT_NAMES: Tuple[str, ...] = tuple(name for name, _, _ in OCI_IDENTITY_REPORTS)

# What the identity use case gains while this source is on: (use case, product,
# workspace roles, reports, fields).
OCI_IDENTITY_GAIN: Tuple[str, str, Tuple[str, ...], Tuple[str, ...], Tuple[str, ...]] = (
    _USE_CASE_ID,
    PRODUCT_OCI_IDENTITY,
    (),
    OCI_IDENTITY_REPORT_NAMES,
    tuple(dict.fromkeys(column for _, _, columns in OCI_IDENTITY_REPORTS for column in columns)),
)

# The reference a dynamic group has to each resource its rule admits, in the
# OCI source's workspace: the key of its numeric type in the blueprint and the
# bootstrap, and the name the blueprint recommends for it.
RESOURCE_LINK_KEY = "ociIdentityResourceLink"
RESOURCE_LINK_NAME = "Admits"
# (name, use case, component types, reference types): a user connects to its
# groups, and a policy to the groups and dynamic groups its statements name. A
# dynamic group reaches the resources it admits, and a Business Application the
# resources and the dynamic groups its dog-tag names, so the path from an
# application through its resource and the dynamic group to the policy is one
# the viewpoint walks.
OCI_IDENTITY_VIEWPOINTS: Tuple[Tuple[str, str, Tuple[str, ...], Tuple[str, ...]], ...] = (
    (
        "Oracle Cloud Identity and Access",
        _USE_CASE_ID,
        (*OCI_IDENTITY_TYPE_NAMES, "Infrastructure CI", "Business Application"),
        ("contains", "connects", RESOURCE_LINK_KEY, "servicenowDogTagAppLink"),
    ),
)

# (name, use case, workspace role, field, operator, value, cadence).
OCI_IDENTITY_BROADCASTS: Tuple[Tuple[str, str, str, str, str, str, str], ...] = (
    (
        "OCI user without MFA",
        _USE_CASE_ID,
        _ROLE,
        "OCI_Identity_MFA",
        "is",
        "MFA not activated",
        "weekly",
    ),
)

# (workspace role, field, chart), on the CISO's dashboard.
OCI_IDENTITY_WIDGETS: Tuple[Tuple[str, str, str], ...] = ((_ROLE, "OCI_Identity_MFA", "pie"),)
