"""What Microsoft Entra ID says of an application's identity, as the default
registries, the blueprint and the use cases take it (ADR 0047).

Kept in one module so the fields, their Ardoq types and the reports, use case,
viewpoint, alerts and charts that show them are read, and changed, together. All
of it belongs to one feature, switched on like a ServiceNow product: with it off
no workspace needs the types, the fields or the reports, and the sync writes
none of them. What an identity of any cloud says in the same words (its
ownership, credentials, privilege and use) is named in
``ardoq_sync.identity_attributes`` (ADR 0054) and listed here among the fields
this source writes. This module imports that one alone, which imports nothing,
so both sides of the trust boundary and the bootstrap script can read it.
"""

from typing import Dict, Mapping, Tuple

from ardoq_sync.identity_attributes import (
    IDENTITY_ROLE,
    IDENTITY_USE_CASE_ID,
    IDENTITY_USE_CASE_NUMBER,
    SHARED_IDENTITY_FIELD_TYPES,
    SHARED_IDENTITY_FIELDS,
)

# The workspace role every row below is read from.
_ROLE = IDENTITY_ROLE

# The component types only the source's nodes take.
ENTRA_TYPE_NAMES: Tuple[str, ...] = (
    "Identity Tenant",
    "App Registration",
    "Service Principal",
    "Managed Identity",
    "Protected API",
    "Conditional Access Policy",
)

# Who owns an identity, when its credentials expire, what it may do, whether a
# Conditional Access policy covers it and when it last signed in. The
# ``identity_`` fields are the ones every identity source writes; the rest are
# this source's own.
ENTRA_ATTRIBUTE_FIELDS: Dict[str, str] = {
    "entra_app_id": "Entra_App_ID",
    "entra_sign_in_audience": "Entra_Sign_In_Audience",
    "entra_service_principal_type": "Entra_Service_Principal_Type",
    "entra_home_tenant": "Entra_Home_Tenant",
    "entra_owner_count": "Entra_Owner_Count",
    "entra_owners": "Entra_Owners",
    "entra_directory_roles": "Entra_Directory_Roles",
    "entra_azure_roles": "Entra_Azure_Roles",
    "entra_conditional_access": "Entra_Conditional_Access",
    "entra_conditional_access_policies": "Entra_Conditional_Access_Policies",
    "entra_azure_resource_id": "Entra_Azure_Resource_ID",
    "entra_policy_state": "Entra_Policy_State",
    "entra_policy_scope": "Entra_Policy_Scope",
    "entra_policy_controls": "Entra_Policy_Controls",
    **SHARED_IDENTITY_FIELDS,
}
ENTRA_ATTRIBUTES: Tuple[str, ...] = tuple(ENTRA_ATTRIBUTE_FIELDS)
# The fields that are not text in Ardoq.
ENTRA_FIELD_TYPES: Mapping[str, str] = {
    "Entra_Owner_Count": "Number",
    "Entra_Home_Tenant": "List",
    "Entra_Conditional_Access": "List",
    "Entra_Policy_State": "List",
    "Entra_Policy_Scope": "List",
    **SHARED_IDENTITY_FIELD_TYPES,
}

# (name, workspace role, columns): the credentials about to lapse, the identities
# nobody owns and those that may write to the directory or control a
# subscription.
ENTRA_REPORTS: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
    (
        "Expiring Application Credentials",
        _ROLE,
        (
            "Identity_Credential_Status",
            "Identity_Credential_Expires",
            "Identity_Credentials",
            "Dog_Tag_APM",
        ),
    ),
    (
        "Ownerless Applications",
        _ROLE,
        ("Identity_Ownership", "Entra_Owner_Count", "Entra_Home_Tenant", "Dog_Tag_APM"),
    ),
    (
        "High Privilege Applications",
        _ROLE,
        (
            "Identity_Privilege",
            "Identity_High_Privilege",
            "Entra_Conditional_Access",
            "Identity_Activity",
        ),
    ),
)

# The use case the rows below serve: its number, name, the Ardoq solution it
# starts from, its audiences, its workspace roles, its report and the fields it
# needs beside its reports' columns; then its other reports.
ENTRA_USE_CASE_NUMBER = IDENTITY_USE_CASE_NUMBER
ENTRA_USE_CASE_ID = IDENTITY_USE_CASE_ID
ENTRA_USE_CASE: Tuple[int, str, str, Tuple[str, ...], Tuple[str, ...], str, Tuple[str, ...]] = (
    ENTRA_USE_CASE_NUMBER,
    "Application Identity and Access Governance",
    "Application Risk and Compliance",
    ("CISO",),
    (_ROLE,),
    ENTRA_REPORTS[0][0],
    (),
)
ENTRA_MORE_REPORTS: Tuple[str, ...] = tuple(name for name, _, _ in ENTRA_REPORTS[1:])

# (name, use case, component types, reference types): an app registration holds
# its service principal, which connects to the APIs it holds permissions on; a
# Conditional Access policy connects to what it names.
ENTRA_VIEWPOINTS: Tuple[Tuple[str, str, Tuple[str, ...], Tuple[str, ...]], ...] = (
    (
        "Application Identity and Access",
        ENTRA_USE_CASE_ID,
        ENTRA_TYPE_NAMES,
        ("contains", "connects"),
    ),
)

# (name, use case, workspace role, field, operator, value, cadence).
ENTRA_BROADCASTS: Tuple[Tuple[str, str, str, str, str, str, str], ...] = (
    (
        "Application credential expiring",
        ENTRA_USE_CASE_ID,
        _ROLE,
        "Identity_Credential_Status",
        "is",
        "Expires soon",
        "weekly",
    ),
    (
        "Application identity without an owner",
        ENTRA_USE_CASE_ID,
        _ROLE,
        "Identity_Ownership",
        "is",
        "No owner",
        "monthly",
    ),
)

# (workspace role, field, chart), on the CISO's dashboard.
ENTRA_WIDGETS: Tuple[Tuple[str, str, str], ...] = (
    (_ROLE, "Identity_Credential_Status", "pie"),
    (_ROLE, "Identity_Ownership", "pie"),
    (_ROLE, "Identity_Privilege", "pie"),
)
