"""What Microsoft Entra ID says of an application's identity, as the default
registries, the blueprint and the use cases take it (ADR 0047).

Kept in one module so the fields, their Ardoq types and the reports, use case,
viewpoint, alerts and charts that show them are read, and changed, together. All
of it belongs to one feature, switched on like a ServiceNow product: with it off
no workspace needs the types, the fields or the reports, and the sync writes
none of them. This module imports nothing, so both sides of the trust boundary
and the bootstrap script can read it.
"""

from typing import Dict, Mapping, Tuple

# The product the source's flag switches on, as the blueprint names it.
PRODUCT_IDENTITY = "identity"
# The workspace role every row below is read from.
_ROLE = "identity"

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
# Conditional Access policy covers it and when it last signed in. The fields are
# the feature's own: none is shared with another source.
ENTRA_ATTRIBUTE_FIELDS: Dict[str, str] = {
    "entra_app_id": "Entra_App_ID",
    "entra_sign_in_audience": "Entra_Sign_In_Audience",
    "entra_created": "Entra_Created",
    "entra_service_principal_type": "Entra_Service_Principal_Type",
    "entra_home_tenant": "Entra_Home_Tenant",
    "entra_account_enabled": "Entra_Account_Enabled",
    "entra_owner_count": "Entra_Owner_Count",
    "entra_owners": "Entra_Owners",
    "entra_ownership": "Entra_Ownership",
    "entra_credential_count": "Entra_Credential_Count",
    "entra_credentials": "Entra_Credentials",
    "entra_expired_credentials": "Entra_Expired_Credentials",
    "entra_credential_expires": "Entra_Credential_Expires",
    "entra_credential_status": "Entra_Credential_Status",
    "entra_permission_count": "Entra_Permission_Count",
    "entra_permissions": "Entra_Permissions",
    "entra_privilege": "Entra_Privilege",
    "entra_high_privilege": "Entra_High_Privilege",
    "entra_directory_roles": "Entra_Directory_Roles",
    "entra_azure_roles": "Entra_Azure_Roles",
    "entra_conditional_access": "Entra_Conditional_Access",
    "entra_conditional_access_policies": "Entra_Conditional_Access_Policies",
    "entra_last_sign_in": "Entra_Last_Sign_In",
    "entra_activity": "Entra_Activity",
    "entra_identity_kind": "Entra_Identity_Kind",
    "entra_azure_resource_id": "Entra_Azure_Resource_ID",
    "entra_policy_state": "Entra_Policy_State",
    "entra_policy_scope": "Entra_Policy_Scope",
    "entra_policy_controls": "Entra_Policy_Controls",
}
ENTRA_ATTRIBUTES: Tuple[str, ...] = tuple(ENTRA_ATTRIBUTE_FIELDS)
# The fields that are not text in Ardoq.
ENTRA_FIELD_TYPES: Mapping[str, str] = {
    "Entra_Created": "Date",
    "Entra_Credential_Expires": "Date",
    "Entra_Last_Sign_In": "Date",
    "Entra_Account_Enabled": "Checkbox",
    "Entra_Owner_Count": "Number",
    "Entra_Credential_Count": "Number",
    "Entra_Expired_Credentials": "Number",
    "Entra_Permission_Count": "Number",
    "Entra_Home_Tenant": "List",
    "Entra_Ownership": "List",
    "Entra_Credential_Status": "List",
    "Entra_Privilege": "List",
    "Entra_Conditional_Access": "List",
    "Entra_Activity": "List",
    "Entra_Identity_Kind": "List",
    "Entra_Policy_State": "List",
    "Entra_Policy_Scope": "List",
}

# (name, workspace role, columns): the credentials about to lapse, the identities
# nobody owns and those that may write to the directory or control a
# subscription.
ENTRA_REPORTS: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
    (
        "Expiring Application Credentials",
        _ROLE,
        ("Entra_Credential_Status", "Entra_Credential_Expires", "Entra_Credentials", "Dog_Tag_APM"),
    ),
    (
        "Ownerless Applications",
        _ROLE,
        ("Entra_Ownership", "Entra_Owner_Count", "Entra_Home_Tenant", "Dog_Tag_APM"),
    ),
    (
        "High Privilege Applications",
        _ROLE,
        ("Entra_Privilege", "Entra_High_Privilege", "Entra_Conditional_Access", "Entra_Activity"),
    ),
)

# The use case the rows below serve: its number, name, the Ardoq solution it
# starts from, its audiences, its workspace roles, its report and the fields it
# needs beside its reports' columns; then its other reports.
ENTRA_USE_CASE_NUMBER = 19
ENTRA_USE_CASE_ID = f"UC-{ENTRA_USE_CASE_NUMBER:02d}"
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
        "Entra_Credential_Status",
        "is",
        "Expires soon",
        "weekly",
    ),
    (
        "Application identity without an owner",
        ENTRA_USE_CASE_ID,
        _ROLE,
        "Entra_Ownership",
        "is",
        "No owner",
        "monthly",
    ),
)

# (workspace role, field, chart), on the CISO's dashboard.
ENTRA_WIDGETS: Tuple[Tuple[str, str, str], ...] = (
    (_ROLE, "Entra_Credential_Status", "pie"),
    (_ROLE, "Entra_Ownership", "pie"),
    (_ROLE, "Entra_Privilege", "pie"),
)
