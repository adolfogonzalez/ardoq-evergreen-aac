"""What Google Cloud IAM says of an application's identity, as the default
registries, the blueprint and the use cases take it (ADR 0055).

A service account says who owns it, how its credentials stand, what it may do
and whether it is used in the fields every identity source writes
(``ardoq_sync.identity_attributes``), with the values they share, so one report
in Ardoq reads every cloud. The fields below are the facts only Google Cloud
has. All of it is switched on as a product of its own, by the source's flag:
with it off no workspace needs the types, the fields or the reports, and the
sync writes none of them. This module imports that one alone, which imports
nothing, so both sides of the trust boundary and the bootstrap script can read
it.
"""

from typing import Dict, Mapping, Tuple

from ardoq_sync.identity_attributes import (
    IDENTITY_ROLE,
    IDENTITY_USE_CASE_ID,
    KIND_GCP_GOOGLE_MANAGED,
    SHARED_IDENTITY_ATTRIBUTES,
)

# The product the source's flag switches on, as the blueprint names it.
PRODUCT_GCP_IDENTITY = "gcp_identity"
# The source's name, and the workspace role every row below is read from.
SOURCE = "GCPIdentity"
_ROLE = IDENTITY_ROLE
# The use case the rows below widen: application identity and access governance.
_USE_CASE_ID = IDENTITY_USE_CASE_ID

PROJECT_TYPE = "GcpIdentityProject"
ACCOUNT_TYPE = "GcpServiceAccount"
# An account of another project, or one Google manages, that holds a role here.
EXTERNAL_ACCOUNT_TYPE = "GcpExternalServiceAccount"
KEY_TYPE = "GcpServiceAccountKey"

# The default type of each node the source builds, by the key the mapper tries.
GCP_IDENTITY_TYPES: Dict[str, str] = {
    f"{SOURCE}_{PROJECT_TYPE}_0": "Identity Project",
    f"{SOURCE}_{ACCOUNT_TYPE}_1": "Service Account",
    f"{SOURCE}_{EXTERNAL_ACCOUNT_TYPE}_1": "Service Account",
    f"{SOURCE}_{KEY_TYPE}_2": "Service Account Key",
}
GCP_IDENTITY_TYPE_NAMES: Tuple[str, ...] = tuple(dict.fromkeys(GCP_IDENTITY_TYPES.values()))

# The email of a service account: on the account itself, and on each resource of
# the Google Cloud inventory that runs as it, so the two workspaces join on it.
RUNS_AS_ATTRIBUTE = "gcp_service_account"
# The workload identity pool of a GKE cluster, through which its Kubernetes
# service accounts act as Google Cloud ones.
WORKLOAD_POOL_ATTRIBUTE = "gcp_workload_identity_pool"
# What the Google Cloud source stamps on its own resources while the flag is on.
GCP_RESOURCE_IDENTITY_FIELDS: Dict[str, str] = {
    RUNS_AS_ATTRIBUTE: "GCP_Service_Account",
    WORKLOAD_POOL_ATTRIBUTE: "GCP_Workload_Identity_Pool",
}

# What only Google Cloud says: the account's unique ID, whether it is a default
# account that holds a basic role, how old its keys are, who may act as it, whom
# it may act as and what runs as it.
_ACCOUNT_FIELDS: Dict[str, str] = {
    "gcp_service_account_id": "GCP_Service_Account_ID",
    "gcp_default_account": "GCP_Default_Service_Account",
    # Whether everyone may act as the account, or holds a role on the project.
    # Of an account it speaks of the roles that act as it and of no other.
    "gcp_public_access": "GCP_Public_Access",
    "gcp_key_age_status": "GCP_Key_Age_Status",
    "gcp_key_age_days": "GCP_Key_Age_Days",
    "gcp_key_algorithm": "GCP_Key_Algorithm",
    "gcp_key_origin": "GCP_Key_Origin",
    "gcp_impersonated_by": "GCP_Impersonated_By",
    "gcp_impersonator_count": "GCP_Impersonator_Count",
    "gcp_can_impersonate": "GCP_Can_Impersonate",
    "gcp_used_by": "GCP_Used_By",
    "gcp_used_by_count": "GCP_Used_By_Count",
    # Whether this run's Google Cloud inventory holds the resources that run as
    # the account, and whether the account is linked to them.
    "gcp_resource_link_status": "GCP_Resource_Link_Status",
}
# Every field the feature adds to the registry; the shared ones are every
# identity source's.
GCP_IDENTITY_ATTRIBUTE_FIELDS: Dict[str, str] = {
    **GCP_RESOURCE_IDENTITY_FIELDS,
    **_ACCOUNT_FIELDS,
}
# The attributes the identity source's own nodes carry.
GCP_IDENTITY_NODE_ATTRIBUTES: Tuple[str, ...] = (
    *SHARED_IDENTITY_ATTRIBUTES,
    RUNS_AS_ATTRIBUTE,
    *_ACCOUNT_FIELDS,
)
# Every attribute the feature writes, on its own nodes or on the inventory's:
# the sync owns each only while this flag, or another that writes it, is on.
GCP_IDENTITY_ATTRIBUTES: Tuple[str, ...] = (
    *SHARED_IDENTITY_ATTRIBUTES,
    *GCP_IDENTITY_ATTRIBUTE_FIELDS,
)
# The fields that are not text in Ardoq.
GCP_IDENTITY_FIELD_TYPES: Mapping[str, str] = {
    "GCP_Default_Service_Account": "List",
    "GCP_Public_Access": "List",
    "GCP_Key_Age_Status": "List",
    "GCP_Key_Age_Days": "Number",
    "GCP_Impersonator_Count": "Number",
    "GCP_Used_By_Count": "Number",
    "GCP_Resource_Link_Status": "List",
}

# The reference a service account has to each resource that runs as it, in the
# Google Cloud source's workspace: a numeric type of the identity workspace's
# model, used for nothing else.
RESOURCE_LINK_KEY = "gcpIdentityResourceLink"
RESOURCE_LINK_NAME = "Is The Identity Of"

# (name, workspace role, columns): the default accounts that hold a basic role,
# the keys nobody rotated and the accounts others may act as.
GCP_IDENTITY_REPORTS: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
    (
        "Service Account Keys and Impersonation",
        _ROLE,
        (
            "GCP_Default_Service_Account",
            "GCP_Key_Age_Status",
            "GCP_Impersonated_By",
            "GCP_Used_By",
            "GCP_Resource_Link_Status",
            "Identity_Privilege",
            # Says, among its reasons, that anyone may act as the account.
            "Identity_High_Privilege",
            "GCP_Public_Access",
            "Dog_Tag_APM",
        ),
    ),
    # Google's own service agents, apart from the estate's accounts.
    (
        "Google-managed agents and what they may act as",
        _ROLE,
        (
            "Identity_Kind",
            "Identity_Privilege",
            "Identity_High_Privilege",
            "Identity_Permissions",
            "GCP_Can_Impersonate",
        ),
    ),
)
# (field, operator, value): the components a report lists. An agent that holds
# only what Google gives its service is in the agents' report and no other.
GCP_IDENTITY_REPORT_SCOPES: Mapping[str, Tuple[str, str, str]] = {
    "Service Account Keys and Impersonation": (
        "Identity_Privilege",
        "is not",
        "Managed by Google",
    ),
    "Google-managed agents and what they may act as": (
        "Identity_Kind",
        "is",
        KIND_GCP_GOOGLE_MANAGED,
    ),
}
GCP_IDENTITY_REPORT_NAMES: Tuple[str, ...] = tuple(name for name, _, _ in GCP_IDENTITY_REPORTS)
# The fields the identity use case gains while the product is on.
GCP_IDENTITY_USE_CASE_FIELDS: Tuple[str, ...] = tuple(
    dict.fromkeys(column for _, _, columns in GCP_IDENTITY_REPORTS for column in columns)
)

# (name, use case, component types, reference types): a project holds its
# service accounts, an account its keys, an account connects to each account it
# may act as and is linked to each resource that runs as it.
GCP_IDENTITY_VIEWPOINTS: Tuple[Tuple[str, str, Tuple[str, ...], Tuple[str, ...]], ...] = (
    (
        "Service Account Access",
        _USE_CASE_ID,
        GCP_IDENTITY_TYPE_NAMES,
        ("contains", "connects", RESOURCE_LINK_KEY),
    ),
)

# (name, use case, workspace role, field, operator, value, cadence).
GCP_IDENTITY_BROADCASTS: Tuple[Tuple[str, str, str, str, str, str, str], ...] = (
    (
        "Default service account with Editor",
        _USE_CASE_ID,
        _ROLE,
        "GCP_Default_Service_Account",
        "is",
        "Default account with Editor",
        "monthly",
    ),
    (
        "Default service account with Owner",
        _USE_CASE_ID,
        _ROLE,
        "GCP_Default_Service_Account",
        "is",
        "Default account with Owner",
        "monthly",
    ),
    (
        "Service account or project open to everyone",
        _USE_CASE_ID,
        _ROLE,
        "GCP_Public_Access",
        "is",
        "Public",
        "monthly",
    ),
    (
        "Service account key older than 90 days",
        _USE_CASE_ID,
        _ROLE,
        "GCP_Key_Age_Status",
        "is",
        "Older than 90 days",
        "monthly",
    ),
)

# (workspace role, field, chart), on the CISO's dashboard.
GCP_IDENTITY_WIDGETS: Tuple[Tuple[str, str, str], ...] = (
    (_ROLE, "GCP_Default_Service_Account", "pie"),
    (_ROLE, "GCP_Key_Age_Status", "pie"),
)
