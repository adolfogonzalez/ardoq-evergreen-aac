"""What every identity source says of an identity, in the same words (ADR 0054).

Microsoft Entra ID (ADR 0047), AWS IAM (ADR 0054) and Oracle Cloud (ADR 0056)
each read who owns an identity, how its credentials stand, what it may do and whether it is used.
Those facts mean the same in every cloud, so each is one field with one list of
values, and one report in Ardoq and one query of the catalogue answer for all
of them. A fact only one cloud has stays a field of that cloud's own
(``ardoq_sync.entra_attributes``, ``ardoq_sync.aws_iam_attributes``,
``ardoq_sync.oci_identity_attributes``).

This module imports nothing, so both sides of the trust boundary and the
bootstrap script can read it.
"""

from typing import Dict, Mapping, Tuple

# The product an identity source's flag switches on, as the blueprint names it,
# and the workspace role every identity source pushes to.
PRODUCT_IDENTITY = "identity"
IDENTITY_ROLE = "identity"
# The use case every identity source's reports, viewpoints and alerts hang from:
# application identity and access governance.
IDENTITY_USE_CASE_NUMBER = 19
IDENTITY_USE_CASE_ID = f"UC-{IDENTITY_USE_CASE_NUMBER:02d}"
# The component type of the directory or account the identities live in.
TENANT_TYPE_NAME = "Identity Tenant"

# The fields that mean the same for every identity source. An identity source
# lists those it writes in its own row of the gated defaults, so each is
# withheld only while every source that writes it is off.
SHARED_IDENTITY_FIELDS: Dict[str, str] = {
    "identity_kind": "Identity_Kind",
    "identity_created": "Identity_Created",
    "identity_enabled": "Identity_Enabled",
    "identity_ownership": "Identity_Ownership",
    "identity_credential_count": "Identity_Credential_Count",
    "identity_credentials": "Identity_Credentials",
    "identity_credential_expires": "Identity_Credential_Expires",
    "identity_credential_status": "Identity_Credential_Status",
    "identity_expired_credentials": "Identity_Expired_Credentials",
    "identity_permission_count": "Identity_Permission_Count",
    "identity_permissions": "Identity_Permissions",
    "identity_privilege": "Identity_Privilege",
    "identity_high_privilege": "Identity_High_Privilege",
    "identity_last_used": "Identity_Last_Used",
    "identity_activity": "Identity_Activity",
}
SHARED_IDENTITY_ATTRIBUTES: Tuple[str, ...] = tuple(SHARED_IDENTITY_FIELDS)
# Those of them that are not text in Ardoq.
SHARED_IDENTITY_FIELD_TYPES: Mapping[str, str] = {
    "Identity_Created": "Date",
    "Identity_Credential_Expires": "Date",
    "Identity_Last_Used": "Date",
    "Identity_Credential_Count": "Number",
    "Identity_Expired_Credentials": "Number",
    "Identity_Permission_Count": "Number",
    "Identity_Enabled": "Checkbox",
    "Identity_Kind": "List",
    "Identity_Ownership": "List",
    "Identity_Credential_Status": "List",
    "Identity_Privilege": "List",
    "Identity_Activity": "List",
}

# What an identity is, in ``Identity_Kind``: one list for every cloud, each value
# in the words of the cloud that has the thing, so one report lists the
# identities of every cloud by one column and none of them reads as another's.
# A source that follows adds its kinds here, beside these.
KIND_ENTRA_APPLICATION = "App registration"
KIND_ENTRA_SERVICE_PRINCIPAL = "Service principal"
KIND_ENTRA_SYSTEM_ASSIGNED = "Managed identity, system assigned"
KIND_ENTRA_USER_ASSIGNED = "Managed identity, user assigned"
KIND_AWS_ROLE = "IAM role"
KIND_AWS_MANAGED_ROLE = "AWS-managed role"
KIND_AWS_SSO_ROLE = "IAM Identity Center role"
KIND_AWS_USER = "IAM user"
KIND_AWS_ROOT = "AWS root user"
KIND_GCP_USER_MANAGED = "Service account, user managed"
KIND_GCP_DEFAULT = "Default service account"
KIND_GCP_GOOGLE_MANAGED = "Service account, Google managed"
KIND_GCP_ANOTHER_PROJECT = "Service account of another project"
KIND_OCI_USER = "OCI user"
KIND_OCI_GROUP = "OCI group"
KIND_OCI_DYNAMIC_GROUP = "OCI dynamic group"
KIND_OCI_POLICY = "OCI policy"
IDENTITY_KINDS: Tuple[str, ...] = (
    KIND_ENTRA_APPLICATION,
    KIND_ENTRA_SERVICE_PRINCIPAL,
    KIND_ENTRA_SYSTEM_ASSIGNED,
    KIND_ENTRA_USER_ASSIGNED,
    KIND_AWS_ROLE,
    KIND_AWS_MANAGED_ROLE,
    KIND_AWS_SSO_ROLE,
    KIND_AWS_USER,
    KIND_AWS_ROOT,
    KIND_GCP_USER_MANAGED,
    KIND_GCP_DEFAULT,
    KIND_GCP_GOOGLE_MANAGED,
    KIND_GCP_ANOTHER_PROJECT,
    KIND_OCI_USER,
    KIND_OCI_GROUP,
    KIND_OCI_DYNAMIC_GROUP,
    KIND_OCI_POLICY,
)

# The values of the other list fields above. A source says ``NOT_REPORTED`` of what it
# could not read, whole or at all, and never the value an empty answer would give.
NOT_REPORTED = "Not reported"
NOT_APPLICABLE = "Not applicable"
OWNED = "Owned"
NO_OWNER = "No owner"
NO_CREDENTIALS = "No credentials"
VALID = "Valid"
EXPIRES_SOON = "Expires soon"
EXPIRED = "Expired"
HIGH_PRIVILEGE = "High privilege"
BROAD_READ = "Broad read"
STANDARD = "Standard"
NO_PERMISSIONS = "No permissions"
ACTIVE = "Active"
UNUSED = "Unused"
NO_SIGN_IN = "No sign-in recorded"

# A credential that lapses within this many days expires soon, and an identity
# or a credential not used for longer than ``UNUSED_AFTER_DAYS`` is unused.
CREDENTIAL_WARNING_DAYS = 30
UNUSED_AFTER_DAYS = 90
