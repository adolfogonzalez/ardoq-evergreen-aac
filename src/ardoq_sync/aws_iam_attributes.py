"""What AWS IAM says of an account's identities, as the default registries, the
blueprint and the use cases take it (ADR 0054).

Kept in one module so the fields, their Ardoq types and the reports, viewpoint,
alerts and charts that show them are read, and changed, together. An IAM role or
user says who owns it, how its credentials stand, what it may do and whether it
is used in the fields every identity source writes
(``ardoq_sync.identity_attributes``); the fields below are the facts only AWS
has. All of it is switched on as a product of its own, by the source's flag, so
an estate that reads one identity source is asked for nothing of another.
This module imports that one alone, which imports nothing, so both sides of the
trust boundary and the bootstrap script can read it.
"""

from typing import Dict, Mapping, Tuple

from ardoq_sync.identity_attributes import (
    IDENTITY_ROLE,
    IDENTITY_USE_CASE_ID,
    SHARED_IDENTITY_FIELDS,
    TENANT_TYPE_NAME,
)

# Switched on like a product, by the source's flag.
PRODUCT_AWS_IDENTITY = "aws_identity"

_ROLE = IDENTITY_ROLE
# The use case the rows below widen: application identity and access governance.
_USE_CASE_ID = IDENTITY_USE_CASE_ID

# The source's name on its nodes. The source and the reference type below are
# asked of a workspace only while the product is on.
AWS_IAM_SOURCE_NAME = "AwsIam"

# The component types the source's nodes take: the account is an identity
# tenant, as a Microsoft Entra tenant is.
AWS_IAM_TYPE_NAMES: Tuple[str, ...] = (TENANT_TYPE_NAME, "IAM Role", "IAM User")

# What only AWS says of an identity: who may assume a role and which workloads
# run as it, whether a user signs in to the console with MFA, and how many of a
# user's credentials lie unused.
_AWS_IAM_ONLY_FIELDS: Dict[str, str] = {
    "aws_iam_arn": "AWS_IAM_ARN",
    "aws_iam_unique_id": "AWS_IAM_Unique_ID",
    "aws_iam_trust": "AWS_IAM_Trust",
    "aws_iam_trusted": "AWS_IAM_Trusted",
    "aws_iam_workloads": "AWS_IAM_Workloads",
    "aws_iam_instance_profiles": "AWS_IAM_Instance_Profiles",
    "aws_iam_permissions_boundary": "AWS_IAM_Permissions_Boundary",
    "aws_iam_groups": "AWS_IAM_Groups",
    "aws_iam_console": "AWS_IAM_Console",
    "aws_iam_unused_credentials": "AWS_IAM_Unused_Credentials",
    # On the account: when IAM made the credential report the users' credential
    # fields were read from. IAM keeps a report four hours, so those fields are
    # as of this time and can be that much older than the run.
    "aws_iam_credential_report_time": "AWS_IAM_Credential_Report_Time",
    "aws_iam_resource_link_status": "AWS_IAM_Resource_Link_Status",
    "aws_iam_resource_applications": "AWS_IAM_Resource_Applications",
}
# The shared fields this source never writes: IAM has no state that switches a
# role or a user off. A field no node of the source carries is not the
# source's, so no workspace is asked to hold it for the source's types.
AWS_IAM_UNWRITTEN_SHARED_FIELDS = frozenset({"identity_enabled"})
AWS_IAM_ATTRIBUTE_FIELDS: Dict[str, str] = {
    **_AWS_IAM_ONLY_FIELDS,
    **{
        name: field
        for name, field in SHARED_IDENTITY_FIELDS.items()
        if name not in AWS_IAM_UNWRITTEN_SHARED_FIELDS
    },
}
# On a resource of the AWS inventory: the role, or the instance profile, it runs
# as. The IAM role carries the same ARN, and the profiles it is in, to join on.
RUNS_AS_ATTRIBUTE = "runs_as_identity"
AWS_RUNS_AS_FIELDS: Dict[str, str] = {RUNS_AS_ATTRIBUTE: "Runs_As_Identity"}
# Every attribute the flag switches on: the row of the gated defaults.
AWS_IAM_ATTRIBUTES: Tuple[str, ...] = (*AWS_IAM_ATTRIBUTE_FIELDS, *AWS_RUNS_AS_FIELDS)
# The source's own fields that are not text in Ardoq.
AWS_IAM_FIELD_TYPES: Mapping[str, str] = {
    "AWS_IAM_Unused_Credentials": "Number",
    "AWS_IAM_Trust": "List",
    "AWS_IAM_Console": "List",
    "AWS_IAM_Resource_Link_Status": "List",
}
# The reference from a role to each resource of the AWS inventory that runs as
# it: the key of its numeric type in the parameter file, and its name in Ardoq.
RESOURCE_LINK_KEY = "awsIamResourceLink"
RESOURCE_LINK_NAME = "Is Identity Of"

# (name, workspace role, columns): the people who sign in without a second
# factor, the roles someone outside the account may assume, and the identities
# and credentials nobody uses. The reports of the use case that read the shared
# fields list AWS's identities beside every other cloud's.
AWS_IAM_REPORTS: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
    (
        "Console Users Without MFA",
        _ROLE,
        ("AWS_IAM_Console", "Identity_Kind", "Identity_Last_Used", "Dog_Tag_APM"),
    ),
    (
        "Roles Assumable From Outside The Account",
        _ROLE,
        ("AWS_IAM_Trust", "AWS_IAM_Trusted", "Identity_Privilege", "Dog_Tag_APM"),
    ),
    (
        "Unused Identities And Credentials",
        _ROLE,
        (
            "Identity_Activity",
            "Identity_Last_Used",
            "AWS_IAM_Unused_Credentials",
            "Identity_Credential_Status",
        ),
    ),
)
AWS_IAM_REPORT_NAMES: Tuple[str, ...] = tuple(name for name, _, _ in AWS_IAM_REPORTS)

# (name, use case, component types, reference types): the account holds its
# roles and users, an identity connects to each role it may assume, and a role
# is linked to each resource that runs as it.
AWS_IAM_VIEWPOINTS: Tuple[Tuple[str, str, Tuple[str, ...], Tuple[str, ...]], ...] = (
    (
        "AWS Identity and Access",
        _USE_CASE_ID,
        AWS_IAM_TYPE_NAMES,
        ("contains", "connects", RESOURCE_LINK_KEY),
    ),
)

# (name, use case, workspace role, field, operator, value, cadence).
AWS_IAM_BROADCASTS: Tuple[Tuple[str, str, str, str, str, str, str], ...] = (
    (
        "Console user without MFA",
        _USE_CASE_ID,
        _ROLE,
        "AWS_IAM_Console",
        "is",
        "Console without MFA",
        "weekly",
    ),
    (
        "Role assumable by any AWS principal",
        _USE_CASE_ID,
        _ROLE,
        "AWS_IAM_Trust",
        "is",
        "Any AWS principal",
        "weekly",
    ),
    (
        "Role assumable by any identity of a federated provider",
        _USE_CASE_ID,
        _ROLE,
        "AWS_IAM_Trust",
        "is",
        "Federated, any identity of the provider",
        "weekly",
    ),
)

# (workspace role, field, chart), on the CISO's dashboard.
AWS_IAM_WIDGETS: Tuple[Tuple[str, str, str], ...] = (
    (_ROLE, "AWS_IAM_Console", "pie"),
    (_ROLE, "AWS_IAM_Trust", "pie"),
)
