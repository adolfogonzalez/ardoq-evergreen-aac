"""The AWS IAM source (ADR 0054): how the account's authorization details are
paged and bounded, how the credential report is waited for, what each fact about
a role or a user becomes, the tree one read gives and what is never carried.

The fake answers in the shapes IAM returned on 2026-12-19: a role comes with its
tags, its instance profiles, its inline policies and when it was last used, each
an empty list or object when it has none; a user with no inline policy comes
without the list; a managed policy comes with every version it has; and the
credential report is comma-separated text with one row for the root user."""

import logging
import unittest
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple
from unittest.mock import MagicMock, patch

from _testsupport import ConfigSandbox, FakeFlags

from ardoq_sync import identity_attributes as words
from ardoq_sync.config import Config
from ardoq_sync.connectors import aws_iam
from ardoq_sync.connectors import aws_iam_identity as identity
from ardoq_sync.connectors import aws_iam_reader as reading
from ardoq_sync.connectors import identity_values as values_of
from ardoq_sync.connectors.aws import AWSConnector
from ardoq_sync.connectors.aws_iam import AwsIamConnector
from ardoq_sync.connectors.aws_iam_reader import AuthorizationDetails, IamReader
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils import identity_names
from ardoq_sync.utils.dog_tag import read_dog_tag
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.flag_keys import (
    FF_CONNECTOR_AWS,
    FF_CONNECTOR_AWS_IAM,
    FF_FEATURE_IDENTITY_HIDE_NAMES,
)

LOGGER = "test.AwsIam"
NOW = datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc)
ACCOUNT = "111122223333"
OTHER_ACCOUNT = "444455556666"
CALLER = f"arn:aws:sts::{ACCOUNT}:assumed-role/reader/session"
ROOT = f"aws-iam-{ACCOUNT}"
EXTERNAL_ID = "external-id-value-7f3a"
OWNER_ADDRESS = "team@example.com"
# Shaped as an access key ID and joined here, so that no scanner takes it for one.
KEY_ID = "AKIA" + "EXAMPLEKEYID0001"
SECRET_KEY = "aws-secret-key-test-value"
NEVER_KEPT = (EXTERNAL_ID, OWNER_ADDRESS, KEY_ID)
# The IAM source is made only with a workspace for the identities, and the AWS
# inventory reads for it only then.
WITH_IDENTITIES = EngineSettings(identity_ardoq_workspace_id="ws-identity")

REPORT_HEADER = (
    "user,arn,user_creation_time,password_enabled,password_last_used,password_last_changed,"
    "password_next_rotation,mfa_active,access_key_1_active,access_key_1_last_rotated,"
    "access_key_1_last_used_date,access_key_1_last_used_region,access_key_1_last_used_service,"
    "access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date,"
    "access_key_2_last_used_region,access_key_2_last_used_service,cert_1_active,"
    "cert_1_last_rotated,cert_2_active,cert_2_last_rotated"
)
NO_KEY = ("false", "N/A", "N/A", "N/A", "N/A")
NO_CERTIFICATES = ("false", "N/A", "false", "N/A")


class ClientError(Exception):
    """The SDK's error for an answer the service refused, by its code."""

    def __init__(self, code: str, message: str = "refused") -> None:
        super().__init__(f"An error occurred ({code}): {message}")
        self.response = {"Error": {"Code": code, "Message": message}}


DENIED = ClientError(
    "AccessDenied",
    f"User: arn:aws:iam::{ACCOUNT}:user/reader is not authorized to perform: "
    "iam:GetAccountAuthorizationDetails on resource: *",
)


def arn(resource: str, account: str = ACCOUNT) -> str:
    return f"arn:aws:iam::{account}:{resource}"


def statement(
    actions: Any, resource: Any = "*", effect: str = "Allow", **more: Any
) -> Dict[str, Any]:
    return {"Effect": effect, "Action": actions, "Resource": resource, **more}


def document(*statements: Dict[str, Any]) -> Dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def trust(principal: Any, **more: Any) -> Dict[str, Any]:
    return document({"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole", **more})


def managed(name: str, text: Mapping[str, Any], account: str = ACCOUNT) -> Dict[str, Any]:
    """A managed policy as the listing returns it: with every version."""
    return {
        "PolicyName": name,
        "Arn": arn(f"policy/{name}", account),
        "DefaultVersionId": "v2",
        "PolicyVersionList": [
            {"Document": dict(text), "VersionId": "v2", "IsDefaultVersion": True},
            {"Document": document(statement("*")), "VersionId": "v1", "IsDefaultVersion": False},
        ],
    }


def unique_id(prefix: str, name: str) -> str:
    """A unique ID in the shape IAM gives one: 21 capitals and digits."""
    return (prefix + "EXAMPLE" + "".join(c for c in name.upper() if c.isalnum()) + "0" * 10)[:21]


def attached(name: str, account: str = ACCOUNT) -> Dict[str, str]:
    return {"PolicyName": name, "PolicyArn": arn(f"policy/{name}", account)}


def role(name: str, trusted: Any, path: str = "/", **more: Any) -> Dict[str, Any]:
    """A role as the listing returned one: every list present, empty when it has none."""
    return {
        "Path": path,
        "RoleName": name,
        "RoleId": unique_id("AROA", name),
        "Arn": arn(f"role{path}{name}"),
        "CreateDate": datetime(2026, 1, 5, 9, 30, tzinfo=timezone.utc),
        "AssumeRolePolicyDocument": trusted,
        "InstanceProfileList": [],
        "RolePolicyList": [],
        "AttachedManagedPolicies": [],
        "Tags": [],
        "RoleLastUsed": {},
        **more,
    }


def user(name: str, **more: Any) -> Dict[str, Any]:
    """A user as the listing returned one: with no inline policy it has no such list."""
    return {
        "Path": "/",
        "UserName": name,
        "UserId": unique_id("AIDA", name),
        "Arn": arn(f"user/{name}"),
        "CreateDate": datetime(2026, 2, 1, 8, 0, tzinfo=timezone.utc),
        "GroupList": [],
        "AttachedManagedPolicies": [],
        "Tags": [],
        **more,
    }


def report_row(name: str, **values: str) -> Dict[str, str]:
    """A row of the credential report: no password, no key and no certificate
    unless ``values`` say otherwise."""
    row: Dict[str, str] = dict(zip(REPORT_HEADER.split(","), [""] * 22, strict=True))
    row.update(
        user=name,
        arn=arn("root" if name == identity.ROOT_ROW else f"user/{name}"),
        user_creation_time="2026-02-01T08:00:00Z",
        password_enabled="false",
        password_last_used="N/A",
        password_last_changed="N/A",
        password_next_rotation="N/A",
        mfa_active="false",
        cert_1_active="false",
        cert_1_last_rotated="N/A",
        cert_2_active="false",
        cert_2_last_rotated="N/A",
    )
    for slot in ("1", "2"):
        row.update(
            {
                f"access_key_{slot}_active": "false",
                f"access_key_{slot}_last_rotated": "N/A",
                f"access_key_{slot}_last_used_date": "N/A",
                f"access_key_{slot}_last_used_region": "N/A",
                f"access_key_{slot}_last_used_service": "N/A",
            }
        )
    row.update(values)
    return row


def report_text(rows: Sequence[Mapping[str, str]]) -> bytes:
    lines = [
        REPORT_HEADER,
        *(",".join(row[key] for key in REPORT_HEADER.split(",")) for row in rows),
    ]
    return ("\n".join(lines) + "\n").encode()


ROOT_REPORT_ROW = report_row(
    identity.ROOT_ROW,
    user_creation_time="2025-08-10T08:48:22Z",
    password_last_used="no_information",
    password_next_rotation="not_supported",
)
READER_ROW = report_row(
    "reader",
    access_key_1_active="true",
    access_key_1_last_rotated="2026-12-15T23:55:15Z",
    access_key_1_last_used_date="2026-12-19T03:48:00Z",
    access_key_1_last_used_region="us-east-2",
    access_key_1_last_used_service="cloudcontrolapi",
)

ADMINISTRATOR = managed("AdministratorAccess", document(statement("*")), "aws")
POWER_USER = managed(
    "PowerUserAccess",
    document(
        {"Effect": "Allow", "NotAction": ["iam:*", "organizations:*"], "Resource": "*"},
        statement(["iam:CreateServiceLinkedRole", "organizations:DescribeOrganization"]),
    ),
    "aws",
)
READ_ONLY = managed(
    "ReadOnlyAccess", document(statement(["ec2:Describe*", "s3:Get*", "s3:List*"])), "aws"
)
READER_POLICY = managed(
    "inventory-reader",
    document(statement(["cloudformation:GetResource", "cloudformation:ListResources"])),
)
SPOT_POLICY = managed(
    "AWSEC2SpotServiceRolePolicy",
    document(statement(["ec2:DescribeInstances", "iam:PassRole"])),
    "aws",
)


def estate() -> Dict[str, Any]:
    """One page of the authorization details of a small account."""
    return {
        "UserDetailList": [
            user(
                "reader",
                AttachedManagedPolicies=[attached("inventory-reader")],
                Tags=[{"Key": "purpose", "Value": "inventory"}],
            ),
            user(
                "ada",
                GroupList=["admins"],
                Tags=[
                    {"Key": "Owner", "Value": OWNER_ADDRESS},
                    {"Key": "dog-tag", "Value": "APM10001"},
                ],
            ),
        ],
        "GroupDetailList": [
            {
                "Path": "/",
                "GroupName": "admins",
                "Arn": arn("group/admins"),
                "GroupPolicyList": [],
                "AttachedManagedPolicies": [attached("AdministratorAccess", "aws")],
            }
        ],
        "RoleDetailList": [
            role(
                "pay-api",
                trust({"Service": "lambda.amazonaws.com"}),
                Tags=[{"Key": "dog-tag", "Value": "APM10001,TRMP20001"}],
                RolePolicyList=[
                    {
                        "PolicyName": "write-queue",
                        "PolicyDocument": document(
                            statement("sqs:SendMessage", arn("pay-queue").replace("iam", "sqs"))
                        ),
                    }
                ],
                RoleLastUsed={
                    "LastUsedDate": datetime(2026, 12, 18, 7, 0, tzinfo=timezone.utc),
                    "Region": "us-east-2",
                },
            ),
            role(
                "deployer",
                trust({"AWS": [arn("root"), arn("user/ada")]}),
                AttachedManagedPolicies=[attached("PowerUserAccess", "aws")],
                Tags=[{"Key": "Owner", "Value": OWNER_ADDRESS}],
            ),
            role(
                "web",
                trust({"Service": ["ec2.amazonaws.com"]}),
                AttachedManagedPolicies=[attached("ReadOnlyAccess", "aws")],
                InstanceProfileList=[{"InstanceProfileName": "web-profile", "Roles": []}],
                RoleLastUsed={
                    "LastUsedDate": datetime(2026, 6, 1, 7, 0, tzinfo=timezone.utc),
                    "Region": "us-east-2",
                },
            ),
            role(
                "partner",
                trust(
                    {"AWS": arn("root", OTHER_ACCOUNT)},
                    Condition={"StringEquals": {"sts:ExternalId": EXTERNAL_ID}},
                ),
            ),
            role(
                "AWSServiceRoleForEC2Spot",
                trust({"Service": "spot.amazonaws.com"}),
                path="/aws-service-role/spot.amazonaws.com/",
                AttachedManagedPolicies=[attached("AWSEC2SpotServiceRolePolicy", "aws")],
            ),
        ],
        "Policies": [ADMINISTRATOR, POWER_USER, READ_ONLY, READER_POLICY, SPOT_POLICY],
    }


class FakeIam:
    """IAM as the SDK's client gives it: a paginator over the authorization
    details, and a credential report that is ready after ``pending`` requests."""

    def __init__(
        self,
        pages: Optional[List[Any]] = None,
        report: Optional[bytes] = None,
        pending: int = 0,
        details_error: Optional[Exception] = None,
        report_error: Optional[Exception] = None,
        generate_error: Optional[Exception] = None,
    ) -> None:
        self.pages = [estate()] if pages is None else pages
        self.report = report_text([ROOT_REPORT_ROW, READER_ROW]) if report is None else report
        self.pending = pending
        self.details_error = details_error
        self.report_error = report_error
        self.generate_error = generate_error
        self.calls: List[str] = []
        self.paginate_arguments: Dict[str, Any] = {}
        self.closed = False

    def get_paginator(self, operation: str) -> "FakeIam":
        self.calls.append(f"paginator:{operation}")
        return self

    def paginate(self, **arguments: Any) -> Iterator[Any]:
        self.paginate_arguments = arguments
        if self.details_error is not None:
            raise self.details_error
        yield from self.pages

    def generate_credential_report(self) -> Dict[str, str]:
        self.calls.append("generate_credential_report")
        if self.generate_error is not None:
            raise self.generate_error
        if self.pending > 0:
            self.pending -= 1
            return {"State": "STARTED" if self.pending else "INPROGRESS"}
        return {"State": "COMPLETE"}

    def get_credential_report(self) -> Dict[str, Any]:
        self.calls.append("get_credential_report")
        if self.report_error is not None:
            raise self.report_error
        return {"Content": self.report, "ReportFormat": "text/csv", "GeneratedTime": NOW}

    def close(self) -> None:
        self.closed = True


class FakeSts:
    def __init__(self, account: Any = ACCOUNT, error: Optional[Exception] = None) -> None:
        self.account = account
        self.error = error

    def get_caller_identity(self) -> Dict[str, Any]:
        if self.error is not None:
            raise self.error
        return {"UserId": "AROAEXAMPLE:session", "Account": self.account, "Arn": CALLER}


def reader(iam: Optional[FakeIam] = None, sts: Optional[FakeSts] = None) -> IamReader:
    waits: List[float] = []
    made = IamReader(iam or FakeIam(), sts or FakeSts(), logging.getLogger(LOGGER), waits.append)
    made.waits = waits  # type: ignore[attr-defined]
    return made


def connector(
    iam: Optional[FakeIam] = None,
    sts: Optional[FakeSts] = None,
    flags: Any = None,
) -> AwsIamConnector:
    return AwsIamConnector(reader(iam, sts), flags=flags, clock=lambda: NOW)


def tree(iam: Optional[FakeIam] = None) -> Dict[str, ResourceNode]:
    return {node.name: node for node in connector(iam).fetch_resource_tree()}


def privilege(*policies: identity.Policy) -> Dict[str, Any]:
    return identity.privilege_fields(list(policies))


def policy(*statements: Dict[str, Any], name: str = "p") -> identity.Policy:
    return identity.Policy("inline", name, document(*statements))


class TestReader(unittest.TestCase):
    def test_every_page_is_read_and_only_the_default_version_of_a_policy_is_kept(self) -> None:
        first = {**estate(), "Policies": [ADMINISTRATOR]}
        second = {
            "UserDetailList": [user("grace")],
            "GroupDetailList": [],
            "RoleDetailList": [],
            "Policies": [READ_ONLY, {"PolicyName": "no-arn"}],
        }
        iam = FakeIam(pages=[first, second])
        details = reader(iam).authorization_details()
        self.assertEqual([u["UserName"] for u in details.users], ["reader", "ada", "grace"])
        self.assertEqual(len(details.roles), 5)
        self.assertEqual(len(details.groups), 1)
        self.assertEqual(
            details.policies,
            {
                ADMINISTRATOR["Arn"]: document(statement("*")),
                READ_ONLY["Arn"]: document(statement(["ec2:Describe*", "s3:Get*", "s3:List*"])),
            },
        )
        self.assertEqual(
            iam.paginate_arguments,
            {
                "Filter": ["User", "Role", "Group", "LocalManagedPolicy", "AWSManagedPolicy"],
                "PaginationConfig": {"PageSize": 100},
            },
        )
        self.assertEqual(iam.calls, ["paginator:get_account_authorization_details"])

    def test_a_policy_with_no_default_version_has_no_text(self) -> None:
        bare: Dict[str, Any] = {
            **managed("odd", document(statement("*"))),
            "PolicyVersionList": [{"Document": "x"}],
        }
        details = reader(FakeIam(pages=[{"Policies": [bare]}])).authorization_details()
        self.assertEqual(details.policies, {str(bare["Arn"]): None})

    def test_details_that_cannot_be_read_whole_fail(self) -> None:
        cases = (
            FakeIam(details_error=DENIED),
            FakeIam(details_error=ClientError("ServiceFailure")),
            FakeIam(details_error=OSError("connection reset")),
            FakeIam(pages=[estate(), "not a page"]),
        )
        for iam in cases:
            with self.subTest(iam=iam.details_error or iam.pages[-1]):
                with self.assertLogs(LOGGER, "ERROR"), self.assertRaises(APIError):
                    reader(iam).authorization_details()

    def test_a_refusal_names_the_permission_that_is_missing(self) -> None:
        with self.assertLogs(LOGGER, "ERROR"), self.assertRaises(APIError) as raised:
            reader(FakeIam(details_error=DENIED)).authorization_details()
        self.assertIn("iam:GetAccountAuthorizationDetails", str(raised.exception))
        with self.assertLogs(LOGGER, "ERROR"), self.assertRaises(APIError) as other:
            reader(FakeIam(details_error=OSError("reset"))).authorization_details()
        self.assertNotIn("needs", str(other.exception))

    def test_the_sdk_s_own_text_reaches_neither_the_log_nor_the_traceback(self) -> None:
        unsafe = ClientError("Bad\ncode", f"arn:aws:iam::{ACCOUNT}:user/reader at https://iam.x")

        def details(error: Exception) -> object:
            return reader(FakeIam(details_error=error)).authorization_details()

        def caller(error: Exception) -> object:
            return reader(sts=FakeSts(error=error)).caller()

        cases = (details, caller)
        for error, reason in ((DENIED, "AccessDenied"), (unsafe, "ClientError")):
            for read in cases:
                with (
                    self.assertLogs(LOGGER, "ERROR") as logs,
                    self.assertRaises(APIError) as raised,
                ):
                    read(error)
                said = logs.records[0].getMessage() + str(raised.exception)
                self.assertIn(f"({reason})", said)
                self.assertNotIn("user/reader", said)
                self.assertNotIn("https://", said)
                # Raised from nothing: a traceback of it does not print the SDK's error.
                self.assertIsNone(raised.exception.__cause__)
                self.assertTrue(raised.exception.__suppress_context__)
            with self.assertLogs(LOGGER, "WARNING") as warned:
                self.assertIsNone(reader(FakeIam(generate_error=error)).credential_report())
            self.assertNotIn("user/reader", warned.records[0].getMessage())
            self.assertIn(f"({reason})", warned.records[0].getMessage())

    def test_the_reason_a_read_failed_is_cleaned_before_it_is_logged(self) -> None:
        # With no error code the reason is the kind of the exception, a name
        # from outside this code: it is logged as any other such value.
        odd = type("Odd\x1b[31m\nKind" + "x" * 100, (Exception,), {})

        def checked(said: str) -> None:
            self.assertNotIn("\x1b", said)
            self.assertNotIn("\n", said)
            self.assertIn("(Odd[31mKind", said)
            self.assertIn("[TRUNCATED]", said)
            self.assertLess(len(said), 250)

        with self.assertLogs(LOGGER, "ERROR") as logs, self.assertRaises(APIError) as raised:
            reader(FakeIam(details_error=odd("x"))).authorization_details()
        checked(logs.records[0].getMessage())
        checked(str(raised.exception))
        with self.assertLogs(LOGGER, "ERROR") as logs, self.assertRaises(APIError):
            reader(sts=FakeSts(error=odd("x"))).caller()
        checked(logs.records[0].getMessage())
        with self.assertLogs(LOGGER, "WARNING") as warned:
            self.assertIsNone(reader(FakeIam(generate_error=odd("x"))).credential_report())
        checked(warned.records[0].getMessage())
        # A refusal still names the permission that is missing.
        self.assertEqual(reading._reason(DENIED), "AccessDenied")

    def test_a_report_the_parser_refuses_is_not_reported(self) -> None:
        report = b"user,arn\nada," + b"x" * 200_000 + b"\n"
        with self.assertLogs(LOGGER, "WARNING") as logs:
            self.assertIsNone(reader(FakeIam(report=report)).credential_report())
        self.assertEqual(len(logs.records), 1)

    def test_a_listing_that_never_ends_is_refused(self) -> None:
        empty: Dict[str, Any] = {"UserDetailList": []}
        with patch.object(reading, "MAX_PAGES", 3):
            whole = reader(FakeIam(pages=[empty] * 3)).authorization_details()
            self.assertEqual(len(whole), 0)
            with self.assertLogs(LOGGER, "ERROR"), self.assertRaises(APIError):
                reader(FakeIam(pages=[empty] * 4)).authorization_details()

    def test_more_records_than_the_bound_is_refused(self) -> None:
        with patch.object(reading, "MAX_RECORDS", 4):
            with self.assertLogs(LOGGER, "ERROR"), self.assertRaises(APIError):
                reader().authorization_details()

    def test_the_account_is_named_by_sts_or_the_read_fails(self) -> None:
        self.assertEqual(reader().caller(), {"account": ACCOUNT, "arn": CALLER})
        for sts in (
            FakeSts(account="not-an-account"),
            FakeSts(account=ACCOUNT[:-1]),
            FakeSts(account=f"{ACCOUNT}0"),
            FakeSts(account=""),
            # Twelve digits to ``str.isdigit``, none of them ASCII.
            FakeSts(account="\u0663" * 12),
            FakeSts(account=None),
            FakeSts(error=DENIED),
        ):
            with self.subTest(account=sts.account):
                with self.assertLogs(LOGGER, "ERROR"), self.assertRaises(APIError):
                    reader(sts=sts).caller()

    def test_the_credential_report_is_waited_for_and_read_by_user(self) -> None:
        iam = FakeIam(pending=2)
        made = reader(iam)
        report = made.credential_report()
        assert report is not None
        self.assertEqual(sorted(report.rows), [arn("root"), arn("user/reader")])
        row = report.row_of(arn("user/reader"), "reader")
        assert row is not None
        self.assertEqual(row["access_key_1_last_used_service"], "cloudcontrolapi")
        self.assertIsNone(report.row_of(arn("user/reader"), "another"))
        self.assertEqual(report.generated, NOW)
        self.assertEqual(iam.calls, ["generate_credential_report"] * 3 + ["get_credential_report"])
        self.assertEqual(made.waits, [2.0, 2.0])  # type: ignore[attr-defined]

    def test_a_report_that_is_never_ready_is_not_reported(self) -> None:
        iam = FakeIam(pending=10_000)
        made = reader(iam)
        with self.assertLogs(LOGGER, "WARNING") as logs:
            self.assertIsNone(made.credential_report())
        self.assertEqual(len(logs.records), 1)
        self.assertEqual(iam.calls, ["generate_credential_report"] * reading.REPORT_ATTEMPTS)
        self.assertEqual(len(made.waits), reading.REPORT_ATTEMPTS - 1)  # type: ignore[attr-defined]

    def test_a_report_that_is_refused_or_fails_is_not_reported(self) -> None:
        refused = ClientError(
            "AccessDenied", "not authorized to perform: iam:GenerateCredentialReport"
        )
        cases = (
            (FakeIam(generate_error=refused), True),
            (FakeIam(report_error=ClientError("AccessDenied")), True),
            (FakeIam(report_error=ClientError("ReportExpired")), False),
            (FakeIam(generate_error=ClientError("LimitExceeded")), False),
            (FakeIam(report_error=OSError("reset")), False),
        )
        for iam, names_permission in cases:
            with self.subTest(error=iam.generate_error or iam.report_error):
                with self.assertLogs(LOGGER, "WARNING") as logs:
                    self.assertIsNone(reader(iam).credential_report())
                self.assertEqual(len(logs.records), 1)
                said = logs.records[0].getMessage()
                self.assertEqual("iam:GetCredentialReport" in said, names_permission)

    def test_a_report_that_is_not_text_or_too_large_is_not_reported(self) -> None:
        for content in (None, 7):
            iam = FakeIam()
            with patch.object(iam, "get_credential_report", return_value={"Content": content}):
                with self.assertLogs(LOGGER, "WARNING"):
                    self.assertIsNone(reader(iam).credential_report())
        with patch.object(reading, "MAX_REPORT_BYTES", 10), self.assertLogs(LOGGER, "WARNING"):
            self.assertIsNone(reader().credential_report())
        with patch.object(reading, "MAX_RECORDS", 1), self.assertLogs(LOGGER, "WARNING"):
            self.assertIsNone(reader().credential_report())

    def test_a_report_given_as_text_is_read_and_rows_that_are_not_whole_are_nobodys(self) -> None:
        text = report_text([READER_ROW]).decode() + ",no-user-name\nshort-row\n\n"
        iam = FakeIam()
        with patch.object(iam, "get_credential_report", return_value={"Content": text}):
            with self.assertLogs(LOGGER, "WARNING") as logs:
                report = reader(iam).credential_report()
        assert report is not None
        self.assertEqual(sorted(report.rows), [arn("user/reader")])
        # IAM said no time for it: none is made up.
        self.assertIsNone(report.generated)
        self.assertIn("2 row(s)", logs.output[0])
        self.assertNotIn("short-row", "".join(logs.output))

    def test_closing_closes_both_clients(self) -> None:
        iam = FakeIam()
        IamReader(iam, object(), logging.getLogger(LOGGER)).close()
        self.assertTrue(iam.closed)


class TestPrivilege(unittest.TestCase):
    def test_an_identity_with_no_policy_has_no_permissions(self) -> None:
        self.assertEqual(
            privilege(),
            {"identity_permission_count": 0, "identity_privilege": words.NO_PERMISSIONS},
        )
        only_denies = policy(statement("*", effect="Deny"))
        self.assertEqual(privilege(only_denies)["identity_privilege"], words.NO_PERMISSIONS)

    def test_what_is_high_and_why(self) -> None:
        cases = (
            (statement("*"), "every action on every resource"),
            (statement(["*:*"]), "every action on every resource"),
            (
                {"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"},
                "every action but those it names",
            ),
            (statement("s3:*"), "every action of s3"),
            (statement("iam:PassRole"), "iam:PassRole on every resource, which can give access"),
            (statement("iam:Put*"), "which can give access"),
            (statement("iam:*Policy"), "which can give access"),
            (statement("sts:AssumeRole", arn("role/*", "*")), "which can give access"),
            (statement("s3:Put*", "arn:aws:s3:::*"), "a wildcard that is not a read"),
            (statement("ec2:*Instances"), "a wildcard that is not a read"),
            (statement("s3:GetObject", NotResource=arn("role/x")), ""),
        )
        for held, reason in cases[:-1]:
            with self.subTest(statement=held):
                fields = privilege(policy(held, name="mine"))
                self.assertEqual(fields["identity_privilege"], words.HIGH_PRIVILEGE)
                self.assertEqual(len(fields["identity_high_privilege"]), 1)
                self.assertIn(reason, fields["identity_high_privilege"][0])
                self.assertTrue(fields["identity_high_privilege"][0].startswith("inline mine: "))
        # A named action over what a statement does not exclude is one action.
        self.assertEqual(privilege(policy(cases[-1][0]))["identity_privilege"], words.STANDARD)

    def test_a_wildcard_of_reads_over_every_resource_is_a_broad_read(self) -> None:
        for actions in ("ec2:Describe*", ["s3:Get*", "s3:List*"], "*:List*", "iam:Get*"):
            with self.subTest(actions=actions):
                fields = privilege(policy(statement(actions)))
                self.assertEqual(fields["identity_privilege"], words.BROAD_READ)
                self.assertNotIn("identity_high_privilege", fields)

    def test_named_actions_and_named_resources_are_standard(self) -> None:
        bucket = "arn:aws:s3:::pay-data/*"
        cases = (
            statement(["ec2:DescribeInstances", "logs:PutLogEvents"]),
            statement("*", "arn:aws:s3:::pay-data/report.csv"),
            statement("s3:Put*", bucket),
            statement("s3:Get*", [bucket, "arn:aws:s3:::pay-data"]),
            statement("not-an-action"),
        )
        for held in cases:
            with self.subTest(statement=held):
                self.assertEqual(privilege(policy(held))["identity_privilege"], words.STANDARD)

    def test_a_deny_and_a_condition_are_not_weighed(self) -> None:
        held = policy(
            statement("*", Condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}}),
            statement("*", effect="Deny"),
        )
        self.assertEqual(privilege(held)["identity_privilege"], words.HIGH_PRIVILEGE)

    def test_a_policy_whose_text_was_not_returned_is_not_reported_unless_another_is_high(
        self,
    ) -> None:
        unread = identity.Policy("managed", "unknown", None)
        fields = privilege(unread, policy(statement("ec2:Describe*")))
        self.assertEqual(fields["identity_privilege"], words.NOT_REPORTED)
        self.assertEqual(fields["identity_permission_count"], 2)
        self.assertEqual(fields["identity_permissions"], ["inline p", "managed unknown"])
        high = privilege(unread, policy(statement("*")))
        self.assertEqual(high["identity_privilege"], words.HIGH_PRIVILEGE)

    def test_one_statement_object_and_a_boundary_are_read(self) -> None:
        single = identity.Policy("inline", "one", {"Statement": statement("s3:*")})
        fields = identity.privilege_fields([single], "team-boundary")
        self.assertEqual(fields["identity_privilege"], words.HIGH_PRIVILEGE)
        self.assertEqual(fields["aws_iam_permissions_boundary"], "team-boundary")

    def test_the_root_user_is_high_without_a_policy(self) -> None:
        fields = identity.root_privilege_fields()
        self.assertEqual(fields["identity_privilege"], words.HIGH_PRIVILEGE)
        self.assertEqual(len(fields["identity_high_privilege"]), 1)


class TestTrust(unittest.TestCase):
    def kind(self, principal: Any, **more: Any) -> str:
        return str(identity.trust_fields(trust(principal, **more), ACCOUNT)["aws_iam_trust"])

    def test_each_kind_of_principal(self) -> None:
        external = arn("root", OTHER_ACCOUNT)
        with_id = {"StringEquals": {"sts:ExternalId": EXTERNAL_ID}}
        saml = arn("saml-provider/corp")
        cases: Tuple[Tuple[Any, Dict[str, Any], str], ...] = (
            ("*", {}, identity.TRUST_ANYONE),
            ({"AWS": "*"}, {}, identity.TRUST_ANYONE),
            (
                {"AWS": "*"},
                {"Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-x"}}},
                identity.TRUST_ANYONE_CONDITIONAL,
            ),
            ({"AWS": external}, {}, identity.TRUST_EXTERNAL_NO_ID),
            ({"AWS": OTHER_ACCOUNT}, {}, identity.TRUST_EXTERNAL_NO_ID),
            ({"AWS": external}, {"Condition": with_id}, identity.TRUST_EXTERNAL),
            (
                {"AWS": external},
                {"Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}},
                identity.TRUST_EXTERNAL_NO_ID,
            ),
            ({"Federated": saml}, {}, identity.TRUST_FEDERATED),
            ({"AWS": arn("root")}, {}, identity.TRUST_ACCOUNT),
            ({"AWS": ACCOUNT}, {}, identity.TRUST_ACCOUNT),
            ({"AWS": "AROAEXAMPLEDELETED"}, {}, identity.TRUST_ACCOUNT),
            ({"Service": "lambda.amazonaws.com"}, {}, identity.TRUST_SERVICE),
            # A principal that is not understood may be anyone: never nobody.
            ({"CanonicalUser": "abc"}, {}, words.NOT_REPORTED),
            ("nobody", {}, words.NOT_REPORTED),
        )
        for principal, more, expected in cases:
            with self.subTest(principal=principal, more=more):
                self.assertEqual(self.kind(principal, **more), expected)

    def test_the_most_exposed_principal_is_the_one_named_first(self) -> None:
        fields = identity.trust_fields(
            document(
                {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}},
                {"Effect": "Allow", "Principal": {"AWS": arn("role/ci", OTHER_ACCOUNT)}},
                {"Effect": "Deny", "Principal": "*"},
                {"Effect": "Allow", "NotPrincipal": {"AWS": arn("user/x")}, "Condition": {"a": {}}},
            ),
            ACCOUNT,
        )
        self.assertEqual(fields["aws_iam_trust"], identity.TRUST_ANYONE_CONDITIONAL)
        self.assertEqual(
            fields["aws_iam_trusted"],
            [f"account {OTHER_ACCOUNT} role/ci", "any AWS principal", "service ec2.amazonaws.com"],
        )
        self.assertEqual(fields["aws_iam_workloads"], ["EC2 instances"])

    def test_who_is_trusted_is_named_without_the_external_id(self) -> None:
        fields = identity.trust_fields(
            trust(
                {
                    "AWS": [arn("root", OTHER_ACCOUNT), arn("user/ada"), "AROAEXAMPLEDELETED"],
                    "Federated": [
                        arn("oidc-provider/oidc.eks.us-east-2.amazonaws.com/id/ABCDEF"),
                        "cognito-identity.amazonaws.com",
                    ],
                    "Service": ["ecs-tasks.amazonaws.com", "pods.eks.amazonaws.com"],
                },
                Condition={"StringEquals": {"sts:ExternalId": EXTERNAL_ID}},
            ),
            ACCOUNT,
        )
        self.assertEqual(
            fields["aws_iam_trusted"],
            [
                "a principal that no longer exists",
                f"account {OTHER_ACCOUNT}, with an external ID",
                "federated cognito-identity.amazonaws.com, with no condition on who signs in",
                "federated oidc-provider/oidc.eks.us-east-2.amazonaws.com/id/ABCDEF, "
                "with no condition on who signs in",
                "service ecs-tasks.amazonaws.com",
                "service pods.eks.amazonaws.com",
                "this account's user/ada",
            ],
        )
        self.assertEqual(
            fields["aws_iam_workloads"], ["ECS tasks", "EKS pods", "EKS service accounts"]
        )
        self.assertNotIn(EXTERNAL_ID, repr(fields))

    def test_a_trust_policy_that_was_not_returned_is_not_reported(self) -> None:
        unreturned: Tuple[object, ...] = (None, "text", [])
        for held in unreturned:
            self.assertEqual(
                identity.trust_fields(held, ACCOUNT), {"aws_iam_trust": words.NOT_REPORTED}
            )
            self.assertEqual(identity.trusted_arns(held), [])

    def test_arns_are_read_in_every_partition(self) -> None:
        gov = "arn:aws-us-gov:iam::111122223333:role/path/name"
        self.assertEqual(identity.account_of(gov), ACCOUNT)
        self.assertEqual(identity.resource_of(gov), "role/path/name")
        self.assertEqual(identity.partition_of(gov), "aws-us-gov")
        self.assertEqual(identity.partition_of("not an arn"), "aws")
        self.assertEqual((identity.account_of("x"), identity.resource_of("x")), ("", ""))
        self.assertEqual(identity.account_of("arn:aws:iam::aws:policy/ReadOnlyAccess"), "")


class TestCredentials(unittest.TestCase):
    def fields(self, **values: str) -> Dict[str, Any]:
        return identity.credential_fields(report_row("ada", **values), NOW)

    def test_a_report_that_was_not_read_is_not_reported(self) -> None:
        self.assertEqual(
            identity.credential_fields(None, NOW),
            {
                "identity_credential_status": words.NOT_REPORTED,
                "identity_activity": words.NOT_REPORTED,
                "aws_iam_console": words.NOT_REPORTED,
            },
        )

    def test_a_user_with_nothing_to_sign_in_with_says_so(self) -> None:
        self.assertEqual(
            self.fields(),
            {
                "identity_credential_count": 0,
                "identity_expired_credentials": 0,
                "aws_iam_unused_credentials": 0,
                "aws_iam_console": identity.CONSOLE_NONE,
                "identity_activity": words.NO_SIGN_IN,
                "identity_credential_status": words.NO_CREDENTIALS,
            },
        )

    def test_a_key_is_named_by_its_slot_its_dates_and_where_it_was_used(self) -> None:
        fields = identity.credential_fields(READER_ROW, NOW)
        self.assertEqual(
            fields["identity_credentials"],
            ["access key 1, created 2026-12-15, last used 2026-12-19 (cloudcontrolapi, us-east-2)"],
        )
        self.assertEqual(fields["identity_credential_status"], words.VALID)
        self.assertEqual(fields["identity_credential_count"], 1)
        self.assertEqual(fields["identity_last_used"], "2026-12-19")
        self.assertEqual(fields["identity_activity"], words.ACTIVE)
        self.assertEqual(fields["aws_iam_unused_credentials"], 0)

    def test_an_old_key_is_due_for_rotation_and_an_idle_one_is_unused(self) -> None:
        fields = self.fields(
            access_key_1_active="TRUE",
            access_key_1_last_rotated="2026-01-01T00:00:00+00:00",
            access_key_1_last_used_date="2026-12-18T00:00:00+00:00",
            access_key_1_last_used_service="s3",
            access_key_2_active="true",
            access_key_2_last_rotated="2026-11-30T00:00:00+00:00",
            cert_1_active="true",
            cert_1_last_rotated="2026-03-01T00:00:00+00:00",
            cert_2_active="true",
            cert_2_last_rotated="2026-04-01T00:00:00+00:00",
        )
        self.assertEqual(fields["identity_credential_status"], identity.ROTATION_OVERDUE)
        self.assertEqual(
            fields["identity_credentials"],
            [
                "access key 1, created 2026-01-01, last used 2026-12-18 (s3)",
                "access key 2, created 2026-11-30, never used",
                "signing certificate 1, created 2026-03-01",
                "signing certificate 2, created 2026-04-01",
            ],
        )
        self.assertEqual(fields["identity_credential_count"], 4)
        self.assertEqual(fields["aws_iam_unused_credentials"], 0)
        idle = self.fields(
            access_key_1_active="true",
            access_key_1_last_rotated="2026-09-30T00:00:00+00:00",
            access_key_1_last_used_date="2026-09-01T00:00:00+00:00",
            access_key_2_active="true",
            access_key_2_last_rotated="2026-08-01T00:00:00+00:00",
        )
        self.assertEqual(idle["aws_iam_unused_credentials"], 2)
        self.assertEqual(idle["identity_activity"], words.UNUSED)
        self.assertEqual(idle["identity_credential_status"], identity.ROTATION_OVERDUE)

    def test_a_console_user_says_whether_a_second_factor_is_asked_for(self) -> None:
        with_mfa = self.fields(
            password_enabled="true",
            password_last_used="2026-12-01T10:00:00+00:00",
            password_last_changed="2026-11-01T10:00:00+00:00",
            mfa_active="true",
        )
        self.assertEqual(with_mfa["aws_iam_console"], identity.CONSOLE_MFA)
        self.assertEqual(
            with_mfa["identity_credentials"], ["console password, last used 2026-12-01"]
        )
        self.assertEqual(with_mfa["identity_credential_status"], words.VALID)
        without = self.fields(password_enabled="true", password_last_used="no_information")
        self.assertEqual(without["aws_iam_console"], identity.CONSOLE_NO_MFA)
        self.assertEqual(without["identity_credentials"], ["console password, last used never"])
        self.assertEqual(without["identity_activity"], words.NO_SIGN_IN)
        # Made on 2026-02-01 and never used: it has lain unused for more than 90 days.
        self.assertEqual(without["aws_iam_unused_credentials"], 1)

    def test_a_password_the_policy_makes_lapse_expires(self) -> None:
        cases = (
            ("2026-12-01T00:00:00+00:00", words.EXPIRED),
            ("2026-12-30T00:00:00+00:00", words.EXPIRES_SOON),
            ("2027-06-01T00:00:00+00:00", words.VALID),
            ("not_supported", words.VALID),
        )
        for lapses, expected in cases:
            with self.subTest(lapses=lapses):
                fields = self.fields(
                    password_enabled="true",
                    password_last_used="2026-12-18T00:00:00+00:00",
                    password_next_rotation=lapses,
                )
                self.assertEqual(fields["identity_credential_status"], expected)
                # Only a password that has lapsed is counted as expired.
                self.assertEqual(
                    fields["identity_expired_credentials"], int(expected == words.EXPIRED)
                )
                self.assertEqual(
                    fields.get("identity_credential_expires"),
                    None if lapses == "not_supported" else lapses[:10],
                )

    def test_a_role_has_no_credential_of_its_own(self) -> None:
        self.assertEqual(
            identity.role_credential_fields(),
            {"identity_credential_count": 0, "identity_credential_status": "Managed by AWS"},
        )

    def test_a_row_that_is_not_whole_counts_no_expired_credential(self) -> None:
        fields = self.fields(
            password_enabled="true",
            password_last_used="2026-12-18T00:00:00+00:00",
            password_next_rotation="2026-12-01T00:00:00+00:00",
            access_key_1_active="",
        )
        self.assertEqual(fields["identity_credential_status"], words.EXPIRED)
        self.assertNotIn("identity_expired_credentials", fields)
        self.assertNotIn("identity_credential_count", fields)

    def test_a_role_s_last_use(self) -> None:
        used = {
            "RoleLastUsed": {"LastUsedDate": "2026-12-18T07:00:00+00:00", "Region": "us-east-2"}
        }
        self.assertEqual(
            identity.role_activity_fields(used, NOW),
            {"identity_last_used": "2026-12-18", "identity_activity": words.ACTIVE},
        )
        idle = {"RoleLastUsed": {"LastUsedDate": datetime(2026, 6, 1, tzinfo=timezone.utc)}}
        self.assertEqual(
            identity.role_activity_fields(idle, NOW)["identity_activity"], words.UNUSED
        )
        self.assertEqual(
            identity.role_activity_fields({"RoleLastUsed": {}}, NOW),
            {"identity_activity": words.NO_SIGN_IN},
        )

    def test_a_role_s_use_that_was_not_returned_or_cannot_be_read_is_not_reported(self) -> None:
        unread: Tuple[Dict[str, Any], ...] = (
            {},
            {"RoleLastUsed": "never"},
            {"RoleLastUsed": {"LastUsedDate": "soon"}},
            {"RoleLastUsed": {"LastUsedDate": None}},
        )
        for record in unread:
            self.assertEqual(
                identity.role_activity_fields(record, NOW),
                {"identity_activity": words.NOT_REPORTED},
            )

    def test_a_row_that_does_not_answer_every_column_gives_no_clean_answer(self) -> None:
        # The root user's password column where the report does not fill it.
        unanswered = self.fields(password_enabled="not_supported")
        self.assertEqual(
            unanswered,
            {
                "aws_iam_console": words.NOT_REPORTED,
                "identity_activity": words.NOT_REPORTED,
                "identity_credential_status": words.NOT_REPORTED,
            },
        )
        for column in ("access_key_2_active", "cert_1_active"):
            fields = self.fields(**{column: ""})
            self.assertEqual(fields["identity_credential_status"], words.NOT_REPORTED, column)
            self.assertNotIn("identity_credential_count", fields)
            self.assertNotIn("aws_iam_unused_credentials", fields)
            self.assertEqual(fields["aws_iam_console"], identity.CONSOLE_NONE)
        no_factor = self.fields(password_enabled="true", mfa_active="")
        self.assertEqual(no_factor["aws_iam_console"], words.NOT_REPORTED)

    def test_a_date_that_cannot_be_read_is_not_a_clean_answer(self) -> None:
        key = {
            "access_key_1_active": "true",
            "access_key_1_last_rotated": "2026-12-01T00:00:00Z",
            "access_key_1_last_used_date": "2026-12-18T00:00:00Z",
        }
        self.assertEqual(self.fields(**key)["identity_credential_status"], words.VALID)
        undated = self.fields(**{**key, "access_key_1_last_rotated": "soon"})
        self.assertEqual(undated["identity_credential_status"], words.NOT_REPORTED)
        self.assertEqual(
            undated["identity_credentials"],
            [
                "access key 1, created unknown, last used 2026-12-18",
                "not every credential was reported",
            ],
        )
        # A use that was read and is recent is still said.
        self.assertEqual(undated["identity_activity"], words.ACTIVE)
        unused = self.fields(**{**key, "access_key_1_last_used_date": ""})
        self.assertEqual(unused["identity_activity"], words.NOT_REPORTED)
        self.assertEqual(unused["identity_credential_status"], words.NOT_REPORTED)
        self.assertIn(
            "access key 1, created 2026-12-01, last use not reported",
            unused["identity_credentials"],
        )
        stale = self.fields(
            **{**key, "access_key_1_last_used_date": "2026-01-01T00:00:00Z", "cert_2_active": "?"}
        )
        self.assertEqual(stale["identity_activity"], words.NOT_REPORTED)
        self.assertEqual(stale["identity_last_used"], "2026-01-01")
        # What a row shows is said even when it is not whole: this key is overdue.
        overdue = self.fields(
            **{**key, "access_key_1_last_rotated": "2026-01-01T00:00:00Z", "cert_2_active": "?"}
        )
        self.assertEqual(overdue["identity_credential_status"], identity.ROTATION_OVERDUE)
        password = self.fields(password_enabled="true", password_last_used="soon")
        self.assertEqual(password["identity_credential_status"], words.NOT_REPORTED)
        self.assertEqual(
            password["identity_credentials"],
            ["console password, last used not reported", "not every credential was reported"],
        )
        lapse = self.fields(
            password_enabled="true",
            password_last_used="2026-12-18T00:00:00Z",
            password_next_rotation="soon",
        )
        self.assertEqual(lapse["identity_credential_status"], words.NOT_REPORTED)
        undated_password = self.fields(
            password_enabled="true", password_last_used="N/A", user_creation_time=""
        )
        self.assertEqual(undated_password["identity_credential_status"], words.NOT_REPORTED)


class TestOwnership(unittest.TestCase):
    def test_a_dog_tag_or_an_owner_tag_names_who_answers(self) -> None:
        cases: Tuple[Tuple[object, str], ...] = (
            ([{"Key": "dog-tag", "Value": "APM10001"}], words.OWNED),
            ([{"Key": "dog-tag", "Value": "TRMP20001"}], words.OWNED),
            ([{"Key": "Owner", "Value": OWNER_ADDRESS}], words.OWNED),
            ([{"Key": "owner_email", "Value": OWNER_ADDRESS}], words.OWNED),
            ([{"Key": "Owner", "Value": " "}], words.NO_OWNER),
            ([{"Key": "dog-tag", "Value": "not a key"}], words.NO_OWNER),
            ([{"Key": "purpose", "Value": "inventory"}], words.NO_OWNER),
            ([], words.NO_OWNER),
            (None, words.NOT_REPORTED),
        )
        for tags, expected in cases:
            with self.subTest(tags=tags):
                self.assertEqual(identity.ownership(tags, read_dog_tag(tags)), expected)

    def test_tags_that_were_not_returned_name_no_missing_owner(self) -> None:
        none = read_dog_tag({})
        self.assertEqual(identity.ownership(None, none), words.NOT_REPORTED)
        self.assertEqual(identity.ownership("tags", none), words.NOT_REPORTED)
        self.assertEqual(identity.ownership([], none), words.NO_OWNER)
        held = estate()
        del held["RoleDetailList"][3]["Tags"]
        del held["RoleDetailList"][4]["Tags"]
        nodes = tree(FakeIam(pages=[held]))
        self.assertEqual(nodes["partner"].extra_fields["identity_ownership"], "Not reported")
        # A role AWS manages has no owner in the account, with or without tags.
        self.assertEqual(
            nodes["AWSServiceRoleForEC2Spot"].extra_fields["identity_ownership"], "Not applicable"
        )

    def test_aws_keeps_its_own_roles_under_its_own_paths(self) -> None:
        service = identity.TRUST_SERVICE
        linked = "/aws-service-role/spot.amazonaws.com/"
        self.assertEqual(identity.role_kind(linked, service), identity.KIND_AWS_MANAGED)
        for path in ("/", "/managed/", "/aws-reserved/ssm.amazonaws.com/", None):
            self.assertEqual(identity.role_kind(path, service), identity.KIND_ROLE)


class TestTree(unittest.TestCase):
    def test_the_tree_is_the_account_its_roles_and_its_users(self) -> None:
        nodes = connector().fetch_resource_tree()
        self.assertEqual(
            [(node.name, node.resource_type, node.depth) for node in nodes],
            [
                (f"AWS account {ACCOUNT}", "AwsIamAccount", 0),
                ("AWSServiceRoleForEC2Spot", "AwsIamRole", 1),
                ("deployer", "AwsIamRole", 1),
                ("partner", "AwsIamRole", 1),
                ("pay-api", "AwsIamRole", 1),
                ("web", "AwsIamRole", 1),
                ("Root user", "AwsIamUser", 1),
                ("ada", "AwsIamUser", 1),
                ("reader", "AwsIamUser", 1),
            ],
        )
        self.assertEqual({node.source for node in nodes}, {"AwsIam"})
        self.assertEqual({node.parent_id for node in nodes[1:]}, {ROOT})
        self.assertEqual(nodes[0].id, ROOT)
        self.assertEqual(
            [node.id for node in nodes[1:]],
            [
                f"{ROOT}#role/aws-service-role/spot.amazonaws.com/AWSServiceRoleForEC2Spot",
                f"{ROOT}#role/deployer",
                f"{ROOT}#role/partner",
                f"{ROOT}#role/pay-api",
                f"{ROOT}#role/web",
                f"{ROOT}#root",
                f"{ROOT}#id/AIDAEXAMPLEADA0000000",
                f"{ROOT}#id/AIDAEXAMPLEREADER0000",
            ],
        )

    def test_a_workload_s_role_carries_what_an_architect_acts_on(self) -> None:
        self.assertEqual(
            tree()["pay-api"].extra_fields,
            {
                "aws_iam_arn": arn("role/pay-api"),
                "aws_iam_unique_id": "AROAEXAMPLEPAYAPI0000",
                "identity_kind": "IAM role",
                "identity_created": "2026-01-05",
                "dog_tag_raw": "APM10001,TRMP20001",
                "dog_tag_apm": "APM10001",
                "dog_tag_apm_all": ["APM10001"],
                "dog_tag_trmp": "TRMP20001",
                "dog_tag_trmp_all": ["TRMP20001"],
                "identity_ownership": "Owned",
                "identity_credential_count": 0,
                "identity_credential_status": "Managed by AWS",
                "identity_permission_count": 1,
                "identity_permissions": ["inline write-queue"],
                "identity_privilege": "Standard",
                "aws_iam_trust": "AWS service",
                "aws_iam_trusted": ["service lambda.amazonaws.com"],
                "aws_iam_workloads": ["Lambda functions"],
                "identity_last_used": "2026-12-18",
                "identity_activity": "Active",
            },
        )

    def test_roles_say_who_may_assume_them_and_what_they_may_do(self) -> None:
        nodes = tree()
        deployer = nodes["deployer"].extra_fields
        self.assertEqual(deployer["identity_privilege"], "High privilege")
        self.assertEqual(
            deployer["identity_high_privilege"],
            ["managed PowerUserAccess: every action but those it names, on every resource"],
        )
        self.assertEqual(deployer["aws_iam_trust"], "This account")
        self.assertEqual(deployer["aws_iam_trusted"], ["this account", "this account's user/ada"])
        self.assertEqual(deployer["identity_ownership"], "Owned")
        self.assertEqual(deployer["identity_activity"], "No sign-in recorded")
        web = nodes["web"].extra_fields
        self.assertEqual(web["identity_privilege"], "Broad read")
        self.assertEqual(web["aws_iam_instance_profiles"], ["web-profile"])
        self.assertEqual(web["aws_iam_workloads"], ["EC2 instances"])
        self.assertEqual(web["identity_activity"], "Unused")
        self.assertEqual(web["identity_ownership"], "No owner")
        partner = nodes["partner"].extra_fields
        self.assertEqual(partner["aws_iam_trust"], "Another account")
        self.assertEqual(
            partner["aws_iam_trusted"], [f"account {OTHER_ACCOUNT}, with an external ID"]
        )
        self.assertEqual(partner["identity_privilege"], "No permissions")
        spot = nodes["AWSServiceRoleForEC2Spot"]
        self.assertEqual(spot.extra_fields["identity_kind"], "AWS-managed role")
        self.assertEqual(spot.extra_fields["identity_ownership"], "Not applicable")
        self.assertEqual(spot.extra_fields["identity_privilege"], "High privilege")
        self.assertEqual(spot.description, "AWS IAM role AWS manages")

    def test_an_identity_connects_to_the_roles_it_may_assume(self) -> None:
        nodes = tree()
        self.assertEqual(nodes["ada"].connections, [f"{ROOT}#role/deployer"])
        # A role she may assume is a grant, and her record says which.
        self.assertEqual(nodes["ada"].extra_fields["access_grants"], [f"{ROOT}#role/deployer"])
        # The account's root ARN names the account, never its root user.
        for name, node in nodes.items():
            if name != "ada":
                self.assertEqual(node.connections, [], name)
                self.assertNotIn("access_grants", node.extra_fields, name)

    def test_a_grant_holds_the_id_its_connection_holds(self) -> None:
        page = estate()
        page["RoleDetailList"] = [
            *page["RoleDetailList"],
            # A role named for a mailbox is keyed by its unique ID, never its
            # name, so no ID of the tree is a text the cleaning rewrites.
            role("svc@example.com", trust({"AWS": arn("user/ada")})),
        ]
        nodes = {node.id: node for node in connector(FakeIam(pages=[page])).fetch_resource_tree()}
        ada = next(node for node in nodes.values() if node.name == "ada")
        self.assertEqual(
            ada.connections,
            [f"{ROOT}#id/{unique_id('AROA', 'svc@example.com')}", f"{ROOT}#role/deployer"],
        )
        # Each grant is the ID of a node of the tree, as the connection holds it.
        self.assertEqual(ada.extra_fields["access_grants"], ada.connections)
        self.assertLessEqual(set(ada.extra_fields["access_grants"]), set(nodes))

    def test_cleaning_a_node_leaves_the_grants_it_states_as_they_are(self) -> None:
        # Whatever an ID holds, the grant that names it stays the ID: a grant
        # rewritten would name no record, and its connection would permit nothing.
        ids = [
            f"{ROOT}#role/svc@example.com",
            f"{ROOT}#role/" + "r" * values_of.MAX_IDENTIFIER_LENGTH,
            f"{ROOT}#role/ok ",
        ]
        node = ResourceNode(
            id=f"{ROOT}#id/AIDAEXAMPLE",
            name="ada",
            depth=2,
            source="AwsIam",
            resource_type="AWS-IAM-User",
            extra_fields={"access_grants": list(ids), "aws_iam_trusted": ["svc@example.com"]},
            connections=list(ids),
        )
        values_of.clean_node(node)
        self.assertEqual(node.extra_fields["access_grants"], node.connections)
        self.assertEqual(node.extra_fields["access_grants"], ids)
        # Every other list of texts is still cleaned.
        self.assertEqual(node.extra_fields["aws_iam_trusted"], [values_of.ADDRESS_REMOVED])

    def test_users_carry_their_credentials_their_groups_and_their_console(self) -> None:
        nodes = tree()
        reader_fields = nodes["reader"].extra_fields
        self.assertEqual(reader_fields["identity_privilege"], "Standard")
        self.assertEqual(reader_fields["identity_permissions"], ["managed inventory-reader"])
        self.assertEqual(reader_fields["identity_credential_status"], "Valid")
        self.assertEqual(reader_fields["aws_iam_console"], "No console access")
        self.assertEqual(reader_fields["identity_ownership"], "No owner")
        self.assertEqual(reader_fields["identity_kind"], "IAM user")
        self.assertNotIn("aws_iam_groups", reader_fields)
        ada = nodes["ada"].extra_fields
        self.assertEqual(ada["aws_iam_groups"], ["admins"])
        self.assertEqual(ada["identity_permissions"], ["group admins managed AdministratorAccess"])
        self.assertEqual(ada["identity_privilege"], "High privilege")
        self.assertEqual(ada["identity_ownership"], "Owned")
        self.assertEqual(ada["dog_tag_apm"], "APM10001")
        # The report was made before the user was: nothing is said of what it did not see.
        self.assertEqual(ada["identity_credential_status"], "Not reported")
        self.assertEqual(ada["aws_iam_console"], "Not reported")
        self.assertEqual(ada["identity_activity"], "Not reported")

    def test_the_root_user_is_always_a_node(self) -> None:
        root = tree()["Root user"]
        self.assertEqual(
            root.extra_fields,
            {
                "aws_iam_arn": arn("root"),
                "identity_kind": "AWS root user",
                "identity_created": "2025-08-10",
                "identity_expired_credentials": 0,
                "identity_ownership": "Not applicable",
                "identity_privilege": "High privilege",
                "identity_high_privilege": [
                    "The root user of the account: every action on every resource"
                ],
                "identity_credential_count": 0,
                "aws_iam_unused_credentials": 0,
                "aws_iam_console": "No console access",
                "identity_activity": "No sign-in recorded",
                "identity_credential_status": "No credentials",
            },
        )
        exposed = report_row(
            identity.ROOT_ROW,
            password_enabled="true",
            password_last_used="2026-12-10T00:00:00+00:00",
            access_key_1_active="true",
            access_key_1_last_rotated="2025-01-01T00:00:00+00:00",
        )
        fields = tree(FakeIam(report=report_text([exposed])))["Root user"].extra_fields
        self.assertEqual(fields["aws_iam_console"], "Console without MFA")
        self.assertEqual(fields["identity_credential_status"], "Rotation overdue")
        self.assertEqual(fields["identity_credential_count"], 2)

    def test_without_the_credential_report_users_say_not_reported_and_the_tree_is_built(
        self,
    ) -> None:
        refused = FakeIam(generate_error=ClientError("AccessDenied"))
        with self.assertLogs("ardoq_sync.connectors.aws_iam", "WARNING") as logs:
            made = AwsIamConnector(
                IamReader(refused, FakeSts(), logging.getLogger("ardoq_sync.connectors.aws_iam.x")),
                clock=lambda: NOW,
            )
            nodes = {node.name: node for node in made.fetch_resource_tree()}
        self.assertEqual(len([r for r in logs.records if r.levelno == logging.WARNING]), 1)
        self.assertEqual(len(nodes), 9)
        for name in ("Root user", "ada", "reader"):
            fields = nodes[name].extra_fields
            self.assertEqual(fields["identity_credential_status"], "Not reported")
            self.assertEqual(fields["aws_iam_console"], "Not reported")
            self.assertEqual(fields["identity_activity"], "Not reported")
            self.assertNotIn("identity_credential_count", fields)
        # What the authorization details hold is still said.
        self.assertEqual(nodes["reader"].extra_fields["identity_privilege"], "Standard")
        self.assertEqual(nodes["pay-api"].extra_fields["identity_activity"], "Active")

    def test_details_that_are_refused_fail_the_source(self) -> None:
        for iam, sts in (
            (FakeIam(details_error=DENIED), FakeSts()),
            (FakeIam(), FakeSts(error=DENIED)),
        ):
            with self.assertLogs(LOGGER, "ERROR"), self.assertRaises(APIError):
                connector(iam, sts).fetch_resource_tree()
            self.assertNotIn("generate_credential_report", iam.calls)

    def test_every_identity_says_what_it_is_in_the_list_every_cloud_shares(self) -> None:
        nodes = list(tree().values())
        for node in nodes[1:]:
            self.assertIn(node.extra_fields["identity_kind"], words.IDENTITY_KINDS)
            self.assertEqual(len(node.extra_fields["identity_created"]), 10, node.name)
            # IAM has no state that switches a role or a user off: none is said.
            self.assertNotIn("identity_enabled", node.extra_fields)
            if node.resource_type == "AwsIamRole":
                self.assertNotIn("identity_expired_credentials", node.extra_fields)
        self.assertNotIn("identity_kind", nodes[0].extra_fields)
        # Without the credential report nothing says when the root user was made.
        bare = tree(FakeIam(report_error=ClientError("AccessDenied")))["Root user"]
        self.assertNotIn("identity_created", bare.extra_fields)
        self.assertEqual(len(set(words.IDENTITY_KINDS)), len(words.IDENTITY_KINDS))

    def test_two_reads_give_the_same_tree_and_nothing_secret(self) -> None:
        held = estate()
        held["UserDetailList"][0]["AccessKeyId"] = KEY_ID
        first = connector(FakeIam(pages=[held])).fetch_resource_tree()
        shuffled = {key: list(reversed(value)) for key, value in held.items()}
        second = connector(FakeIam(pages=[shuffled])).fetch_resource_tree()
        self.assertEqual(first, second)
        written = repr(first)
        for value in NEVER_KEPT:
            self.assertNotIn(value, written)
        self.assertNotIn("tags", {key for node in first for key in node.extra_fields})

    def test_a_policy_or_a_group_that_was_not_returned_is_not_reported(self) -> None:
        held = estate()
        held["Policies"] = [READ_ONLY]
        held["GroupDetailList"] = []
        nodes = tree(FakeIam(pages=[held]))
        self.assertEqual(nodes["reader"].extra_fields["identity_privilege"], "Not reported")
        self.assertEqual(nodes["ada"].extra_fields["identity_privilege"], "Not reported")
        self.assertEqual(nodes["ada"].extra_fields["identity_permissions"], ["group admins"])
        self.assertEqual(nodes["deployer"].extra_fields["identity_privilege"], "Not reported")
        self.assertEqual(nodes["web"].extra_fields["identity_privilege"], "Broad read")

    def test_a_group_s_inline_policy_and_a_boundary_reach_the_user(self) -> None:
        held = estate()
        held["GroupDetailList"][0] = {
            "GroupName": "admins",
            "GroupPolicyList": [
                {"PolicyName": "everything", "PolicyDocument": document(statement("ec2:*"))},
                {"PolicyName": "unreadable", "PolicyDocument": "text"},
            ],
        }
        held["UserDetailList"][1]["PermissionsBoundary"] = {
            "PermissionsBoundaryType": "Policy",
            "PermissionsBoundaryArn": arn("policy/team-boundary"),
        }
        held["UserDetailList"][1]["UserPolicyList"] = [
            {"PolicyName": "own", "PolicyDocument": document(statement("s3:GetObject"))}
        ]
        ada = tree(FakeIam(pages=[held]))["ada"].extra_fields
        self.assertEqual(
            ada["identity_permissions"],
            ["group admins inline everything", "group admins inline unreadable", "inline own"],
        )
        self.assertEqual(ada["identity_privilege"], "High privilege")
        self.assertEqual(
            ada["identity_high_privilege"],
            ["group admins inline everything: every action of ec2 on every resource"],
        )
        self.assertEqual(ada["aws_iam_permissions_boundary"], "team-boundary")

    def test_a_record_without_an_arn_fails_the_read_and_leaves_no_identity_out(self) -> None:
        for key, record in (
            ("RoleDetailList", {"RoleName": "no-arn"}),
            ("UserDetailList", {"UserName": "no-arn", "Arn": 7}),
        ):
            held = estate()
            held[key].append(record)
            with self.assertRaises(APIError):
                tree(FakeIam(pages=[held]))

    def test_a_user_is_named_by_its_name_unless_names_are_hidden(self) -> None:
        held = estate()
        held["RoleDetailList"].append(
            role("visitor", trust({"AWS": [arn("user/ada"), arn("user/eve", OTHER_ACCOUNT)]}))
        )
        shown = {node.id: node for node in connector(FakeIam(pages=[held])).fetch_resource_tree()}
        hidden = {
            node.id: node
            for node in connector(
                FakeIam(pages=[held]), flags=FakeFlags(**{FF_FEATURE_IDENTITY_HIDE_NAMES: True})
            ).fetch_resource_tree()
        }
        # The same components either way: the setting changes no ID.
        self.assertEqual(list(shown), list(hidden))
        ada = f"{ROOT}#id/AIDAEXAMPLEADA0000000"
        self.assertEqual(shown[ada].name, "ada")
        self.assertEqual(shown[ada].extra_fields["aws_iam_arn"], arn("user/ada"))
        # The kind and the start of a digest of the unique ID, which a field holds whole.
        self.assertEqual(
            hidden[ada].name, identity_names.stable_label("IAM user", "AIDAEXAMPLEADA0000000")
        )
        self.assertRegex(hidden[ada].name, r"^IAM user [0-9a-f]{12}$")
        self.assertNotIn("aws_iam_arn", hidden[ada].extra_fields)
        for nodes, names_are_hidden in ((shown, False), (hidden, True)):
            self.assertEqual(nodes[ada].extra_fields["aws_iam_unique_id"], "AIDAEXAMPLEADA0000000")
            # The key the rename in place finds the component by, and its label.
            self.assertEqual(
                identity_names.description_key(nodes[ada].description),
                identity_names.identity_key("AIDAEXAMPLEADA0000000"),
            )
            self.assertEqual(identity_names.label_of(nodes[ada].description), hidden[ada].name)
            self.assertIs(
                nodes[ROOT].extra_fields[identity_names.NAMES_HIDDEN_FIELD], names_are_hidden
            )
        visitor = f"{ROOT}#role/visitor"
        self.assertEqual(
            shown[visitor].extra_fields["aws_iam_trusted"],
            [f"account {OTHER_ACCOUNT} user/eve", "this account's user/ada"],
        )
        self.assertEqual(
            hidden[visitor].extra_fields["aws_iam_trusted"],
            [
                f"account {OTHER_ACCOUNT} a user",
                "this account's "
                + identity_names.stable_label("IAM user", "AIDAEXAMPLEADA0000000"),
            ],
        )
        self.assertEqual(hidden[ada].connections, shown[ada].connections)
        self.assertIn(visitor, hidden[ada].connections)
        written = repr(list(hidden.values()))
        for name in ("user/ada", "user/eve", "user/reader", "name='ada'", "name='reader'"):
            self.assertNotIn(name, written)
        # A role is a workload's: its name stays.
        self.assertEqual(hidden[f"{ROOT}#role/pay-api"].name, "pay-api")

    def test_no_address_and_no_control_character_reaches_a_node(self) -> None:
        held = estate()
        held["UserDetailList"].append(
            user(
                "grace@example.com",
                Tags=[{"Key": "dog-tag", "Value": "owner\x07 grace@example.com"}],
                UserPolicyList=[
                    {"PolicyName": "for-grace@example.com", "PolicyDocument": document()}
                ],
            )
        )
        held["UserDetailList"].append(user("no-id", UserId="x"))
        held["RoleDetailList"].append(
            role("grace@example.com-role", trust({"AWS": arn("user/grace@example.com")}))
        )
        nodes = connector(FakeIam(pages=[held])).fetch_resource_tree()
        written = repr(nodes)
        self.assertNotIn("example.com", written)
        self.assertNotIn("\\x07", written)
        by_id = {node.id: node for node in nodes}
        grace = by_id[f"{ROOT}#id/{unique_id('AIDA', 'grace@example.com')}"]
        # What stands before the @ of a sign-in name is the name.
        self.assertEqual(grace.name, "grace")
        self.assertEqual(grace.extra_fields["identity_permissions"], ["inline <address>"])
        self.assertEqual(
            grace.extra_fields["aws_iam_arn"], arn("user/") + values_of.ADDRESS_REMOVED
        )
        role_node = by_id[f"{ROOT}#id/{unique_id('AROA', 'grace@example.com-role')}"]
        self.assertEqual(role_node.name, "<address>")
        self.assertEqual(
            role_node.extra_fields["aws_iam_trusted"], ["this account's user/<address>"]
        )
        self.assertIn(role_node.id, grace.connections)
        # A user without a unique ID is given a hash of its ARN, never its name.
        hashed = f"{ROOT}#id/{values_of.short_hash(arn('user/no-id'))}"
        self.assertEqual(by_id[hashed].name, "no-id")
        self.assertEqual(len(values_of.short_hash("x")), 12)

    def test_an_address_where_the_unique_id_should_be_is_never_the_key_of_a_user(self) -> None:
        # The shared key of a person refuses an identifier that holds an address
        # (PersonalIdentifierError). What IAM gives as a unique ID is used only
        # when it is shaped as one, so the refusal cannot stop a read.
        with self.assertRaises(identity_names.PersonalIdentifierError):
            identity_names.identity_key("AIDA1234@EXAMPLE.COM")
        held = estate()
        held["UserDetailList"].append(user("odd", UserId="AIDA1234ABCD5678@EXAMPLE.COM"))
        hashed = values_of.short_hash(arn("user/odd"))
        for hide in (False, True):
            with self.subTest(hide=hide):
                flags = FakeFlags(**{FF_FEATURE_IDENTITY_HIDE_NAMES: hide})
                nodes = connector(FakeIam(pages=[held]), flags=flags).fetch_resource_tree()
                odd = {node.id: node for node in nodes}[f"{ROOT}#id/{hashed}"]
                self.assertNotIn("EXAMPLE.COM", repr(nodes))
                self.assertEqual(odd.extra_fields["aws_iam_unique_id"], hashed)
                self.assertEqual(
                    identity_names.description_key(odd.description),
                    identity_names.identity_key(hashed),
                )
                label = identity_names.stable_label("IAM user", hashed)
                self.assertEqual(odd.name, label if hide else "odd")

    def test_a_long_arn_is_read_whole_and_a_longer_text_is_cut_before_it_is_read(self) -> None:
        path = "/" + "p" * 400 + "/"
        held = estate()
        held["RoleDetailList"].append(role("deep", trust({"Service": "x" * 5000}), path=path))
        nodes = {node.name: node for node in connector(FakeIam(pages=[held])).fetch_resource_tree()}
        self.assertEqual(nodes["deep"].id, f"{ROOT}#role{path}deep")
        (trusted,) = nodes["deep"].extra_fields["aws_iam_trusted"]
        self.assertEqual(len(trusted), values_of.MAX_TEXT_LENGTH)
        self.assertEqual(identity.arn_of(7), "")
        self.assertEqual(aws_iam.identity_node_id(ACCOUNT, arn("role/a\x07b")), f"{ROOT}#role/ab")
        self.assertEqual(len(identity.arn_of("a" * 5000)), values_of.MAX_IDENTIFIER_LENGTH)

    def test_the_flat_catalogue_is_unused_and_closing_closes_the_clients(self) -> None:
        iam = FakeIam()
        made = connector(iam)
        self.assertEqual(made.fetch_data(), [])
        made.close()
        self.assertTrue(iam.closed)


class TestSharedValues(unittest.TestCase):
    """What every identity source reads a value with."""

    def test_a_list_with_no_room_for_every_value_says_so(self) -> None:
        # A value that repeats is kept each time, so a list agrees with its count.
        few = values_of.bounded(["b", "a", "b", ""])
        self.assertEqual(few, ["a", "b", "b"])
        self.assertFalse(values_of.is_cut(few))
        self.assertFalse(values_of.is_cut([]))
        full = values_of.bounded([f"v{n:03}" for n in range(50)])
        self.assertEqual(len(full), 50)
        self.assertFalse(values_of.is_cut(full))
        cut = values_of.bounded([f"v{n:03}" for n in range(60)])
        self.assertEqual(len(cut), values_of.MAX_LIST_LENGTH + 1)
        self.assertEqual(cut[-2:], ["v049", "... and 10 more"])
        self.assertTrue(values_of.is_cut(cut))
        self.assertFalse(values_of.is_cut([7]))

    def test_the_count_of_policies_is_the_count_of_the_list(self) -> None:
        twice = [policy(name="same"), policy(name="same"), policy(name="other")]
        fields = identity.privilege_fields(twice)
        self.assertEqual(fields["identity_permission_count"], 3)
        self.assertEqual(len(fields["identity_permissions"]), 3)
        many = identity.privilege_fields([policy(name=f"p{n:03}") for n in range(60)])
        self.assertEqual(many["identity_permission_count"], 60)
        self.assertTrue(values_of.is_cut(many["identity_permissions"]))

    def test_text_is_bounded_before_it_is_cleaned_of_addresses_and_control_characters(
        self,
    ) -> None:
        self.assertEqual(values_of.address_free_text(" a\x00b\x1f\x7f\x85 "), "ab")
        self.assertEqual(
            values_of.address_free_text("mail ada.l+x@mail.example.com now"), "mail <address> now"
        )
        # The limit falls in an address: no part of the address is kept.
        self.assertEqual(values_of.address_free_text("x" * 300 + "@example.com"), "<address>")
        self.assertEqual(len(values_of.address_free_text("y" * 5000, 2048)), 2048)
        node = ResourceNode(
            id="n",
            name="eve@example.com\n",
            depth=0,
            source="S",
            extra_fields={"a": "x\ty", "b": ["p@example.com", 7], "c": 3},
        )
        values_of.clean_node(node)
        self.assertEqual(node.name, "<address>")
        self.assertEqual(node.extra_fields, {"a": "xy", "b": ["<address>", 7], "c": 3})

    def test_a_person_is_named_by_name_or_with_names_hidden_by_a_stable_label(self) -> None:
        hidden = FakeFlags(**{FF_FEATURE_IDENTITY_HIDE_NAMES: True})
        name = identity_names.person_name
        self.assertEqual(name(None, "IAM user", "ada", "AIDA1234ABCD5678"), "ada")
        self.assertEqual(name(FakeFlags(), "IAM user", "ada@example.com", "AIDA1"), "ada")
        label = identity_names.stable_label("IAM user", "AIDA1234ABCD5678")
        self.assertRegex(label, r"^IAM user [0-9a-f]{12}$")
        self.assertEqual(name(hidden, "IAM user", "ada", "AIDA1234ABCD5678"), label)
        self.assertEqual(
            name(None, "IAM user", "@example.com", "AIDA1"),
            identity_names.stable_label("IAM user", "AIDA1"),
        )
        self.assertEqual(identity_names.local_part(" a\x07da "), "a?da")
        self.assertEqual(identity_names.stable_label("IAM user", ""), "IAM user")
        self.assertTrue(identity_names.names_hidden(hidden))
        self.assertFalse(identity_names.names_hidden(None))


class TestCreate(ConfigSandbox):
    VALUES: Dict[str, str] = {
        "AWS_ACCESS_KEY_ID": "id",
        "AWS_SECRET_ACCESS_KEY": SECRET_KEY,
        "AWS_REGION": "us-east-2",
    }

    def setUp(self) -> None:
        super().setUp()
        Config.IDENTITY_ARDOQ_WORKSPACE_ID = "ws-identity"
        self.enabled = FakeFlags(**{FF_CONNECTOR_AWS_IAM: True})
        self.values = dict(self.VALUES)
        self.sdk = MagicMock()
        for patcher in (
            patch("ardoq_sync.connectors.aws.boto3", self.sdk),
            patch.object(EngineSettings, "get", side_effect=self.setting),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def setting(self, name: str, default: Optional[str] = None) -> Optional[str]:
        return self.values.get(name, default)

    def test_off_unless_the_flag_is_on_and_the_workspace_and_the_key_are_set(self) -> None:
        self.assertIsNone(AwsIamConnector.create(FakeFlags()))
        self.assertIsNone(AwsIamConnector.create(FakeFlags(**{FF_CONNECTOR_AWS: True})))
        self.values.pop("AWS_SECRET_ACCESS_KEY")
        self.assertIsNone(AwsIamConnector.create(self.enabled))
        self.values = dict(self.VALUES)
        Config.IDENTITY_ARDOQ_WORKSPACE_ID = None
        Config.ARDOQ_WORKSPACE_ID = "ws-default"
        self.assertIsNone(AwsIamConnector.create(self.enabled))
        self.sdk.Session.assert_not_called()

    def test_created_it_signs_in_as_the_aws_source_does(self) -> None:
        created = AwsIamConnector.create(self.enabled)
        assert isinstance(created, AwsIamConnector)
        self.assertEqual(created.get_ardoq_workspace_id(), "ws-identity")
        self.assertEqual(created.source_name, "AwsIam")
        self.sdk.Session.assert_called_once_with(
            aws_access_key_id="id", aws_secret_access_key=SECRET_KEY, region_name="us-east-2"
        )
        clients = self.sdk.Session.return_value.client
        self.assertEqual([call.args for call in clients.call_args_list], [("iam",), ("sts",)])
        self.assertNotIn(SECRET_KEY, repr(Config.current()))
        created.close()
        self.assertEqual(clients.return_value.close.call_count, 2)

    def test_the_default_region_is_used_when_none_is_set(self) -> None:
        self.values.pop("AWS_REGION")
        self.assertIsNotNone(AwsIamConnector.create(self.enabled))
        self.assertEqual(self.sdk.Session.call_args.kwargs["region_name"], "us-east-1")

    def test_without_the_sdk_the_source_is_skipped_with_a_warning(self) -> None:
        with patch("ardoq_sync.connectors.aws.boto3", None):
            with self.assertLogs("ardoq_sync.connectors.aws_iam.AwsIamConnector", "WARNING"):
                self.assertIsNone(AwsIamConnector.create(self.enabled))

    def test_the_class_logger_is_the_reader_s(self) -> None:
        created = AwsIamConnector.create(self.enabled)
        assert isinstance(created, AwsIamConnector)
        self.sdk.Session.return_value.client.return_value.get_caller_identity.side_effect = DENIED
        with self.assertLogs("ardoq_sync.connectors.aws_iam.AwsIamConnector", "ERROR"):
            with self.assertRaises(APIError):
                created.fetch_resource_tree()


class TestRunsAs(unittest.TestCase):
    """On a resource of the AWS inventory: the identity it runs as."""

    ROLE = arn("role/pay-api")

    def resources(self) -> List[Dict[str, Any]]:
        return [
            {
                "TypeName": "AWS::Lambda::Function",
                "Identifier": "pay-api",
                "Properties": {"Role": self.ROLE},
            },
            {
                "TypeName": "AWS::EKS::Cluster",
                "Identifier": "pay",
                "Properties": {"RoleArn": arn("role/eks-cluster")},
            },
            {
                "TypeName": "AWS::EC2::Instance",
                "Identifier": "i-1",
                "Properties": {"IamInstanceProfile": "web-profile"},
            },
            {"TypeName": "AWS::EC2::Instance", "Identifier": "i-2", "Properties": {}},
            {
                "TypeName": "AWS::ECS::Service",
                "Identifier": "svc",
                "Properties": {"Role": arn("role/ecs-lb")},
            },
        ]

    def runs_as(self, flags: Any) -> Dict[str, Any]:
        nodes = AWSConnector(
            MagicMock(), "us-east-2", flags=flags, settings=WITH_IDENTITIES
        ).resource_tree_from(self.resources())
        return {
            node.name: node.extra_fields.get("runs_as_identity")
            for node in nodes
            if node.depth == 2
        }

    def test_with_the_flag_on_a_resource_names_its_role_or_its_instance_profile(self) -> None:
        self.assertEqual(
            self.runs_as(FakeFlags(**{FF_CONNECTOR_AWS_IAM: True})),
            {
                "pay-api": self.ROLE,
                "pay": arn("role/eks-cluster"),
                "i-1": "instance-profile/web-profile",
                # Nothing says this instance has no profile: EC2 was not asked,
                # and its listed properties name none.
                "i-2": words.NOT_REPORTED,
                # A service's role is the one its load balancer is called with,
                # not the one its tasks run as.
                "svc": None,
            },
        )

    def test_with_the_flag_off_nothing_is_stamped(self) -> None:
        for flags in (FakeFlags(), None):
            self.assertEqual(set(self.runs_as(flags).values()), {None})

    def test_the_property_is_read_by_type(self) -> None:
        self.assertEqual(identity.runs_as("AWS-Lambda-Function", {"Role": 7}), "")
        self.assertEqual(identity.runs_as("AWS-S3-Bucket", {"Role": self.ROLE}), "")
        self.assertEqual(
            identity.runs_as("AWS-EC2-Instance", {"IamInstanceProfile": arn("instance-profile/p")}),
            arn("instance-profile/p"),
        )


class TestModuleNames(unittest.TestCase):
    def test_the_source_and_its_types_are_the_ones_the_registries_name(self) -> None:
        self.assertEqual(aws_iam.SOURCE, "AwsIam")
        self.assertEqual(
            (aws_iam.ACCOUNT_TYPE, aws_iam.ROLE_TYPE, aws_iam.USER_TYPE),
            ("AwsIamAccount", "AwsIamRole", "AwsIamUser"),
        )
        self.assertEqual(len(AuthorizationDetails()), 0)


if __name__ == "__main__":
    unittest.main()
