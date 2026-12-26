"""What the AWS IAM source may not get wrong (ADR 0054): a policy that is called
narrow and is not, a name that survives hiding, a credential report row taken
for the wrong user, a trust that is called closed and is open, a role called
AWS's that is the account's, and a read that says more than it saw.

Every input is in the shape IAM gives it: policy documents as the authorization
details return them, the credential report as comma-separated text, trust
policies with the principals and conditions AWS documents."""

import json
import logging
import unittest
from datetime import datetime, timezone
from itertools import combinations
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from unittest.mock import MagicMock, patch

from _testsupport import ConfigSandbox, FakeFlags, make_node
from test_connector_aws_iam import (
    ACCOUNT,
    LOGGER,
    NOW,
    OTHER_ACCOUNT,
    READER_ROW,
    REPORT_HEADER,
    ROOT_REPORT_ROW,
    SECRET_KEY,
    WITH_IDENTITIES,
    ClientError,
    FakeIam,
    arn,
    attached,
    connector,
    document,
    estate,
    managed,
    policy,
    reader,
    report_row,
    report_text,
    role,
    statement,
    tree,
    trust,
    user,
)

from ardoq_sync import identity_attributes as words
from ardoq_sync.architecture.ardoq_blueprint import build_blueprint, workspace_requirements
from ardoq_sync.architecture.ardoq_use_cases import SERVICENOW_PRODUCTS
from ardoq_sync.aws_iam_attributes import AWS_IAM_BROADCASTS, PRODUCT_AWS_IDENTITY
from ardoq_sync.config import Config
from ardoq_sync.connectors import aws as inventory
from ardoq_sync.connectors import aws_iam
from ardoq_sync.connectors import aws_iam_identity as identity
from ardoq_sync.connectors import aws_iam_reader as reading
from ardoq_sync.connectors import identity_values as values_of
from ardoq_sync.connectors.aws import AWSConnector
from ardoq_sync.connectors.aws_iam import AwsIamConnector
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.aws_iam_links import (
    LINK_STATUS_FIELD,
    resource_link_plans,
    stamp_role_resources,
)
from ardoq_sync.utils.flag_keys import (
    FF_CONNECTOR_AWS,
    FF_CONNECTOR_AWS_IAM,
    FF_FEATURE_IDENTITY_HIDE_NAMES,
    FF_FEATURE_KUBERNETES_CLOUD_LINKS,
)

GITHUB = arn("oidc-provider/token.actions.githubusercontent.com")
GITHUB_SUB = "token.actions.githubusercontent.com:sub"
GITHUB_AUD = "token.actions.githubusercontent.com:aud"


def status(*statements: Dict[str, Any], roles: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    return identity.privilege_fields([policy(*statements)], roles=roles)


def assessed(*statements: Dict[str, Any]) -> identity.Assessment:
    return identity.assess([policy(*statements)])


class TestResourcesNamedByAWildcard(unittest.TestCase):
    def test_a_wildcard_in_the_resource_is_not_a_named_resource(self) -> None:
        cases: Tuple[Tuple[Any, Any], ...] = (
            ("*", "arn:aws:iam::*:*/*"),
            ("iam:*", arn("r*")),
            ("iam:PassRole", [arn("role/a*"), arn("role/b*")]),
            ("iam:PassRole", arn("role/app-?")),
            ("iam:*", arn("role/app-*")),
            ("s3:*", "arn:aws:s3:::pay-data/*"),
            ("*", "arn:*"),
            ("*", "arn:aws:*"),
            ("*", "a*"),
            ("*", "?*"),
            ("*", "**"),
            ("ec2:Terminate*", "arn:aws:ec2:*:*:i*"),
            ("iam:Delete*", arn("role/?*")),
            ("s3:Delete*", "arn:aws:s3:::*/*"),
            ("lambda:UpdateFunctionCode", "arn:aws:lambda:us-east-2:111122223333:function:pay-*"),
        )
        for action, resource in cases:
            with self.subTest(action=action, resource=resource):
                fields = status(statement(action, resource))
                self.assertEqual(fields["identity_privilege"], words.HIGH_PRIVILEGE)
                self.assertTrue(fields["identity_high_privilege"])

    def test_the_reason_says_how_far_the_statement_reaches(self) -> None:
        wild = status(statement("iam:PassRole", arn("role/app-*")))
        self.assertIn("on resources named by a wildcard", wild["identity_high_privilege"][0])
        every = status(statement("iam:PassRole", arn("role/*")))
        self.assertIn("on every resource", every["identity_high_privilege"][0])

    def test_a_wildcard_of_other_actions_counts_over_every_resource_alone(self) -> None:
        one_bucket = "arn:aws:s3:::pay-data/*"
        self.assertEqual(
            status(statement("s3:Put*", one_bucket))["identity_privilege"], words.STANDARD
        )
        self.assertEqual(
            status(statement("s3:Get*", one_bucket))["identity_privilege"], words.STANDARD
        )
        self.assertEqual(
            status(statement("s3:Get*", "arn:aws:s3:::*/*"))["identity_privilege"],
            words.BROAD_READ,
        )
        # A wildcard in the account or the region alone names one resource.
        self.assertEqual(
            status(statement("s3:*", "arn:aws:sqs:*:*:pay-queue"))["identity_privilege"],
            words.STANDARD,
        )

    def test_a_statement_that_names_no_resource_reaches_every_one(self) -> None:
        fields = identity.privilege_fields(
            [identity.Policy("inline", "p", document({"Effect": "Allow", "Action": "*"}))]
        )
        self.assertEqual(fields["identity_privilege"], words.HIGH_PRIVILEGE)


class TestActionsAsIamMatchesThem(unittest.TestCase):
    def test_odd_forms_of_an_action_are_matched_or_read_on_the_safe_side(self) -> None:
        for action in ("**", "*:*", "*:PassRole", "i*:PassRole", "iam:Pass?ole", "IAM:PASSROLE"):
            with self.subTest(action=action):
                self.assertEqual(
                    status(statement(action))["identity_privilege"], words.HIGH_PRIVILEGE
                )
        self.assertIn("every action of", status(statement("x*:*"))["identity_high_privilege"][0])
        self.assertEqual(status(statement("i*"))["identity_privilege"], words.HIGH_PRIVILEGE)
        self.assertEqual(status(statement("x?z*"))["identity_privilege"], words.HIGH_PRIVILEGE)
        self.assertEqual(status(statement(""))["identity_privilege"], words.STANDARD)
        # A bracket is a character to IAM, not a set.
        self.assertFalse(identity.glob_matches("iam:[p]assrole", "iam:passrole"))

    def test_a_pattern_is_matched_in_bounded_time(self) -> None:
        pattern = "*a" * 120
        self.assertFalse(identity.glob_matches(pattern, "a" * 119 + "b"))
        self.assertTrue(identity.glob_matches(pattern, "a" * 120))
        self.assertTrue(identity.glob_matches("iam:*role*", "iam:passrole"))
        self.assertFalse(identity.glob_matches("iam:get*", "iam:passrole"))
        self.assertTrue(identity.glob_matches("", ""))

    def test_the_ways_to_gain_access_are_one_list_that_names_real_actions(self) -> None:
        actions = identity.sensitive_actions()
        for name in (
            "iam:putrolepermissionsboundary",
            "iam:putuserpermissionsboundary",
            "iam:deleterolepermissionsboundary",
            "iam:detachrolepolicy",
            "iam:deleterolepolicy",
            "iam:createservicespecificcredential",
            "iam:updaterole",
            "iam:updateassumerolepolicy",
            "iam:createloginprofile",
            "iam:updateloginprofile",
            "iam:createaccesskey",
            "iam:createrole",
            "iam:updatesamlprovider",
            "iam:deactivatemfadevice",
            "lambda:updatefunctioncode",
            "secretsmanager:getsecretvalue",
            "sts:assumerole",
        ):
            self.assertIn(name, actions)
        for action in ("iam:PutRolePermissionsBoundary", "lambda:UpdateFunctionCode"):
            fields = status(statement(action))
            self.assertEqual(fields["identity_privilege"], words.HIGH_PRIVILEGE)
            self.assertIn(
                f"{action} on every resource, which", fields["identity_high_privilege"][0]
            )
        secrets = status(statement("secretsmanager:Get*"))
        self.assertEqual(secrets["identity_privilege"], words.HIGH_PRIVILEGE)
        self.assertIn("reads the values of secrets", secrets["identity_high_privilege"][0])

    def test_a_list_that_names_no_action_or_no_reason_is_refused(self) -> None:
        good = {"actions": [{"action": "iam:PassRole", "why": "can give access"}]}
        self.assertEqual(
            identity.read_sensitive_actions(json.dumps(good)), {"iam:passrole": "can give access"}
        )
        bad: Sequence[object] = (
            {},
            [],
            {"actions": []},
            {"actions": ["iam:PassRole"]},
            {"actions": [{"action": "iam:*", "why": "x"}]},
            {"actions": [{"action": "PassRole", "why": "x"}]},
            {"actions": [{"action": "iam:PassRole", "why": " "}]},
            {"actions": [{"action": "iam:PassRole"}]},
        )
        for held in bad:
            with self.subTest(held=held), self.assertRaises(ValueError):
                identity.read_sensitive_actions(json.dumps(held))


class TestAccessGivenOnOneNamedIdentity(unittest.TestCase):
    """An action that gives access gives it whichever identity it is allowed on."""

    def test_a_sensitive_action_of_iam_on_a_named_resource_is_high_and_says_where(self) -> None:
        cases = (
            ("iam:AttachUserPolicy", arn("user/ada"), "user/ada"),
            ("iam:CreatePolicyVersion", arn("policy/app-policy"), "policy/app-policy"),
            ("iam:PutRolePolicy", arn("role/pay-api"), "role/pay-api"),
            ("iam:*", arn("role/pay-api"), "role/pay-api"),
            ("*", arn("role/pay-api"), "role/pay-api"),
            ("iam:PassRole", arn("user/ada"), "names no role"),
        )
        for action, resource, said in cases:
            with self.subTest(action=action):
                fields = status(statement(action, resource))
                self.assertEqual(fields["identity_privilege"], words.HIGH_PRIVILEGE)
                self.assertIn(said, fields["identity_high_privilege"][0])
        but = {"Effect": "Allow", "NotAction": "iam:Get*", "Resource": arn("role/pay-api")}
        self.assertEqual(status(but)["identity_privilege"], words.HIGH_PRIVILEGE)

    def test_what_gives_no_access_on_a_named_resource_is_standard(self) -> None:
        cases = (
            ("iam:GetRole", arn("role/pay-api")),
            ("lambda:UpdateFunctionCode", "arn:aws:lambda:us-east-2:111122223333:function:pay"),
            ("*", "arn:aws:s3:::pay-data/report.csv"),
            ("secretsmanager:GetSecretValue", "arn:aws:secretsmanager:us-east-2:1:secret:x"),
        )
        for action, resource in cases:
            with self.subTest(action=action):
                self.assertEqual(
                    status(statement(action, resource))["identity_privilege"], words.STANDARD
                )

    def test_a_role_that_may_be_assumed_or_passed_is_worth_what_it_is(self) -> None:
        admin, reader_role, viewer = arn("role/Admin"), arn("role/reader"), arn("role/viewer")
        roles = {
            admin: assessed(statement("*")),
            reader_role: assessed(statement("s3:Get*")),
            viewer: assessed(statement("s3:GetObject", "arn:aws:s3:::pay-data/x")),
            arn("role/unread"): identity.assess([identity.Policy("managed", "gone", None)]),
        }
        for action in ("sts:AssumeRole", "iam:PassRole", "sts:*"):
            with self.subTest(action=action):
                high = status(statement(action, admin), roles=roles)
                self.assertEqual(high["identity_privilege"], words.HIGH_PRIVILEGE)
                self.assertIn(
                    "on role/Admin, a high-privilege role", high["identity_high_privilege"][0]
                )
        self.assertEqual(
            status(statement("sts:AssumeRole", reader_role), roles=roles)["identity_privilege"],
            words.BROAD_READ,
        )
        self.assertEqual(
            status(statement("sts:AssumeRole", viewer), roles=roles)["identity_privilege"],
            words.STANDARD,
        )
        self.assertEqual(
            status(statement("sts:AssumeRole", arn("role/unread")), roles=roles)[
                "identity_privilege"
            ],
            words.NOT_REPORTED,
        )

    def test_a_role_that_was_not_read_is_never_standard(self) -> None:
        unread: Tuple[Optional[Dict[str, Any]], ...] = (None, {})
        for roles in unread:
            for target in (arn("role/Admin"), arn("role/Admin", OTHER_ACCOUNT)):
                fields = status(statement("sts:AssumeRole", target), roles=roles)
                self.assertEqual(fields["identity_privilege"], words.HIGH_PRIVILEGE)
                self.assertIn("a role that was not read", fields["identity_high_privilege"][0])

    def test_roles_are_followed_through_each_other_and_a_ring_ends(self) -> None:
        first, second, third = arn("role/a"), arn("role/b"), arn("role/c")
        ring = {
            first: assessed(statement("sts:AssumeRole", second)),
            second: assessed(statement("sts:AssumeRole", first)),
        }
        self.assertEqual(
            status(statement("sts:AssumeRole", first), roles=ring)["identity_privilege"],
            words.STANDARD,
        )
        chain = {
            first: assessed(statement("sts:AssumeRole", second)),
            second: assessed(statement("iam:PassRole", third), statement("sts:AssumeRole", first)),
            third: assessed(statement("iam:*")),
        }
        self.assertEqual(
            status(statement("sts:AssumeRole", first), roles=chain)["identity_privilege"],
            words.HIGH_PRIVILEGE,
        )
        lost = {first: assessed(statement("sts:AssumeRole", arn("role/gone")))}
        self.assertEqual(
            status(statement("sts:AssumeRole", first), roles=lost)["identity_privilege"],
            words.HIGH_PRIVILEGE,
        )

    def test_in_the_tree_a_user_who_may_assume_a_high_role_is_high(self) -> None:
        held = estate()
        held["UserDetailList"].append(
            user(
                "grace",
                UserPolicyList=[
                    {
                        "PolicyName": "become-deployer",
                        "PolicyDocument": document(
                            statement("sts:AssumeRole", arn("role/deployer"))
                        ),
                    }
                ],
            )
        )
        held["UserDetailList"].append(
            user(
                "linus",
                UserPolicyList=[
                    {
                        "PolicyName": "become-web",
                        "PolicyDocument": document(statement("sts:AssumeRole", arn("role/web"))),
                    }
                ],
            )
        )
        nodes = tree(FakeIam(pages=[held]))
        grace = nodes["grace"].extra_fields
        self.assertEqual(grace["identity_privilege"], words.HIGH_PRIVILEGE)
        self.assertEqual(
            grace["identity_high_privilege"],
            ["inline become-deployer: sts:AssumeRole on role/deployer, a high-privilege role"],
        )
        # The role it may assume holds a wildcard of reads and nothing more.
        self.assertEqual(nodes["linus"].extra_fields["identity_privilege"], words.BROAD_READ)


class TestDocumentsThatWereNotUnderstood(unittest.TestCase):
    def test_a_policy_with_no_statement_allows_nothing_and_another_shape_is_not_reported(
        self,
    ) -> None:
        empty = identity.Policy("inline", "p", {"Version": "2012-10-17", "Statement": []})
        self.assertEqual(
            identity.privilege_fields([empty])["identity_privilege"], words.NO_PERMISSIONS
        )
        shapes: Sequence[Dict[str, Any]] = (
            {},
            {"Version": "2012-10-17"},
            {"Statement": "Allow everything"},
            {"Statement": ["Allow"]},
            {"Statement": [statement("s3:GetObject", "arn:aws:s3:::b/k"), 7]},
        )
        for shape in shapes:
            with self.subTest(shape=shape):
                held = identity.Policy("inline", "p", shape)
                self.assertEqual(
                    identity.privilege_fields([held])["identity_privilege"], words.NOT_REPORTED
                )
        one = identity.Policy("inline", "p", {"Statement": statement("*")})
        self.assertEqual(
            identity.privilege_fields([one])["identity_privilege"], words.HIGH_PRIVILEGE
        )

    def test_a_trust_policy_with_no_statement_trusts_nobody_and_another_shape_is_not_reported(
        self,
    ) -> None:
        self.assertEqual(
            identity.trust_fields({"Statement": []}, ACCOUNT), {"aws_iam_trust": "No principal"}
        )
        for shape in ({}, {"Statement": "x"}, {"Statement": [1]}):
            with self.subTest(shape=shape):
                self.assertEqual(
                    identity.trust_fields(shape, ACCOUNT), {"aws_iam_trust": words.NOT_REPORTED}
                )
                self.assertEqual(identity.trusted_arns(shape), [])


class TestTrustThatIsOpen(unittest.TestCase):
    def kind(self, principal: Any, **more: Any) -> str:
        fields = identity.trust_fields(trust(principal, **more), ACCOUNT)
        named: str = fields["aws_iam_trust"]
        return named

    def test_only_a_condition_a_caller_must_meet_is_an_external_id(self) -> None:
        other = {"AWS": arn("root", OTHER_ACCOUNT)}
        asked: Sequence[Dict[str, Any]] = (
            {"StringEquals": {"sts:ExternalId": "x7"}},
            {"StringEquals": {"STS:externalid": ["x7", "x8"]}},
            {"StringLike": {"sts:ExternalId": "partner-*"}},
            {"ForAnyValue:StringEquals": {"sts:ExternalId": "x7"}},
            {"StringEqualsIgnoreCase": {"sts:ExternalId": "x7"}},
        )
        for condition in asked:
            with self.subTest(condition=condition):
                self.assertEqual(self.kind(other, Condition=condition), identity.TRUST_EXTERNAL)
        not_asked: Sequence[Dict[str, Any]] = (
            {"StringNotEquals": {"sts:ExternalId": "x7"}},
            {"Null": {"sts:ExternalId": "true"}},
            {"StringEqualsIfExists": {"sts:ExternalId": "x7"}},
            {"ForAllValues:StringEquals": {"sts:ExternalId": "x7"}},
            {"StringLike": {"sts:ExternalId": "*"}},
            {"StringLike": {"sts:ExternalId": ["partner-*", "*"]}},
            {"StringEquals": {"sts:ExternalId": []}},
            {"StringEquals": {"aws:PrincipalTag/team": "x7"}},
            {"StringEquals": "sts:ExternalId"},
        )
        for condition in not_asked:
            with self.subTest(condition=condition):
                self.assertEqual(
                    self.kind(other, Condition=condition), identity.TRUST_EXTERNAL_NO_ID
                )

    def test_a_web_identity_provider_with_no_condition_on_who_is_open(self) -> None:
        open_to_all: Sequence[Tuple[Any, Optional[Dict[str, Any]]]] = (
            (GITHUB, None),
            (GITHUB, {"StringEquals": {GITHUB_AUD: "sts.amazonaws.com"}}),
            (GITHUB, {"StringLike": {GITHUB_SUB: "*"}}),
            (GITHUB, {"StringEqualsIfExists": {GITHUB_SUB: "repo:org/app:ref:refs/heads/main"}}),
            (arn("oidc-provider/oidc.eks.us-east-2.amazonaws.com/id/ABCDEF"), None),
            ("cognito-identity.amazonaws.com", None),
            ("accounts.google.com", None),
        )
        for provider, condition in open_to_all:
            with self.subTest(provider=provider, condition=condition):
                more = {"Condition": condition} if condition else {}
                fields = identity.trust_fields(trust({"Federated": provider}, **more), ACCOUNT)
                self.assertEqual(fields["aws_iam_trust"], identity.TRUST_FEDERATED_OPEN)
                self.assertIn("with no condition on who signs in", fields["aws_iam_trusted"][0])

    def test_a_provider_held_to_a_subject_and_a_saml_provider_are_federated(self) -> None:
        held: Sequence[Tuple[Any, Optional[Dict[str, Any]]]] = (
            (GITHUB, {"StringLike": {GITHUB_SUB: "repo:org/app:*"}}),
            (GITHUB, {"StringEquals": {GITHUB_SUB: "repo:org/app:ref:refs/heads/main"}}),
            (
                "cognito-identity.amazonaws.com",
                {"StringEquals": {"cognito-identity.amazonaws.com:aud": "us-east-2:pool"}},
            ),
            (arn("saml-provider/corporate"), None),
        )
        for provider, condition in held:
            with self.subTest(provider=provider):
                more = {"Condition": condition} if condition else {}
                self.assertEqual(self.kind({"Federated": provider}, **more), "Federated")

    def test_open_federation_is_as_loud_as_any_principal_and_alerts(self) -> None:
        mixed = {"Federated": GITHUB, "AWS": arn("root", OTHER_ACCOUNT)}
        self.assertEqual(self.kind(mixed), identity.TRUST_FEDERATED_OPEN)
        self.assertEqual(self.kind({"Federated": GITHUB, "AWS": "*"}), identity.TRUST_ANYONE)
        alerted = {row[5] for row in AWS_IAM_BROADCASTS if row[3] == "AWS_IAM_Trust"}
        self.assertEqual(alerted, {identity.TRUST_ANYONE, identity.TRUST_FEDERATED_OPEN})

    def test_a_principal_that_cannot_be_read_is_not_passed_for_this_account(self) -> None:
        for value in ("not a principal", "arn:aws:iam::12:root", "aroaexampledeleted", "A1"):
            with self.subTest(value=value):
                fields = identity.trust_fields(trust({"AWS": value}), ACCOUNT)
                self.assertEqual(fields["aws_iam_trust"], words.NOT_REPORTED)
                self.assertEqual(fields["aws_iam_trusted"], ["a principal that could not be read"])
        gone = identity.trust_fields(trust({"AWS": "AROAEXAMPLEDELETED0001"}), ACCOUNT)
        self.assertEqual(gone["aws_iam_trust"], identity.TRUST_ACCOUNT)
        both = identity.trust_fields(trust({"AWS": ["?", arn("root", OTHER_ACCOUNT)]}), ACCOUNT)
        self.assertEqual(both["aws_iam_trust"], words.NOT_REPORTED)
        with_anyone = identity.trust_fields(trust({"AWS": ["?", "*"]}), ACCOUNT)
        self.assertEqual(with_anyone["aws_iam_trust"], identity.TRUST_ANYONE)


class TestWhoseRoleItIs(unittest.TestCase):
    def nodes(self) -> Dict[str, ResourceNode]:
        held = estate()
        held["RoleDetailList"].extend(
            [
                # Under AWS's path, and anyone in another account may assume it.
                role(
                    "AWSServiceRoleForLookalike",
                    trust({"AWS": arn("root", OTHER_ACCOUNT)}),
                    path="/aws-service-role/spot.amazonaws.com/",
                    AttachedManagedPolicies=[attached("AdministratorAccess", "aws")],
                ),
                role(
                    "AWSReservedSSO_AdministratorAccess_0123456789abcdef",
                    trust(
                        {"Federated": arn("saml-provider/AWSSSO_0123456789abcdef_DO_NOT_DELETE")}
                    ),
                    path="/aws-reserved/sso.amazonaws.com/us-east-2/",
                    AttachedManagedPolicies=[attached("AdministratorAccess", "aws")],
                ),
                role(
                    "quick-setup",
                    trust({"Service": "ssm.amazonaws.com"}),
                    path="/aws-reserved/ssm.amazonaws.com/",
                ),
            ]
        )
        return tree(FakeIam(pages=[held]))

    def test_a_role_under_aws_s_path_that_another_may_assume_is_the_account_s(self) -> None:
        fields = self.nodes()["AWSServiceRoleForLookalike"].extra_fields
        self.assertEqual(fields["identity_kind"], identity.KIND_ROLE)
        self.assertEqual(fields["identity_ownership"], words.NO_OWNER)
        self.assertEqual(fields["identity_privilege"], words.HIGH_PRIVILEGE)
        self.assertEqual(fields["aws_iam_trust"], identity.TRUST_EXTERNAL_NO_ID)

    def test_a_service_linked_role_is_aws_s(self) -> None:
        spot = self.nodes()["AWSServiceRoleForEC2Spot"]
        self.assertEqual(spot.extra_fields["identity_kind"], identity.KIND_AWS_MANAGED)
        self.assertEqual(spot.extra_fields["identity_ownership"], words.NOT_APPLICABLE)
        self.assertEqual(spot.description, "AWS IAM role AWS manages")

    def test_an_identity_center_role_is_a_kind_of_its_own_with_an_owner_and_a_privilege(
        self,
    ) -> None:
        node = self.nodes()["AWSReservedSSO_AdministratorAccess_0123456789abcdef"]
        self.assertEqual(node.extra_fields["identity_kind"], "IAM Identity Center role")
        self.assertEqual(node.extra_fields["identity_ownership"], words.NO_OWNER)
        self.assertEqual(node.extra_fields["identity_privilege"], words.HIGH_PRIVILEGE)
        self.assertIn("IAM Identity Center", node.description)

    def test_another_role_under_the_reserved_path_is_read_as_the_account_s(self) -> None:
        fields = self.nodes()["quick-setup"].extra_fields
        self.assertEqual(fields["identity_kind"], identity.KIND_ROLE)
        self.assertEqual(fields["identity_ownership"], words.NO_OWNER)

    def test_a_role_whose_trust_was_not_read_is_not_said_to_be_aws_s(self) -> None:
        linked = "/aws-service-role/spot.amazonaws.com/"
        for trusted in (words.NOT_REPORTED, identity.TRUST_ACCOUNT, identity.TRUST_NONE):
            self.assertEqual(identity.role_kind(linked, trusted), identity.KIND_ROLE)
        self.assertEqual(
            identity.role_kind("/aws-reserved/sso.amazonaws.com/", identity.TRUST_FEDERATED),
            identity.KIND_SSO,
        )


PERSON = "grace.hopper"


class TestNoNameWhereNamesAreHidden(unittest.TestCase):
    """With the flag on, the user's name is on no carrier: no node, no field, no
    link, no status and no line of the log."""

    def estate(self) -> Dict[str, Any]:
        held = estate()
        held["Policies"].append(
            managed(f"{PERSON}-managed", document(statement("s3:GetObject", "arn:aws:s3:::b/k")))
        )
        held["GroupDetailList"].append(
            {
                "Path": "/",
                "GroupName": f"{PERSON}-admins",
                "Arn": arn(f"group/{PERSON}-admins"),
                "GroupPolicyList": [
                    {
                        "PolicyName": f"{PERSON}-group-inline",
                        "PolicyDocument": document(statement("iam:*")),
                    }
                ],
                "AttachedManagedPolicies": [attached("ReadOnlyAccess", "aws")],
            }
        )
        held["UserDetailList"].append(
            user(
                PERSON,
                GroupList=[f"{PERSON}-admins", f"{PERSON}-unlisted"],
                UserPolicyList=[
                    {
                        "PolicyName": f"{PERSON}-inline",
                        "PolicyDocument": document(
                            statement("s3:*"),
                            # A policy names the user who holds it, by variable
                            # and by name, and a namesake under a path.
                            statement("iam:PutUserPolicy", arn("user/${aws:username}")),
                            statement("iam:AttachUserPolicy", arn(f"user/{PERSON}")),
                            statement("iam:CreateAccessKey", arn(f"user/staff/{PERSON}")),
                        ),
                    }
                ],
                AttachedManagedPolicies=[
                    attached(f"{PERSON}-managed"),
                    attached("ReadOnlyAccess", "aws"),
                ],
                PermissionsBoundary={
                    "PermissionsBoundaryType": "Policy",
                    "PermissionsBoundaryArn": arn(f"policy/{PERSON}-boundary"),
                },
                Tags=[{"Key": "Owner", "Value": f"{PERSON}@example.com"}],
            )
        )
        sts = f"arn:aws:sts::{ACCOUNT}"
        held["RoleDetailList"].append(
            role(
                "break-glass",
                trust(
                    {
                        "AWS": [
                            arn(f"user/{PERSON}"),
                            arn(f"user/{PERSON}", OTHER_ACCOUNT),
                            f"{sts}:assumed-role/support/{PERSON}",
                            f"{sts}:federated-user/{PERSON}",
                        ]
                    }
                ),
                InstanceProfileList=[{"InstanceProfileName": "glass-profile"}],
                # A role's policy names the user in each way IAM lets one: the
                # user, with and without a path, its MFA device, a session and
                # a federated user of its name, and a group and a policy named
                # for it.
                RolePolicyList=[
                    {
                        "PolicyName": "user-admin",
                        "PolicyDocument": document(
                            statement("iam:AttachUserPolicy", arn(f"user/{PERSON}")),
                            statement("iam:CreateAccessKey", arn(f"user/staff/{PERSON}")),
                            statement("iam:DeactivateMFADevice", arn(f"mfa/{PERSON}")),
                            statement("iam:PassRole", f"{sts}:assumed-role/support/{PERSON}"),
                            statement("sts:AssumeRole", f"{sts}:federated-user/{PERSON}"),
                            statement("iam:AddUserToGroup", arn(f"group/{PERSON}-admins")),
                            statement("iam:CreatePolicyVersion", arn(f"policy/{PERSON}-managed")),
                            statement("iam:UpdateAccessKey", f"arn:aws:*::{ACCOUNT}:user/{PERSON}"),
                            {
                                "Effect": "Allow",
                                "NotAction": "iam:Get*",
                                "Resource": arn(f"user/{PERSON}"),
                            },
                        ),
                    }
                ],
            )
        )
        return held

    def read(self, hidden: bool) -> Tuple[List[ResourceNode], str]:
        flags = FakeFlags(**{FF_FEATURE_IDENTITY_HIDE_NAMES: hidden})
        row = report_row(PERSON, password_enabled="true", password_last_used="2026-12-01T10:00:00Z")
        iam = FakeIam(pages=[self.estate()], report=report_text([ROOT_REPORT_ROW, READER_ROW, row]))
        with self.assertLogs(level=logging.DEBUG) as logs:
            logging.getLogger(LOGGER).debug("read")
            nodes = connector(iam, flags=flags).fetch_resource_tree()
            inventory = [
                make_node(
                    "aws#fn",
                    "fn",
                    2,
                    "AWS",
                    resource_type="AWS-Lambda-Function",
                    extra_fields={"runs_as_identity": arn("role/break-glass")},
                )
            ]
            stamp_role_resources("AwsIam", nodes, {"AWS": inventory}, True)
            plans = resource_link_plans(nodes, {"AWS": inventory}, lambda source: "ws")
        said = repr(
            [
                (
                    node.id,
                    node.name,
                    node.description,
                    node.parent_id,
                    sorted(node.extra_fields.items()),
                    node.connections,
                )
                for node in nodes
            ]
        )
        return nodes, said + repr(plans) + "\n".join(logs.output)

    def test_the_name_is_everywhere_it_is_shown_and_nowhere_once_hidden(self) -> None:
        _, shown = self.read(False)
        for carrier in (
            f"{PERSON}-admins",
            f"{PERSON}-inline",
            f"{PERSON}-managed",
            f"{PERSON}-boundary",
            f"{PERSON}-group-inline",
            f"assumed-role/support/{PERSON}",
            f"federated-user/{PERSON}",
            f"account {OTHER_ACCOUNT} user/{PERSON}",
            f"iam:AttachUserPolicy on user/{PERSON}",
            f"iam:CreateAccessKey on user/staff/{PERSON}",
            f"iam:DeactivateMFADevice on mfa/{PERSON}",
            f"iam:PassRole on assumed-role/support/{PERSON}",
            f"sts:AssumeRole on federated-user/{PERSON}",
            f"iam:AddUserToGroup on group/{PERSON}-admins",
            f"iam:CreatePolicyVersion on policy/{PERSON}-managed",
            f"every action but those it names, on user/{PERSON}",
            f"iam:PutUserPolicy on user/{PERSON}",
        ):
            self.assertIn(carrier, shown)
        nodes, hidden = self.read(True)
        self.assertNotIn(PERSON, hidden)
        self.assertNotIn(PERSON.split(".")[1], hidden.lower())
        self.assertEqual(len(nodes), len(self.read(False)[0]))

    def test_hidden_a_reason_names_a_user_by_its_label_and_any_other_by_its_kind(self) -> None:
        nodes, _ = self.read(True)
        person = next(
            node
            for node in nodes
            if "2 group" in "".join(node.extra_fields.get("aws_iam_groups") or [])
        )
        self.assertRegex(person.name, r"^IAM user [0-9a-f]{12}$")
        label = person.name
        glass = next(node for node in nodes if node.name == "break-glass")
        said = glass.extra_fields["identity_high_privilege"]
        self.assertEqual(
            said,
            sorted(
                [
                    # The user of the tree is the label its node is named by.
                    f"inline user-admin: iam:AttachUserPolicy on {label}, which can give access",
                    f"inline user-admin: iam:UpdateAccessKey on {label}, which can give access",
                    f"inline user-admin: every action but those it names, on {label}",
                    # A user the tree does not hold, and what is not a user.
                    "inline user-admin: iam:CreateAccessKey on a user, which can give access",
                    "inline user-admin: iam:DeactivateMFADevice on an MFA device, "
                    "which can take a second factor away",
                    "inline user-admin: iam:PassRole on assumed-role/support, which names no role",
                    "inline user-admin: sts:AssumeRole on a federated user, which names no role",
                    "inline user-admin: iam:AddUserToGroup on a group, which can give access",
                    "inline user-admin: iam:CreatePolicyVersion on a policy, which can give access",
                ]
            ),
        )
        own = person.extra_fields["identity_high_privilege"]
        self.assertIn(
            f"inline name hidden: iam:PutUserPolicy on {person.name}, which can give access", own
        )
        self.assertIn(
            f"inline name hidden: iam:AttachUserPolicy on {person.name}, which can give access", own
        )
        self.assertIn(
            "inline name hidden: iam:CreateAccessKey on a user, which can give access", own
        )

    def test_what_names_a_person_is_named_by_its_kind_and_only_what_cannot_is_shown(self) -> None:
        cases = (
            ("role/app", "role/app"),
            ("role/team/app", "role/team/app"),
            ("root", "root"),
            ("instance-profile/web", "instance-profile/web"),
            ("oidc-provider/token.example.com", "oidc-provider/token.example.com"),
            ("saml-provider/corp", "saml-provider/corp"),
            ("assumed-role/support/ada", "assumed-role/support"),
            ("user/ada", "a user"),
            ("user/staff/eng/ada", "a user"),
            ("federated-user/ada", "a federated user"),
            ("mfa/ada", "an MFA device"),
            ("sms-mfa/ada", "an MFA device"),
            ("u2f/user/ada/default", "an MFA device"),
            ("group/ada-admins", "a group"),
            ("policy/ada-access", "a policy"),
            ("server-certificate/ada", "a resource of IAM"),
            ("ada", "a resource of IAM"),
            ("", "a resource of IAM"),
        )
        for resource, shown in cases:
            with self.subTest(resource=resource):
                self.assertEqual(identity.without_person(resource), shown)

    def test_hidden_a_user_still_says_how_much_it_holds(self) -> None:
        nodes, _ = self.read(True)
        fields = next(
            node.extra_fields
            for node in nodes
            if node.resource_type == "AwsIamUser"
            and node.extra_fields.get("aws_iam_groups")
            and "2 group" in node.extra_fields["aws_iam_groups"][0]
        )
        self.assertEqual(fields["aws_iam_groups"], ["2 group(s), name hidden"])
        self.assertEqual(fields["aws_iam_permissions_boundary"], "name hidden")
        self.assertEqual(fields["identity_permission_count"], 6)
        self.assertEqual(
            fields["identity_permissions"],
            [
                "group",
                "group inline name hidden",
                "group managed ReadOnlyAccess",
                "inline name hidden",
                "managed ReadOnlyAccess",
                "managed name hidden",
            ],
        )
        self.assertEqual(fields["identity_privilege"], words.HIGH_PRIVILEGE)
        self.assertEqual(fields["aws_iam_console"], "Console without MFA")

    def test_hidden_a_trust_policy_keeps_the_role_and_drops_the_session(self) -> None:
        nodes, _ = self.read(True)
        glass = next(node for node in nodes if node.name == "break-glass")
        trusted = glass.extra_fields["aws_iam_trusted"]
        self.assertIn("this account's assumed-role/support", trusted)
        self.assertIn("this account's a federated user", trusted)
        self.assertIn(f"account {OTHER_ACCOUNT} a user", trusted)
        self.assertEqual(len(trusted), 4)
        self.assertEqual(glass.extra_fields[LINK_STATUS_FIELD], "Linked")

    def test_one_of_aws_s_own_policies_keeps_its_name_as_a_boundary(self) -> None:
        bounded_by_aws = {
            "PermissionsBoundary": {"PermissionsBoundaryArn": arn("policy/PowerUserAccess", "aws")}
        }
        # The private helper is the only place the two cases meet without a tree.
        self.assertEqual(
            aws_iam._boundary(bounded_by_aws, True),  # pyright: ignore[reportPrivateUsage]
            "PowerUserAccess",
        )
        self.assertEqual(
            aws_iam._boundary({"PermissionsBoundary": {}}, True),  # pyright: ignore[reportPrivateUsage]
            "",
        )


def comma_report(*lines: str) -> bytes:
    return ("\n".join([REPORT_HEADER, *lines]) + "\n").encode()


def line_of(row: Dict[str, str], quoted: bool = False) -> str:
    """One row as text. ``quoted`` puts a value that holds a comma in quotes, as
    comma-separated text is written; without it the comma splits the value."""
    values = [row[key] for key in REPORT_HEADER.split(",")]
    if quoted:
        values = [f'"{value}"' if "," in value else value for value in values]
    return ",".join(values)


class TestWhoseRowItIs(unittest.TestCase):
    """IAM lets a user name hold a comma. Whether the report quotes such a name
    was not seen, so both shapes are read, and neither gives one user's row to
    another."""

    VICTIM = report_row(
        "ada",
        password_enabled="true",
        password_last_used="2026-12-01T10:00:00Z",
        password_last_changed="2026-11-01T10:00:00Z",
        mfa_active="true",
    )

    def fields(self, report: bytes, name: str = "ada") -> Dict[str, Any]:
        held = estate()
        held["UserDetailList"].append(user("ada,x"))
        with self.assertLogs(LOGGER, "WARNING") as logs:
            logging.getLogger(LOGGER).warning("read")
            nodes = tree(FakeIam(pages=[held], report=report))
        self.logged = "\n".join(logs.output)
        return nodes[name].extra_fields

    def test_an_unquoted_name_with_a_comma_takes_no_other_user_s_row(self) -> None:
        # The attacker's row as text: its first column reads as the user ``ada``.
        forged = line_of(report_row("ada,x", arn=arn("user/ada")))
        fields = self.fields(comma_report(line_of(ROOT_REPORT_ROW), line_of(self.VICTIM), forged))
        self.assertEqual(fields["aws_iam_console"], "Console with MFA")
        other = self.fields(
            comma_report(line_of(ROOT_REPORT_ROW), line_of(self.VICTIM), forged), "ada,x"
        )
        self.assertEqual(other["identity_credential_status"], words.NOT_REPORTED)
        self.assertIn("1 row(s)", self.logged)
        self.assertNotIn("ada,x", self.logged)

    def test_a_forged_row_that_comes_first_does_not_stand_for_the_user(self) -> None:
        forged = line_of(report_row("ada,x", arn=arn("user/ada")))
        report = comma_report(line_of(ROOT_REPORT_ROW), forged, line_of(self.VICTIM))
        self.assertEqual(self.fields(report)["aws_iam_console"], "Console with MFA")

    def test_a_quoted_name_with_a_comma_is_that_user_s_row(self) -> None:
        quoted = line_of(report_row("ada,x", access_key_1_active="true"), quoted=True)
        report = comma_report(line_of(ROOT_REPORT_ROW), line_of(self.VICTIM), quoted)
        self.assertEqual(self.fields(report)["aws_iam_console"], "Console with MFA")
        own = self.fields(report, "ada,x")
        self.assertNotIn("identity_credential_count", own)
        self.assertEqual(own["aws_iam_console"], "No console access")

    def test_a_user_or_an_arn_named_twice_is_not_reported(self) -> None:
        again = line_of(report_row("ada", mfa_active="false", password_enabled="true"))
        twice = comma_report(line_of(ROOT_REPORT_ROW), line_of(self.VICTIM), again, again)
        fields = self.fields(twice)
        self.assertEqual(fields["aws_iam_console"], words.NOT_REPORTED)
        self.assertEqual(fields["identity_credential_status"], words.NOT_REPORTED)
        self.assertIn("3 row(s)", self.logged)
        # The same name under another ARN: neither row is known to be the user's.
        moved = line_of(report_row("ada", arn=arn("user/path/ada")))
        fields = self.fields(comma_report(line_of(self.VICTIM), moved))
        self.assertEqual(fields["aws_iam_console"], words.NOT_REPORTED)

    def test_a_row_for_another_arn_or_another_name_is_not_the_user_s(self) -> None:
        elsewhere = line_of(report_row("ada", arn=arn("user/ada", OTHER_ACCOUNT)))
        self.assertEqual(
            self.fields(comma_report(elsewhere))["aws_iam_console"], words.NOT_REPORTED
        )
        renamed = line_of(report_row("eve", arn=arn("user/ada")))
        self.assertEqual(self.fields(comma_report(renamed))["aws_iam_console"], words.NOT_REPORTED)
        # The root user's row is the one that names the account's root ARN.
        impostor = line_of(report_row(identity.ROOT_ROW, arn=arn("user/ada")))
        held = tree(FakeIam(report=comma_report(impostor)))
        self.assertEqual(held["Root user"].extra_fields["aws_iam_console"], words.NOT_REPORTED)

    def test_a_report_that_does_not_say_whose_a_row_is_is_not_read(self) -> None:
        for header in ("user,password_enabled", "arn,password_enabled", "user,arn,arn", ""):
            with self.subTest(header=header):
                iam = FakeIam(report=(header + "\nada,true\n").encode())
                with self.assertLogs(LOGGER, "WARNING"):
                    self.assertIsNone(reader(iam).credential_report())

    def test_more_rows_than_the_bound_are_not_read(self) -> None:
        report = comma_report(line_of(ROOT_REPORT_ROW), line_of(self.VICTIM))
        with patch.object(reading, "MAX_RECORDS", 1), self.assertLogs(LOGGER, "WARNING"):
            self.assertIsNone(reader(FakeIam(report=report)).credential_report())


class TestWhenTheReportWasMade(unittest.TestCase):
    def test_the_account_says_when_the_credential_report_was_made(self) -> None:
        made = datetime(2026, 12, 19, 8, 30, 5, tzinfo=timezone.utc)
        iam = FakeIam()
        answer = {"Content": iam.report, "GeneratedTime": made}
        with patch.object(iam, "get_credential_report", return_value=answer):
            nodes = connector(iam).fetch_resource_tree()
        self.assertEqual(
            nodes[0].extra_fields,
            {
                "identity_names_hidden": False,
                "identity_person_types": ["AwsIamUser"],
                "aws_iam_credential_report_time": "2026-12-19T08:30:05Z",
            },
        )

    def test_without_a_report_or_its_time_the_account_says_none(self) -> None:
        iam = FakeIam()
        with patch.object(iam, "get_credential_report", return_value={"Content": iam.report}):
            self.assertEqual(
                connector(iam).fetch_resource_tree()[0].extra_fields,
                {"identity_names_hidden": False, "identity_person_types": ["AwsIamUser"]},
            )
        refused = FakeIam(report_error=OSError("reset"))
        with self.assertLogs(LOGGER, "WARNING"):
            self.assertEqual(
                connector(refused).fetch_resource_tree()[0].extra_fields,
                {"identity_names_hidden": False, "identity_person_types": ["AwsIamUser"]},
            )
        with patch.object(iam, "get_credential_report", return_value=None):
            with self.assertLogs(LOGGER, "WARNING"):
                self.assertIsNone(reader(iam).credential_report())

    def test_an_active_certificate_without_its_date_leaves_the_row_not_whole(self) -> None:
        row = report_row("ada", cert_1_active="true", cert_1_last_rotated="")
        fields = identity.credential_fields(row, NOW)
        self.assertNotIn("identity_credential_count", fields)
        self.assertEqual(fields["identity_credential_status"], words.NOT_REPORTED)
        dated = report_row("ada", cert_1_active="true", cert_1_last_rotated="2026-03-01T00:00:00Z")
        self.assertEqual(identity.credential_fields(dated, NOW)["identity_credential_count"], 1)


class TestTextANodeCarries(unittest.TestCase):
    def test_characters_that_hide_or_reorder_text_are_stripped(self) -> None:
        cases = (
            ("pay\u202eipa", "payipa"),
            ("line\u2028one\u2029two", "lineonetwo"),
            ("zero\u200bwidth\ufeff", "zerowidth"),
            ("bell\x07tab\tend\x9f", "belltabend"),
            ("caf\u00e9 \u4e2d\u6587", "caf\u00e9 \u4e2d\u6587"),
        )
        for held, cleaned in cases:
            with self.subTest(held=ascii(held)):
                self.assertEqual(values_of.address_free_text(held), cleaned)

    def test_an_address_is_redacted_in_any_alphabet(self) -> None:
        cases = (
            "owner j\u00fcrgen.m\u00fcller@example.com here",
            "owner \u7528\u6237@\u4f8b\u5b50.\u4e2d\u56fd here",
            "owner gra\u200bce@example.com here",
            "owner grace+team@mail.example.co.uk here",
        )
        for held in cases:
            with self.subTest(held=ascii(held)):
                self.assertEqual(values_of.address_free_text(held), "owner <address> here")

    def test_text_is_bounded_before_it_is_read(self) -> None:
        self.assertEqual(len(values_of.address_free_text("a" * 5000)), values_of.MAX_TEXT_LENGTH)
        # The limit falls in an address: no part of the address is kept.
        self.assertEqual(values_of.address_free_text("x" * 300 + "@example.com"), "<address>")


class TestClients(ConfigSandbox):
    def test_both_clients_are_built_with_timeouts_and_bounded_retries(self) -> None:
        Config.IDENTITY_ARDOQ_WORKSPACE_ID = "ws-identity"
        values = {"AWS_ACCESS_KEY_ID": "id", "AWS_SECRET_ACCESS_KEY": SECRET_KEY}
        sdk = MagicMock()

        def setting(name: str, default: Optional[str] = None) -> Optional[str]:
            return values.get(name, default)

        with (
            patch("ardoq_sync.connectors.aws.boto3", sdk),
            patch.object(EngineSettings, "get", side_effect=setting),
        ):
            created = AwsIamConnector.create(FakeFlags(**{FF_CONNECTOR_AWS_IAM: True}))
        self.assertIsNotNone(created)
        sdk.session.Config.assert_called_once_with(
            connect_timeout=10, read_timeout=60, retries={"max_attempts": 4, "mode": "standard"}
        )
        clients = sdk.Session.return_value.client.call_args_list
        self.assertEqual([call.args for call in clients], [("iam",), ("sts",)])
        for call in clients:
            self.assertIs(call.kwargs["config"], sdk.session.Config.return_value)

    def test_the_settings_are_no_looser_than_the_sdk_s_own(self) -> None:
        settings = inventory.client_settings()
        self.assertLessEqual(settings["connect_timeout"], 60)
        self.assertLessEqual(settings["read_timeout"], 60)
        self.assertLessEqual(settings["retries"]["max_attempts"], 5)


class TestWhatTheInventoryReadsForIdentities(unittest.TestCase):
    CLUSTER = "AWS::EKS::Cluster"
    INSTANCE = "AWS::EC2::Instance"

    def source(self, **flags: bool) -> AWSConnector:
        return AWSConnector(
            MagicMock(), "us-east-2", flags=FakeFlags(**flags), settings=WITH_IDENTITIES
        )

    def test_clusters_are_listed_with_either_flag_and_not_without(self) -> None:
        cases: Tuple[Tuple[Dict[str, bool], bool], ...] = (
            ({}, False),
            ({FF_CONNECTOR_AWS_IAM: True}, True),
            ({FF_FEATURE_KUBERNETES_CLOUD_LINKS: True}, True),
            ({FF_CONNECTOR_AWS_IAM: True, FF_FEATURE_KUBERNETES_CLOUD_LINKS: True}, True),
        )
        for flags, listed in cases:
            with self.subTest(flags=flags):
                types = self.source(**flags).resource_types()
                self.assertEqual(self.CLUSTER in types, listed)
                self.assertEqual(types.count(self.CLUSTER), int(listed))
        self.assertNotIn(self.CLUSTER, AWSConnector(MagicMock(), "us-east-2").resource_types())

    PROFILE = arn("instance-profile/web-profile")

    def listing(self, *identifiers: str) -> MagicMock:
        """A Cloud Control client that lists instances as it does: by ID, with
        no instance profile among their properties."""
        client = MagicMock()
        client.get_paginator.return_value.paginate.return_value = [
            {
                "TypeName": self.INSTANCE,
                "ResourceDescriptions": [
                    {"Identifier": name, "Properties": json.dumps({"InstanceId": name})}
                    for name in identifiers
                ],
            }
        ]
        return client

    @staticmethod
    def ec2(*pages: Any) -> MagicMock:
        """An EC2 client whose DescribeInstances answers with ``pages``; a page
        that is an exception is raised where it stands."""
        client = MagicMock()

        def paginate(**_: Any) -> Any:
            for page in pages:
                if isinstance(page, BaseException):
                    raise page
                yield page

        client.get_paginator.return_value.paginate.side_effect = paginate
        return client

    def reservation(self, *instances: Dict[str, Any]) -> Dict[str, Any]:
        """One page as EC2 answers: reservations that hold instances."""
        return {"Reservations": [{"ReservationId": "r-1", "Instances": list(instances)}]}

    def instance(self, name: str, profile: Optional[str] = None) -> Dict[str, Any]:
        held: Dict[str, Any] = {"InstanceId": name, "State": {"Name": "running"}}
        if profile is not None:
            held["IamInstanceProfile"] = {"Arn": profile, "Id": "AIPAEXAMPLEPROFILE0001"}
        return held

    def read(
        self,
        listed: MagicMock,
        ec2: Optional[MagicMock],
        on: bool = True,
        settings: Optional[EngineSettings] = None,
    ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        """What the source fetched, and what each instance's node says it runs as."""
        source = AWSConnector(
            listed,
            "us-east-2",
            flags=FakeFlags(**{FF_CONNECTOR_AWS_IAM: on}),
            settings=settings or WITH_IDENTITIES,
        )
        if ec2 is not None:
            source.instance_clients = {"us-east-2": ec2}
        with patch.object(AWSConnector, "resource_types", return_value=(self.INSTANCE,)):
            data = source.fetch_data()
        nodes = source.resource_tree_from(data)
        return data, {
            node.name: node.extra_fields.get("runs_as_identity")
            for node in nodes
            if node.depth == 2
        }

    def test_an_instance_names_the_profile_ec2_gives_it_and_keeps_what_it_was_listed_with(
        self,
    ) -> None:
        listed = self.listing("i-1", "i-2")
        ec2 = self.ec2(self.reservation(self.instance("i-1", self.PROFILE), self.instance("i-2")))
        data, runs_as = self.read(listed, ec2)
        # One instance has a profile, and the other is known to have none.
        self.assertEqual(runs_as, {"i-1": self.PROFILE, "i-2": None})
        # No instance is read again through Cloud Control, and its properties
        # are those it was listed with.
        listed.get_resource.assert_not_called()
        self.assertEqual(
            [item["Properties"] for item in data], [{"InstanceId": "i-1"}, {"InstanceId": "i-2"}]
        )
        ec2.get_paginator.assert_called_once_with("describe_instances")
        ec2.get_paginator.return_value.paginate.assert_called_once_with(
            PaginationConfig={"PageSize": 1000}
        )

    def test_with_the_iam_source_off_ec2_is_not_asked_and_nothing_is_said(self) -> None:
        ec2 = self.ec2(self.reservation(self.instance("i-1", self.PROFILE)))
        data, runs_as = self.read(self.listing("i-1"), ec2, on=False)
        ec2.get_paginator.assert_not_called()
        self.assertEqual(runs_as, {"i-1": None})
        self.assertNotIn(inventory.RUNS_AS_KEY, data[0])

    def test_a_read_that_fails_fails_no_source_and_says_the_identity_is_not_reported(self) -> None:
        refused = ClientError(
            "UnauthorizedOperation",
            f"You are not authorized to perform this operation. User: {arn('user/reader')}",
        )
        failures: Tuple[Tuple[Optional[MagicMock], Dict[str, Any]], ...] = (
            # The read is refused: nothing is known of either instance.
            (self.ec2(refused), {"i-1": words.NOT_REPORTED, "i-2": words.NOT_REPORTED}),
            # It fails after a page: what the page answered is kept.
            (
                self.ec2(self.reservation(self.instance("i-1", self.PROFILE)), refused),
                {"i-1": self.PROFILE, "i-2": words.NOT_REPORTED},
            ),
            # The region has no client of EC2.
            (None, {"i-1": words.NOT_REPORTED, "i-2": words.NOT_REPORTED}),
            # EC2 answers for one instance alone.
            (
                self.ec2(self.reservation(self.instance("i-2"))),
                {"i-1": words.NOT_REPORTED, "i-2": None},
            ),
        )
        for ec2, expected in failures:
            with self.subTest(expected=expected):
                with self.assertLogs("ardoq_sync.connectors.aws.AWSConnector", "WARNING") as logs:
                    data, runs_as = self.read(self.listing("i-1", "i-2"), ec2)
                self.assertEqual(runs_as, expected)
                self.assertEqual(len(data), 2)
                unread = sum(1 for value in expected.values() if value == words.NOT_REPORTED)
                counted = [line for line in logs.output if "EC2 instance(s) was not read" in line]
                self.assertEqual(len(counted), 1)
                self.assertIn(f"of {unread} AWS EC2 instance(s)", counted[0])
                # A refusal is logged by its code: the SDK's message names the
                # caller and the account.
                said = "\n".join(logs.output)
                self.assertNotIn("not authorized", said)
                self.assertNotIn(ACCOUNT, said)
                if ec2 is not None and "i-1" in expected and len(logs.output) > 1:
                    self.assertIn("UnauthorizedOperation", said)

    def test_an_instance_whose_identity_was_not_read_leaves_every_link_as_it_is(self) -> None:
        _, runs_as = self.read(self.listing("i-1"), self.ec2(RuntimeError("no route to host")))
        role_node = make_node(
            f"aws-iam-{ACCOUNT}#role/web",
            "web",
            1,
            "AwsIam",
            resource_type="AwsIamRole",
            extra_fields={
                "aws_iam_arn": arn("role/web"),
                "aws_iam_instance_profiles": ["web-profile"],
            },
        )
        instance = make_node(
            "aws#i-1",
            "i-1",
            2,
            "AWS",
            resource_type="AWS-EC2-Instance",
            extra_fields={"runs_as_identity": runs_as["i-1"]},
        )
        pushed = {"AWS": [instance]}
        stamp_role_resources("AwsIam", [role_node], pushed, True)
        self.assertEqual(role_node.extra_fields[LINK_STATUS_FIELD], words.NOT_REPORTED)
        plan = resource_link_plans([role_node], pushed, lambda source: "ws-aws")["ws-aws"]
        self.assertEqual(plan.links, [])
        # An unresolved plan deletes nothing.
        self.assertEqual(len(plan.unresolved), 1)

    def test_pages_beyond_the_bound_are_not_read_and_their_instances_say_so(self) -> None:
        pages = [self.reservation(self.instance(f"i-{n}", self.PROFILE)) for n in (1, 2, 3)]
        with patch.object(inventory, "MAX_INSTANCE_PAGES", 2):
            with self.assertLogs("ardoq_sync.connectors.aws.AWSConnector", "WARNING") as logs:
                _, runs_as = self.read(self.listing("i-1", "i-2", "i-3"), self.ec2(*pages))
        self.assertEqual(
            runs_as, {"i-1": self.PROFILE, "i-2": self.PROFILE, "i-3": words.NOT_REPORTED}
        )
        self.assertTrue(any("More than 2 pages" in line for line in logs.output))

    def test_an_answer_that_is_not_understood_names_no_profile_and_no_absence(self) -> None:
        odd_pages: Tuple[Any, ...] = (
            None,
            {"Reservations": "none"},
            {"Reservations": [7, {"Instances": "none"}, {"Instances": [7, {"InstanceId": 7}]}]},
            self.reservation({"InstanceId": "i-1", "IamInstanceProfile": {"Id": "AIPA"}}),
            self.reservation({"InstanceId": "i-1", "IamInstanceProfile": "web-profile"}),
            self.reservation({"InstanceId": "i-1", "IamInstanceProfile": {"Arn": "x" * 2048}}),
        )
        for page in odd_pages:
            with self.subTest(page=page):
                with self.assertLogs("ardoq_sync.connectors.aws.AWSConnector", "WARNING"):
                    _, runs_as = self.read(self.listing("i-1"), self.ec2(page))
                self.assertEqual(runs_as, {"i-1": words.NOT_REPORTED})

    def test_the_flag_without_a_workspace_for_identities_leaves_the_tree_as_it_was(self) -> None:
        nowhere = EngineSettings()
        self.assertIsNone(
            AwsIamConnector.create(FakeFlags(**{FF_CONNECTOR_AWS_IAM: True}), None, nowhere)
        )
        ec2 = self.ec2(self.reservation(self.instance("i-1", self.PROFILE)))
        off_data, off = self.read(self.listing("i-1"), None, on=False)
        data, runs_as = self.read(self.listing("i-1"), ec2, settings=nowhere)
        self.assertEqual((data, runs_as), (off_data, off))
        self.assertEqual(runs_as, {"i-1": None})
        self.assertNotIn(inventory.RUNS_AS_KEY, data[0])
        ec2.get_paginator.assert_not_called()
        source = AWSConnector(
            MagicMock(),
            "us-east-2",
            flags=FakeFlags(**{FF_CONNECTOR_AWS_IAM: True}),
            settings=nowhere,
        )
        plain = AWSConnector(MagicMock(), "us-east-2", settings=nowhere)
        self.assertEqual(source.resource_types(), plain.resource_types())
        self.assertNotIn(self.CLUSTER, source.resource_types())
        # With the workspace set, the same flag reads.
        _, read = self.read(self.listing("i-1"), ec2)
        self.assertEqual(read, {"i-1": self.PROFILE})

    def test_each_region_is_asked_through_its_own_client(self) -> None:
        primary, other = self.listing("i-1"), self.listing("i-9")
        here = self.ec2(self.reservation(self.instance("i-1", self.PROFILE)))
        there = self.ec2(self.reservation(self.instance("i-9")))
        source = AWSConnector(
            primary,
            "us-east-2",
            flags=FakeFlags(**{FF_CONNECTOR_AWS_IAM: True}),
            additional_clients={"eu-west-1": other},
            settings=WITH_IDENTITIES,
        )
        source.instance_clients = {"us-east-2": here, "eu-west-1": there}
        with patch.object(AWSConnector, "resource_types", return_value=(self.INSTANCE,)):
            data = source.fetch_data()
        self.assertEqual(
            [(item["Identifier"], item[inventory.RUNS_AS_KEY]) for item in data],
            [("i-1", self.PROFILE), ("i-9", "")],
        )
        source.close()
        here.close.assert_called_once_with()
        there.close.assert_called_once_with()


class TestTheInventorysClients(ConfigSandbox):
    def created(self, workspace: Optional[str], flags: Mapping[str, bool]) -> Tuple[Any, MagicMock]:
        values = {
            "AWS_ACCESS_KEY_ID": "id",
            "AWS_SECRET_ACCESS_KEY": SECRET_KEY,
            "AWS_REGION": "us-east-2",
        }
        settings = EngineSettings(
            aws_ardoq_workspace_id="ws-aws",
            aws_additional_regions=("eu-west-1",),
            identity_ardoq_workspace_id=workspace,
        )
        sdk = MagicMock()

        def setting(name: str, default: Optional[str] = None) -> Optional[str]:
            return values.get(name, default)

        with (
            patch("ardoq_sync.connectors.aws.boto3", sdk),
            patch.object(EngineSettings, "get", side_effect=setting),
        ):
            flags_on = FakeFlags(**{FF_CONNECTOR_AWS: True, **flags})
            return AWSConnector.create(flags_on, settings=settings), sdk

    def test_ec2_is_asked_only_with_the_iam_source_on_and_with_explicit_bounds(self) -> None:
        source, sdk = self.created("ws-identity", {FF_CONNECTOR_AWS_IAM: True})
        assert isinstance(source, AWSConnector)
        calls = [call for call in sdk.Session.return_value.client.call_args_list]
        ec2 = [call for call in calls if call.args == ("ec2",)]
        self.assertEqual([call.kwargs["region_name"] for call in ec2], ["us-east-2", "eu-west-1"])
        sdk.session.Config.assert_called_once_with(
            connect_timeout=10, read_timeout=60, retries={"max_attempts": 4, "mode": "standard"}
        )
        for call in ec2:
            self.assertIs(call.kwargs["config"], sdk.session.Config.return_value)
        self.assertEqual(set(source.instance_clients), {"us-east-2", "eu-west-1"})

    def test_without_the_iam_source_no_client_of_ec2_is_built(self) -> None:
        # Its flag off, or its flag on with no workspace for the identities:
        # either way the IAM source is not made.
        cases: Tuple[Tuple[Optional[str], Dict[str, bool]], ...] = (
            ("ws-identity", {}),
            (None, {FF_CONNECTOR_AWS_IAM: True}),
            ("", {FF_CONNECTOR_AWS_IAM: True}),
        )
        for workspace, flags in cases:
            with self.subTest(workspace=workspace, flags=flags):
                source, sdk = self.created(workspace, flags)
                assert isinstance(source, AWSConnector)
                self.assertFalse(source.identities_on())
                self.assertEqual(source.instance_clients, {})
                self.assertNotIn(
                    ("ec2",),
                    [call.args for call in sdk.Session.return_value.client.call_args_list],
                )
                sdk.session.Config.assert_not_called()


class TestIdentifiersOfAnyLength(unittest.TestCase):
    LONG = "role/" + "/".join(["team"] * 49) + "/pay-api"

    def role_node(self, resource: str) -> ResourceNode:
        return make_node(
            f"aws-iam-{ACCOUNT}#{resource[:40]}",
            "pay-api",
            1,
            "AwsIam",
            resource_type="AwsIamRole",
            extra_fields={"aws_iam_arn": arn(resource)},
        )

    def function(self, runs_as: str) -> ResourceNode:
        return make_node(
            "aws#fn",
            "fn",
            2,
            "AWS",
            resource_type="AWS-Lambda-Function",
            extra_fields={"runs_as_identity": runs_as},
        )

    def test_a_role_with_a_long_path_is_named_alike_on_both_sides(self) -> None:
        long_arn = arn(self.LONG)
        self.assertGreater(len(long_arn), 256)
        named = identity.runs_as("AWS-Lambda-Function", {"Role": long_arn})
        self.assertEqual(named, long_arn)
        held = estate()
        held["RoleDetailList"].append(
            role("pay-api", trust({"Service": "lambda.amazonaws.com"}), path="/" + self.LONG[5:-7])
        )
        nodes = connector(FakeIam(pages=[held])).fetch_resource_tree()
        deep = next(node for node in nodes if node.extra_fields.get("aws_iam_arn") == long_arn)
        pushed = {"AWS": [self.function(named)]}
        stamp_role_resources("AwsIam", nodes, pushed, True)
        self.assertEqual(deep.extra_fields[LINK_STATUS_FIELD], "Linked")
        plan = resource_link_plans(nodes, pushed, lambda source: "ws-aws")["ws-aws"]
        self.assertEqual(
            [(link.source.id, link.target.id) for link in plan.links], [(deep.id, "aws#fn")]
        )
        self.assertEqual(plan.unresolved, [])

    def test_an_identifier_that_may_have_been_cut_is_unresolved_and_deletes_nothing(self) -> None:
        cut = arn("role/" + "x" * 3000)[: values_of.MAX_IDENTIFIER_LENGTH]
        named = identity.runs_as("AWS-Lambda-Function", {"Role": arn("role/" + "x" * 3000)})
        self.assertEqual(named, words.NOT_REPORTED)
        self.assertEqual(identity.runs_as("AWS-Lambda-Function", {"Role": cut}), words.NOT_REPORTED)
        self.assertEqual(identity.runs_as("AWS-Lambda-Function", {"Role": cut[:-1]}), cut[:-1])
        nodes = [self.role_node("role/pay-api")]
        pushed = {"AWS": [self.function(named)]}
        stamp_role_resources("AwsIam", nodes, pushed, True)
        self.assertEqual(nodes[0].extra_fields[LINK_STATUS_FIELD], words.NOT_REPORTED)
        plan = resource_link_plans(nodes, pushed, lambda source: "ws-aws")["ws-aws"]
        self.assertEqual(plan.links, [])
        self.assertEqual(len(plan.unresolved), 1)
        # A role whose own ARN is as long as is kept is matched with nothing.
        long_role = self.role_node("role/" + "y" * 3000)
        long_role.extra_fields["aws_iam_arn"] = cut
        stamp_role_resources("AwsIam", [long_role], {"AWS": [self.function(cut[:-1])]}, True)
        self.assertEqual(long_role.extra_fields[LINK_STATUS_FIELD], words.NOT_REPORTED)
        # A resource that names an identifier of that length, however it came
        # to hold it, is matched with nothing either.
        for held in (cut, words.NOT_REPORTED):
            nodes = [self.role_node("role/pay-api")]
            pushed = {"AWS": [self.function(held), self.function(arn("role/pay-api"))]}
            plan = resource_link_plans(nodes, pushed, lambda source: "ws-aws")["ws-aws"]
            self.assertEqual(len(plan.unresolved), 1)

    def test_the_applications_of_the_resources_found_are_named_once_each(self) -> None:
        nodes = [self.role_node("role/pay-api")]
        functions = [self.function(arn("role/pay-api")) for _ in range(3)]
        for index, node in enumerate(functions):
            node.id = f"aws#fn{index}"
            node.extra_fields["dog_tag_apm"] = "APM10001"
        stamp_role_resources("AwsIam", nodes, {"AWS": functions}, True)
        self.assertEqual(nodes[0].extra_fields["aws_iam_resource_applications"], ["APM10001"])


# Whatever the AWS IAM product adds to a blueprint or a requirement.
AWS_IAM_TRACES = (
    "aws_identity",
    "AwsIam",
    "awsIamResourceLink",
    "AWS_IAM_",
    "Runs_As_Identity",
    "IAM Role",
    "IAM User",
    "Is Identity Of",
    "AWS Identity and Access",
    "Console Users Without MFA",
    "Roles Assumable From Outside The Account",
    "Unused Identities And Credentials",
    "Role assumable by",
    "Console user without MFA",
)


class TestWithTheProductOffNothingIsAsked(unittest.TestCase):
    """For every set of products without ``aws_identity``, the blueprint and the
    workspaces' requirements hold nothing of AWS IAM."""

    def subsets(self) -> List[Tuple[str, ...]]:
        others = [product for product in SERVICENOW_PRODUCTS if product != PRODUCT_AWS_IDENTITY]
        held: List[Tuple[str, ...]] = [(), tuple(others)]
        held.extend((product,) for product in others)
        held.extend(combinations(others, 2))
        held.extend(tuple(p for p in others if p != left_out) for left_out in others)
        return held

    def test_no_trace_in_the_blueprint_or_the_requirements(self) -> None:
        subsets = self.subsets()
        self.assertGreater(len(subsets), 90)
        for products in subsets:
            said = json.dumps(build_blueprint(products=products), sort_keys=True)
            said += repr(workspace_requirements(products=products))
            for trace in AWS_IAM_TRACES:
                if trace in said:
                    self.fail(f"{trace} is asked for with the products {products}")

    def test_with_the_product_on_the_identity_workspace_holds_the_source_and_the_link(
        self,
    ) -> None:
        def identity_role(products: Sequence[str]) -> Any:
            return next(
                requirement
                for requirement in workspace_requirements(products=products)
                if requirement.role == "identity"
            )

        on = identity_role((PRODUCT_AWS_IDENTITY,))
        self.assertIn("AwsIam", on.sources)
        self.assertIn("awsIamResourceLink", [entry.key for entry in on.reference_types])
        off = identity_role(("identity",))
        self.assertNotIn("AwsIam", off.sources)
        self.assertNotIn("awsIamResourceLink", [entry.key for entry in off.reference_types])
        self.assertIn("EntraID", off.sources)
        said = json.dumps(build_blueprint(products=(PRODUCT_AWS_IDENTITY,)))
        for trace in AWS_IAM_TRACES:
            self.assertIn(trace, said)


if __name__ == "__main__":
    unittest.main()
