"""What a policy's shape, its resources and the identity that holds it make of a
privilege, and of a trust (ADR 0054): a wildcard before the resource, a policy
variable, a user's own credentials, a role weighed once, a shape that is not
understood, and the file the sensitive actions are read from.

Every policy is in the shape IAM returns one, and the self-service policies are
the ones AWS documents."""

import json
import random
import subprocess
import sys
import time
import unittest
from typing import Any, Dict, List, Optional, Set, Tuple
from unittest.mock import MagicMock, patch

from _testsupport import FakeFlags, make_node
from test_connector_aws_iam import (
    ACCOUNT,
    OTHER_ACCOUNT,
    READER_ROW,
    ROOT_REPORT_ROW,
    WITH_IDENTITIES,
    FakeIam,
    arn,
    connector,
    document,
    estate,
    policy,
    report_row,
    report_text,
    role,
    statement,
    trust,
    unique_id,
    user,
)

from ardoq_sync import identity_attributes as words
from ardoq_sync.architecture.ardoq_blueprint import build_blueprint, requirement_for
from ardoq_sync.aws_iam_attributes import (
    AWS_IAM_ATTRIBUTE_FIELDS,
    AWS_IAM_REPORTS,
    PRODUCT_AWS_IDENTITY,
)
from ardoq_sync.connectors import aws_iam_identity as identity
from ardoq_sync.connectors import identity_values as values_of
from ardoq_sync.connectors.aws import AWSConnector
from ardoq_sync.identity_attributes import PRODUCT_IDENTITY
from ardoq_sync.sync.aws_iam_links import stamp_role_resources
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.flag_keys import FF_CONNECTOR_AWS_IAM

ADA = identity.Holder(arn("user/ada"), "ada", unique_id("AIDA", "ada"))
A_ROLE = identity.Holder(arn("role/pay-api"))
OWN = "arn:aws:iam::*:user/${aws:username}"


def status(
    *statements: Dict[str, Any],
    roles: Optional[identity.Roles] = None,
    holder: identity.Holder = identity.NOBODY,
) -> Dict[str, Any]:
    return identity.privilege_fields([policy(*statements)], roles=roles, holder=holder)


def privilege(*statements: Dict[str, Any], **more: Any) -> str:
    return str(status(*statements, **more)["identity_privilege"])


def assessed(*statements: Dict[str, Any]) -> identity.Assessment:
    return identity.assess([policy(*statements)])


class TestAWildcardBeforeTheResource(unittest.TestCase):
    """A wildcard in the partition, the service, the region or the account of an
    ARN is matched as IAM matches it: a statement whose ARN can be a role's is
    judged as naming that role."""

    ADMIN = arn("role/Admin")

    def test_a_service_that_can_be_iam_or_sts_is_judged_as_iam(self) -> None:
        for service in ("*", "ia*", "?am", "i?m", "st?", "s*", "IAM"):
            named = f"arn:aws:{service}::{ACCOUNT}:role/Admin"
            for action in ("*", "iam:*", "iam:AttachRolePolicy", "iam:UpdateAssumeRolePolicy"):
                with self.subTest(service=service, action=action):
                    fields = status(statement(action, named))
                    self.assertEqual(fields["identity_privilege"], words.HIGH_PRIVILEGE)
                    self.assertIn("on role/Admin", fields["identity_high_privilege"][0])

    def test_assuming_such_a_role_is_worth_what_the_role_is(self) -> None:
        named = f"arn:aws:*::{ACCOUNT}:role/Admin"
        high = {self.ADMIN: assessed(statement("*"))}
        fields = status(statement("sts:AssumeRole", named), roles=high)
        self.assertEqual(fields["identity_privilege"], words.HIGH_PRIVILEGE)
        self.assertEqual(
            fields["identity_high_privilege"],
            ["inline p: sts:AssumeRole on role/Admin, a high-privilege role"],
        )
        low = {self.ADMIN: assessed(statement("s3:GetObject", "arn:aws:s3:::pay/x"))}
        self.assertEqual(privilege(statement("sts:AssumeRole", named), roles=low), words.STANDARD)
        # A region stands in no ARN of IAM, so whatever stands there is the role.
        regional = f"arn:aws:iam:us-east-2:{ACCOUNT}:role/Admin"
        self.assertEqual(
            privilege(statement("iam:PassRole", regional), roles=high), words.HIGH_PRIVILEGE
        )

    def test_a_wildcard_in_the_account_or_the_partition_is_no_one_role_of_the_tree(self) -> None:
        low = {self.ADMIN: assessed(statement("s3:GetObject", "arn:aws:s3:::pay/x"))}
        for named in (
            "arn:aws:iam::*:role/Admin",
            "arn:aws:iam::1111*:role/Admin",
            "arn:aws:iam::11112222333?:role/Admin",
            f"arn:*:iam::{ACCOUNT}:role/Admin",
            f"arn:aws*:iam::{ACCOUNT}:role/Admin",
            "arn:*:*:*:*:role/Admin",
        ):
            with self.subTest(named=named):
                fields = status(statement("sts:AssumeRole", named), roles=low)
                self.assertEqual(fields["identity_privilege"], words.HIGH_PRIVILEGE)
                self.assertIn("a role that was not read", fields["identity_high_privilege"][0])

    def test_a_service_that_cannot_be_iam_names_no_identity(self) -> None:
        for service in ("s3", "s3*", "ec?", "lambda", "i", "iamx", "*x"):
            with self.subTest(service=service):
                named = f"arn:aws:{service}::{ACCOUNT}:role/Admin"
                self.assertEqual(privilege(statement("iam:*", named)), words.STANDARD)


class TestEachRoleIsWeighedOnce(unittest.TestCase):
    @staticmethod
    def borrowing(*targets: str, level: Optional[Dict[str, Any]] = None) -> identity.Assessment:
        held = identity.assess([policy(level)]) if level else identity.Assessment(allows=True)
        held.borrows.extend((target, "inline p: sts:AssumeRole on a role") for target in targets)
        return held

    def test_two_thousand_roles_that_each_borrow_fifty_are_each_settled_once(self) -> None:
        count, reach = 2000, 50
        names = [arn(f"role/r{n}") for n in range(count)]
        roles = {
            name: self.borrowing(*(names[(n + step) % count] for step in range(1, reach + 1)))
            for n, name in enumerate(names)
        }
        roles[names[-1]].unread = True
        worths = identity.RoleWorths(roles)
        self.assertEqual(worths.evaluations, 0)
        for name in names:
            fields = identity.privilege_fields(
                [policy(statement("sts:AssumeRole", name))], roles=worths
            )
            # One role of the ring was not wholly read, so none is known.
            self.assertEqual(fields["identity_privilege"], words.NOT_REPORTED)
        self.assertEqual(worths.evaluations, count)

    def test_a_chain_longer_than_any_stack_of_calls_is_followed_to_its_end(self) -> None:
        length = 20_000
        names = [arn(f"role/c{n}") for n in range(length)]
        roles = {name: self.borrowing(names[n + 1]) for n, name in enumerate(names[:-1])}
        roles[names[-1]] = self.borrowing(level=statement("*"))
        worths = identity.RoleWorths(roles)
        self.assertEqual(worths.worth(names[0]), (2, False))
        self.assertEqual(worths.worth(names[length // 2]), (2, False))
        self.assertEqual(worths.evaluations, length)
        self.assertEqual(
            privilege(statement("sts:AssumeRole", names[0]), roles=worths), words.HIGH_PRIVILEGE
        )
        self.assertEqual(worths.evaluations, length)

    @staticmethod
    def followed(start: str, roles: Dict[str, identity.Assessment]) -> Tuple[int, bool]:
        """A role's worth the plain way: every role reached from it, visited."""
        seen: Set[str] = {start}
        waiting = [start]
        level, unread = 0, False
        while waiting:
            held = roles.get(waiting.pop())
            if held is None:
                level = 2
                continue
            level = max(level, held.level)
            unread = unread or held.unread
            for target, _ in held.borrows:
                if target not in seen:
                    seen.add(target)
                    waiting.append(target)
        return level, unread

    def test_the_worth_is_what_following_every_role_gives_whatever_the_rings(self) -> None:
        chosen = random.Random(47)  # noqa: S311 - a fixed seed for a repeatable shape
        levels = (None, None, statement("s3:Get*"), statement("*"))
        for _ in range(300):
            names = [arn(f"role/g{n}") for n in range(chosen.randint(1, 12))]
            roles: Dict[str, identity.Assessment] = {}
            for name in names:
                targets = chosen.sample(
                    [*names, arn("role/gone")], k=chosen.randint(0, min(4, len(names)))
                )
                roles[name] = self.borrowing(*targets, level=chosen.choice(levels))
                roles[name].unread = chosen.random() < 0.15
            worths = identity.RoleWorths(roles)
            for name in names:
                self.assertEqual(worths.worth(name), self.followed(name, roles))
            self.assertEqual(worths.evaluations, len(names))
            self.assertEqual(worths.worth(arn("role/never")), (2, False))

    def test_the_tree_asks_one_settling_for_all_its_identities(self) -> None:
        held = estate()
        ring = [f"ring-{n}" for n in range(30)]
        for n, name in enumerate(ring):
            held["RoleDetailList"].append(
                role(
                    name,
                    trust({"Service": "lambda.amazonaws.com"}),
                    RolePolicyList=[
                        {
                            "PolicyName": "next",
                            "PolicyDocument": document(
                                statement("sts:AssumeRole", arn(f"role/{ring[(n + 1) % 30]}"))
                            ),
                        }
                    ],
                )
            )
        settled: List[int] = []
        settle = identity.RoleWorths._settle  # pyright: ignore[reportPrivateUsage]

        def counting(self: identity.RoleWorths, members: Any, worths: Any) -> None:
            settled.append(len(members))
            settle(self, members, worths)

        with patch.object(identity.RoleWorths, "_settle", counting):
            nodes = connector(FakeIam(pages=[held])).fetch_resource_tree()
        roles = len(held["RoleDetailList"])
        # Every role is settled once, the ring's thirty together.
        self.assertEqual(sum(settled), roles)
        self.assertIn(30, settled)
        for node in nodes:
            if node.name.startswith("ring-"):
                self.assertEqual(node.extra_fields["identity_privilege"], words.STANDARD)


class TestAUsersOwnCredentials(unittest.TestCase):
    """A user allowed to manage its own key, password and second factor holds
    nothing it had not: the policy AWS documents for it is no high privilege."""

    # IAM User Guide, "IAM: Allows IAM users to manage their own password,
    # access keys, and SSH public keys".
    SELF_SERVICE = (
        {
            "Effect": "Allow",
            "Action": [
                "iam:ChangePassword",
                "iam:CreateLoginProfile",
                "iam:DeleteLoginProfile",
                "iam:GetLoginProfile",
                "iam:UpdateLoginProfile",
                "iam:CreateAccessKey",
                "iam:DeleteAccessKey",
                "iam:GetAccessKeyLastUsed",
                "iam:ListAccessKeys",
                "iam:UpdateAccessKey",
                "iam:DeactivateMFADevice",
                "iam:EnableMFADevice",
                "iam:ResyncMFADevice",
                "iam:CreateServiceSpecificCredential",
                "iam:ResetServiceSpecificCredential",
                "iam:UploadSSHPublicKey",
            ],
            "Resource": OWN,
        },
        {"Effect": "Allow", "Action": ["iam:GetAccountPasswordPolicy"], "Resource": "*"},
    )

    def test_the_documented_self_service_policy_is_standard_for_the_user_who_holds_it(
        self,
    ) -> None:
        self.assertEqual(privilege(*self.SELF_SERVICE, holder=ADA), words.STANDARD)
        # The user named outright is the same user.
        named = dict(self.SELF_SERVICE[0], Resource=arn("user/ada"))
        self.assertEqual(privilege(named, holder=ADA), words.STANDARD)
        for action in identity.own_user_actions():
            with self.subTest(action=action):
                self.assertEqual(privilege(statement(action, OWN), holder=ADA), words.STANDARD)
        self.assertGreaterEqual(len(identity.own_user_actions()), 7)

    def test_on_its_own_user_an_action_that_gives_more_access_is_still_high(self) -> None:
        for action in (
            "iam:AttachUserPolicy",
            "iam:PutUserPolicy",
            "iam:DeleteUserPermissionsBoundary",
            "iam:DetachUserPolicy",
            "iam:*",
            "iam:*User*",
            "*",
        ):
            with self.subTest(action=action):
                fields = status(statement(action, OWN), holder=ADA)
                self.assertEqual(fields["identity_privilege"], words.HIGH_PRIVILEGE)
                self.assertIn("on user/ada", fields["identity_high_privilege"][0])
        but = {"Effect": "Allow", "NotAction": "iam:Get*", "Resource": OWN}
        self.assertEqual(privilege(but, holder=ADA), words.HIGH_PRIVILEGE)

    def test_the_same_action_on_any_other_user_is_high(self) -> None:
        key = "iam:CreateAccessKey"
        others = (
            arn("user/bob"),
            arn("user/staff/ada"),
            arn("user/ada", OTHER_ACCOUNT),
            arn("user/*"),
            arn("user/ad*"),
            "*",
        )
        for resource in others:
            with self.subTest(resource=resource):
                self.assertEqual(
                    privilege(statement(key, resource), holder=ADA), words.HIGH_PRIVILEGE
                )

    def test_a_variable_of_any_length_is_a_wildcard(self) -> None:
        # IAM User Guide, "IAM policy elements: Variables and tags": a variable
        # may carry a default value, ``${aws:PrincipalTag/team, 'default'}``.
        secret = "arn:aws:secretsmanager:us-east-2:" + ACCOUNT + ":secret:"
        long_default = "${aws:PrincipalTag/k, '" + "d" * 300 + "'}"
        resources = (
            secret + "${aws:PrincipalTag/k}",
            secret + "${aws:PrincipalTag/" + "k" * 300 + "}",
            secret + long_default,
            # Its closing brace lost, as a cut might lose it.
            secret + "${aws:PrincipalTag/k, '" + "d" * 300,
        )
        for resource in resources:
            with self.subTest(length=len(resource)):
                read = statement("secretsmanager:GetSecretValue", resource)
                self.assertEqual(privilege(read, holder=ADA), words.HIGH_PRIVILEGE)
        role = statement("iam:PutRolePolicy", arn("role/") + long_default)
        self.assertEqual(privilege(role, holder=ADA), words.HIGH_PRIVILEGE)
        # The longest element read, all openings and no close, costs little.
        started = time.perf_counter()
        status(statement("iam:PutRolePolicy", "${" * 1024), holder=ADA)
        self.assertLess(time.perf_counter() - started, 1.0)

    def test_the_variable_is_the_holders_name_and_nobody_elses(self) -> None:
        key = statement("iam:CreateAccessKey", OWN)
        bob = identity.Holder(arn("user/bob"), "bob", unique_id("AIDA", "bob"))
        self.assertEqual(privilege(key, holder=bob), words.STANDARD)
        # A user under a path is not the user the bare name makes.
        pathed = identity.Holder(arn("user/staff/ada"), "ada", unique_id("AIDA", "ada"))
        self.assertEqual(privilege(key, holder=pathed), words.HIGH_PRIVILEGE)
        under_path = statement("iam:CreateAccessKey", "arn:aws:iam::*:user/staff/${aws:username}")
        self.assertEqual(privilege(under_path, holder=pathed), words.STANDARD)
        # The name of the variable is matched whatever its case.
        cased = statement("iam:CreateAccessKey", "arn:aws:iam::*:user/${AWS:UserName}")
        self.assertEqual(privilege(cased, holder=ADA), words.STANDARD)

    def test_a_variable_that_is_not_resolved_is_read_as_a_wildcard(self) -> None:
        key = "iam:CreateAccessKey"
        unresolved: Tuple[Tuple[Dict[str, Any], identity.Holder], ...] = (
            # A role has no user name, and nobody at all has none here.
            (statement(key, OWN), A_ROLE),
            (statement(key, OWN), identity.NOBODY),
            # Any other variable.
            (statement(key, "arn:aws:iam::*:user/${aws:PrincipalTag/owner}"), ADA),
            (statement(key, "arn:aws:iam::*:user/${aws:username, 'none'}"), ADA),
            (statement(key, "arn:aws:iam::*:user/${*}"), ADA),
            (statement(key, "arn:aws:iam::*:user/${aws:username}${aws:PrincipalTag/x}"), ADA),
        )
        for held, holder in unresolved:
            with self.subTest(resource=held["Resource"], holder=holder.arn):
                fields = status(held, holder=holder)
                self.assertEqual(fields["identity_privilege"], words.HIGH_PRIVILEGE)
                self.assertRegex(
                    fields["identity_high_privilege"][0],
                    "on every resource|on resources named by a wildcard",
                )

    def test_only_the_version_that_has_variables_gives_them_a_value(self) -> None:
        for version in ("2008-10-17", None, 7):
            with self.subTest(version=version):
                text: Dict[str, Any] = {"Statement": [statement("iam:CreateAccessKey", OWN)]}
                if version is not None:
                    text["Version"] = version
                fields = identity.privilege_fields(
                    [identity.Policy("inline", "p", text)], holder=ADA
                )
                self.assertEqual(fields["identity_privilege"], words.HIGH_PRIVILEGE)

    def test_the_unique_id_variable_is_the_users_own_id(self) -> None:
        named = arn("role/${aws:userid}")
        roles = {
            arn(f"role/{ADA.user_id}"): assessed(statement("s3:GetObject", "arn:aws:s3:::b/k"))
        }
        self.assertEqual(
            privilege(statement("iam:PassRole", named), roles=roles, holder=ADA), words.STANDARD
        )
        self.assertEqual(
            privilege(statement("iam:PassRole", named), roles=roles, holder=A_ROLE),
            words.HIGH_PRIVILEGE,
        )
        dollar = status(statement("iam:PutRolePolicy", arn("role/cost${$}")), holder=ADA)
        self.assertIn("on role/cost$,", dollar["identity_high_privilege"][0])

    def test_in_the_tree_a_user_with_the_self_service_policy_is_standard(self) -> None:
        held = estate()
        own_policy = {
            "PolicyName": "manage-own-credentials",
            "PolicyDocument": document(*self.SELF_SERVICE),
        }
        held["UserDetailList"].append(user("grace", UserPolicyList=[own_policy]))
        held["GroupDetailList"].append(
            {
                "Path": "/",
                "GroupName": "everyone",
                "Arn": arn("group/everyone"),
                "GroupPolicyList": [own_policy],
                "AttachedManagedPolicies": [],
            }
        )
        held["UserDetailList"].append(user("linus", GroupList=["everyone"]))
        held["RoleDetailList"].append(
            role("odd", trust({"Service": "lambda.amazonaws.com"}), RolePolicyList=[own_policy])
        )
        nodes = {node.name: node for node in connector(FakeIam(pages=[held])).fetch_resource_tree()}
        self.assertEqual(nodes["grace"].extra_fields["identity_privilege"], words.STANDARD)
        # Through a group the policy is still weighed for the user it reaches.
        self.assertEqual(nodes["linus"].extra_fields["identity_privilege"], words.STANDARD)
        # A role has no user name: the same text reaches every user.
        self.assertEqual(nodes["odd"].extra_fields["identity_privilege"], words.HIGH_PRIVILEGE)


class TestShapesThatAreNotUnderstood(unittest.TestCase):
    """What was read and not understood is ``Not reported``: never the clean
    answer a policy that says nothing would get."""

    def test_a_resource_or_an_action_of_another_shape_is_not_reported(self) -> None:
        odd: Tuple[Any, ...] = ([], None, 7, True, {}, [{"arn": "*"}], ["*", 7], [[]], {"a": "*"})
        for shape in odd:
            with self.subTest(element="Resource", shape=shape):
                self.assertEqual(privilege(statement("*", shape)), words.NOT_REPORTED)
            with self.subTest(element="Action", shape=shape):
                self.assertEqual(privilege(statement(shape, "*")), words.NOT_REPORTED)
        no_action = {"Effect": "Allow", "Resource": "*"}
        self.assertEqual(privilege(no_action), words.NOT_REPORTED)
        but_none: Dict[str, Any] = {"Effect": "Allow", "Action": "*", "NotResource": []}
        # Every resource but those of a list that names none is every resource.
        self.assertEqual(privilege(but_none), words.HIGH_PRIVILEGE)

    def test_an_effect_or_a_resource_iam_does_not_know_is_not_reported(self) -> None:
        for effect in ("allow", "ALLOW", "", None, 1, "Permit"):
            with self.subTest(effect=effect):
                held = {"Effect": effect, "Action": "*", "Resource": "*"}
                self.assertEqual(privilege(held), words.NOT_REPORTED)
        for resource in ("pay-data", "role/Admin", "arn:aws:iam", "arn:aws:iam::1:", ""):
            with self.subTest(resource=resource):
                self.assertEqual(privilege(statement("iam:*", resource)), words.NOT_REPORTED)
        self.assertEqual(
            privilege(statement("s3:GetObject", "*", effect="Deny")), words.NO_PERMISSIONS
        )

    def test_what_is_read_beside_it_and_is_high_is_still_said(self) -> None:
        fields = status(statement("*", []), statement("iam:*"))
        self.assertEqual(fields["identity_privilege"], words.HIGH_PRIVILEGE)
        mixed = status(statement("iam:PutRolePolicy", ["pay-data", arn("role/pay-api")]))
        self.assertEqual(mixed["identity_privilege"], words.HIGH_PRIVILEGE)
        self.assertEqual(
            privilege(statement("s3:Get*"), statement("s3:GetObject", 7)), words.NOT_REPORTED
        )

    def trusting(self, principal: Any, **more: Any) -> Dict[str, Any]:
        return identity.trust_fields(trust(principal, **more), ACCOUNT)

    def test_a_principal_of_another_shape_is_not_reported_and_never_no_principal(self) -> None:
        odd: Tuple[Any, ...] = (
            arn("role/app"),
            [arn("role/app")],
            ["*"],
            {},
            None,
            7,
            {"AWS": 7},
            {"AWS": []},
            {"AWS": None},
            {"AWS": [arn("role/app"), 7]},
            {"AWS": {"arn": arn("role/app")}},
            {"aws": arn("role/app")},
            {"Aws": "*"},
            {"CanonicalUser": "79a59df900b949e55d96a1e698fbaced"},
            {"Service": [["lambda.amazonaws.com"]]},
        )
        for principal in odd:
            with self.subTest(principal=principal):
                fields = self.trusting(principal)
                self.assertEqual(fields["aws_iam_trust"], words.NOT_REPORTED)
                self.assertEqual(fields["aws_iam_trusted"], ["a principal that could not be read"])
        missing = identity.trust_fields(
            document({"Effect": "Allow", "Action": "sts:AssumeRole"}), ACCOUNT
        )
        self.assertEqual(missing["aws_iam_trust"], words.NOT_REPORTED)
        odd_effect = identity.trust_fields(
            document({"Effect": "allow", "Principal": "*", "Action": "sts:AssumeRole"}), ACCOUNT
        )
        self.assertEqual(odd_effect["aws_iam_trust"], words.NOT_REPORTED)
        # One key that is understood beside one that is not says both.
        both = self.trusting({"Service": "lambda.amazonaws.com", "Robot": "x"})
        self.assertEqual(both["aws_iam_trust"], words.NOT_REPORTED)
        self.assertIn("service lambda.amazonaws.com", both["aws_iam_trusted"])
        # A trust policy that only denies trusts nobody.
        denied = identity.trust_fields(
            document({"Effect": "Deny", "Principal": "*", "Action": "sts:AssumeRole"}), ACCOUNT
        )
        self.assertEqual(denied, {"aws_iam_trust": identity.TRUST_NONE})

    def test_only_the_unique_id_of_a_role_or_a_user_stands_for_one_that_was_deleted(self) -> None:
        # IAM User Guide, "IAM identifiers": a role's unique ID begins with
        # AROA and a user's with AIDA.
        for known in ("AROADBQP57FF2AEXAMPLE", "AIDACKCEVSQ6C2EXAMPLE", "AROA1234567890EXAMPLE"):
            with self.subTest(known=known):
                fields = self.trusting({"AWS": known})
                self.assertEqual(fields["aws_iam_trust"], identity.TRUST_ACCOUNT)
                self.assertEqual(fields["aws_iam_trusted"], ["a principal that no longer exists"])
        others = (
            "AKIAIOSFODNN7EXAMPLE",
            "ASIAIOSFODNN7EXAMPLE",
            "AGPAIOSFODNN7EXAMPLE",
            "ANPAIOSFODNN7EXAMPLE",
            "AIPAIOSFODNN7EXAMPLE",
            "ABCDEFGHIJKLMNOPQRSTU",
            "AAAAAAAAAAAAAAAAAAAAA",
            "AROA",
            "AROAshort",
            "aroadbqp57ff2aexample",
            "AROADBQP57FF2A-EXAMPLE",
            "AIDA" + "A" * 200,
        )
        for other in others:
            with self.subTest(other=other):
                fields = self.trusting({"AWS": other})
                self.assertEqual(fields["aws_iam_trust"], words.NOT_REPORTED)

    def test_an_external_id_any_value_meets_is_no_external_id(self) -> None:
        outside = {"AWS": arn("root", OTHER_ACCOUNT)}
        for any_value in ("*", "?*", "*?", "??", "?", "*?*", ["real-id", "?*"]):
            for operator in ("StringLike", "StringEquals", "ForAnyValue:StringLike"):
                with self.subTest(value=any_value, operator=operator):
                    fields = self.trusting(
                        outside, Condition={operator: {"sts:ExternalId": any_value}}
                    )
                    self.assertEqual(fields["aws_iam_trust"], identity.TRUST_EXTERNAL_NO_ID)
        asked = self.trusting(outside, Condition={"StringEquals": {"sts:ExternalId": "a?*"}})
        self.assertEqual(asked["aws_iam_trust"], identity.TRUST_EXTERNAL)
        github = arn("oidc-provider/token.actions.githubusercontent.com")
        open_to_all = self.trusting(
            {"Federated": github},
            Condition={"StringLike": {"token.actions.githubusercontent.com:sub": "?*"}},
        )
        self.assertEqual(open_to_all["aws_iam_trust"], identity.TRUST_FEDERATED_OPEN)


class TestAnAddressTheLimitFallsIn(unittest.TestCase):
    ADDRESS = "grace.hopper@example.com"

    def assert_no_part(self, text: str) -> None:
        lowered = text.lower()
        for part in ("grace", "hopper", "grace.h", "@exam"):
            self.assertNotIn(part, lowered)

    def test_no_part_of_the_address_is_kept_wherever_the_limit_falls_in_it(self) -> None:
        limit = values_of.MAX_TEXT_LENGTH
        for before in range(limit - len(self.ADDRESS) - 2, limit + 2):
            with self.subTest(before=before):
                long_name = "p" * before + " " + self.ADDRESS + " and more"
                for cleaned in (
                    values_of.address_free_text(long_name),
                    values_of.address_free_text(values_of.text_of(long_name)),
                    values_of.address_free_text(values_of.cut(long_name)),
                ):
                    self.assertNotIn("@", cleaned)
                    self.assert_no_part(cleaned)
                    self.assertLessEqual(len(values_of.cut(long_name)), limit)

    def test_a_text_within_the_limit_and_one_with_no_address_are_cut_as_they_were(self) -> None:
        self.assertEqual(values_of.cut("short"), "short")
        self.assertEqual(values_of.cut("a" * 300), "a" * 256)
        self.assertEqual(values_of.cut("a" * 300, 10), "a" * 10)
        whole = "x" * 200 + " " + self.ADDRESS
        self.assertEqual(values_of.cut(whole), whole)
        self.assertEqual(values_of.address_free_text(whole), "x" * 200 + " <address>")
        # Only as much is read as an address within the limit can reach.
        self.assertEqual(len(values_of.address_free_text("b" * 5_000_000)), 256)

    def test_a_policy_named_for_a_person_at_the_limit_names_nobody_on_a_node(self) -> None:
        held = estate()
        for before in (228, 233, 240, 247):
            name = "p" * before + " " + self.ADDRESS
            held["RoleDetailList"].append(
                role(
                    f"long-{before}",
                    trust({"Service": "lambda.amazonaws.com"}),
                    RolePolicyList=[
                        {
                            "PolicyName": name,
                            "PolicyDocument": document(
                                statement("iam:PutUserPolicy", arn("user/" + name))
                            ),
                        }
                    ],
                )
            )
        nodes = connector(FakeIam(pages=[held])).fetch_resource_tree()
        checked = 0
        for node in nodes:
            if not node.name.startswith("long-"):
                continue
            checked += 1
            self.assertEqual(node.extra_fields["identity_privilege"], words.HIGH_PRIVILEGE)
            self.assert_no_part(repr(sorted(node.extra_fields.items())))
        self.assertEqual(checked, 4)


class TestTheSensitiveActionsFile(unittest.TestCase):
    def setUp(self) -> None:
        self.addCleanup(identity.sensitive_actions.cache_clear)
        self.addCleanup(identity.own_user_actions.cache_clear)

    def broken(self, text: str) -> Any:
        identity.sensitive_actions.cache_clear()
        identity.own_user_actions.cache_clear()
        return patch.object(identity, "_packaged_text", return_value=text)

    def test_importing_the_engine_does_not_open_the_file(self) -> None:
        asked = (
            "import ardoq_sync.connectors.aws_iam_identity as identity\n"
            "import ardoq_sync.connectors.aws, ardoq_sync.connectors.aws_iam\n"
            "import ardoq_sync.sync.manager_trees, ardoq_sync.sync.manager\n"
            "import ardoq_sync.sync.aws_iam_links\n"
            "assert identity.sensitive_actions.cache_info().currsize == 0\n"
            "assert identity.own_user_actions.cache_info().currsize == 0\n"
            "assert len(identity.sensitive_actions()) > 30\n"
            "assert identity.sensitive_actions.cache_info().currsize == 1\n"
        )
        done = subprocess.run(  # noqa: S603 - this interpreter, a fixed program
            [sys.executable, "-c", asked], capture_output=True, text=True, timeout=120, check=False
        )
        self.assertEqual(done.returncode, 0, done.stderr[-2000:])

    def test_a_file_that_cannot_be_used_fails_the_iam_source_and_names_what_is_wrong(self) -> None:
        cases = (
            ("{not json", "cannot be used"),
            (json.dumps({"actions": []}), "holds no list of actions"),
            (json.dumps({"actions": [{"action": "iam:PassRole"}]}), "gives no reason for"),
            (
                json.dumps({"actions": [{"action": "PassRole", "why": "can give access"}]}),
                "names no action",
            ),
            (
                json.dumps(
                    {"actions": [{"action": "iam:PassRole", "why": "x", "own_user": "yes"}]}
                ),
                "true or false",
            ),
        )
        for text, said in cases:
            with self.subTest(said=said), self.broken(text):
                with self.assertRaises(APIError) as raised:
                    connector(FakeIam(pages=[estate()])).fetch_resource_tree()
                self.assertIn("AWS IAM: the sensitive actions file", str(raised.exception))
                self.assertIn("aws_iam_sensitive_actions.json", str(raised.exception))
                self.assertIn(said, str(raised.exception))
        with patch.object(identity, "_packaged_text", side_effect=FileNotFoundError("gone")):
            identity.sensitive_actions.cache_clear()
            with self.assertRaises(APIError):
                connector(FakeIam(pages=[estate()])).fetch_resource_tree()

    def test_the_aws_source_runs_whatever_the_file_holds(self) -> None:
        listed = [
            {
                "TypeName": "AWS::Lambda::Function",
                "Identifier": "pay-api",
                "Properties": {"Role": arn("role/pay-api")},
            },
            {
                "TypeName": "AWS::EC2::Instance",
                "Identifier": "i-1",
                "Properties": {"IamInstanceProfile": "web"},
            },
        ]
        with self.broken("{not json"):
            source = AWSConnector(
                MagicMock(),
                "us-east-2",
                flags=FakeFlags(**{FF_CONNECTOR_AWS_IAM: True}),
                settings=WITH_IDENTITIES,
            )
            nodes = source.resource_tree_from(listed)
            self.assertEqual(identity.sensitive_actions.cache_info().currsize, 0)
        named = {node.name: node.extra_fields.get("runs_as_identity") for node in nodes}
        self.assertEqual(named["pay-api"], arn("role/pay-api"))
        self.assertEqual(named["i-1"], "instance-profile/web")

    def test_a_file_that_is_mended_is_read_again(self) -> None:
        with self.broken("{not json"):
            with self.assertRaises(ValueError):
                identity.sensitive_actions()
        self.assertIn("iam:passrole", identity.sensitive_actions())

    def test_the_actions_a_user_may_be_allowed_on_itself_are_marked_in_the_file(self) -> None:
        text = json.dumps(
            {
                "actions": [
                    {"action": "iam:CreateAccessKey", "why": "can give access", "own_user": True},
                    {"action": "iam:PutUserPolicy", "why": "can give access", "own_user": False},
                    {"action": "iam:PassRole", "why": "can give access"},
                ]
            }
        )
        self.assertEqual(identity.read_own_user_actions(text), frozenset({"iam:createaccesskey"}))
        self.assertEqual(len(identity.read_sensitive_actions(text)), 3)
        own = identity.own_user_actions()
        self.assertLess(own, set(identity.sensitive_actions()))
        # None of them gives a user a policy, a group or a role.
        for action in own:
            self.assertRegex(action, r"^iam:.*(accesskey|loginprofile|credential|mfadevice)$")


class TestAFieldTheSourceNeverWrites(unittest.TestCase):
    def test_with_the_product_alone_no_workspace_is_asked_for_it(self) -> None:
        only_aws = requirement_for("identity", products=(PRODUCT_AWS_IDENTITY,))
        asked = {field.name for field in only_aws.fields}
        self.assertNotIn("Identity_Enabled", asked)
        self.assertIn("Identity_Kind", asked)
        self.assertNotIn(
            "Identity_Enabled", json.dumps(build_blueprint(products=("aws_identity",)))
        )
        both = requirement_for("identity", products=(PRODUCT_IDENTITY, PRODUCT_AWS_IDENTITY))
        enabled = next(field for field in both.fields if field.name == "Identity_Enabled")
        # With Entra ID on it is asked of Entra ID's types and of no type of IAM.
        self.assertTrue(enabled.component_types)
        self.assertFalse({"IAM Role", "IAM User"} & set(enabled.component_types))
        kind = next(field for field in both.fields if field.name == "Identity_Kind")
        self.assertLessEqual({"IAM Role", "IAM User"}, set(kind.component_types))

    def test_no_report_of_the_source_reads_a_field_it_never_writes(self) -> None:
        self.assertNotIn("identity_enabled", AWS_IAM_ATTRIBUTE_FIELDS)
        self.assertNotIn("Identity_Enabled", repr(AWS_IAM_REPORTS))
        self.assertNotIn("identity_enabled", repr(AWS_IAM_REPORTS))

    def test_every_field_the_source_lists_is_on_a_node_of_a_whole_tree(self) -> None:
        held = estate()
        held["UserDetailList"].append(
            user(
                "grace",
                GroupList=["everyone"],
                PermissionsBoundary={"PermissionsBoundaryArn": arn("policy/limits")},
            )
        )
        row = report_row(
            "grace",
            password_enabled="true",
            password_last_used="2026-12-01T10:00:00Z",
            password_next_rotation="2027-01-05T00:00:00Z",
        )
        iam = FakeIam(pages=[held], report=report_text([ROOT_REPORT_ROW, READER_ROW, row]))
        nodes = connector(iam).fetch_resource_tree()
        pay_api = next(node for node in nodes if node.name == "pay-api")
        function = make_node(
            "aws#fn",
            "fn",
            2,
            "AWS",
            resource_type="AWS-Lambda-Function",
            extra_fields={
                "runs_as_identity": pay_api.extra_fields["aws_iam_arn"],
                "dog_tag_apm": "APM10001",
            },
        )
        stamp_role_resources("AwsIam", nodes, {"AWS": [function]}, True)
        written: Set[str] = set()
        for node in nodes:
            written.update(node.extra_fields)
        self.assertEqual(set(AWS_IAM_ATTRIBUTE_FIELDS) - written, set())
        self.assertNotIn("identity_enabled", written)


if __name__ == "__main__":
    unittest.main()
