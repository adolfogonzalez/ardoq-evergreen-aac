"""An identity's name is cut between two words, and the component an earlier
release pushed under a name cut inside one is renamed in place (ADR 0068):
the reader of a name, the roles and users of AWS IAM, the applications,
service principals and policies of Entra ID, the users, groups, dynamic
groups, policies and domains of OCI, the former names each connector states,
and the three kinds of environment a run renames in."""

import copy
import unittest
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple
from unittest.mock import patch

import test_connector_aws_iam as aws
import test_connector_entra as entra
import test_connector_oci_identity as oci
from _name_cut_scenarios import RenamedInPlace
from _testsupport import FakeFlags
from test_cut_name_rename import across, parts_in, renames_sent, text_held, words
from test_masked_client import DEV, MASKING_ON, PROD, WS

from ardoq_sync.config import Config
from ardoq_sync.connectors import entra_identity, identity_values, oci_identity, oci_identity_facts
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.cut_name_rename import former_names_of
from ardoq_sync.utils.flag_keys import FF_FEATURE_IDENTITY_HIDE_NAMES
from ardoq_sync.utils.identity_names import stable_label
from ardoq_sync.utils.text import words_within

LIMIT = identity_values.MAX_TEXT_LENGTH
HOST = "web01.corp.example.com"
ADDRESS = "10.20.30.40"
ACCOUNT_ID = "123456789012"
VALUES = (HOST, ADDRESS)
NO_BREAK_SPACE = "\u00a0"
ONE_WORD = "x" * (LIMIT + 1)


def long_name(value: str = HOST, kept: int = 5, lead: str = "Payments ") -> str:
    """A name longer than an identity's may be, with ``value`` across the limit."""
    return across(value, kept, LIMIT, lead=lead)


def cut(name: str) -> str:
    return words_within(name, LIMIT)


class TestTheReaderOfAName(unittest.TestCase):
    READERS: Dict[str, Tuple[Callable[[object], str], Callable[[object], str]]] = {
        "shared": (identity_values.name_of, identity_values.text_of),
        "OCI": (oci_identity_facts.name_of, oci_identity_facts.text_of),
    }

    def test_a_name_within_the_limit_is_as_before(self) -> None:
        for reader, (name_of, text_of) in self.READERS.items():
            for length in (1, LIMIT - 1, LIMIT):
                whole = words(length).strip() or "a"
                with self.subTest(reader=reader, length=length):
                    self.assertEqual(name_of(whole), whole)
                    self.assertEqual(name_of(whole), text_of(whole))
            self.assertEqual(name_of("x" * LIMIT), "x" * LIMIT)
            self.assertEqual(name_of("  Payments API  "), "Payments API")

    def test_a_longer_name_ends_at_the_last_space_within_the_limit(self) -> None:
        for reader, (name_of, text_of) in self.READERS.items():
            for kept in range(1, len(HOST)):
                whole = long_name(kept=kept)
                with self.subTest(reader=reader, kept=kept):
                    self.assertEqual(name_of(whole), cut(whole))
                    self.assertEqual(parts_in(HOST, name_of(whole)), [])
                    self.assertEqual(text_of(whole), whole[:LIMIT])
            spaced = long_name().replace(" ", NO_BREAK_SPACE)
            self.assertEqual(parts_in(HOST, name_of(spaced)), [])
            self.assertEqual(name_of("  " + long_name()), cut(long_name()))
            # Stripped before it is cut: the limit counts no space around it.
            self.assertEqual(name_of(f"  {'a' * (LIMIT - 1)} b"), "a" * (LIMIT - 1))

    def test_one_word_too_long_and_what_is_no_text_name_nothing(self) -> None:
        for reader, (name_of, _) in self.READERS.items():
            for held in (ONE_WORD, None, 7, ["a"], "", "   "):
                with self.subTest(reader=reader, held=str(held)[:4]):
                    self.assertEqual(name_of(held), "")

    def test_what_is_not_printed_is_not_in_an_oci_name(self) -> None:
        self.assertEqual(oci_identity_facts.name_of("a\x07b"), "a?b")
        self.assertEqual(oci_identity_facts.name_of(f"a\x07b {ONE_WORD}"), "a?b")

    def test_a_former_name_is_noted_only_where_it_differs(self) -> None:
        former: Dict[str, str] = {}
        self.assertEqual(identity_values.named(former, "n1", "same", "same"), "same")
        self.assertEqual(former, {})
        self.assertEqual(identity_values.named(former, "n2", "now", "before"), "now")
        self.assertEqual(former, {"n2": "before"})
        self.assertIs(oci_identity_facts.named, identity_values.named)
        self.assertIs(entra_identity.named, identity_values.named)


def by_id(nodes: List[ResourceNode]) -> Dict[str, ResourceNode]:
    return {node.id: node for node in nodes}


ROLE = long_name(lead="deploy ")
USER = long_name(ADDRESS, kept=4, lead="svc ")


def aws_pages(*, role: str = ROLE, user: str = USER) -> List[Any]:
    page = aws.estate()
    page["RoleDetailList"] = [
        *page.get("RoleDetailList", []),
        aws.role(role, aws.trust({"Service": "ec2.amazonaws.com"})),
        aws.role("wide", aws.trust({"Service": "ec2.amazonaws.com"}), RoleName=ONE_WORD),
    ]
    page["UserDetailList"] = [*page["UserDetailList"], aws.user(user)]
    return [page]


def aws_ids(role: str = ROLE, user: str = USER) -> Tuple[str, str, str]:
    prefix = f"aws-iam-{aws.ACCOUNT}#"
    found = aws.connector(aws.FakeIam(pages=aws_pages(role=role, user=user)))
    nodes = by_id(found.fetch_resource_tree())
    named = {node.name: node.id for node in nodes.values() if node.id.startswith(prefix)}
    return named[cut(role)], named["role/wide"], named[cut(user)]


class TestAwsIam(unittest.TestCase):
    def read(self, flags: Any = None, **names: str) -> Tuple[SourceConnector, List[ResourceNode]]:
        connector = aws.connector(aws.FakeIam(pages=aws_pages(**names)), flags=flags)
        return connector, connector.fetch_resource_tree()

    def test_a_role_and_a_user_are_named_between_words_and_state_what_they_were(self) -> None:
        connector, nodes = self.read()
        role, wide, user = aws_ids()
        named = by_id(nodes)
        self.assertEqual(named[role].name, cut(ROLE))
        # One word too long: the role is named as its ARN ends.
        self.assertEqual(named[wide].name, "role/wide")
        self.assertEqual(named[user].name, cut(USER))
        # A user's component is found by its key; its former name says how the
        # names beside it were told apart.
        self.assertEqual(
            former_names_of(connector),
            {role: ROLE[:LIMIT], wide: ONE_WORD[:LIMIT], user: USER[:LIMIT]},
        )
        for node in nodes:
            for value in VALUES:
                self.assertEqual(parts_in(value, node.name), [])

    def test_a_role_without_a_name_and_one_with_a_character_not_printed(self) -> None:
        marked = ROLE.replace("deploy ", "deploy\u200b ")
        page = aws.estate()
        trusted = aws.trust({"Service": "ec2.amazonaws.com"})
        page["RoleDetailList"] = [
            aws.role("unnamed", trusted, RoleName=None),
            aws.role("marked", trusted, RoleName=marked),
        ]
        connector = aws.connector(aws.FakeIam(pages=[page]))
        nodes = {node.name: node.id for node in connector.fetch_resource_tree()}
        # A former name is what the component was called: cleaned as a name is.
        # None is stated, not even an empty one, for the role without a name.
        self.assertEqual(
            dict(connector.read_report().former_names),
            {nodes[cut(ROLE)]: identity_values.address_free_text(marked[:LIMIT])},
        )
        self.assertNotIn("\u200b", str(former_names_of(connector)))
        self.assertIn("role/unnamed", nodes)

    def test_a_user_named_by_one_word_too_long_has_the_stable_label(self) -> None:
        _, nodes = self.read(user=ONE_WORD)
        label = stable_label("IAM user", aws.unique_id("AIDA", ONE_WORD))
        self.assertIn(label, {node.name for node in nodes})

    def test_with_names_hidden_a_user_is_its_label(self) -> None:
        flags = FakeFlags(**{FF_FEATURE_IDENTITY_HIDE_NAMES: True})
        connector, nodes = self.read(flags)
        role, wide, user = aws_ids()
        self.assertEqual(sorted(former_names_of(connector)), sorted([role, wide]))
        self.assertEqual(
            by_id(nodes)[user].name, stable_label("IAM user", aws.unique_id("AIDA", USER))
        )

    def test_each_read_states_its_own_former_names(self) -> None:
        iam = aws.FakeIam(pages=aws_pages())
        connector = aws.connector(iam)
        connector.fetch_resource_tree()
        self.assertEqual(len(former_names_of(connector)), 3)
        iam.pages = [aws.estate()]
        connector.fetch_resource_tree()
        self.assertEqual(former_names_of(connector), {})
        iam.pages = aws_pages()
        connector.fetch_resource_tree()
        iam.details_error = aws.DENIED
        with self.assertRaises(Exception), self.assertLogs(level="WARNING"):
            connector.fetch_resource_tree()
        self.assertEqual(former_names_of(connector), {})

    def test_a_tree_built_again_holds_no_name_of_the_tree_before(self) -> None:
        iam = aws.FakeIam(pages=aws_pages())
        connector = aws.connector(iam)
        connector.fetch_resource_tree()
        iam.pages = aws_pages(role="short", user="reader-two")
        connector.fetch_resource_tree()
        self.assertEqual(len(former_names_of(connector)), 1)


APP = long_name(lead="Payments ")
PRINCIPAL = long_name(ADDRESS, kept=4, lead="Ledger ")
POLICY = long_name(lead="Require MFA for ")
# Two more names of one word too long, so that no two nodes had one former name.
WIDE_PRINCIPAL, WIDE_POLICY = "y" * (LIMIT + 1), "z" * (LIMIT + 1)


# What scopes a Conditional Access policy to the payments service principal.
COVERS_PAYMENTS = {"clientApplications": {"includeServicePrincipals": ["sp-pay"]}}


def entra_estate() -> Dict[str, Any]:
    held = copy.deepcopy(entra.estate())
    held["/v1.0/applications"].append(
        {**copy.deepcopy(entra.PAYMENTS_APP), "id": "app-long", "appId": "aaaa-long"}
        | {"displayName": APP}
    )
    held["/v1.0/applications"].append(
        {**copy.deepcopy(entra.PAYMENTS_APP), "id": "app-wide", "appId": "aaaa-wide"}
        | {"displayName": ONE_WORD}
    )
    held["/v1.0/servicePrincipals"].append(entra.principal("sp-long", "cccc-long", PRINCIPAL))
    held["/v1.0/servicePrincipals"].append(entra.principal("sp-wide", "", WIDE_PRINCIPAL))
    held["/v1.0/identity/conditionalAccess/policies"] = [
        {**entra.POLICY, "conditions": COVERS_PAYMENTS},
        {"id": "pol-long", "displayName": POLICY, "state": "enabled"}
        | {"conditions": COVERS_PAYMENTS},
        {"id": "pol-wide", "displayName": WIDE_POLICY, "state": "enabled"}
        | {"conditions": COVERS_PAYMENTS},
    ]
    return held


ENTRA_FORMER = {
    "entraid-application-app-long": APP[:LIMIT],
    "entraid-application-app-wide": ONE_WORD[:LIMIT],
    "entraid-principal-sp-long": PRINCIPAL[:LIMIT],
    "entraid-principal-sp-wide": WIDE_PRINCIPAL[:LIMIT],
    "entraid-policy-pol-long": POLICY[:LIMIT],
    "entraid-policy-pol-wide": WIDE_POLICY[:LIMIT],
}


class TestEntra(unittest.TestCase):
    def read(self, held: Dict[str, Any]) -> Tuple[SourceConnector, Dict[str, ResourceNode]]:
        connector = entra.connector(entra.FakeSession(held))
        return connector, by_id(connector.fetch_resource_tree())

    def test_each_kind_is_named_between_words_and_states_what_it_was(self) -> None:
        connector, nodes = self.read(entra_estate())
        self.assertEqual(former_names_of(connector), ENTRA_FORMER)
        self.assertEqual(nodes["entraid-application-app-long"].name, cut(APP))
        self.assertEqual(nodes["entraid-principal-sp-long"].name, cut(PRINCIPAL))
        self.assertEqual(nodes["entraid-policy-pol-long"].name, cut(POLICY))
        # One word too long: the application ID, else the object's own ID.
        self.assertEqual(nodes["entraid-application-app-wide"].name, "aaaa-wide")
        self.assertEqual(nodes["entraid-principal-sp-wide"].name, "sp-wide")
        self.assertEqual(nodes["entraid-policy-pol-wide"].name, "pol-wide")
        for node in nodes.values():
            for value in VALUES:
                self.assertEqual(parts_in(value, node.name), [])

    def test_a_field_that_names_a_policy_names_it_as_its_node_does(self) -> None:
        _, nodes = self.read(entra_estate())
        listed = nodes["entraid-principal-sp-pay"].extra_fields["entra_conditional_access_policies"]
        self.assertEqual(
            sorted(listed), sorted(["Require MFA for payments", cut(POLICY), "pol-wide"])
        )

    def test_a_policy_without_a_name_is_left_out_of_the_field_as_before(self) -> None:
        held = entra_estate()
        for blank in ("", "   ", None):
            held["/v1.0/identity/conditionalAccess/policies"].append(
                {"id": f"pol-blank-{blank!r}", "displayName": blank, "state": "enabled"}
                | {"conditions": COVERS_PAYMENTS}
            )
        _, nodes = self.read(held)
        listed = nodes["entraid-principal-sp-pay"].extra_fields["entra_conditional_access_policies"]
        self.assertEqual(
            sorted(listed), sorted(["Require MFA for payments", cut(POLICY), "pol-wide"])
        )

    def test_a_node_without_a_name_states_no_former_name(self) -> None:
        # It is named by its application ID, else its own ID, as it always was.
        held = copy.deepcopy(entra.estate())
        held["/v1.0/servicePrincipals"].append(entra.principal("sp-blank", "cccc-blank", ""))
        held["/v1.0/servicePrincipals"].append(entra.principal("sp-bare", "", "  "))
        connector, nodes = self.read(held)
        self.assertEqual(nodes["entraid-principal-sp-blank"].name, "cccc-blank")
        self.assertEqual(nodes["entraid-principal-sp-bare"].name, "sp-bare")
        self.assertEqual(dict(connector.read_report().former_names), {})

    def test_an_api_is_named_between_words_where_a_permission_names_it(self) -> None:
        resources = entra_identity.Resources()
        self.assertEqual(resources.name({"displayName": APP}, "by-id"), cut(APP))
        self.assertEqual(resources.name({"displayName": ONE_WORD}, "by-id"), "by-id")
        self.assertEqual(resources.name({"displayName": "Graph"}, "by-id"), "Graph")
        self.assertEqual(resources.name(None, "by-id"), "by-id")

    def test_an_api_node_states_its_former_name(self) -> None:
        held = copy.deepcopy(entra.estate())
        graph = next(p for p in held["/v1.0/servicePrincipals"] if p["id"] == entra.GRAPH_SP["id"])
        graph["displayName"] = APP
        connector, nodes = self.read(held)
        node = f"entraid-principal-{entra.GRAPH_SP['id']}"
        self.assertEqual(nodes[node].name, cut(APP))
        self.assertEqual(former_names_of(connector), {node: APP[:LIMIT]})

    def test_each_read_states_its_own_former_names(self) -> None:
        session = entra.FakeSession(entra_estate())
        connector = entra.connector(session)
        connector.fetch_resource_tree()
        self.assertEqual(len(former_names_of(connector)), len(ENTRA_FORMER))
        session.estate["/v1.0/organization"] = []
        with self.assertRaises(Exception):
            connector.fetch_resource_tree()
        self.assertEqual(former_names_of(connector), {})
        self.assertEqual(former_names_of(self.read(entra.estate())[0]), {})


GROUP = "ocid1.group.oc1..long"
WIDE_GROUP = "ocid1.group.oc1..wide"
DYNAMIC = "ocid1.dynamicgroup.oc1..long"
LONG_POLICY = "ocid1.policy.oc1..long"
LONG_USER = "ocid1.user.oc1..long"
DOMAIN = "ocid1.domain.oc1..long"
GROUP_NAME = long_name(lead="Operators of ")
DYNAMIC_NAME = long_name(ADDRESS, kept=4, lead="Instances of ")
POLICY_NAME = long_name(lead="Allow ")
USER_NAME = long_name(ADDRESS, kept=4, lead="svc ")
DOMAIN_NAME = long_name(lead="Domain of ")


def oci_tenancy() -> oci.FakeIdentity:
    identity = oci.FakeIdentity()
    identity.users.append(oci.user(LONG_USER, USER_NAME))
    identity.groups.append(oci.group(GROUP, GROUP_NAME))
    identity.groups.append(oci.group(WIDE_GROUP, ONE_WORD))
    identity.members.update({GROUP: [LONG_USER], WIDE_GROUP: [LONG_USER]})
    identity.dynamic_groups.append({**oci.dynamic_group(), "id": DYNAMIC, "name": DYNAMIC_NAME})
    identity.policies[oci.TENANCY].append(
        oci.policy_record(LONG_POLICY, POLICY_NAME, [oci.ADMIN_STATEMENT])
    )
    identity.domains.append({**identity.domains[0], "id": DOMAIN, "display_name": DOMAIN_NAME})
    return identity


OCI_FORMER = {
    f"ociidentity-user-{LONG_USER}": USER_NAME[:LIMIT],
    f"ociidentity-group-{GROUP}": GROUP_NAME[:LIMIT],
    f"ociidentity-group-{WIDE_GROUP}": ONE_WORD[:LIMIT],
    f"ociidentity-dynamic-group-{DYNAMIC}": DYNAMIC_NAME[:LIMIT],
    f"ociidentity-policy-{LONG_POLICY}": POLICY_NAME[:LIMIT],
    f"ociidentity-domain-{DOMAIN}": DOMAIN_NAME[:LIMIT],
}


def oci_read(
    identity: oci.FakeIdentity, connector: Any = None, **more: Any
) -> Tuple[SourceConnector, List[ResourceNode]]:
    connector = connector or oci.connector(identity, **more)
    with patch.object(oci_identity, "StructuredSearchDetails", SimpleNamespace):
        return connector, connector.fetch_resource_tree()


class TestOci(unittest.TestCase):
    def test_each_kind_is_named_between_words_and_states_what_it_was(self) -> None:
        connector, found = oci_read(oci_tenancy())
        nodes = by_id(found)
        self.assertEqual(former_names_of(connector), OCI_FORMER)
        self.assertEqual(nodes[f"ociidentity-group-{GROUP}"].name, cut(GROUP_NAME))
        self.assertEqual(nodes[f"ociidentity-dynamic-group-{DYNAMIC}"].name, cut(DYNAMIC_NAME))
        self.assertEqual(nodes[f"ociidentity-policy-{LONG_POLICY}"].name, cut(POLICY_NAME))
        self.assertEqual(nodes[f"ociidentity-user-{LONG_USER}"].name, cut(USER_NAME))
        self.assertEqual(nodes[f"ociidentity-domain-{DOMAIN}"].name, cut(DOMAIN_NAME))
        # One word too long: the group is named by its OCID.
        self.assertEqual(nodes[f"ociidentity-group-{WIDE_GROUP}"].name, WIDE_GROUP)
        for node in found:
            for value in VALUES:
                self.assertEqual(parts_in(value, node.name), [])

    def test_a_user_names_its_groups_as_their_nodes_are_named(self) -> None:
        _, found = oci_read(oci_tenancy())
        user = by_id(found)[f"ociidentity-user-{LONG_USER}"]
        self.assertEqual(
            sorted(user.extra_fields["oci_identity_groups"]), sorted([cut(GROUP_NAME), WIDE_GROUP])
        )

    def test_a_group_without_a_name_is_left_out_of_the_field_as_before(self) -> None:
        identity = oci_tenancy()
        for number, blank in enumerate(("", "  ")):
            ocid = f"ocid1.group.oc1..blank{number}"
            identity.groups.append(oci.group(ocid, blank))
            identity.members[ocid] = [LONG_USER]
        _, found = oci_read(identity)
        user = by_id(found)[f"ociidentity-user-{LONG_USER}"]
        self.assertEqual(
            sorted(user.extra_fields["oci_identity_groups"]), sorted([cut(GROUP_NAME), WIDE_GROUP])
        )

    def test_a_user_and_a_domain_named_by_one_word_too_long(self) -> None:
        identity = oci_tenancy()
        identity.users[-1]["name"] = ONE_WORD
        identity.domains[-1]["display_name"] = ONE_WORD
        connector, found = oci_read(identity)
        nodes = by_id(found)
        self.assertEqual(nodes[f"ociidentity-domain-{DOMAIN}"].name, DOMAIN)
        self.assertEqual(
            nodes[f"ociidentity-user-{LONG_USER}"].name,
            stable_label(oci_identity.USER_LABEL, LONG_USER),
        )
        former = former_names_of(connector)
        self.assertEqual(former[f"ociidentity-domain-{DOMAIN}"], ONE_WORD[:LIMIT])
        self.assertEqual(former[f"ociidentity-user-{LONG_USER}"], ONE_WORD[:LIMIT])

    def test_with_names_hidden_a_user_is_its_label(self) -> None:
        flags = FakeFlags(**{FF_FEATURE_IDENTITY_HIDE_NAMES: True})
        connector, found = oci_read(oci_tenancy(), flags=flags)
        # A label was its name before too: it states no former name.
        named = {key: was for key, was in OCI_FORMER.items() if "-user-" not in key}
        self.assertEqual(former_names_of(connector), named)
        self.assertEqual(
            by_id(found)[f"ociidentity-user-{LONG_USER}"].name,
            stable_label(oci_identity.USER_LABEL, LONG_USER),
        )

    def test_each_read_states_its_own_former_names(self) -> None:
        identity = oci_tenancy()
        connector, _ = oci_read(identity)
        self.assertEqual(len(former_names_of(connector)), len(OCI_FORMER))
        fresh = oci.FakeIdentity()
        identity.users, identity.groups, identity.members = fresh.users, fresh.groups, fresh.members
        identity.dynamic_groups, identity.policies = fresh.dynamic_groups, fresh.policies
        identity.domains = fresh.domains
        oci_read(identity, connector)
        self.assertEqual(former_names_of(connector), {})
        self.assertEqual(former_names_of(oci_read(oci.FakeIdentity())[0]), {})

    def test_a_read_that_fails_states_none_of_the_read_before(self) -> None:
        identity = oci_tenancy()
        connector, _ = oci_read(identity)
        identity.refused["list_users"] = 404
        with self.assertRaises(Exception):
            oci_read(identity, connector)
        self.assertEqual(former_names_of(connector), {})


class TestRenamedInPlaceInEveryEnvironment(RenamedInPlace):
    def aws(self) -> Tuple[List[ResourceNode], Dict[str, str], str]:
        connector = aws.connector(aws.FakeIam(pages=aws_pages()))
        nodes = connector.fetch_resource_tree()
        return nodes, former_names_of(connector), connector.source_name

    def entra(self) -> Tuple[List[ResourceNode], Dict[str, str], str]:
        connector = entra.connector(entra.FakeSession(entra_estate()))
        nodes = connector.fetch_resource_tree()
        return nodes, former_names_of(connector), connector.source_name

    def oci(self) -> Tuple[List[ResourceNode], Dict[str, str], str]:
        connector, nodes = oci_read(oci_tenancy())
        return nodes, former_names_of(connector), connector.source_name

    def test_aws_iam_in_a_primary_that_holds_real_names(self) -> None:
        self.renamed_in_place(self.aws, None, PROD, renamed=3, values=VALUES)

    def test_aws_iam_in_a_masked_primary(self) -> None:
        self.renamed_in_place(self.aws, MASKING_ON, DEV, renamed=3, values=VALUES)

    def test_aws_iam_in_a_masked_secondary_beside_its_primary(self) -> None:
        self.renamed_in_place(self.aws, MASKING_ON, PROD, DEV, renamed=3, values=VALUES)

    def test_entra_in_a_primary_that_holds_real_names(self) -> None:
        self.renamed_in_place(self.entra, None, PROD, renamed=len(ENTRA_FORMER), values=VALUES)

    def test_entra_in_a_masked_primary(self) -> None:
        self.renamed_in_place(self.entra, MASKING_ON, DEV, renamed=len(ENTRA_FORMER), values=VALUES)

    def test_entra_in_a_masked_secondary_beside_its_primary(self) -> None:
        self.renamed_in_place(
            self.entra, MASKING_ON, PROD, DEV, renamed=len(ENTRA_FORMER), values=VALUES
        )

    def test_oci_in_a_primary_that_holds_real_names(self) -> None:
        self.renamed_in_place(self.oci, None, PROD, renamed=len(OCI_FORMER), values=VALUES)

    def test_oci_in_a_masked_primary(self) -> None:
        self.renamed_in_place(self.oci, MASKING_ON, DEV, renamed=len(OCI_FORMER), values=VALUES)

    def test_oci_in_a_masked_secondary_beside_its_primary(self) -> None:
        self.renamed_in_place(
            self.oci, MASKING_ON, PROD, DEV, renamed=len(OCI_FORMER), values=VALUES
        )


# One long word across the limit, so that what is left of the name is short
# enough to differ from the former name once the two are told apart.
SHARED = f"Operators of {'a ' * 70}{'x' * 60}.{HOST}.{'y' * 60}"
TWIN_USER, TWIN_GROUP = "ocid1.user.oc1..twin", "ocid1.group.oc1..twin"
TWIN_DYNAMIC, TWIN_POLICY = "ocid1.dynamicgroup.oc1..twin", "ocid1.policy.oc1..twin"


def namesakes(*kinds: str) -> oci.FakeIdentity:
    """A tenancy where one of each of ``kinds`` has a name of its own that an
    earlier release cut to the same 256 characters."""
    identity = oci.FakeIdentity()
    if "user" in kinds:
        identity.users.append(oci.user(TWIN_USER, f"{SHARED} of the users"))
    if "group" in kinds:
        identity.groups.append(oci.group(TWIN_GROUP, f"{SHARED} of the groups"))
        identity.members[TWIN_GROUP] = []
    if "dynamic-group" in kinds:
        identity.dynamic_groups.append(
            {**oci.dynamic_group(), "id": TWIN_DYNAMIC, "name": f"{SHARED} of the instances"}
        )
    if "policy" in kinds:
        identity.policies[oci.TENANCY].append(
            oci.policy_record(TWIN_POLICY, f"{SHARED} of the policies", [oci.ADMIN_STATEMENT])
        )
    return identity


class TestANamesakeOfAUser(RenamedInPlace):
    """A user and a group, or a role, that an earlier release cut to one
    name were told apart in Ardoq. The user states its former name, so the
    name the other was pushed under is known; the user's component is renamed
    once, by its key."""

    def oci(self) -> Tuple[List[ResourceNode], Dict[str, str], str]:
        connector, nodes = oci_read(namesakes("user", "group"))
        former = former_names_of(connector)
        self.assertEqual(set(former.values()), {SHARED[:LIMIT]})
        self.assertEqual(len(former), 2)
        return nodes, former, connector.source_name

    def aws(self) -> Tuple[List[ResourceNode], Dict[str, str], str]:
        role, user = f"{SHARED} of the roles", f"{SHARED} of the users"
        connector = aws.connector(aws.FakeIam(pages=aws_pages(role=role, user=user)))
        nodes = connector.fetch_resource_tree()
        former = former_names_of(connector)
        self.assertEqual(sorted(former.values()).count(SHARED[:LIMIT]), 2)
        return nodes, former, connector.source_name

    def test_oci_in_a_primary_that_holds_real_names(self) -> None:
        self.renamed_in_place(self.oci, None, PROD, renamed=2, values=VALUES)

    def test_oci_in_a_masked_primary(self) -> None:
        self.renamed_in_place(self.oci, MASKING_ON, DEV, renamed=2, values=VALUES)

    def test_oci_in_a_masked_secondary_beside_its_primary(self) -> None:
        self.renamed_in_place(self.oci, MASKING_ON, PROD, DEV, renamed=2, values=VALUES)

    def test_oci_where_the_run_reads_another_environment_than_its_masked_primary(self) -> None:
        # The one the run reads plans its renames by former name before those
        # by key are sent there (ADR 0069): what a plan by key will rename is
        # worked out for it, and the user's component is renamed once.
        primary = 5
        self.deploy(primary, PROD)
        nodes, former, source = self.oci()
        marks = self.run_earlier(MASKING_ON, nodes, former, {}, source=source)
        before = {priority: self.ids(priority) for priority in (primary, PROD)}
        for priority in (primary, PROD):
            self.servers[priority].batch_requests.clear()
        for day in (1, 2):
            marks = self.run_once(
                MASKING_ON, nodes, marks, days=day, source=source, former_names=dict(former)
            )
            self.assertEqual(marks, {})
            for priority in (primary, PROD):
                with self.subTest(environment=priority, day=day):
                    self.assertEqual(self.ids(priority), before[priority])
                    self.assertEqual(self.deletes(priority), [])
                    sent = renames_sent(self.servers[priority])
                    self.assertEqual(len(sent), 2 if day == 1 else 0)
                    self.assertEqual(len({str(rename) for rename in sent}), len(sent))
                self.servers[priority].batch_requests.clear()
        self.assertLessEqual({node.name for node in nodes}, set(self.held(PROD)))

    def test_aws_iam_in_a_primary_that_holds_real_names(self) -> None:
        self.renamed_in_place(self.aws, None, PROD, renamed=3, values=VALUES)

    def test_aws_iam_in_a_masked_secondary_beside_its_primary(self) -> None:
        self.renamed_in_place(self.aws, MASKING_ON, PROD, DEV, renamed=3, values=VALUES)


class TestAFormerNameThatEndedInASpace(RenamedInPlace):
    """The limit fell just after a word: the former name is the new one and
    a space. The upsert finds a component by its exact name, so it is renamed
    as any other, and no environment is left a mark."""

    def oci(self) -> Tuple[List[ResourceNode], Dict[str, str], str]:
        name = f"{words(LIMIT - 4)}end and the rest"
        self.assertEqual((name[LIMIT - 2], name[LIMIT - 1]), ("d", " "))
        identity = oci.FakeIdentity()
        identity.groups.append(oci.group(TWIN_GROUP, name))
        identity.members[TWIN_GROUP] = []
        connector, nodes = oci_read(identity)
        former = former_names_of(connector)
        group = f"ociidentity-group-{TWIN_GROUP}"
        self.assertEqual(former, {group: name[:LIMIT]})
        self.assertEqual(by_id(nodes)[group].name, name[: LIMIT - 1])
        return nodes, former, connector.source_name

    def test_in_a_primary_that_holds_real_names(self) -> None:
        self.renamed_in_place(self.oci, None, PROD, renamed=1)

    def test_in_a_masked_primary(self) -> None:
        self.renamed_in_place(self.oci, MASKING_ON, DEV, renamed=1)

    def test_in_a_masked_secondary_beside_its_primary(self) -> None:
        self.renamed_in_place(self.oci, MASKING_ON, PROD, DEV, renamed=1)


class TestAKindCarriedUnderItsFormerNames(RenamedInPlace):
    """A kind the first run after the upgrade could not list is carried into
    its tree as it was last read: under its former name, beside namesakes
    that are renamed. The run that lists it again finds its component under
    that name as stated, and makes no second one."""

    KINDS = ("group", "dynamic-group", "policy")

    def carried(
        self, flags: Optional[Mapping[str, bool]], *priorities: int, twin: bool = False
    ) -> None:
        """``twin``: a second component holds the name the kind was carried
        under, so the run that lists it again cannot tell which is its own."""
        self.deploy(*priorities)
        connector, nodes = oci_read(namesakes(*self.KINDS))
        former, source = former_names_of(connector), connector.source_name
        self.assertEqual(len(former), 3)
        policy = f"ociidentity-policy-{TWIN_POLICY}"
        marks = self.run_earlier(flags, nodes, former, {}, source=source)
        before = {priority: self.ids(priority) for priority in priorities}
        # The policies are not listed: theirs is carried as it was last read.
        listed = {key: was for key, was in former.items() if key != policy}
        mixed = self.as_earlier(nodes, {policy: former[policy]})
        for priority in priorities:
            self.servers[priority].batch_requests.clear()
        marks = self.run_once(flags, mixed, marks, days=1, source=source, former_names=listed)
        for priority in priorities:
            # The two that were listed, and the third to the name it is carried under.
            self.assertEqual(len(renames_sent(self.servers[priority])), 3)
            self.assertEqual(self.ids(priority), before[priority])
        if twin:
            for priority in priorities:
                server = self.servers[priority]
                held = next(c for c in server.components_in(WS) if c["name"] == former[policy])
                server.components["c-twin"] = {**held, "_id": "c-twin"}
            marks = self.run_once(
                flags, nodes, marks, days=2, source=source, former_names=dict(former)
            )
            # Neither is renamed, marked or removed by the run that cannot tell.
            self.assertEqual(marks, {})
            for priority in priorities:
                self.assertEqual(self.deletes(priority), [])
                self.assertLessEqual(set(before[priority]), set(self.ids(priority)))
            return
        self.assertEqual(marks, {})
        for day in (2, 3):
            for priority in priorities:
                self.servers[priority].batch_requests.clear()
            marks = self.run_once(
                flags, nodes, marks, days=day, source=source, former_names=dict(former)
            )
            self.assertEqual(marks, {})
            for priority in priorities:
                with self.subTest(environment=priority, day=day):
                    self.assertEqual(self.ids(priority), before[priority])
                    self.assertEqual(self.deletes(priority), [])
                    sent = renames_sent(self.servers[priority])
                    self.assertEqual(len(sent), 1 if day == 2 else 0)

    def test_in_a_primary_that_holds_real_names(self) -> None:
        self.carried(None, PROD)

    def test_in_a_masked_primary(self) -> None:
        self.carried(MASKING_ON, DEV)

    def test_in_a_masked_secondary_beside_its_primary(self) -> None:
        self.carried(MASKING_ON, PROD, DEV)

    def test_two_components_under_the_carried_name_are_both_left_for_the_run(self) -> None:
        self.carried(None, PROD, twin=True)


class TestAnOrphanANamesakeLeft(RenamedInPlace):
    """A component a namesake's arrival left behind under the cut name, with
    an orphan mark, is no node's: a third namesake that states that name as
    its former one does not take it over. It ages out as it was going to."""

    def left_behind(self, flags: Optional[Mapping[str, bool]], *priorities: int) -> None:
        self.deploy(*priorities)
        reader = priorities[0]
        # An earlier release: one node under the cut name, then a namesake,
        # which takes a name of its own and has the first take one too.
        connector, one = oci_read(namesakes("group"))
        source = connector.source_name
        marks = self.run_earlier(flags, one, former_names_of(connector), {}, source=source)
        first = set(self.ids(reader))
        connector, two = oci_read(namesakes("group", "dynamic-group"))
        marks = self.run_earlier(
            flags, two, former_names_of(connector), marks, days=1, source=source
        )
        self.assertEqual(len(marks), 1)
        left = {priority: self.ids(priority) for priority in priorities}
        orphan = {
            priority: sorted(c["name"] for c in self.servers[priority].components_in(WS))
            for priority in priorities
        }
        self.assertLessEqual(first, set(left[reader]))
        # This release, and a third namesake that states the same former name.
        connector, three = oci_read(namesakes(*TestAKindCarriedUnderItsFormerNames.KINDS))
        former = former_names_of(connector)
        after = self.run_once(flags, three, marks, days=2, source=source, former_names=former)
        # The mark stands, with its day, and the orphan under its name.
        self.assertEqual({name: after[name] for name in marks}, marks)
        for priority in priorities:
            with self.subTest(environment=priority):
                now = self.ids(priority)
                self.assertLessEqual(set(left[priority]), set(now))
                # The third namesake is a new component, not the orphan renamed.
                self.assertEqual(len(now), len(left[priority]) + 1)
                self.assertEqual(self.deletes(priority), [])
                names = {c["name"] for c in self.servers[priority].components_in(WS)}
                self.assertEqual(len(names & set(orphan[priority])), len(orphan[priority]) - 2)

    def test_in_a_primary_that_holds_real_names(self) -> None:
        self.left_behind(None, PROD)

    def test_in_a_masked_primary(self) -> None:
        self.left_behind(MASKING_ON, DEV)

    def test_in_a_masked_secondary_beside_its_primary(self) -> None:
        self.left_behind(MASKING_ON, PROD, DEV)


class TestTheSentenceForReasonsLeftOut(RenamedInPlace):
    """A component that holds the sentence an earlier release wrote where
    every reason was left out is given the present one as any changed field."""

    BEFORE = "A grant whose text is too long to show"

    def node(self, reason: str) -> ResourceNode:
        return ResourceNode(
            id="entraid-principal-sp-1",
            name="Payments",
            depth=0,
            source="EntraID",
            resource_type="EntraServicePrincipal",
            extra_fields={"identity_high_privilege": [reason]},
        )

    def reasons(self, priority: int) -> str:
        """The fields the components hold, as one text."""
        return text_held(self.servers[priority].components_in(WS))

    def test_the_field_is_updated_where_the_component_stands(self) -> None:
        mapped = {"identity_high_privilege": "Identity_High_Privilege"}
        for flags, priorities in ((None, (PROD,)), (MASKING_ON, (PROD, DEV))):
            with self.subTest(masked=bool(flags)):
                Config.ATTRIBUTE_REGISTRY = {**Config.ATTRIBUTE_REGISTRY, **mapped}
                self.deploy(*priorities)
                marks = self.run_once(flags, [self.node(self.BEFORE)], {}, source="EntraID")
                before = {priority: self.ids(priority) for priority in priorities}
                for priority in priorities:
                    self.assertIn(self.BEFORE, self.reasons(priority))
                now = identity_values.REASON_NOT_SHOWN
                self.run_once(flags, [self.node(now)], marks, days=1, source="EntraID")
                for priority in priorities:
                    self.assertEqual(self.ids(priority), before[priority])
                    self.assertEqual(self.deletes(priority), [])
                    self.assertNotIn(self.BEFORE, self.reasons(priority))
                    self.assertIn(now, self.reasons(priority))
