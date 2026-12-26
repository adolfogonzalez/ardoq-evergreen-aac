"""The Oracle Cloud identity source (ADR 0056): what a policy statement grants,
which resources a matching rule admits, what each fact about an identity
becomes, how its listings are paged, bounded and refused, the tree one read
gives and what is never carried. The fake answers in the shapes the Identity
API returned on 2026-12-19: a listing pages by a token, the listing of dynamic
groups leaves the matching rule out, an API key comes with its public key and
its fingerprint, and a reader with ``inspect`` alone is answered 404 for
another user's credentials."""

import json
import logging
import time
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple
from unittest.mock import MagicMock, patch

from _testsupport import ConfigSandbox, FakeFlags

from ardoq_sync.config import Config
from ardoq_sync.connectors import oci_identity
from ardoq_sync.connectors import oci_identity_facts as facts
from ardoq_sync.connectors import oci_policy as policy
from ardoq_sync.connectors.oci_identity import OciIdentityConnector
from ardoq_sync.default_registries import DEFAULT_ATTRIBUTE_REGISTRY, DEFAULT_TYPE_REGISTRY
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.identity_attributes import IDENTITY_KINDS
from ardoq_sync.models import ResourceNode
from ardoq_sync.oci_identity_attributes import (
    OCI_IDENTITY_ATTRIBUTES,
    OCI_IDENTITY_OWN_ATTRIBUTES,
    SHARED_ATTRIBUTES,
)
from ardoq_sync.registries import RegistryManager
from ardoq_sync.sync.gated_defaults import GATED_DEFAULTS, ardoq_settings, withheld_attributes
from ardoq_sync.sync.mapper import ArdoqModelMapper
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.flag_keys import FF_CONNECTOR_ENTRA_ID, FF_CONNECTOR_OCI_IDENTITY

NOW = datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc)
TENANCY = "ocid1.tenancy.oc1..tenancy"
ADMIN = "ocid1.user.oc1..admin"
READER = "ocid1.user.oc1..reader"
ADMINISTRATORS = "ocid1.group.oc1..administrators"
READERS = "ocid1.group.oc1..readers"
EVERYONE = "ocid1.group.oc1..everyone"
WORKLOAD = "ocid1.dynamicgroup.oc1..workload"
COMPARTMENT = "ocid1.compartment.oc1..payments"
INSTANCE = "ocid1.instance.oc1.iad.pay"
OTHER_INSTANCE = "ocid1.instance.oc1.iad.other"
FUNCTION = "ocid1.fnfunc.oc1.iad.charge"
BUCKET = "ocid1.bucket.oc1.iad.ledger"
ADMIN_STATEMENT = "ALLOW GROUP Administrators to manage all-resources IN TENANCY"
READER_STATEMENTS = [
    "Allow group ardoq-sync-readonly to inspect all-resources in tenancy",
    "Allow group ardoq-sync-readonly to read instances in tenancy",
    "Allow group ardoq-sync-readonly to read load-balancers in tenancy",
]
FINGERPRINT = "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99"
PUBLIC_KEY = "-----BEGIN PUBLIC KEY-----MIIBIjANBgkq"
TOKEN_VALUE = "TOKENVALUEcGxhY2Vob2xkZXI"
LABEL = "laptop rotation label"
ADDRESS = "ada@example.com"
NEVER_KEPT = (FINGERPRINT, PUBLIC_KEY, TOKEN_VALUE, LABEL, ADDRESS, "example.com", "key_value")
RULE = (
    f"ANY {{instance.id = '{INSTANCE}', "
    f"ALL {{resource.type = 'fnfunc', resource.compartment.id = '{COMPARTMENT}'}}}}"
)
INVENTORY = {
    INSTANCE: COMPARTMENT,
    OTHER_INSTANCE: TENANCY,
    FUNCTION: COMPARTMENT,
    BUCKET: COMPARTMENT,
}


class ServiceError(Exception):
    """An error as the SDK raises one: it carries the HTTP status."""

    def __init__(self, status: int, code: str = "NotAuthorizedOrNotFound") -> None:
        super().__init__(f"{status} {code} for {ADDRESS}")
        self.status = status
        self.code = code


def user(ocid: str, name: str, **more: Any) -> Dict[str, Any]:
    """A user as the listing returned one, with the address it comes with."""
    record: Dict[str, Any] = {
        "id": ocid,
        "compartment_id": TENANCY,
        "name": name,
        "description": LABEL,
        "email": ADDRESS,
        "email_verified": True,
        "identity_provider_id": None,
        "time_created": "2026-12-16T00:39:33.439000+00:00",
        "lifecycle_state": "ACTIVE",
        "freeform_tags": {},
        "defined_tags": {"Oracle-Tags": {"CreatedBy": f"default/{ADDRESS}"}},
        "capabilities": {"can_use_console_password": True, "can_use_api_keys": True},
        "is_mfa_activated": False,
        "last_successful_login_time": None,
    }
    record.update(more)
    return record


def group(ocid: str, name: str, **more: Any) -> Dict[str, Any]:
    record: Dict[str, Any] = {
        "id": ocid,
        "compartment_id": TENANCY,
        "name": name,
        "description": LABEL,
        "time_created": "2026-12-16T00:39:33.312000+00:00",
        "lifecycle_state": "ACTIVE",
        "freeform_tags": {},
        "defined_tags": {},
    }
    record.update(more)
    return record


def dynamic_group(rule: Optional[str] = None, **more: Any) -> Dict[str, Any]:
    """A dynamic group as the listing returned one: without its matching rule."""
    record = group(
        WORKLOAD,
        "payments-workload",
        matching_rule=rule,
        freeform_tags={"ardoq-sync-test": "sample"},
        defined_tags={"Governance": {"Owner": "payments-team", "dog-tag": "APM10001"}},
    )
    record.update(more)
    return record


def policy_record(
    ocid: str, name: str, statements: Sequence[str], where: str = TENANCY
) -> Dict[str, Any]:
    return {
        "id": ocid,
        "compartment_id": where,
        "name": name,
        "statements": list(statements),
        "description": LABEL,
        "time_created": "2026-12-16T00:40:29.379000+00:00",
        "lifecycle_state": "ACTIVE",
        "freeform_tags": {},
        "defined_tags": {},
    }


def api_key(
    created: str = "2026-12-16T00:54:08.456000+00:00", state: str = "ACTIVE"
) -> Dict[str, Any]:
    """An API key with everything the listing sends: its public key, its
    fingerprint and an identifier that ends in the fingerprint."""
    return {
        "key_id": f"{TENANCY}/{ADMIN}/{FINGERPRINT}",
        "key_value": PUBLIC_KEY,
        "fingerprint": FINGERPRINT,
        "user_id": ADMIN,
        "time_created": created,
        "lifecycle_state": state,
        "inactive_status": None,
    }


def auth_token(expires: Optional[str], state: str = "ACTIVE") -> Dict[str, Any]:
    return {
        "id": "ocid1.credential.oc1..token",
        "token": TOKEN_VALUE,
        "description": LABEL,
        "user_id": ADMIN,
        "time_created": "2026-11-01T00:00:00+00:00",
        "time_expires": expires,
        "lifecycle_state": state,
    }


def page(records: Any, next_page: Optional[str] = None) -> SimpleNamespace:
    return SimpleNamespace(data=records, next_page=next_page)


class FakeIdentity:
    """The Identity API, answering as the tenancy did. ``refused`` names the
    operations answered 404; ``credentials_of`` the one user whose credentials
    the reader may list, when it may not list every user's."""

    def __init__(self) -> None:
        self.users = [
            user(
                ADMIN,
                "ada@example.com",
                is_mfa_activated=True,
                last_successful_login_time="2026-12-16T12:45:47.543000+00:00",
            ),
            user(READER, "svc-reader"),
        ]
        self.groups = [
            group(READERS, "ardoq-sync-readonly"),
            group(EVERYONE, "All Domain Users"),
            group(ADMINISTRATORS, "Administrators"),
        ]
        self.dynamic_groups: List[Dict[str, Any]] = []
        self.rules: Dict[str, Optional[str]] = {}
        self.policies: Dict[str, List[Dict[str, Any]]] = {
            TENANCY: [
                policy_record("ocid1.policy.oc1..readers", "readers-policy", READER_STATEMENTS),
                policy_record("ocid1.policy.oc1..admin", "Tenant Admin Policy", [ADMIN_STATEMENT]),
            ]
        }
        self.compartments: List[Dict[str, Any]] = []
        self.members = {ADMINISTRATORS: [ADMIN], READERS: [READER], EVERYONE: []}
        self.domains: List[Dict[str, Any]] = [
            {
                "id": "ocid1.domain.oc1..default",
                "display_name": "Default",
                "type": "DEFAULT",
                "license_type": "free",
                "url": "https://idcs-0000.identity.oraclecloud.com:443",
            }
        ]
        self.credentials: Dict[str, Dict[str, List[Dict[str, Any]]]] = {
            ADMIN: {"list_api_keys": [api_key()]},
            READER: {"list_api_keys": [api_key()]},
        }
        self.regions: List[Dict[str, Any]] = [
            {"region_name": "us-ashburn-1", "status": "READY", "is_home_region": True}
        ]
        self.refused: Dict[str, int] = {}
        self.credentials_of: Optional[str] = None
        self.calls: List[str] = []
        self.requests: List[Dict[str, Any]] = []

    def _answer(self, name: str, records: Any, **request: Any) -> SimpleNamespace:
        self.calls.append(name)
        self.requests.append({"operation": name, **request})
        if name in self.refused:
            raise ServiceError(self.refused[name])
        return page(records)

    def get_tenancy(self, tenancy_id: str) -> SimpleNamespace:
        return self._answer("get_tenancy", {"id": tenancy_id, "name": "contoso"})

    def list_users(self, compartment_id: str, **request: Any) -> SimpleNamespace:
        return self._answer("list_users", self.users, **request)

    def list_groups(self, compartment_id: str, **request: Any) -> SimpleNamespace:
        return self._answer("list_groups", self.groups, **request)

    def list_dynamic_groups(self, compartment_id: str, **request: Any) -> SimpleNamespace:
        return self._answer("list_dynamic_groups", self.dynamic_groups, **request)

    def get_dynamic_group(self, dynamic_group_id: str) -> SimpleNamespace:
        found = next(g for g in self.dynamic_groups if g["id"] == dynamic_group_id)
        return self._answer(
            "get_dynamic_group", {**found, "matching_rule": self.rules.get(dynamic_group_id)}
        )

    def list_policies(self, compartment_id: str, **request: Any) -> SimpleNamespace:
        name = "list_policies" if compartment_id == TENANCY else "list_policies_below"
        return self._answer(name, self.policies.get(compartment_id, []), **request)

    def list_compartments(self, compartment_id: str, **request: Any) -> SimpleNamespace:
        return self._answer("list_compartments", self.compartments, **request)

    def list_user_group_memberships(self, compartment_id: str, **request: Any) -> SimpleNamespace:
        members = self.members.get(request["group_id"], [])
        return self._answer(
            "list_user_group_memberships",
            [{"user_id": member, "group_id": request["group_id"]} for member in members],
            **request,
        )

    def list_region_subscriptions(self, tenancy_id: str, **request: Any) -> SimpleNamespace:
        return self._answer("list_region_subscriptions", self.regions, **request)

    def list_domains(self, compartment_id: str, **request: Any) -> SimpleNamespace:
        return self._answer("list_domains", self.domains, **request)

    def _credentials(self, name: str, user_id: str, **request: Any) -> SimpleNamespace:
        if self.credentials_of is not None and user_id != self.credentials_of:
            self.calls.append(name)
            raise ServiceError(404)
        return self._answer(name, self.credentials.get(user_id, {}).get(name, []), **request)

    def list_api_keys(self, user_id: str, **request: Any) -> SimpleNamespace:
        return self._credentials("list_api_keys", user_id, **request)

    def list_auth_tokens(self, user_id: str, **request: Any) -> SimpleNamespace:
        return self._credentials("list_auth_tokens", user_id, **request)

    def list_customer_secret_keys(self, user_id: str, **request: Any) -> SimpleNamespace:
        return self._credentials("list_customer_secret_keys", user_id, **request)

    def list_o_auth_client_credentials(self, user_id: str, **request: Any) -> SimpleNamespace:
        return self._credentials("list_o_auth_client_credentials", user_id, **request)

    def list_smtp_credentials(self, user_id: str, **request: Any) -> SimpleNamespace:
        return self._credentials("list_smtp_credentials", user_id, **request)

    def list_db_credentials(self, user_id: str, **request: Any) -> SimpleNamespace:
        return self._credentials("list_db_credentials", user_id, **request)


class FakeSearch:
    """Resource Search of one region, answering with the OCID and compartment of
    each resource and, as the live service did, with the names of the types it
    lists, which are not the types an OCID names (a function is
    ``FunctionsFunction`` there and ``fnfunc`` in its OCID)."""

    def __init__(self, resources: Optional[Dict[str, str]] = None) -> None:
        self.resources = INVENTORY if resources is None else resources
        self.types = ["Instance", "Bucket", "FunctionsFunction", "User"]
        self.fails = False
        self.types_fail = False
        self.pages = 1
        self.calls = 0

    def list_resource_types(self, page: Optional[str] = None) -> SimpleNamespace:
        if self.types_fail:
            raise ServiceError(500, "InternalError")
        return SimpleNamespace(
            data=[SimpleNamespace(name=name) for name in self.types], next_page=None
        )

    def search_resources(self, details: Any, page: Optional[str] = None) -> SimpleNamespace:
        self.calls += 1
        if self.fails:
            raise ServiceError(500, "InternalError")
        items = [
            SimpleNamespace(identifier=ocid, compartment_id=compartment)
            for ocid, compartment in self.resources.items()
        ]
        more = self.calls < self.pages
        return SimpleNamespace(
            data=SimpleNamespace(items=items), next_page="next" if more else None
        )


def _same(value: Any) -> Any:
    return value


def connector(
    identity: Optional[FakeIdentity] = None,
    search: Optional[FakeSearch] = None,
    reader: str = READER,
    flags: Any = None,
    searches: Optional[Dict[str, FakeSearch]] = None,
) -> OciIdentityConnector:
    """The source as the reader of the live tenancy: a member of the group the
    policy shows every resource to. ``searches`` gives a region its own search."""
    one = search or FakeSearch()

    def search_for(region: str) -> FakeSearch:
        return (searches or {}).get(region, one)

    return OciIdentityConnector(
        identity or FakeIdentity(),
        search_for,
        TENANCY,
        flags=flags,
        to_dict=_same,
        clock=lambda: NOW,
        reader_id=reader,
    )


def tree(
    identity: Optional[FakeIdentity] = None,
    search: Optional[FakeSearch] = None,
    **more: Any,
) -> Dict[str, ResourceNode]:
    with patch.object(oci_identity, "StructuredSearchDetails", SimpleNamespace):
        nodes = connector(identity, search, **more).fetch_resource_tree()
    return {node.name: node for node in nodes}


def seen(resources: Optional[Dict[str, str]] = None, whole: bool = True) -> facts.Inventory:
    """An inventory from a reader shown, or not, to see every resource."""
    held = INVENTORY if resources is None else resources
    return facts.Inventory(held, frozenset({"instance", "bucket"}), whole)


def grants(*statements: str) -> List[policy.Grant]:
    return list(policy.parse_statements(statements).grants)


class TestStatements(unittest.TestCase):
    def test_a_statement_is_read_by_the_documented_grammar(self) -> None:
        cases: Dict[str, Any] = {
            ADMIN_STATEMENT: (
                policy.GROUP,
                ["Administrators"],
                "manage",
                "all-resources",
                "tenancy",
            ),
            "Allow group A-Admins, B-Admins to use buckets in compartment Projects:A": (
                policy.GROUP,
                ["A-Admins", "B-Admins"],
                "use",
                "buckets",
                "compartment",
            ),
            "Allow group 'Default'/'Ops Team' to read instances in tenancy": (
                policy.GROUP,
                ["Ops Team"],
                "read",
                "instances",
                "tenancy",
            ),
            "Allow dynamic-group payments-workload to read secret-family in compartment id "
            f"{COMPARTMENT} where target.secret.name = 'api'": (
                policy.DYNAMIC_GROUP,
                ["payments-workload"],
                "read",
                "secret-family",
                "compartment",
            ),
            "Allow any-user to inspect users in tenancy": (
                policy.ANY_USER,
                [],
                "inspect",
                "users",
                "tenancy",
            ),
            "allow  any-group\n to inspect groups in tenancy": (
                policy.ANY_GROUP,
                [],
                "inspect",
                "groups",
                "tenancy",
            ),
            "Allow service objectstorage-us-ashburn-1 to manage object-family in tenancy": (
                policy.SERVICE,
                ["objectstorage-us-ashburn-1"],
                "manage",
                "object-family",
                "tenancy",
            ),
            "Endorse group Auditors to read all-resources in any-tenancy": (
                policy.GROUP,
                ["Auditors"],
                "read",
                "all-resources",
                "elsewhere",
            ),
        }
        for statement, expected in cases.items():
            with self.subTest(statement=statement):
                grant = policy.parse_statement(statement, "p")
                assert grant is not None
                found = (
                    grant.kind,
                    [s.name for s in grant.subjects],
                    grant.verb,
                    grant.resource,
                    grant.scope,
                )
                self.assertEqual(found, expected)
                self.assertEqual(grant.policy, "p")

    def test_a_group_is_named_by_its_ocid_or_its_name_in_the_default_domain(self) -> None:
        by_id = grants(f"Allow group id {READERS}, id {EVERYONE} to read buckets in tenancy")[0]
        self.assertTrue(by_id.names(policy.GROUP, "whatever", READERS.upper()))
        self.assertFalse(by_id.names(policy.GROUP, "whatever", ADMINISTRATORS))
        self.assertFalse(by_id.names(policy.DYNAMIC_GROUP, "whatever", READERS))
        by_name = grants("Allow group ADMINISTRATORS to read buckets in tenancy")[0]
        self.assertTrue(by_name.names(policy.GROUP, "Administrators", ADMINISTRATORS))
        default = grants("Allow group 'Default'/'Administrators' to read buckets in tenancy")[0]
        self.assertTrue(default.names(policy.GROUP, "Administrators", ADMINISTRATORS))
        other = grants("Allow group 'Partners'/'Administrators' to read buckets in tenancy")[0]
        self.assertFalse(other.names(policy.GROUP, "Administrators", ADMINISTRATORS))

    def test_another_tenancy_s_group_is_no_group_of_this_one(self) -> None:
        admitted = grants(
            "Admit group Administrators of tenancy Partner to manage all-resources in tenancy"
        )[0]
        self.assertTrue(admitted.foreign)
        self.assertEqual(admitted.level, policy.HIGH)
        self.assertFalse(admitted.names(policy.GROUP, "Administrators", ADMINISTRATORS))
        self.assertFalse(admitted.everyone)

    def test_a_statement_is_classed_by_its_verb_its_resource_and_its_reach(self) -> None:
        cases = {
            "Allow group A to manage all-resources in tenancy": policy.HIGH,
            "Allow group A to use all-resources in tenancy": policy.HIGH,
            "Allow group A to read all-resources in tenancy": policy.BROAD_READ,
            "Allow group A to inspect all-resources in tenancy": policy.STANDARD,
            "Allow group A to manage all-resources in compartment Payments": policy.STANDARD,
            "Allow group A to manage policies in tenancy": policy.HIGH,
            "Allow group A to manage dynamic-groups in tenancy": policy.HIGH,
            "Allow group A to use users in tenancy": policy.STANDARD,
            "Allow group A to manage policies in compartment Payments": policy.STANDARD,
            "Allow group A to manage instance-family in tenancy": policy.STANDARD,
            "Allow group A to {BUCKET_READ, POLICY_CREATE} in tenancy": policy.UNKNOWN,
            "Endorse group A to manage all-resources in any-tenancy": policy.STANDARD,
        }
        for statement, level in cases.items():
            with self.subTest(statement=statement):
                self.assertEqual(grants(statement)[0].level, level)

    def test_a_definition_and_a_denial_grant_nothing_and_anything_else_is_unread(self) -> None:
        parsed = policy.parse_statements(
            [
                "Define tenancy Partner as ocid1.tenancy.oc1..partner",
                "Deny group Interns to manage all-resources in tenancy",
                "deny any-user to manage policies in tenancy where target.policy.type='deny'",
                "Allow group A to read buckets in tenancy",
                "Allow group A to read buckets",
                "Allow group A to read buckets in orbit",
                "Allow wizard A to read buckets in tenancy",
                "Allow group A,, B to read buckets in tenancy",
                "Permit group A to read buckets in tenancy",
                "Allow group A to manage all-resources in tenancy " + "x" * 9000,
            ]
        )
        self.assertEqual((len(parsed.grants), parsed.denies, parsed.unread), (1, 2, 6))
        self.assertIsNone(policy.parse_statement("Deny group A to read buckets in tenancy"))

    def test_changing_users_and_groups_together_controls_every_membership(self) -> None:
        both = grants(
            "Allow group Help to use users in tenancy", "Allow group Help to use groups in tenancy"
        )
        self.assertEqual(policy.membership_control(both), both)
        self.assertEqual(policy.membership_control(both[:1]), [])
        narrow = grants(
            "Allow group Help to use users in tenancy",
            "Allow group Help to use groups in compartment Payments",
            "Allow group Help to inspect groups in tenancy",
        )
        self.assertEqual(policy.membership_control(narrow), [])

    def test_a_statement_is_shown_on_one_line_bounded_and_without_an_address(self) -> None:
        text = policy.shown(
            f"Allow group A to read buckets\n in tenancy where request.user.name = '{ADDRESS}'"
        )
        self.assertEqual(
            text, "Allow group A to read buckets in tenancy where request.user.name = <name>"
        )
        # A longer statement is cut between two words (ADR 0067).
        long = policy.shown("Allow group A to read buckets in tenancy " * 30)
        self.assertEqual(long, "Allow group A to read buckets in tenancy " * 6 + "Allow")
        self.assertEqual(policy.shown("a" * 1000), "")

    def test_a_user_name_is_not_shown_in_whatever_form_the_condition_gives_it(self) -> None:
        start = "Allow group A to read buckets in tenancy where "
        cases = {
            "request.user.name = 'Ada Byron'": "request.user.name = <name>",
            "request.user.name='Ada Byron'": "request.user.name=<name>",
            "target.user.name != /Ada*/": "target.user.name != <name>",
            'request.user.name != "Ada Byron"': "request.user.name != <name>",
            "request.user.name in ('Ada Byron', 'Byron, Ada')": "request.user.name in <name>",
            "request.user.name not in ('Ada Byron')": "request.user.name not in <name>",
            "request.user.name = 'Ada O'Byron'": "request.user.name = <name>",
            "request.user.name = 'Byron, Ada'": "request.user.name = <name>",
            "request.user.name = Ada Byron": "request.user.name = <name>",
            "request.user.name ~ Ada Byron": "request.user.name <name>",
            "request.user.name = 'Ada Byron": "request.user.name = <name>",
            "any {request.user.name = 'Ada Byron', request.user.name=/Ada*/}": (
                "any {request.user.name = <name>, request.user.name=<name>}"
            ),
            "all {request.user.name != \"Ada Byron\", target.bucket.name = 'b'}": (
                "all {request.user.name != <name>, target.bucket.name = 'b'}"
            ),
        }
        for condition, expected in cases.items():
            with self.subTest(condition=condition):
                text = policy.shown(start + condition)
                self.assertEqual(text, start + expected)
                self.assertNotIn("Ada", text)
                self.assertNotIn("Byron", text)

    def test_hiding_a_user_name_is_linear_in_the_length_of_the_statement(self) -> None:
        for piece in ("user.name ", "user.name = '", "user.name in (", "user.name = /", " "):
            with self.subTest(piece=piece):
                started = time.perf_counter()
                policy.shown("where " + piece * policy.MAX_PARSED_LENGTH)
                self.assertLess(time.perf_counter() - started, 1.0)


class TestMatchingRules(unittest.TestCase):
    def admitted(self, rule: str) -> Optional[List[str]]:
        clauses = policy.rule_clauses(rule)
        return None if clauses is None else policy.admitted(clauses, INVENTORY)

    def test_a_rule_that_names_its_resources_is_resolved(self) -> None:
        cases = {
            f"instance.id = '{INSTANCE}'": [INSTANCE],
            f"instance.compartment.id = '{COMPARTMENT}'": [INSTANCE],
            f"Any {{instance.compartment.id = '{COMPARTMENT}', instance.compartment.id = "
            f"'{TENANCY}'}}": [INSTANCE, OTHER_INSTANCE],
            f"All {{instance.id = '{INSTANCE}', instance.compartment.id = '{TENANCY}'}}": [],
            f"resource.id = '{FUNCTION.upper()}'": [FUNCTION],
            f"ALL {{resource.type = 'fnfunc', resource.compartment.id = '{COMPARTMENT}'}}": [
                FUNCTION
            ],
            "resource.type = 'bucket'": [BUCKET],
            RULE: [FUNCTION, INSTANCE],
            "instance.id = 'ocid1.instance.oc1.iad.gone'": [],
        }
        for rule, expected in cases.items():
            with self.subTest(rule=rule):
                self.assertEqual(self.admitted(rule), sorted(expected))

    def test_a_rule_that_cannot_be_resolved_safely_is_not_guessed_at(self) -> None:
        rules = (
            "tag.Governance.dog-tag.value = 'APM10001'",
            "tag.Governance.dog-tag.value",
            f"instance.compartment.id != '{COMPARTMENT}'",
            f"ANY {{instance.id = '{INSTANCE}', tag.department.operations.value = '45'}}",
            f"ALL {{instance.compartment.id = '{COMPARTMENT}', tag.department.operations.value}}",
            f"ALL {{ANY {{instance.id = '{INSTANCE}'}}, instance.compartment.id = '{TENANCY}'}}",
            f"ANY {{ANY {{instance.id = '{INSTANCE}'}}, instance.id = '{OTHER_INSTANCE}'}}",
            # A compartment alone would admit whatever in it can be a principal.
            f"resource.compartment.id = '{COMPARTMENT}'",
            "resource.type = 'instance'",
            f"resource.id = '{INSTANCE}'",
            f"ALL {{instance.id = '{INSTANCE}', resource.type = 'fnfunc'}}",
            f"ALL {{instance.id = '{INSTANCE}', instance.id = '{OTHER_INSTANCE}'}}",
            f"instance.id = {INSTANCE}",
            f"instance.id = '{INSTANCE}' trailing",
            f"ANY {{instance.id = '{INSTANCE}'",
            f"ALL {{instance.id = '{INSTANCE}', ANY {{instance.id = '{INSTANCE}'",
            "instance.id = ''",
            "request.principal.type = /fn*/",
            "",
            "instance.id = 'x'" + " " * 9000 + "x",
        )
        for rule in rules:
            with self.subTest(rule=rule):
                self.assertIsNone(policy.rule_clauses(rule))

    def test_an_ocid_names_its_type(self) -> None:
        self.assertEqual(policy.ocid_type(FUNCTION), "fnfunc")
        self.assertEqual(policy.ocid_type("not-an-ocid"), "")

    def test_rule_fields_say_what_was_resolved_and_what_was_not_read(self) -> None:
        self.assertEqual(
            facts.rule_fields(RULE, seen()),
            {
                "oci_identity_matching_rule": RULE,
                "oci_identity_rule_resolution": facts.RESOLVED,
                "oci_identity_matched_count": 2,
                "oci_identity_matched_resources": [FUNCTION, INSTANCE],
                # Kept whole for the links; it has no field in Ardoq.
                facts.MATCHED_IDS_FIELD: [FUNCTION, INSTANCE],
            },
        )
        empty = facts.rule_fields("instance.id = 'ocid1.instance.oc1.iad.gone'", seen())
        self.assertEqual(empty["oci_identity_matched_count"], 0)
        self.assertNotIn("oci_identity_matched_resources", empty)
        self.assertNotIn(facts.MATCHED_IDS_FIELD, empty)

    def test_the_ocids_kept_for_the_links_are_bounded_and_the_count_is_not(self) -> None:
        many = {f"ocid1.instance.oc1.iad.vm{n:05d}": COMPARTMENT for n in range(2100)}
        fields = facts.rule_fields(f"instance.compartment.id = '{COMPARTMENT}'", seen(many))
        self.assertEqual(fields["oci_identity_matched_count"], 2100)
        self.assertEqual(len(fields[facts.MATCHED_IDS_FIELD]), facts.MAX_MATCHED_IDS)
        # Fifty, and a last entry that says how many are left out.
        self.assertEqual(len(fields["oci_identity_matched_resources"]), 51)
        self.assertEqual(fields["oci_identity_matched_resources"][-1], "... and 2050 more")
        self.assertEqual(
            facts.rule_fields(None, seen()), {"oci_identity_rule_resolution": "Not reported"}
        )
        unread = facts.rule_fields(RULE, None)
        self.assertEqual(unread["oci_identity_rule_resolution"], "Not reported")
        self.assertNotIn("oci_identity_matched_count", unread)
        tagged = facts.rule_fields("tag.a.b.value = 'c'", None)
        self.assertEqual(tagged["oci_identity_rule_resolution"], facts.NOT_RESOLVED)


class TestFacts(unittest.TestCase):
    def test_an_owner_tag_or_a_dog_tag_names_who_answers(self) -> None:
        cases: Tuple[Tuple[Dict[str, Any], str], ...] = (
            ({"freeform_tags": {}, "defined_tags": {}}, "No owner"),
            ({"freeform_tags": {"Owner": ADDRESS}}, "Owned"),
            ({"defined_tags": {"Governance": {"Owner": "team"}, "Bad": "x"}}, "Owned"),
            ({"freeform_tags": {"dog-tag": "APM10001"}, "defined_tags": None}, "Owned"),
            ({"freeform_tags": {"dog-tag": "nonsense"}}, "No owner"),
            # A defined dog-tag of delimiters alone states nothing.
            (
                {
                    "freeform_tags": {"dog-tag": "APM10001"},
                    "defined_tags": {"Governance": {"dog-tag": ","}},
                },
                "Owned",
            ),
            (
                {
                    "freeform_tags": {"dog-tag": "APM10001"},
                    "defined_tags": {"Governance": {"dog-tag": "tbd"}},
                },
                "No owner",
            ),
            ({"defined_tags": {"Oracle-Tags": {"CreatedBy": ADDRESS}}}, "No owner"),
        )
        for record, standing in cases:
            with self.subTest(record=record):
                fields = facts.ownership_fields(record)
                self.assertEqual(fields, {"identity_ownership": standing})
        self.assertEqual(facts.ownership_fields({}), {"identity_ownership": "Not reported"})
        self.assertEqual(facts.tag_sources({}), [])

    def credentials(self, **kinds: Any) -> Dict[str, Any]:
        held: Dict[str, Any] = {kind: [] for kind in facts.EXPIRY_KEYS}
        held.update({kind.replace("_", " "): value for kind, value in kinds.items()})
        return facts.credential_fields(held, NOW)

    def test_a_user_without_credentials_says_so(self) -> None:
        self.assertEqual(
            self.credentials(),
            {
                "identity_credential_count": 0,
                "identity_credential_status": "No credentials",
                "oci_identity_credential_rotation": "No credentials",
            },
        )

    def test_a_listing_that_was_refused_is_not_an_empty_one(self) -> None:
        refused = self.credentials(auth_token=None)
        self.assertEqual(
            refused,
            {
                "identity_credential_status": "Not reported",
                "oci_identity_credential_rotation": "Not reported",
            },
        )
        self.assertEqual(facts.credential_fields({}, NOW), refused)

    def test_only_the_kind_and_the_dates_of_a_credential_are_kept(self) -> None:
        kept = facts.credential_metadata(facts.API_KEY, api_key())
        self.assertEqual(sorted(kept), ["lifecycle_state", "time_created"])
        kept = facts.credential_metadata(facts.AUTH_TOKEN, auth_token("2027-01-01T00:00:00+00:00"))
        self.assertEqual(sorted(kept), ["lifecycle_state", "time_created", "time_expires"])
        fields = facts.credential_fields(
            {
                facts.API_KEY: [api_key()],
                facts.AUTH_TOKEN: [auth_token("2027-06-01T00:00:00+00:00")],
                facts.CUSTOMER_SECRET_KEY: [],
                facts.SMTP_CREDENTIAL: [],
                facts.DB_CREDENTIAL: [],
                facts.OAUTH_CLIENT_CREDENTIAL: [
                    {
                        "expires_on": "2027-03-01T00:00:00+00:00",
                        "lifecycle_state": "ACTIVE",
                        "time_created": datetime(2026, 12, 1, tzinfo=timezone.utc),
                        "name": LABEL,
                    }
                ],
            },
            NOW,
        )
        self.assertEqual(
            fields["identity_credentials"],
            [
                "API key created 2026-12-16 expires never",
                "OAuth client credential created 2026-12-01 expires 2027-03-01",
                "auth token created 2026-11-01 expires 2027-06-01",
            ],
        )
        self.assertEqual(fields["identity_credential_count"], 3)
        self.assertEqual(fields["identity_credential_expires"], "2027-03-01")
        self.assertEqual(fields["identity_credential_status"], "Valid")
        self.assertEqual(fields["oci_identity_oldest_credential"], "2026-11-01")
        self.assertEqual(fields["oci_identity_credential_rotation"], facts.CURRENT)
        for value in NEVER_KEPT:
            self.assertNotIn(value, json.dumps(fields))

    def test_the_next_expiry_decides_the_standing(self) -> None:
        soon = self.credentials(auth_token=[auth_token("2027-01-02T00:00:00+00:00")])
        self.assertEqual(soon["identity_credential_status"], "Expires soon")
        lapsed = self.credentials(auth_token=[auth_token("2026-12-01T00:00:00+00:00")])
        self.assertEqual(lapsed["identity_credential_status"], "Expired")
        self.assertEqual(lapsed["identity_expired_credentials"], 1)
        self.assertEqual(lapsed["identity_credential_expires"], "2026-12-01")
        beside = self.credentials(
            auth_token=[auth_token("2026-12-01T00:00:00+00:00")], API_key=[api_key()]
        )
        self.assertEqual(beside["identity_credential_status"], "Valid")
        self.assertEqual(beside["identity_expired_credentials"], 1)

    def test_an_old_credential_is_due_and_a_deleted_one_is_not_counted(self) -> None:
        old = self.credentials(API_key=[api_key("2026-06-01T00:00:00+00:00")])
        self.assertEqual(old["oci_identity_credential_rotation"], facts.ROTATION_DUE)
        self.assertEqual(old["oci_identity_oldest_credential"], "2026-06-01")
        gone = self.credentials(API_key=[api_key(state="DELETED"), api_key(state="DELETING")])
        self.assertEqual(gone["identity_credential_count"], 0)
        off = self.credentials(API_key=[api_key("2026-01-01T00:00:00+00:00", state="INACTIVE")])
        self.assertEqual(off["oci_identity_inactive_credentials"], 1)
        self.assertEqual(
            off["identity_credentials"], ["API key created 2026-01-01 expires never (inactive)"]
        )
        self.assertEqual(off["oci_identity_credential_rotation"], facts.CURRENT)
        self.assertNotIn("oci_identity_oldest_credential", off)
        undated = self.credentials(API_key=[api_key(created="not a date")])
        self.assertEqual(undated["identity_credentials"], ["API key expires never"])
        self.assertEqual(undated["oci_identity_credential_rotation"], "Not reported")

    def test_a_console_user_says_whether_it_has_a_second_factor(self) -> None:
        cases = (
            (user(ADMIN, "a", is_mfa_activated=True), facts.MFA_ENABLED),
            (user(ADMIN, "a"), facts.NO_MFA),
            (user(ADMIN, "a", capabilities={"can_use_console_password": False}), "Not applicable"),
            (user(ADMIN, "a", identity_provider_id="ocid1.saml2idp.oc1..x"), "Not reported"),
            (user(ADMIN, "a", is_mfa_activated=None), "Not reported"),
            (user(ADMIN, "a", capabilities=None), "Not reported"),
        )
        for record, expected in cases:
            with self.subTest(expected=expected):
                self.assertEqual(facts.mfa_fields(record), {"oci_identity_mfa": expected})

    def test_sign_in_activity(self) -> None:
        recent = user(ADMIN, "a", last_successful_login_time="2026-12-16T12:45:47+00:00")
        self.assertEqual(
            facts.sign_in_fields(recent, NOW),
            {"identity_last_used": "2026-12-16", "identity_activity": "Active"},
        )
        stale = user(ADMIN, "a", last_successful_login_time="2026-06-01T00:00:00")
        self.assertEqual(facts.sign_in_fields(stale, NOW)["identity_activity"], "Unused")
        self.assertEqual(
            facts.sign_in_fields(user(ADMIN, "a"), NOW),
            {"identity_activity": "No sign-in recorded"},
        )
        # A read in which no user carries a day cannot tell "never" from "not kept".
        self.assertEqual(
            facts.sign_in_fields(user(ADMIN, "a"), NOW, dated=False),
            {"identity_activity": "Not reported"},
        )

    def test_privilege_names_its_reasons_in_entra_id_s_words(self) -> None:
        high = facts.privilege_fields(grants(ADMIN_STATEMENT, *READER_STATEMENTS))
        self.assertEqual(high["identity_privilege"], "High privilege")
        self.assertEqual(high["identity_high_privilege"], [ADMIN_STATEMENT])
        self.assertEqual(high["identity_permission_count"], 4)
        self.assertEqual(
            facts.privilege_fields(grants(*READER_STATEMENTS))["identity_privilege"], "Standard"
        )
        broad = facts.privilege_fields(grants("Allow group A to read all-resources in tenancy"))
        self.assertEqual(broad["identity_privilege"], "Broad read")
        self.assertEqual(
            facts.privilege_fields([]),
            {"identity_permission_count": 0, "identity_privilege": "No permissions"},
        )

    def test_what_was_not_read_is_not_reported_unless_something_found_is_high(self) -> None:
        self.assertEqual(facts.privilege_fields(None), {"identity_privilege": "Not reported"})
        partial = facts.privilege_fields(grants(*READER_STATEMENTS), whole=False)
        self.assertEqual(partial["identity_privilege"], "Not reported")
        self.assertEqual(
            facts.privilege_fields(grants(ADMIN_STATEMENT), whole=False)["identity_privilege"],
            "High privilege",
        )
        listed = facts.privilege_fields(grants("Allow group A to {POLICY_CREATE} in tenancy"))
        self.assertEqual(listed["identity_privilege"], "Not reported")

    def test_two_statements_one_holder_holds_together_are_high(self) -> None:
        both = grants(
            "Allow group Help to use users in tenancy",
            "Allow group Help to use groups in tenancy",
        )
        held = facts.privilege_fields(both)
        self.assertEqual(held["identity_privilege"], "High privilege")
        self.assertEqual(len(held["identity_high_privilege"]), 2)
        pair = grants(
            "Allow group Help to use users in tenancy", "Allow group Desk to use groups in tenancy"
        )
        self.assertEqual(
            facts.privilege_fields(pair, one_holder=False)["identity_privilege"], "Standard"
        )

    def test_values_that_are_not_what_they_should_be_are_empty(self) -> None:
        self.assertEqual(facts.text_of(7), "")
        self.assertIsNone(facts.moment_of("yesterday"))
        self.assertIsNone(facts.moment_of(None))
        self.assertEqual(facts.common_fields({}), {})


class TestReading(unittest.TestCase):
    def reader(self, answer: Callable[..., Any]) -> Any:
        self.source = connector()

        def listing(*args: Any, **kwargs: Any) -> List[Dict[str, Any]]:
            return self.source._listing(  # pyright: ignore[reportPrivateUsage]
                "users", answer, *args, **kwargs
            )

        return listing

    def test_every_page_is_asked_for_by_the_token_of_the_one_before(self) -> None:
        answers = [
            page([{"id": "a"}], "t1"),
            page([{"id": "b"}, "junk"], "t2"),
            page([{"id": "c"}]),
        ]
        call = MagicMock(side_effect=answers)
        records = self.reader(call)(TENANCY, lifecycle_state="ACTIVE")
        self.assertEqual([r["id"] for r in records], ["a", "b", "c"])
        self.assertEqual(
            [c.kwargs for c in call.call_args_list],
            [
                {"lifecycle_state": "ACTIVE", "limit": 100},
                {"lifecycle_state": "ACTIVE", "limit": 100, "page": "t1"},
                {"lifecycle_state": "ACTIVE", "limit": 100, "page": "t2"},
            ],
        )

    def test_a_listing_that_has_no_pages_is_asked_once_without_a_limit(self) -> None:
        call = MagicMock(return_value=page([{"id": "a"}], "ignored"))
        self.assertEqual(self.reader(call)(ADMIN, paged=False), [{"id": "a"}])
        call.assert_called_once_with(ADMIN)

    def test_a_listing_that_never_ends_or_holds_too_much_is_refused(self) -> None:
        with patch.object(oci_identity, "MAX_PAGES", 3):
            endless = MagicMock(return_value=page([{"id": "a"}], "again"))
            with self.assertRaisesRegex(APIError, "more than 3 pages"):
                self.reader(endless)(TENANCY)
            self.assertEqual(endless.call_count, 3)
            exact = MagicMock(side_effect=[page([], "1"), page([], "2"), page([{"id": "z"}])])
            self.assertEqual(self.reader(exact)(TENANCY), [{"id": "z"}])
        with patch.object(oci_identity, "MAX_RECORDS", 2):
            with self.assertRaisesRegex(APIError, "more than 2 users"):
                self.reader(MagicMock(return_value=page([{"id": n} for n in "abc"])))(TENANCY)

    def test_an_answer_that_is_no_list_fails(self) -> None:
        with self.assertRaisesRegex(APIError, "no list of users"):
            self.reader(MagicMock(return_value=page({"id": "a"})))(TENANCY)

    def test_a_refusal_is_told_from_a_failure(self) -> None:
        for status in (401, 403, 404):
            with self.subTest(status=status):
                with self.assertRaises(oci_identity._Refused):  # pyright: ignore[reportPrivateUsage]
                    self.reader(MagicMock(side_effect=ServiceError(status)))(TENANCY)
        for error in (
            ServiceError(500),
            ServiceError(429),
            TimeoutError("slow"),
            ServiceError(True),
        ):
            with self.subTest(error=error):
                with self.assertLogs(level=logging.ERROR) as logs:
                    with self.assertRaises(APIError) as raised:
                        self.reader(MagicMock(side_effect=error))(TENANCY)
                self.assertNotIn(ADDRESS, str(raised.exception) + "".join(logs.output))

    def test_users_and_groups_are_read_whole_or_the_source_fails(self) -> None:
        for operation in ("list_users", "list_groups"):
            with self.subTest(operation=operation):
                identity = FakeIdentity()
                identity.refused[operation] = 404
                with self.assertRaisesRegex(APIError, r"may not list \w+ \(status 404\)"):
                    tree(identity)

    def test_the_source_is_a_model_tree_in_the_identity_workspace(self) -> None:
        source = connector()
        self.assertEqual(source.fetch_data(), [])
        self.assertEqual(source.source_name, "OCIIdentity")


class TestTree(unittest.TestCase):
    def test_the_tree_is_the_tenancy_and_its_identities_as_the_live_read_gave_it(self) -> None:
        nodes = tree()
        self.assertEqual(
            {name: node.resource_type for name, node in nodes.items()},
            {
                "contoso": "OciIdentityTenancy",
                "Default": "OciIdentityDomain",
                "ada": "OciUser",
                "svc-reader": "OciUser",
                "ardoq-sync-readonly": "OciGroup",
                "readers-policy": "OciPolicy",
                "All Domain Users": "OciGroup",
                "Administrators": "OciGroup",
                "Tenant Admin Policy": "OciPolicy",
            },
        )
        root = nodes["contoso"]
        self.assertEqual((root.depth, root.parent_id), (0, None))
        for node in nodes.values():
            if node is not root:
                self.assertEqual((node.depth, node.parent_id), (1, root.id))
            key = f"OCIIdentity_{node.resource_type}_{node.depth}"
            self.assertIn(key, DEFAULT_TYPE_REGISTRY)

    def test_each_identity_says_its_kind_in_the_one_list_every_cloud_shares(self) -> None:
        with patch.object(oci_identity, "StructuredSearchDetails", SimpleNamespace):
            nodes = connector().fetch_resource_tree()
        kinds = {
            "OciUser": "OCI user",
            "OciGroup": "OCI group",
            "OciDynamicGroup": "OCI dynamic group",
            "OciPolicy": "OCI policy",
        }
        seen: Set[str] = set()
        for node in nodes:
            kind = node.extra_fields.get("identity_kind")
            # The tenancy and an identity domain hold identities and are none.
            self.assertEqual(kind, kinds.get(node.resource_type), node.id)
            if kind is not None:
                self.assertIn(kind, IDENTITY_KINDS)
                seen.add(kind)
        self.assertLessEqual({"OCI user", "OCI group", "OCI policy"}, seen)
        self.assertLessEqual(set(kinds.values()), set(IDENTITY_KINDS))
        self.assertEqual(len(set(IDENTITY_KINDS)), len(IDENTITY_KINDS))

    def test_a_user_carries_what_an_architect_acts_on(self) -> None:
        with patch.object(oci_identity, "StructuredSearchDetails", SimpleNamespace):
            nodes = connector().fetch_resource_tree()
        by_id = {node.id: node for node in nodes}
        admin = by_id[f"ociidentity-user-{ADMIN}"]
        self.assertEqual(admin.name, "ada")
        self.assertEqual(admin.connections, [f"ociidentity-group-{ADMINISTRATORS}"])
        # A group she is a member of is no grant: nothing this source reads is
        # one, and no record of it states any.
        for node in nodes:
            self.assertNotIn("access_grants", node.extra_fields, node.id)
        self.assertEqual(
            admin.extra_fields,
            {
                "oci_id": ADMIN,
                "identity_kind": "OCI user",
                "identity_created": "2026-12-16",
                "identity_enabled": True,
                "oci_identity_mfa": "MFA enabled",
                "identity_last_used": "2026-12-16",
                "identity_activity": "Active",
                "identity_credential_count": 1,
                "identity_credentials": ["API key created 2026-12-16 expires never"],
                "oci_identity_inactive_credentials": 0,
                "identity_expired_credentials": 0,
                "identity_credential_status": "Valid",
                "oci_identity_oldest_credential": "2026-12-16",
                "oci_identity_credential_rotation": "Current",
                "identity_permission_count": 1,
                "identity_permissions": [ADMIN_STATEMENT],
                "identity_privilege": "High privilege",
                "identity_high_privilege": [ADMIN_STATEMENT],
                "oci_identity_groups": ["Administrators"],
                "identity_ownership": "No owner",
            },
        )
        reader = by_id[f"ociidentity-user-{READER}"]
        self.assertEqual(reader.extra_fields["oci_identity_mfa"], "MFA not activated")
        self.assertEqual(reader.extra_fields["identity_activity"], "No sign-in recorded")
        self.assertEqual(reader.extra_fields["identity_privilege"], "Standard")
        self.assertEqual(reader.extra_fields["identity_permission_count"], 3)

    def test_a_group_and_a_policy_carry_what_the_statements_grant(self) -> None:
        nodes = tree()
        administrators = nodes["Administrators"].extra_fields
        self.assertEqual(administrators["identity_privilege"], "High privilege")
        self.assertEqual(administrators["oci_identity_member_count"], 1)
        everyone = nodes["All Domain Users"].extra_fields
        self.assertEqual(everyone["identity_privilege"], "No permissions")
        self.assertEqual(everyone["oci_identity_member_count"], 0)
        admin_policy = nodes["Tenant Admin Policy"]
        self.assertEqual(admin_policy.extra_fields["identity_privilege"], "High privilege")
        self.assertEqual(admin_policy.extra_fields["oci_identity_compartment"], "Tenancy root")
        self.assertEqual(admin_policy.extra_fields["identity_permissions"], [ADMIN_STATEMENT])
        self.assertEqual(admin_policy.connections, [f"ociidentity-group-{ADMINISTRATORS}"])
        # The group a policy names is its subject, not something it may reach.
        for node in nodes.values():
            self.assertNotIn("access_grants", node.extra_fields, node.id)

    def test_every_key_a_node_carries_has_a_field_in_ardoq(self) -> None:
        identity = FakeIdentity()
        identity.credentials[ADMIN]["list_auth_tokens"] = [auth_token("2027-01-01T00:00:00+00:00")]
        identity.dynamic_groups = [dynamic_group()]
        identity.rules[WORKLOAD] = RULE
        written = {key for node in tree(identity).values() for key in node.extra_fields}
        unmapped = {key for key in written if key not in DEFAULT_ATTRIBUTE_REGISTRY}
        # The OCID and the dog-tag's other forms reach the catalogue alone.
        # So do the two the links read: the OCIDs a rule admits, whole, and
        # whether the dynamic groups were listed; and whether names are hidden
        # and which resource type is a person, which the rename in place reads.
        self.assertEqual(
            unmapped,
            {
                "identity_names_hidden",
                "identity_person_types",
                "oci_id",
                "dog_tag_raw",
                "dog_tag_apm_all",
                facts.MATCHED_IDS_FIELD,
                facts.DYNAMIC_GROUPS_READ_FIELD,
            },
        )
        self.assertLessEqual(written - unmapped - {"dog_tag_apm"}, set(OCI_IDENTITY_ATTRIBUTES))
        self.assertEqual(set(SHARED_ATTRIBUTES) - written, set())
        # The two the run adds once the OCI tree is pushed are not the connector's.
        self.assertEqual(
            set(OCI_IDENTITY_OWN_ATTRIBUTES) - written,
            {"oci_identity_resource_link_status", "oci_identity_resource_applications"},
        )

    def test_two_reads_give_the_same_tree_and_nothing_secret(self) -> None:
        identity = FakeIdentity()
        identity.credentials[ADMIN]["list_auth_tokens"] = [auth_token("2027-01-01T00:00:00+00:00")]
        identity.dynamic_groups = [dynamic_group()]
        identity.rules[WORKLOAD] = RULE
        with self.assertLogs(level=logging.INFO) as logs:
            first = list(tree(identity).values())
            identity.users.reverse()
            identity.groups.reverse()
            second = list(tree(identity).values())
        self.assertEqual(first, second)
        self.assertEqual(len({node.id for node in first}), len(first))
        text = json.dumps([vars(node) for node in first], default=str) + "".join(logs.output)
        for value in NEVER_KEPT:
            self.assertNotIn(value, text)
        self.assertFalse(
            [name for name in identity.calls if not name.startswith(("list_", "get_"))]
        )

    def test_a_dynamic_group_s_rule_is_read_by_itself_and_resolved(self) -> None:
        identity = FakeIdentity()
        identity.dynamic_groups = [dynamic_group()]
        identity.rules[WORKLOAD] = RULE
        identity.policies[TENANCY].append(
            policy_record(
                "ocid1.policy.oc1..workload",
                "workload",
                ["Allow dynamic-group payments-workload to read all-resources in tenancy"],
            )
        )
        nodes = tree(identity)
        workload = nodes["payments-workload"]
        self.assertEqual(workload.resource_type, "OciDynamicGroup")
        self.assertEqual(identity.calls.count("get_dynamic_group"), 1)
        fields = workload.extra_fields
        self.assertEqual(fields["oci_identity_rule_resolution"], "Resolved")
        self.assertEqual(fields["oci_identity_matched_resources"], [FUNCTION, INSTANCE])
        self.assertEqual(fields["identity_privilege"], "Broad read")
        self.assertEqual(fields["identity_credential_status"], "Managed by Oracle Cloud")
        self.assertEqual(fields["identity_activity"], "Not reported")
        self.assertEqual(fields["identity_ownership"], "Owned")
        self.assertEqual(fields["dog_tag_apm"], "APM10001")
        self.assertNotIn("payments-team", json.dumps(fields))
        self.assertEqual(nodes["workload"].connections, [f"ociidentity-dynamic-group-{WORKLOAD}"])

    def test_the_tenancy_says_whether_the_dynamic_groups_were_listed(self) -> None:
        identity = FakeIdentity()
        root = next(n for n in tree(identity).values() if n.resource_type == "OciIdentityTenancy")
        self.assertIs(root.extra_fields[facts.DYNAMIC_GROUPS_READ_FIELD], True)
        identity.refused["list_dynamic_groups"] = 404
        with self.assertLogs(level=logging.WARNING):
            nodes = tree(identity)
        root = next(n for n in nodes.values() if n.resource_type == "OciIdentityTenancy")
        # A listing that was refused is not a tenancy without dynamic groups.
        self.assertIs(root.extra_fields[facts.DYNAMIC_GROUPS_READ_FIELD], False)

    def test_a_rule_the_listing_holds_is_not_asked_for_again(self) -> None:
        identity = FakeIdentity()
        identity.dynamic_groups = [dynamic_group(RULE)]
        fields = tree(identity)["payments-workload"].extra_fields
        self.assertEqual(fields["oci_identity_matched_count"], 2)
        self.assertNotIn("get_dynamic_group", identity.calls)

    def test_a_rule_or_an_inventory_that_cannot_be_read_is_not_reported(self) -> None:
        identity = FakeIdentity()
        identity.dynamic_groups = [dynamic_group()]
        identity.rules[WORKLOAD] = RULE
        identity.refused["get_dynamic_group"] = 404
        with self.assertLogs(level=logging.WARNING) as logs:
            fields = tree(identity)["payments-workload"].extra_fields
        self.assertEqual(fields["oci_identity_rule_resolution"], "Not reported")
        self.assertNotIn("oci_identity_matching_rule", fields)
        self.assertIn("matching rules of dynamic groups are not reported", "".join(logs.output))
        identity.refused.clear()
        for search in (self.failing(), self.endless()):
            with self.assertLogs(level=logging.WARNING) as logs:
                fields = tree(identity, search)["payments-workload"].extra_fields
            self.assertEqual(fields["oci_identity_rule_resolution"], "Not reported")
            self.assertEqual(fields["oci_identity_matching_rule"], RULE)
            self.assertNotIn(ADDRESS, "".join(logs.output))
        source = connector(identity, FakeSearch())
        source._search_for = None  # pyright: ignore[reportPrivateUsage]
        self.assertIsNone(source._inventory())  # pyright: ignore[reportPrivateUsage]
        identity.refused["get_dynamic_group"] = 500
        with self.assertRaisesRegex(APIError, "could not read a dynamic group"):
            tree(identity)

    def failing(self) -> FakeSearch:
        search = FakeSearch()
        search.fails = True
        return search

    def endless(self) -> FakeSearch:
        search = FakeSearch()
        search.pages = 10**6
        self.enterContext(patch.object(oci_identity, "MAX_PAGES", 3))
        return search

    def test_the_inventory_is_read_through_every_page_and_only_for_a_dynamic_group(self) -> None:
        search = FakeSearch()
        tree(search=search)
        self.assertEqual(search.calls, 0)
        identity = FakeIdentity()
        identity.dynamic_groups = [dynamic_group(RULE)]
        search.pages = 3
        tree(identity, search)
        self.assertEqual(search.calls, 3)

    def test_a_dynamic_group_beyond_the_bound_says_its_rule_is_not_reported(self) -> None:
        identity = FakeIdentity()
        second = dynamic_group(id="ocid1.dynamicgroup.oc1..zzz", name="later")
        identity.dynamic_groups = [dynamic_group(), second]
        identity.rules = {WORKLOAD: RULE, second["id"]: RULE}
        with patch.object(oci_identity, "MAX_DYNAMIC_GROUPS", 1):
            nodes = tree(identity)
        self.assertEqual(identity.calls.count("get_dynamic_group"), 1)
        self.assertEqual(
            nodes["later"].extra_fields["oci_identity_rule_resolution"], "Not reported"
        )

    def test_the_reader_s_own_view_says_not_reported_of_what_it_is_refused(self) -> None:
        # With inspect alone the reader lists its own credentials and is answered
        # 404 for every other user's, as it was live.
        identity = FakeIdentity()
        identity.credentials_of = READER
        with self.assertLogs(level=logging.WARNING) as logs:
            nodes = tree(identity)
        warnings = [line for line in logs.output if "WARNING" in line]
        self.assertEqual(len(warnings), 1)
        self.assertIn("the credentials of 1 of 2 users are not reported (1 refused", warnings[0])
        admin = nodes["ada"].extra_fields
        self.assertEqual(admin["identity_credential_status"], "Not reported")
        self.assertEqual(admin["oci_identity_credential_rotation"], "Not reported")
        self.assertNotIn("identity_credential_count", admin)
        self.assertEqual(admin["identity_privilege"], "High privilege")
        self.assertEqual(admin["oci_identity_mfa"], "MFA enabled")
        own = nodes["svc-reader"].extra_fields
        self.assertEqual(own["identity_credential_status"], "Valid")

    def test_users_beyond_the_bound_say_their_credentials_are_not_reported(self) -> None:
        identity = FakeIdentity()
        with patch.object(oci_identity, "MAX_CREDENTIAL_USERS", 1):
            with self.assertLogs(level=logging.WARNING) as logs:
                nodes = tree(identity)
        self.assertIn("(0 refused, 1 beyond the bound)", "".join(logs.output))
        self.assertEqual(identity.calls.count("list_api_keys"), 1)
        statuses = sorted(
            n.extra_fields["identity_credential_status"]
            for n in nodes.values()
            if n.resource_type == "OciUser"
        )
        self.assertEqual(statuses, ["Not reported", "Valid"])

    def test_policies_that_cannot_be_read_leave_privilege_not_reported(self) -> None:
        identity = FakeIdentity()
        identity.refused["list_policies"] = 404
        with self.assertLogs(level=logging.WARNING) as logs:
            nodes = tree(identity)
        self.assertEqual(sum("policies are not reported" in line for line in logs.output), 1)
        self.assertNotIn("list_compartments", identity.calls)
        self.assertFalse([n for n in nodes.values() if n.resource_type == "OciPolicy"])
        for name in ("ada", "Administrators", "All Domain Users"):
            fields = nodes[name].extra_fields
            self.assertEqual(fields["identity_privilege"], "Not reported")
            self.assertNotIn("identity_permission_count", fields)

    def test_policies_read_in_part_report_only_what_is_high(self) -> None:
        cases: Dict[str, Callable[[FakeIdentity], None]] = {
            "compartments refused": lambda f: f.refused.update(list_compartments=403),
            "a compartment refused": lambda f: f.refused.update(list_policies_below=404),
            "a statement unread": lambda f: f.policies[TENANCY].append(
                policy_record("ocid1.policy.oc1..odd", "odd", ["Permit everything"])
            ),
        }
        last: Dict[str, ResourceNode] = {}
        for case, change in cases.items():
            with self.subTest(case=case):
                identity = FakeIdentity()
                identity.compartments = [{"id": COMPARTMENT, "name": "Payments"}]
                change(identity)
                nodes = tree(identity)
                last = nodes
                self.assertEqual(
                    nodes["Administrators"].extra_fields["identity_privilege"], "High privilege"
                )
                self.assertEqual(
                    nodes["All Domain Users"].extra_fields["identity_privilege"], "Not reported"
                )
                self.assertEqual(
                    nodes["readers-policy"].extra_fields["identity_privilege"], "Standard"
                )
        self.assertEqual(last["odd"].extra_fields["identity_privilege"], "Not reported")
        self.assertEqual(last["odd"].extra_fields["identity_permission_count"], 1)

    def test_a_compartment_s_policies_are_read_and_named_by_the_compartment(self) -> None:
        identity = FakeIdentity()
        identity.compartments = [{"id": COMPARTMENT, "name": "Payments"}, {"name": "no id"}]
        identity.policies[COMPARTMENT] = [
            policy_record(
                "ocid1.policy.oc1..pay",
                "payments-admins",
                [
                    "Allow group Administrators to manage all-resources in compartment Payments",
                    "Allow any-user to inspect compartments in tenancy",
                ],
                COMPARTMENT,
            )
        ]
        nodes = tree(identity)
        payments = nodes["payments-admins"].extra_fields
        self.assertEqual(payments["oci_identity_compartment"], "Payments")
        self.assertEqual(payments["identity_privilege"], "Standard")
        request = next(r for r in identity.requests if r["operation"] == "list_compartments")
        self.assertEqual(
            (request["compartment_id_in_subtree"], request["access_level"]), (True, "ANY")
        )
        # What everyone is granted, every identity holds.
        self.assertEqual(nodes["All Domain Users"].extra_fields["identity_permission_count"], 1)
        self.assertEqual(nodes["All Domain Users"].extra_fields["identity_privilege"], "Standard")
        self.assertEqual(nodes["Administrators"].extra_fields["identity_permission_count"], 3)
        with patch.object(oci_identity, "MAX_COMPARTMENTS", 0):
            with self.assertLogs(level=logging.WARNING) as logs:
                nodes = tree(identity)
        self.assertIn("policies are read in 0 of 1 compartments", "".join(logs.output))
        self.assertEqual(
            nodes["All Domain Users"].extra_fields["identity_privilege"], "Not reported"
        )

    def test_memberships_that_cannot_be_read_leave_a_user_s_privilege_not_reported(self) -> None:
        identity = FakeIdentity()
        identity.refused["list_user_group_memberships"] = 404
        nodes = tree(identity)
        admin = nodes["ada"]
        self.assertEqual(admin.extra_fields["identity_privilege"], "Not reported")
        self.assertNotIn("oci_identity_groups", admin.extra_fields)
        self.assertEqual(admin.connections, [])
        administrators = nodes["Administrators"].extra_fields
        self.assertEqual(administrators["identity_privilege"], "High privilege")
        self.assertNotIn("oci_identity_member_count", administrators)

    def test_a_domain_other_than_the_default_says_its_identities_are_not_reported(self) -> None:
        identity = FakeIdentity()
        identity.domains.append(
            {"id": "ocid1.domain.oc1..partners", "display_name": "Partners", "type": "SECONDARY"}
        )
        nodes = tree(identity)
        self.assertEqual(
            nodes["Default"].extra_fields,
            {
                "oci_id": "ocid1.domain.oc1..default",
                "oci_identity_coverage": "Read",
                "oci_identity_domain_type": "Default",
                "oci_identity_domain_license": "free",
            },
        )
        partners = nodes["Partners"].extra_fields
        self.assertEqual(partners["oci_identity_coverage"], "Not reported")
        self.assertEqual(partners["oci_identity_domain_type"], "Secondary")
        self.assertNotIn("idcs-", json.dumps([vars(n) for n in nodes.values()], default=str))

    def test_what_the_tenancy_does_not_offer_never_fails_the_run(self) -> None:
        identity = FakeIdentity()
        for operation in ("list_domains", "list_dynamic_groups", "get_tenancy"):
            identity.refused[operation] = 404
        with self.assertLogs(level=logging.WARNING) as logs:
            nodes = tree(identity)
        self.assertEqual(sum("WARNING" in line for line in logs.output), 3)
        self.assertIn("OCI tenancy", nodes)
        self.assertNotIn("Default", nodes)
        identity.refused["get_tenancy"] = 500
        with self.assertRaisesRegex(APIError, "could not read the tenancy"):
            tree(identity)

    def test_a_record_without_an_ocid_is_left_out(self) -> None:
        identity = FakeIdentity()
        identity.groups.append(group("", "nameless"))
        self.assertNotIn("nameless", tree(identity))


class _Signer:
    def __init__(self, **arguments: Any) -> None:
        self.arguments = arguments


class _Client:
    def __init__(self, **options: Any) -> None:
        self.options = options
        self.base_client = SimpleNamespace(session=MagicMock())


class TestCreation(ConfigSandbox):
    SETTINGS = {
        "OCI_CONFIG_TENANCY": TENANCY,
        "OCI_CONFIG_USER": READER,
        "OCI_CONFIG_FINGERPRINT": FINGERPRINT,
        "OCI_CONFIG_REGION": "us-ashburn-1",
        "OCI_CONFIG_KEY_CONTENT": "key-content",
    }

    def create(
        self,
        settings: Optional[Dict[str, str]] = None,
        flag: bool = True,
        workspace: Optional[str] = "ws-identity",
        **sdk: Any,
    ) -> Any:
        Config.IDENTITY_ARDOQ_WORKSPACE_ID = workspace
        held = self.SETTINGS if settings is None else settings
        names: Dict[str, Any] = {
            "oci": SimpleNamespace(retry=SimpleNamespace(DEFAULT_RETRY_STRATEGY="retry")),
            "OciIdentityClient": _Client,
            "OciSearchClient": _Client,
            "OciSigner": _Signer,
            "oci_util": SimpleNamespace(to_dict=_same),
            **sdk,
        }

        def setting(name: str, default: Optional[str] = None) -> Optional[str]:
            return held.get(name, default)

        with (
            patch.multiple(oci_identity, **names),
            patch.object(EngineSettings, "get", side_effect=setting),
        ):
            return OciIdentityConnector.create(FakeFlags(**{FF_CONNECTOR_OCI_IDENTITY: flag}))

    def test_the_source_is_built_with_the_oci_source_s_key_a_timeout_and_retries(self) -> None:
        created = self.create()
        self.assertIsInstance(created, OciIdentityConnector)
        self.assertEqual(created.get_ardoq_workspace_id(), "ws-identity")
        options = created.client.options
        self.assertEqual(options["timeout"], (10.0, 60.0))
        self.assertEqual(options["retry_strategy"], "retry")
        self.assertEqual(options["config"]["key_content"], "key-content")
        self.assertNotIn("key_file", options["config"])
        signer = options["signer"].arguments
        self.assertIsNone(signer["private_key_file_location"])
        self.assertIsNone(signer["pass_phrase"])
        self.assertEqual(signer["private_key_content"], "key-content")
        self.assertEqual(created._reader_id, READER)
        # One search client for each region, signed as the identity client is.
        search = created._search_for("eu-frankfurt-1")
        self.assertIs(search.options["signer"], options["signer"])
        self.assertEqual(search.options["config"]["region"], "eu-frankfurt-1")
        self.assertEqual(options["config"]["region"], "us-ashburn-1")
        created._search_clients["eu-frankfurt-1"] = search
        # A client is built for a region's name and for nothing else.
        for unsafe in ("evil.example.com/", "eu-frankfurt-1.example.com", "", "EU"):
            with self.subTest(unsafe=unsafe), self.assertRaises(ValueError):
                created._search_for(unsafe)
        created.close()
        created.client.base_client.session.close.assert_called_once_with()
        search.base_client.session.close.assert_called_once_with()

    def test_the_flag_the_workspace_the_tenancy_and_the_key_are_each_needed(self) -> None:
        self.assertIsNone(self.create(flag=False))
        self.assertIsNone(self.create(workspace=None))
        for absent in ("OCI_CONFIG_TENANCY", "OCI_CONFIG_KEY_CONTENT"):
            with self.subTest(absent=absent):
                settings = {k: v for k, v in self.SETTINGS.items() if k != absent}
                self.assertIsNone(self.create(settings))

    def test_without_the_sdk_the_source_is_skipped_with_a_warning(self) -> None:
        for missing in ("oci", "OciIdentityClient", "OciSigner", "oci_util"):
            with self.subTest(missing=missing):
                with self.assertLogs(level=logging.WARNING) as logs:
                    absent: Dict[str, Any] = {missing: None}
                    self.assertIsNone(self.create(**absent))
                self.assertIn("SDK is not installed", "".join(logs.output))

    def test_an_sdk_without_search_or_a_retry_strategy_still_builds_the_source(self) -> None:
        created = self.create(oci=SimpleNamespace(), OciSearchClient=None)
        self.assertIsNone(created._search_for)
        self.assertNotIn("retry_strategy", created.client.options)
        created.close()

    def test_the_flag_is_off_unless_set(self) -> None:
        Config.IDENTITY_ARDOQ_WORKSPACE_ID = "ws-identity"
        self.assertIsNone(OciIdentityConnector.create(FakeFlags()))


class TestGate(unittest.TestCase):
    FIELDS = {DEFAULT_ATTRIBUTE_REGISTRY[name] for name in OCI_IDENTITY_ATTRIBUTES}
    OWN_FIELDS = {DEFAULT_ATTRIBUTE_REGISTRY[name] for name in OCI_IDENTITY_OWN_ATTRIBUTES}

    def settings(self) -> EngineSettings:
        registry, defaults = RegistryManager.merged_attributes({})
        return EngineSettings(attribute_registry=registry, attribute_registry_defaults=defaults)

    def owned(self, settings: EngineSettings) -> Set[str]:
        mapper = ArdoqModelMapper
        return mapper.owned_fields(settings) | mapper.default_owned_fields("OCIIdentity", settings)

    def test_with_the_flag_off_the_sync_owns_none_of_the_source_s_fields(self) -> None:
        self.assertIn((FF_CONNECTOR_OCI_IDENTITY, OCI_IDENTITY_ATTRIBUTES), GATED_DEFAULTS)
        self.assertEqual((len(self.OWN_FIELDS), len(self.FIELDS)), (16, 31))
        full = self.settings()
        self.assertLessEqual(self.FIELDS, self.owned(full))
        off = ardoq_settings(FakeFlags(), full)
        self.assertEqual(self.owned(off) & self.FIELDS, set())
        self.assertEqual(set(off.attribute_registry.values()) & self.FIELDS, set())
        on = ardoq_settings(FakeFlags(**{FF_CONNECTOR_OCI_IDENTITY: True}), full)
        self.assertLessEqual(self.FIELDS, self.owned(on))

    def test_a_field_every_identity_source_writes_is_withheld_only_with_all_off(self) -> None:
        full = self.settings()
        shared = self.FIELDS - self.OWN_FIELDS
        entra_only = ardoq_settings(FakeFlags(**{FF_CONNECTOR_ENTRA_ID: True}), full)
        self.assertLessEqual(shared, self.owned(entra_only))
        self.assertEqual(self.owned(entra_only) & self.OWN_FIELDS, set())
        oci_only = withheld_attributes(FakeFlags(**{FF_CONNECTOR_OCI_IDENTITY: True}))
        self.assertFalse(set(OCI_IDENTITY_ATTRIBUTES) & oci_only)
        self.assertIn("entra_app_id", oci_only)
        self.assertLessEqual(set(OCI_IDENTITY_ATTRIBUTES), withheld_attributes(FakeFlags()))


if __name__ == "__main__":
    unittest.main()
