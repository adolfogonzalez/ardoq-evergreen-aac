"""The Entra ID source (ADR 0047): how its listings are paged and bounded, what
each fact about an identity becomes, the tree one read gives and what is never
carried. The fake answers in the shapes Microsoft Graph and Azure Resource
Manager returned on 2026-12-18: a listing pages by a whole next-link URL, a
relation is expanded one per request, a secret comes with a hint and a label, and
a managed identity names its Azure resource in its alternative names."""

import json
import logging
import unittest
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple, cast
from unittest.mock import MagicMock, patch

import requests
from _testsupport import ConfigSandbox, FakeFlags, FakeResponse

from ardoq_sync.config import Config
from ardoq_sync.connectors import entra
from ardoq_sync.connectors import entra_identity as identity
from ardoq_sync.connectors import entra_roles as roles
from ardoq_sync.connectors.entra import ARM_BASE_URL, DEFAULT_GRAPH_BASE_URL, EntraIdConnector
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.exceptions import APIError, ConfigurationError
from ardoq_sync.utils.flag_keys import (
    FF_CONNECTOR_ENTRA_ID,
    FF_FEATURE_ENTRA_SIGN_IN_ACTIVITY,
    FF_FEATURE_IDENTITY_HIDE_NAMES,
)
from ardoq_sync.utils.microsoft_paging import MAX_PAGES, PagedReader, SignInError

GRAPH = DEFAULT_GRAPH_BASE_URL
LOGGER = "test.Entra"
TOKEN = "entra-test-bearer-value"
HINT = "Zx9"
LABEL = "rotation label"
THUMBPRINT = "THUMBPRINTQ29udG9zbw"
KEY_MATERIAL = "KEYMATERIALTUlJQ0lq"
SECRET_TEXT = "SECRETTEXTcGxhY2Vob2xkZXI"
NEVER_KEPT = (HINT, LABEL, THUMBPRINT, KEY_MATERIAL, SECRET_TEXT, "secretText", "ada@example.com")
KEY_1 = "aaaaaaaa-0000-4000-8000-000000000001"
KEY_2 = "aaaaaaaa-0000-4000-8000-000000000002"
KEY_3 = "aaaaaaaa-0000-4000-8000-000000000003"
CERT_1 = "cccccccc-0000-4000-8000-000000000001"
CERT_2 = "cccccccc-0000-4000-8000-000000000002"
GLOBAL_ADMINISTRATOR = "62e90394-69f5-4237-9190-012177145e10"
DIRECTORY_WRITERS = "9360feb5-f418-4baa-8175-e2a00bac4301"
DIRECTORY_READERS = "88d8e3e3-8f55-4a1e-953a-9b9898b8876b"
CONTRIBUTOR_ROLE = "b24988ac-6180-42a0-ab88-20f7382dd24c"
READER_ROLE = "acdd72a7-3385-48ef-bd42-f606fba81ae7"
NOW = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
TENANT = "11111111-1111-1111-1111-111111111111"
MICROSOFT_TENANT = "f8cdef31-a31e-4b4a-93e4-5f571e91255a"
GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"
WRITE_ROLE = "19dbc75e-c2e2-444c-a770-ec69d8559fc7"
READ_ROLE = "df021288-bdef-4463-88db-98f22de89214"
READ_SCOPE = "e1fe6dd8-ba31-4d61-89e7-88639da4683d"
RESOURCE_ID = "/subscriptions/0000/resourceGroups/rg-pay/providers/Microsoft.Web/sites/pay-api"
GRAPH_QUERY = "/providers/Microsoft.ResourceGraph/resources"
ROLE_DEFINITIONS = "/providers/Microsoft.Authorization/roleDefinitions"
OWNER_ROLE = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
CUSTOM_ROLE = "e8501cbf-9144-4765-b9cb-c7f708cf7768"
BUILT_IN_ROLES = "/providers/Microsoft.Authorization/RoleDefinitions"
ROOT_GROUP = f"/providers/Microsoft.Management/managementGroups/{TENANT}"
ROOT_ASSIGNMENTS = f"arm:{ROOT_GROUP}/providers/Microsoft.Authorization/roleAssignments"
SYNC_ACCOUNTS = "d29b2b05-8046-44ba-8758-1e26182fcf32"
ON_PREMISES_SYNC = "a92aed5d-d78a-4d16-b381-09adb37eb3b0"
SERVICE_PRINCIPAL = {"@odata.type": "#microsoft.graph.servicePrincipal"}
GROUP = {"@odata.type": "#microsoft.graph.group"}


def directory_role(role_id: str, name: str, *actions: str, built_in: bool = True) -> Dict[str, Any]:
    """A directory role definition as Graph v1.0 returned one on 2026-12-19: a
    built-in role's template ID is its own ID, and what it allows is listed."""
    return {
        "id": role_id,
        "displayName": name,
        "templateId": role_id,
        "isBuiltIn": built_in,
        "rolePermissions": [{"allowedResourceActions": list(actions)}],
    }


def azure_assignment(
    principal_id: str, role: str, scope: str, kind: str = "ServicePrincipal"
) -> Dict[str, Any]:
    """A role assignment as the Resource Graph query projects it."""
    return {
        "id": f"{scope}/providers/Microsoft.Authorization/roleAssignments/{principal_id}-{role}",
        "principalId": principal_id,
        "principalType": kind,
        "roleDefinitionId": f"{BUILT_IN_ROLES}/{role}",
        "scope": scope,
    }


def custom_role(role_id: str, name: str, *actions: str) -> Dict[str, Any]:
    """A role definition as the Resource Graph query projects it."""
    return {
        "id": f"/providers/Microsoft.Authorization/RoleDefinitions/{role_id}",
        "roleName": name,
        "permissions": [{"actions": list(actions), "notActions": [], "dataActions": []}],
    }


def secret(key_id: str, expires: Optional[str]) -> Dict[str, Any]:
    """A password credential with everything Graph could send with it filled in: a
    hint of the value, a label, an identifier and, though a read never returns it,
    the value itself. None of it may reach a node but the key ID and the date."""
    return {
        "customKeyIdentifier": THUMBPRINT,
        "displayName": LABEL,
        "endDateTime": expires,
        "hint": HINT,
        "keyId": key_id,
        "secretText": SECRET_TEXT,
        "startDateTime": "2026-01-01T00:00:00Z",
    }


def certificate(key_id: str, expires: Optional[str]) -> Dict[str, Any]:
    """A key credential, with its thumbprint, its subject and its key filled in."""
    return {
        "customKeyIdentifier": THUMBPRINT,
        "displayName": f"CN={LABEL}",
        "endDateTime": expires,
        "hint": HINT,
        "key": KEY_MATERIAL,
        "keyId": key_id,
        "secretText": SECRET_TEXT,
        "startDateTime": "2026-01-01T00:00:00Z",
        "type": "AsymmetricX509Cert",
        "usage": "Verify",
    }


def principal(object_id: str, app_id: str, name: str, **more: Any) -> Dict[str, Any]:
    return {
        "id": object_id,
        "appId": app_id,
        "displayName": name,
        "servicePrincipalType": "Application",
        "appOwnerOrganizationId": TENANT,
        "accountEnabled": True,
        "tags": [],
        "alternativeNames": [],
        "passwordCredentials": [],
        "keyCredentials": [],
        "appRoles": [],
        "oauth2PermissionScopes": [],
        "appRoleAssignments": [],
        "owners": [],
        **more,
    }


GRAPH_SP = principal(
    "sp-graph",
    GRAPH_APP_ID,
    "Microsoft Graph",
    appOwnerOrganizationId=MICROSOFT_TENANT,
    appRoles=[
        {"id": WRITE_ROLE, "value": "Directory.ReadWrite.All"},
        {"id": READ_ROLE, "value": "User.Read.All"},
    ],
    oauth2PermissionScopes=[{"id": READ_SCOPE, "value": "User.Read"}],
)
PAYMENTS_APP: Dict[str, Any] = {
    "id": "app-pay",
    "appId": "aaaa-pay",
    "displayName": "payments-api",
    "createdDateTime": "2026-03-01T09:30:00Z",
    "signInAudience": "AzureADMyOrg",
    "tags": ["dog-tag-apm10001"],
    "passwordCredentials": [secret(KEY_1, "2027-01-01T00:00:00.1234567Z")],
    "keyCredentials": [certificate(CERT_2, "2027-09-01T00:00:00Z")],
    "requiredResourceAccess": [],
    "owners": [{"@odata.type": "#microsoft.graph.user", "id": "u-1", "displayName": "Ada Byron"}],
}
LEGACY_APP: Dict[str, Any] = {
    "id": "app-old",
    "appId": "bbbb-old",
    "displayName": "legacy-batch",
    "createdDateTime": "2020-01-01T00:00:00Z",
    "signInAudience": "AzureADMyOrg",
    "tags": [],
    "passwordCredentials": [secret(KEY_2, "2026-06-01T00:00:00Z")],
    "keyCredentials": [],
    "requiredResourceAccess": [
        {
            "resourceAppId": GRAPH_APP_ID,
            "resourceAccess": [
                {"id": WRITE_ROLE, "type": "Role"},
                {"id": READ_SCOPE, "type": "Scope"},
            ],
        }
    ],
    "owners": [],
}
PAYMENTS_SP = principal(
    "sp-pay",
    "aaaa-pay",
    "payments-api",
    appRoleAssignments=[
        {"resourceId": "sp-graph", "resourceDisplayName": "Microsoft Graph", "appRoleId": READ_ROLE}
    ],
)
LEGACY_SP = principal(
    "sp-old",
    "bbbb-old",
    "legacy-batch",
    appRoleAssignments=[
        {
            "resourceId": "sp-graph",
            "resourceDisplayName": "Microsoft Graph",
            "appRoleId": WRITE_ROLE,
        }
    ],
)
VENDOR_SP = principal("sp-saas", "cccc-saas", "Vendor CRM", appOwnerOrganizationId="other-tenant")
QUIET_MICROSOFT_SP = principal(
    "sp-ms", "dddd-ms", "Office Something", appOwnerOrganizationId=MICROSOFT_TENANT
)
CLI_SP = principal(
    "sp-cli", "eeee-cli", "Command Line Tools", appOwnerOrganizationId=MICROSOFT_TENANT
)
MANAGED_SP = principal(
    "sp-mi",
    "ffff-mi",
    "pay-api",
    servicePrincipalType="ManagedIdentity",
    appOwnerOrganizationId=None,
    alternativeNames=["isExplicit=False", RESOURCE_ID],
    keyCredentials=[certificate(CERT_1, "2027-03-16T00:00:00Z")],
)
POLICY: Dict[str, Any] = {
    "id": "pol-1",
    "displayName": "Require MFA for payments",
    "state": "enabled",
    "conditions": {
        "applications": {"includeApplications": ["aaaa-pay"], "excludeApplications": []}
    },
    "grantControls": {"builtInControls": ["mfa"]},
}


def estate() -> Dict[str, Any]:
    principals = [
        GRAPH_SP,
        PAYMENTS_SP,
        LEGACY_SP,
        VENDOR_SP,
        QUIET_MICROSOFT_SP,
        CLI_SP,
        MANAGED_SP,
    ]
    return {
        "/v1.0/organization": [{"id": TENANT, "displayName": "Contoso"}],
        "/v1.0/applications": [PAYMENTS_APP, LEGACY_APP],
        "/v1.0/servicePrincipals": principals,
        "/v1.0/oauth2PermissionGrants": [
            {
                "clientId": "sp-cli",
                "consentType": "AllPrincipals",
                "resourceId": "sp-graph",
                "scope": "User.Read Directory.ReadWrite.All",
            },
            {
                "clientId": "sp-saas",
                "consentType": "Principal",
                "resourceId": "sp-graph",
                "scope": "Mail.ReadWrite",
            },
        ],
        "/v1.0/identity/conditionalAccess/policies": [POLICY],
        "/v1.0/roleManagement/directory/roleDefinitions": [
            directory_role(
                GLOBAL_ADMINISTRATOR,
                "Global Administrator",
                "microsoft.directory/users/allProperties/allTasks",
            ),
            directory_role(
                DIRECTORY_READERS, "Directory Readers", "microsoft.directory/users/standard/read"
            ),
        ],
        "/v1.0/roleManagement/directory/roleAssignments": [
            {
                "principalId": "sp-old",
                "roleDefinitionId": GLOBAL_ADMINISTRATOR,
                "directoryScopeId": "/",
                "principal": {**SERVICE_PRINCIPAL, "id": "sp-old"},
            },
            {
                "principalId": "sp-pay",
                "roleDefinitionId": DIRECTORY_READERS,
                "directoryScopeId": "/au-1",
                "principal": {**SERVICE_PRINCIPAL, "id": "sp-pay"},
            },
        ],
        "/beta/reports/servicePrincipalSignInActivities": [
            {
                "appId": "aaaa-pay",
                "lastSignInActivity": {"lastSignInDateTime": "2026-12-10T08:00:00Z"},
            },
            {
                "appId": "bbbb-old",
                "lastSignInActivity": {"lastSignInDateTime": "2026-01-10T08:00:00Z"},
            },
        ],
        f"arm:{GRAPH_QUERY}:roleassignments": [
            azure_assignment("sp-mi", OWNER_ROLE, "/subscriptions/0000"),
            {
                **azure_assignment(
                    "sp-pay", CUSTOM_ROLE, "/subscriptions/0000/resourceGroups/rg-pay"
                ),
                "roleDefinitionId": f"/subscriptions/0000{ROLE_DEFINITIONS}/{CUSTOM_ROLE}",
            },
        ],
        f"arm:{GRAPH_QUERY}:roledefinitions": [
            custom_role(
                CUSTOM_ROLE, "Named values reader", "Microsoft.ApiManagement/service/*/read"
            )
        ],
        f"arm:{ROLE_DEFINITIONS}": [
            {
                "name": OWNER_ROLE,
                "properties": {
                    "roleName": "Owner",
                    "type": "BuiltInRole",
                    "permissions": [{"actions": ["*"], "notActions": []}],
                },
            }
        ],
        # The identity may list the assignments at the tenant root: it reads them all.
        ROOT_ASSIGNMENTS: [],
    }


def holds_rows(value: object) -> bool:
    return isinstance(value, list)


class FakeSession(requests.Session):
    """Answers each listing from ``estate`` a page of ``page_size`` rows at a time,
    naming the next page by a whole URL as Microsoft does, and records every request."""

    def __init__(self, held: Mapping[str, Any], page_size: int = 100) -> None:
        super().__init__()
        self.estate = dict(held)
        self.page_size = page_size
        self.requested: List[Tuple[str, str, Dict[str, Any]]] = []
        self.kwargs: List[Dict[str, Any]] = []
        self.endless: Optional[Callable[[int], Dict[str, Any]]] = None

    def _key(self, method: str, url: str, body: Dict[str, Any]) -> str:
        if url.startswith(ARM_BASE_URL):
            path = url.removeprefix(ARM_BASE_URL).split("?")[0]
            if method == "POST":
                query = str(body.get("query", ""))
                kind = "roleassignments" if "roleassignments" in query else "roledefinitions"
                return f"arm:{path}:{kind}"
            return f"arm:{path}"
        return url.removeprefix(GRAPH).split("?")[0]

    def request(  # type: ignore[override]
        self, method: str | bytes, url: str | bytes, **kwargs: Any
    ) -> requests.Response:
        address, verb = str(url), str(method)
        sent: object = kwargs.get("json")
        body: Dict[str, Any] = dict(cast(Dict[str, Any], sent)) if isinstance(sent, dict) else {}
        key = self._key(verb, address, body)
        params: Dict[str, Any] = dict(kwargs.get("params") or {})
        self.requested.append((verb, key, params))
        self.kwargs.append(kwargs)
        if self.endless is not None:
            return FakeResponse(200, self.endless(len(self.requested)))
        expanded = str(params.get("$expand", "")).split("(")[0]
        held: Any = self.estate.get(f"{key}#{expanded}", self.estate.get(key))
        if isinstance(held, Exception):
            raise held
        if isinstance(held, requests.Response):
            return held
        if isinstance(held, int):
            return FakeResponse(held, {"error": {"code": "Refused"}})
        if not holds_rows(held):
            return FakeResponse(404, {"error": {"code": "NotFound"}})
        rows: List[Any] = held
        if verb == "POST":
            options: Dict[str, Any] = body.get("options", {})
            start = int(options.get("$skipToken", 0))
            payload: Dict[str, Any] = {"data": rows[start : start + self.page_size]}
            if start + self.page_size < len(rows):
                payload["$skipToken"] = str(start + self.page_size)
            return FakeResponse(200, payload)
        start = int(address.split("page=")[1]) if "page=" in address else 0
        payload = {"value": rows[start : start + self.page_size]}
        if start + self.page_size < len(rows):
            payload["@odata.nextLink"] = f"{address.split('?')[0]}?page={start + self.page_size}"
        return FakeResponse(200, payload)


def reader(
    session: requests.Session,
    base_url: str = GRAPH,
    required: bool = True,
    token: Callable[[], str] = lambda: TOKEN,
) -> PagedReader:
    return PagedReader(session, base_url, token, logging.getLogger(LOGGER), required=required)


def connector(
    session: FakeSession, flags: Optional[FakeFlags] = None, arm: bool = True
) -> EntraIdConnector:
    return EntraIdConnector(
        reader(session),
        reader(session, ARM_BASE_URL, required=False) if arm else None,
        flags=flags or FakeFlags(**{FF_FEATURE_ENTRA_SIGN_IN_ACTIVITY: True}),
        session=session,
        clock=lambda: NOW,
    )


def tree(held: Optional[Dict[str, Any]] = None, **options: Any) -> Dict[str, ResourceNode]:
    nodes = connector(
        FakeSession(held if held is not None else estate()), **options
    ).fetch_resource_tree()
    return {node.id: node for node in nodes}


class TestReader(unittest.TestCase):
    def test_every_page_is_read_by_its_next_link(self) -> None:
        session = FakeSession({"/v1.0/things": [{"id": n} for n in range(5)]}, page_size=2)
        rows = reader(session).listing("/v1.0/things", "things", {"$top": "2"})
        self.assertEqual([row["id"] for row in rows], [0, 1, 2, 3, 4])
        # The first request takes the parameters; a next link carries its own.
        self.assertEqual([params for _, _, params in session.requested], [{"$top": "2"}, {}, {}])

    def test_the_token_goes_with_each_request_and_never_on_the_session(self) -> None:
        session = FakeSession({"/v1.0/things": []})
        reader(session).listing("/v1.0/things", "things")
        self.assertEqual(session.kwargs[0]["headers"], {"Authorization": f"Bearer {TOKEN}"})
        self.assertNotIn("Authorization", session.headers)
        self.assertIs(session.kwargs[0]["allow_redirects"], False)
        self.assertGreater(session.kwargs[0]["timeout"], 0)

    def test_a_next_link_on_another_host_or_a_repeated_one_is_refused(self) -> None:
        elsewhere = FakeResponse(
            200, {"value": [], "@odata.nextLink": "https://evil.example/v1.0/x"}
        )
        lookalike = FakeResponse(200, {"value": [], "@odata.nextLink": f"{GRAPH}.evil.example/x"})
        same = FakeResponse(200, {"value": [], "@odata.nextLink": f"{GRAPH}/v1.0/things?page=1"})
        for held, reason in (
            (elsewhere, "another host"),
            (lookalike, "another host"),
            (same, "twice"),
        ):
            with self.subTest(reason=reason), self.assertRaises(APIError) as caught:
                reader(FakeSession({"/v1.0/things": held})).listing("/v1.0/things", "things")
            self.assertIn(reason, str(caught.exception))

    def test_a_listing_that_cannot_be_read_whole_fails(self) -> None:
        cases: Dict[str, Any] = {
            "status": 500,
            "not JSON": FakeResponse(200, ValueError("no")),
            "not an object": FakeResponse(200, [1]),
            "no rows": FakeResponse(200, {"value": "x"}),
            "rows not objects": FakeResponse(200, {"value": [1]}),
            "transport": requests.ConnectionError(f"reset {TOKEN}"),
        }
        for name, held in cases.items():
            with (
                self.subTest(case=name),
                self.assertLogs(LOGGER, "ERROR")
                if name
                in (
                    "status",
                    "transport",
                )
                else self.assertNoLogs(LOGGER, "ERROR"),
            ):
                with self.assertRaises(APIError):
                    reader(FakeSession({"/v1.0/things": held})).listing("/v1.0/things", "things")

    def test_a_listing_never_ends_is_refused(self) -> None:
        session = FakeSession({})
        session.endless = lambda call: {
            "value": [],
            "@odata.nextLink": f"{GRAPH}/v1.0/things?page={call}",
        }
        with self.assertRaises(APIError) as caught:
            reader(session).listing("/v1.0/things", "things")
        self.assertIn(str(MAX_PAGES), str(caught.exception))
        self.assertEqual(len(session.requested), MAX_PAGES)

    def test_more_records_than_the_bound_is_refused(self) -> None:
        session = FakeSession({"/v1.0/things": [{"id": n} for n in range(5)]}, page_size=2)
        with patch("ardoq_sync.utils.microsoft_paging.MAX_RECORDS", 3), self.assertRaises(APIError):
            reader(session).listing("/v1.0/things", "things")
        with patch("ardoq_sync.utils.microsoft_paging.MAX_RECORDS", 3), self.assertRaises(APIError):
            reader(
                FakeSession({f"arm:{GRAPH_QUERY}:roleassignments": [{}] * 5}), ARM_BASE_URL
            ).query(GRAPH_QUERY, "roles", "roleassignments")

    def test_an_optional_listing_is_none_when_the_tenant_does_not_offer_it(self) -> None:
        for status in (400, 403, 404):
            with self.subTest(status=status), self.assertLogs(LOGGER, "WARNING"):
                found = reader(FakeSession({"/v1.0/things": status})).optional_listing(
                    "/v1.0/things", "things"
                )
            self.assertIsNone(found)
        with self.assertRaises(APIError):
            reader(FakeSession({"/v1.0/things": 500})).optional_listing("/v1.0/things", "things")
        self.assertEqual(reader(FakeSession({"/v1.0/things": []})).listing("/v1.0/things", "t"), [])

    def test_a_sign_in_that_fails_fails_the_listing_without_its_reason(self) -> None:
        def refuse() -> str:
            raise RuntimeError(f"no token {TOKEN}")

        for provider in (refuse, lambda: ""):
            session = FakeSession({"/v1.0/things": []})
            failing = PagedReader(session, GRAPH, provider, logging.getLogger(LOGGER))
            with self.assertRaises(APIError) as caught:
                failing.listing("/v1.0/things", "things")
            self.assertNotIn(TOKEN, str(caught.exception))
            self.assertEqual(session.requested, [])

    def test_a_listing_of_exactly_as_many_pages_as_allowed_is_read_whole(self) -> None:
        rows = [{"id": n} for n in range(3)]
        key = f"arm:{GRAPH_QUERY}:roleassignments"
        with patch("ardoq_sync.utils.microsoft_paging.MAX_PAGES", 3):
            session = FakeSession({"/v1.0/things": rows, key: rows}, page_size=1)
            self.assertEqual(reader(session).listing("/v1.0/things", "things"), rows)
            queried = reader(session, ARM_BASE_URL).query(GRAPH_QUERY, "roles", "roleassignments")
            self.assertEqual(queried, rows)
            self.assertEqual(len(session.requested), 6)
            # One page more is one too many, for both.
            more = FakeSession({"/v1.0/things": [*rows, {"id": 3}], key: [*rows, {}]}, page_size=1)
            with self.assertRaises(APIError):
                reader(more).listing("/v1.0/things", "things")
            with self.assertRaises(APIError):
                reader(more, ARM_BASE_URL).query(GRAPH_QUERY, "roles", "roleassignments")

    def test_a_query_answer_that_was_cut_short_is_refused(self) -> None:
        key = f"arm:{GRAPH_QUERY}:roleassignments"
        data = [{"principalId": "p"}] * 3
        for truncated in ("true", "True", True):
            cut = FakeResponse(
                200, {"totalRecords": 4200, "resultTruncated": truncated, "data": data}
            )
            with self.subTest(truncated=truncated), self.assertRaises(APIError) as caught:
                reader(FakeSession({key: cut}), ARM_BASE_URL).query(
                    GRAPH_QUERY, "roles", "roleassignments"
                )
            self.assertIn("cut short", str(caught.exception))
        for whole in ("false", False, None):
            answer = FakeResponse(200, {"resultTruncated": whole, "data": data})
            found = reader(FakeSession({key: answer}), ARM_BASE_URL).query(
                GRAPH_QUERY, "roles", "roleassignments"
            )
            self.assertEqual(found, data)
        # Each query names a column that is not dynamic and orders by it, which is
        # what Azure Resource Graph needs to page a result.
        session = FakeSession(estate())
        connector(session).fetch_resource_tree()
        queries = [kwargs["json"]["query"] for kwargs in session.kwargs if kwargs.get("json")]
        self.assertEqual(len(queries), 2)
        for query in queries:
            self.assertIn("| project id, ", query)
            self.assertTrue(query.endswith("| order by id asc"))
            self.assertNotRegex(query, r"\b(limit|take|sample)\b")

    def test_a_host_that_is_not_required_reports_a_refused_identity_as_not_offered(self) -> None:
        key = f"arm:{GRAPH_QUERY}:roleassignments"
        for status in (401, 403):
            session = FakeSession({key: status, f"arm:{ROLE_DEFINITIONS}": status})
            optional = reader(session, ARM_BASE_URL, required=False)
            with self.subTest(status=status), self.assertLogs(LOGGER, "WARNING"):
                self.assertIsNone(optional.query(GRAPH_QUERY, "roles", "roleassignments"))
                self.assertIsNone(optional.optional_listing(ROLE_DEFINITIONS, "definitions"))
        # A host the source cannot do without takes a 401 as the failure it is.
        with self.assertRaises(APIError), self.assertLogs(LOGGER, "ERROR"):
            reader(FakeSession({key: 401}), ARM_BASE_URL).query(GRAPH_QUERY, "r", "roleassignments")
        with self.assertRaises(APIError), self.assertLogs(LOGGER, "ERROR"):
            reader(FakeSession({"/v1.0/things": 401})).optional_listing("/v1.0/things", "things")

        def refuse() -> str:
            raise RuntimeError(f"no token {TOKEN}")

        # A credential that answers with no token is said as one that refuses is.
        for provider in (refuse, lambda: ""):
            for required, level in ((True, "ERROR"), (False, "WARNING")):
                failing = reader(FakeSession({}), ARM_BASE_URL, required=required, token=provider)
                with (
                    self.assertRaises(SignInError) as caught,
                    self.assertLogs(LOGGER, level) as logged,
                ):
                    failing.query(GRAPH_QUERY, "roles", "roleassignments")
                self.assertEqual([record.levelname for record in logged.records], [level])
                self.assertNotIn(TOKEN, str(caught.exception))

    def test_a_host_that_is_not_required_leaves_a_failure_for_its_caller_to_say(self) -> None:
        key = f"arm:{GRAPH_QUERY}:roleassignments"
        for failure in (500, requests.ConnectionError("reset")):
            optional = reader(FakeSession({key: failure}), ARM_BASE_URL, required=False)
            with self.subTest(failure=failure), self.assertNoLogs(LOGGER, "WARNING"):
                with self.assertRaises(APIError):
                    optional.query(GRAPH_QUERY, "roles", "roleassignments")
            with self.assertRaises(APIError), self.assertLogs(LOGGER, "ERROR"):
                reader(FakeSession({key: failure}), ARM_BASE_URL).query(
                    GRAPH_QUERY, "roles", "roleassignments"
                )

    def test_a_query_is_scoped_to_the_management_groups_it_is_given(self) -> None:
        session = FakeSession({f"arm:{GRAPH_QUERY}:roleassignments": []})
        arm = reader(session, ARM_BASE_URL)
        arm.query(GRAPH_QUERY, "roles", "roleassignments", [TENANT])
        arm.query(GRAPH_QUERY, "roles", "roleassignments")
        self.assertEqual(session.kwargs[0]["json"]["managementGroups"], [TENANT])
        self.assertNotIn("managementGroups", session.kwargs[1]["json"])

    def test_a_query_pages_by_skip_token(self) -> None:
        rows = [{"principalId": str(n)} for n in range(5)]
        session = FakeSession({f"arm:{GRAPH_QUERY}:roleassignments": rows}, page_size=2)
        found = reader(session, ARM_BASE_URL).query(GRAPH_QUERY, "roles", "roleassignments")
        self.assertEqual(found, rows)
        bodies = [kwargs["json"] for kwargs in session.kwargs]
        self.assertEqual([body["options"].get("$skipToken") for body in bodies], [None, "2", "4"])
        self.assertTrue(all(body["query"] == "roleassignments" for body in bodies))

    def test_a_query_is_none_when_refused_and_fails_when_it_cannot_finish(self) -> None:
        key = f"arm:{GRAPH_QUERY}:roleassignments"
        with self.assertLogs(LOGGER, "WARNING"):
            self.assertIsNone(
                reader(FakeSession({key: 403}), ARM_BASE_URL).query(
                    GRAPH_QUERY, "r", "roleassignments"
                )
            )
        stuck = FakeResponse(200, {"data": [], "$skipToken": "same"})
        odd = FakeResponse(200, {"data": [], "$skipToken": 7})
        for held in (stuck, odd, 500):
            with self.subTest(held=str(held)), self.assertRaises(APIError):
                reader(FakeSession({key: held}), ARM_BASE_URL).query(
                    GRAPH_QUERY, "r", "roleassignments"
                )

    def test_a_query_that_never_ends_is_refused(self) -> None:
        session = FakeSession({})
        session.endless = lambda call: {"data": [], "$skipToken": str(call)}
        with self.assertRaises(APIError):
            reader(session, ARM_BASE_URL).query(GRAPH_QUERY, "r", "roleassignments")


class TestCredentials(unittest.TestCase):
    def fields(
        self, *secrets: Dict[str, Any], certificates: Tuple[Dict[str, Any], ...] = ()
    ) -> Dict[str, Any]:
        record = {"passwordCredentials": list(secrets), "keyCredentials": list(certificates)}
        return identity.credential_fields(record, NOW)

    def test_an_identity_without_credentials_says_so(self) -> None:
        self.assertEqual(
            self.fields(),
            {"identity_credential_count": 0, "identity_credential_status": "No credentials"},
        )

    def test_the_next_expiry_decides_the_standing(self) -> None:
        cases = (
            ("2027-06-01T00:00:00Z", "Valid", "2027-06-01"),
            ("2027-01-10T00:00:00Z", "Expires soon", "2027-01-10"),
            ("2026-12-01T00:00:00Z", "Expired", "2026-12-01"),
        )
        for expires, status, day in cases:
            with self.subTest(expires=expires):
                fields = self.fields(secret(KEY_1, expires))
                self.assertEqual(fields["identity_credential_status"], status)
                self.assertEqual(fields["identity_credential_expires"], day)

    def test_a_lapsed_credential_beside_a_live_one_is_counted_not_alarmed(self) -> None:
        fields = self.fields(
            secret(KEY_1, "2026-01-01T00:00:00Z"), secret(KEY_2, "2027-09-01T00:00:00Z")
        )
        self.assertEqual(fields["identity_credential_status"], "Valid")
        self.assertEqual(fields["identity_expired_credentials"], 1)
        self.assertEqual(fields["identity_credential_expires"], "2027-09-01")
        both_lapsed = self.fields(
            secret(KEY_1, "2026-01-01T00:00:00Z"), secret(KEY_2, "2026-02-01T00:00:00Z")
        )
        self.assertEqual(both_lapsed["identity_credential_expires"], "2026-02-01")
        self.assertEqual(both_lapsed["identity_credential_status"], "Expired")

    def test_a_credential_with_no_end_date_is_valid_and_dated_never(self) -> None:
        fields = self.fields(secret(KEY_1, None), certificates=(certificate(CERT_1, "bad"),))
        self.assertEqual(fields["identity_credential_status"], "Valid")
        self.assertNotIn("identity_credential_expires", fields)
        self.assertEqual(
            fields["identity_credentials"],
            [f"certificate {CERT_1} expires never", f"secret {KEY_1} expires never"],
        )

    def test_only_the_kind_the_key_id_and_the_date_are_kept(self) -> None:
        fields = self.fields(
            secret(KEY_1, "2027-01-01T00:00:00Z"),
            certificates=(certificate(CERT_1, "2027-03-16T00:00:00Z"),),
        )
        self.assertEqual(
            fields["identity_credentials"],
            [f"certificate {CERT_1} expires 2027-03-16", f"secret {KEY_1} expires 2027-01-01"],
        )
        kept = json.dumps(fields)
        for never in NEVER_KEPT:
            self.assertNotIn(never, kept)

    def test_a_key_id_that_is_not_a_guid_is_not_copied(self) -> None:
        # The key ID is the one value of a credential that is copied as it came, so
        # it is copied only when it is what a key ID is.
        smuggled = (f"hint={HINT} secretText={SECRET_TEXT}", THUMBPRINT, "", None, 7)
        for key_id in smuggled:
            with self.subTest(key_id=key_id):
                record = {**secret(KEY_1, "2027-01-01T00:00:00Z"), "keyId": key_id}
                fields = self.fields(record)
                self.assertEqual(fields["identity_credentials"], ["secret expires 2027-01-01"])
                self.assertEqual(fields["identity_credential_count"], 1)
        upper = self.fields(secret(KEY_1.upper(), None))
        self.assertEqual(upper["identity_credentials"], [f"secret {KEY_1} expires never"])


class TestFacts(unittest.TestCase):
    def test_owners_are_counted_and_named_never_addressed(self) -> None:
        owners: List[Dict[str, Any]] = [
            {"id": "1", "displayName": "Ada Byron", "mail": "ada@example.com"},
            {"id": "2", "displayName": None},
        ]
        self.assertEqual(
            identity.owner_fields(owners),
            {"entra_owner_count": 2, "identity_ownership": "Owned", "entra_owners": ["Ada Byron"]},
        )
        self.assertEqual(
            identity.owner_fields([]), {"entra_owner_count": 0, "identity_ownership": "No owner"}
        )
        # Owners that were not returned are not no owners.
        self.assertEqual(identity.owner_fields(None), {"identity_ownership": "Not reported"})

    def test_a_permission_that_writes_is_high_unless_it_is_one_user_s(self) -> None:
        def high(value: str, kind: str) -> bool:
            return identity.Permission("Graph", "sp", value, kind).high

        self.assertTrue(high("Directory.ReadWrite.All", identity.APPLICATION))
        self.assertTrue(high("Sites.FullControl.All", identity.DELEGATED_ALL))
        self.assertTrue(high("Mail.Send", identity.REQUESTED_APPLICATION))
        self.assertTrue(high("full_access_as_app", identity.APPLICATION))
        self.assertFalse(high("User.Read.All", identity.APPLICATION))
        self.assertFalse(high("Mail.ReadWrite", identity.DELEGATED_ONE))
        self.assertTrue(high("Mail.Send.Shared", identity.APPLICATION))

    def test_a_permission_is_named_by_its_resource_or_left_as_its_id(self) -> None:
        resources = identity.Resources.of([GRAPH_SP, {"displayName": "no id"}])
        self.assertEqual(resources.permission_name(GRAPH_SP, WRITE_ROLE), "Directory.ReadWrite.All")
        self.assertEqual(resources.permission_name(GRAPH_SP, "unknown-id"), "unknown-id")
        self.assertEqual(resources.permission_name(None, "some-id"), "some-id")
        self.assertEqual(
            resources.permission_name(GRAPH_SP, identity.DEFAULT_ACCESS_ROLE_ID), "Default access"
        )
        unread = identity.requested_permissions(
            {
                "requiredResourceAccess": [
                    {"resourceAppId": "zzzz", "resourceAccess": [{"id": "r", "type": "Role"}]}
                ]
            },
            resources,
        )
        self.assertEqual([p.text for p in unread], ["zzzz: r (requested, application)"])
        self.assertEqual(unread[0].resource_id, "")

    def test_privilege_names_its_reasons(self) -> None:
        write = identity.Permission(
            "Microsoft Graph", "sp", "Directory.ReadWrite.All", identity.APPLICATION
        )
        administrator = identity.DirectoryRole(GLOBAL_ADMINISTRATOR, "Global Administrator")
        readers = identity.DirectoryRole(DIRECTORY_READERS, "Directory Readers", "/au-1")
        fields = identity.privilege_fields(
            [write],
            [administrator, readers],
            [
                identity.AzureRole(OWNER_ROLE, "Owner", "/subscriptions/0000"),
                identity.AzureRole(OWNER_ROLE, "Owner", "/subscriptions/0000/resourceGroups/rg"),
            ],
        )
        self.assertEqual(fields["identity_privilege"], "High privilege")
        self.assertEqual(
            fields["identity_high_privilege"],
            [
                "Azure role: Owner on /subscriptions/0000",
                "Directory role: Global Administrator",
                "Microsoft Graph: Directory.ReadWrite.All (application)",
            ],
        )
        self.assertEqual(
            fields["entra_directory_roles"], ["Directory Readers on /au-1", "Global Administrator"]
        )
        self.assertEqual(fields["identity_permission_count"], 1)
        standard = identity.privilege_fields([], [readers], [])
        self.assertEqual(standard["identity_privilege"], "Standard")
        self.assertNotIn("entra_azure_roles", standard)
        self.assertEqual(
            identity.privilege_fields([], [], [])["identity_privilege"], "No permissions"
        )
        asked = identity.privilege_fields([write], None, None, requested_only=True)
        self.assertEqual(asked["identity_privilege"], "High privilege requested")
        # An app registration holds no roles, so none are missing from it.
        nothing = identity.privilege_fields([], None, None, requested_only=True)
        self.assertEqual(nothing["identity_privilege"], "No permissions")

    def test_roles_that_could_not_be_read_are_not_roles_that_are_not_held(self) -> None:
        read = identity.Permission("Microsoft Graph", "sp", "User.Read.All", identity.APPLICATION)
        write = identity.Permission(
            "Microsoft Graph", "sp", "Directory.ReadWrite.All", identity.APPLICATION
        )
        owner = identity.AzureRole(OWNER_ROLE, "Owner", "/subscriptions/0000")
        none_held: List[identity.DirectoryRole] = []
        none_assigned: List[identity.AzureRole] = []
        unread: Tuple[
            Tuple[Optional[List[identity.DirectoryRole]], Optional[List[identity.AzureRole]]], ...
        ] = ((None, none_assigned), (none_held, None), (None, None))
        for directory, azure in unread:
            with self.subTest(directory=directory, azure=azure):
                fields = identity.privilege_fields
                self.assertEqual(fields([], directory, azure)["identity_privilege"], "Not reported")
                self.assertEqual(
                    fields([read], directory, azure)["identity_privilege"], "Not reported"
                )
                # What was found and is high is high, whatever else is unknown.
                self.assertEqual(
                    fields([write], directory, azure)["identity_privilege"], "High privilege"
                )
        self.assertEqual(
            identity.privilege_fields([], None, [owner])["identity_privilege"], "High privilege"
        )

    def test_a_directory_role_is_classed_by_its_id_never_by_its_name(self) -> None:
        def privileged(role_id: str, name: str) -> bool:
            return identity.DirectoryRole(role_id, name).privileged

        # Privileged, with no "Admin" in the name.
        self.assertTrue(privileged(DIRECTORY_WRITERS, "Directory Writers"))
        # Privileged, its definition not returned: the name is the ID itself.
        self.assertTrue(privileged(GLOBAL_ADMINISTRATOR.upper(), GLOBAL_ADMINISTRATOR))
        # Not privileged, whatever it is called.
        self.assertFalse(privileged(DIRECTORY_READERS, "Directory Readers"))
        self.assertFalse(privileged("0f0f0f0f-0000-4000-8000-00000000000a", "Admin Unit Viewer"))
        self.assertFalse(privileged(DIRECTORY_READERS, "Global Administrator"))
        self.assertEqual(len(roles.PRIVILEGED_DIRECTORY_ROLE_IDS), 38)
        unnamed = identity.DirectoryRole(GLOBAL_ADMINISTRATOR, GLOBAL_ADMINISTRATOR)
        fields = identity.privilege_fields([], [unnamed], [])
        self.assertEqual(fields["identity_privilege"], "High privilege")
        self.assertEqual(
            fields["identity_high_privilege"], [f"Directory role: {GLOBAL_ADMINISTRATOR}"]
        )

    def test_an_azure_role_is_classed_by_its_id_and_broad_only_over_a_subscription(self) -> None:
        def broad(role_id: str, scope: str, name: str = "") -> bool:
            return identity.AzureRole(role_id, name, scope).broad

        self.assertTrue(broad(CONTRIBUTOR_ROLE, "/subscriptions/0000", "Contributor"))
        self.assertTrue(broad(OWNER_ROLE, "/"))
        self.assertTrue(broad(OWNER_ROLE.upper(), "/subscriptions/0000"))
        self.assertTrue(
            broad(
                "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9",
                "/providers/Microsoft.Management/managementGroups/root",
            )
        )
        self.assertTrue(broad("f58310d9-a9f6-439a-9e8d-f62e7b41a168", "/subscriptions/0000"))
        self.assertFalse(broad(READER_ROLE, "/subscriptions/0000", "Reader"))
        self.assertFalse(broad(OWNER_ROLE, "/subscriptions/0000/resourceGroups/rg", "Owner"))
        # A custom role called Owner is not Owner; Owner with no name still is.
        self.assertFalse(broad(CUSTOM_ROLE, "/subscriptions/0000", "Owner"))
        unnamed = identity.AzureRole(OWNER_ROLE, "", "/subscriptions/0000")
        self.assertEqual(unnamed.text, f"{OWNER_ROLE} on /subscriptions/0000")
        fields = identity.privilege_fields([], [], [unnamed])
        self.assertEqual(fields["identity_privilege"], "High privilege")

    def test_permissions_that_manage_impersonate_or_export_are_high(self) -> None:
        def high(value: str) -> bool:
            return identity.Permission("r", "id", value, identity.APPLICATION).high

        for value in (
            "Directory.AccessAsUser.All",
            "EWS.AccessAsUser.All",
            "user_impersonation",
            "Sites.Manage.All",
            "Exchange.ManageAsApp",
            "Exchange.AdminAPI.ManageAsApp",
            "User.Export.All",
            "RoleManagement.ReadWrite.Directory",
            "AppRoleAssignment.ReadWrite.All",
        ):
            with self.subTest(value=value):
                self.assertTrue(high(value))
        for value in ("Mail.Read", "Files.Read.All", "User.Read", "Directory.Read.All", "Manager"):
            with self.subTest(value=value):
                self.assertFalse(high(value))

    def test_a_permission_is_classed_by_what_it_does_not_by_what_it_is_held_on(self) -> None:
        def high(value: str) -> bool:
            return identity.Permission("r", "id", value, identity.APPLICATION).high

        for value in (
            "User.DeleteRestore.All",
            "User.EnableDisableAccount.All",
            "Application.ReadUpdate.All",
            "Directory.Write.Restricted",
            "User.Invite.All",
            "Group.Create",
            "Mail.Send.Shared",
            "User.RevokeSessions.All",
            "RoleAssignmentSchedule.Remove.Directory",
            "AgentIdentityBlueprint.AddRemoveCreds.All",
            "DeviceManagementManagedDevices.PrivilegedOperations.All",
            "MailboxItem.ImportExport.All",
            # Values of APIs other than Microsoft Graph, which have no dots.
            "access_as_user",
            "Admin",
            "Tenant.Admin",
            "full_access_as_app",
        ):
            with self.subTest(value=value):
                self.assertTrue(high(value))
        # A verb in the name of what is read does not make the reading a writing.
        for value in (
            "RoleManagement.Read.All",
            "DeviceManagementApps.Read.All",
            "BackupRestore-Control.Read.All",
            "EngagementExport.Read.All",
            "Policy.Read.B2BManagementPolicy",
            "DelegatedAdminRelationship.Read.All",
            "Sites.Selected",
            "openid",
        ):
            with self.subTest(value=value):
                self.assertFalse(high(value))

    def test_an_application_permission_that_reads_is_a_broad_read(self) -> None:
        def permission(value: str, kind: str = identity.APPLICATION) -> identity.Permission:
            return identity.Permission("Microsoft Graph", "sp", value, kind)

        for value in ("Mail.Read", "Files.Read.All", "Directory.Read.All", "Mail.ReadBasic.All"):
            with self.subTest(value=value):
                self.assertTrue(permission(value).broad_read)
                fields = identity.privilege_fields([permission(value)], [], [])
                self.assertEqual(fields["identity_privilege"], "Broad read")
                self.assertNotIn("identity_high_privilege", fields)
        # A user bounds a delegated read; a permission to what is selected is narrow.
        self.assertFalse(permission("Mail.Read", identity.DELEGATED_ALL).broad_read)
        self.assertFalse(permission("Sites.Selected").broad_read)
        self.assertFalse(permission("Mail.ReadWrite").broad_read)
        delegated = identity.privilege_fields(
            [permission("Mail.Read", identity.DELEGATED_ALL)], [], []
        )
        self.assertEqual(delegated["identity_privilege"], "Standard")
        asked = identity.privilege_fields(
            [permission("Files.Read.All", identity.REQUESTED_APPLICATION)],
            None,
            None,
            requested_only=True,
        )
        self.assertEqual(asked["identity_privilege"], "Broad read requested")
        both = identity.privilege_fields(
            [permission("Mail.Read"), permission("Mail.ReadWrite")], [], []
        )
        self.assertEqual(both["identity_privilege"], "High privilege")

    def test_a_permission_the_resource_does_not_define_is_not_reported(self) -> None:
        resources = identity.Resources.of([GRAPH_SP])
        unknown = "0f0f0f0f-0000-4000-8000-00000000000b"
        held = principal(
            "sp-x",
            "xxxx",
            "x",
            appRoleAssignments=[{"resourceId": "sp-graph", "appRoleId": unknown}],
        )
        granted = identity.granted_permissions(held, [], resources)
        self.assertEqual([(p.value, p.defined, p.high) for p in granted], [(unknown, False, False)])
        fields = identity.privilege_fields(granted, [], [])
        self.assertEqual(fields["identity_privilege"], "Not reported")
        self.assertEqual(
            fields["identity_permissions"], [f"Microsoft Graph: {unknown} (application)"]
        )
        application = {
            "requiredResourceAccess": [
                {"resourceAppId": GRAPH_APP_ID, "resourceAccess": [{"id": unknown, "type": "Role"}]}
            ]
        }
        asked = identity.requested_permissions(application, resources)
        self.assertEqual(
            identity.privilege_fields(asked, None, None, requested_only=True)["identity_privilege"],
            "Not reported",
        )
        # Something found that is high is high, whatever else is unknown.
        write = identity.Permission(
            "Microsoft Graph", "sp-graph", "User.ReadWrite.All", "application"
        )
        self.assertEqual(
            identity.privilege_fields([*granted, write], [], [])["identity_privilege"],
            "High privilege",
        )
        # The role every resource has when it defines none is defined.
        default = principal(
            "sp-y",
            "yyyy",
            "y",
            appRoleAssignments=[
                {"resourceId": "sp-graph", "appRoleId": identity.DEFAULT_ACCESS_ROLE_ID}
            ],
        )
        self.assertTrue(identity.granted_permissions(default, [], resources)[0].defined)

    def test_roles_read_in_part_are_not_roles_that_are_not_held(self) -> None:
        reader_role = identity.AzureRole(READER_ROLE, "Reader", "/subscriptions/0000")
        owner = identity.AzureRole(OWNER_ROLE, "Owner", "/subscriptions/0000")
        partial = identity.privilege_fields([], [], [reader_role], whole=False)
        self.assertEqual(partial["identity_privilege"], "Not reported")
        self.assertEqual(partial["entra_azure_roles"], ["Reader on /subscriptions/0000"])
        self.assertEqual(
            identity.privilege_fields([], [], [], whole=False)["identity_privilege"], "Not reported"
        )
        self.assertEqual(
            identity.privilege_fields([], [], [owner], whole=False)["identity_privilege"],
            "High privilege",
        )
        # An app registration holds no roles, so none of its are unread.
        self.assertEqual(
            identity.privilege_fields([], None, None, requested_only=True, whole=False)[
                "identity_privilege"
            ],
            "No permissions",
        )
        # A role whose definition was not returned may allow anything.
        unknown_azure = identity.AzureRole(
            CUSTOM_ROLE, CUSTOM_ROLE, "/subscriptions/0000", defined=False
        )
        unknown_directory = identity.DirectoryRole("custom-9", "custom-9", defined=False)
        self.assertEqual(
            identity.privilege_fields([], [], [unknown_azure])["identity_privilege"], "Not reported"
        )
        self.assertEqual(
            identity.privilege_fields([], [unknown_directory], [])["identity_privilege"],
            "Not reported",
        )

    def test_the_roles_directory_synchronisation_runs_as_are_privileged(self) -> None:
        # Microsoft does not mark either; the first writes users and password hashes.
        for role_id, name in (
            (SYNC_ACCOUNTS, "Directory Synchronization Accounts"),
            (ON_PREMISES_SYNC, "On Premises Directory Sync Account"),
        ):
            with self.subTest(name=name):
                role = identity.DirectoryRole(role_id, name)
                self.assertTrue(role.privileged)
                fields = identity.privilege_fields([], [role], [])
                self.assertEqual(fields["identity_privilege"], "High privilege")
                self.assertEqual(fields["identity_high_privilege"], [f"Directory role: {name}"])
        self.assertEqual(
            roles.SYNCHRONISATION_DIRECTORY_ROLE_IDS, frozenset({SYNC_ACCOUNTS, ON_PREMISES_SYNC})
        )
        self.assertFalse(
            roles.SYNCHRONISATION_DIRECTORY_ROLE_IDS & roles.PRIVILEGED_DIRECTORY_ROLE_IDS
        )
        # As Microsoft Graph beta marked them on 2026-12-19: 38 roles, 92 actions.
        self.assertEqual(len(roles.PRIVILEGED_DIRECTORY_ROLE_IDS), 38)
        self.assertEqual(len(roles.PRIVILEGED_DIRECTORY_ACTIONS), 92)
        self.assertTrue(all(a == a.lower() for a in roles.PRIVILEGED_DIRECTORY_ACTIONS))

    def test_a_custom_role_is_classed_by_what_it_allows(self) -> None:
        def azure(*actions: str, scope: str = "/subscriptions/0000") -> identity.AzureRole:
            return identity.AzureRole(CUSTOM_ROLE, "Custom", scope, actions=actions)

        for action in (
            "*",
            "*/write",
            "Microsoft.Authorization/*",
            "Microsoft.Authorization/*/Write",
            "Microsoft.Authorization/roleAssignments/write",
            "microsoft.authorization/roleDefinitions/*",
            "Microsoft.Authorization/elevateAccess/Action",
        ):
            with self.subTest(action=action):
                self.assertTrue(azure("Microsoft.Compute/*/read", action).broad)
        for action in (
            "*/read",
            "Microsoft.Authorization/*/read",
            "Microsoft.Authorization/locks/*",
            "Microsoft.Storage/*",
        ):
            with self.subTest(action=action):
                self.assertFalse(azure(action).broad)
        # Everything, over one resource group, is not a subscription.
        self.assertFalse(azure("*", scope="/subscriptions/0000/resourceGroups/rg").broad)
        fields = identity.privilege_fields([], [], [azure("*")])
        self.assertEqual(
            fields["identity_high_privilege"], ["Azure role: Custom on /subscriptions/0000"]
        )
        # A scope written with a closing slash is the same scope.
        self.assertTrue(identity.AzureRole(OWNER_ROLE, "Owner", "/subscriptions/0000/").broad)

        def directory(*actions: str) -> identity.DirectoryRole:
            # A custom role's template ID is its author's: here a built-in's own.
            return identity.DirectoryRole(GLOBAL_ADMINISTRATOR, "Custom", actions=actions)

        self.assertTrue(directory("microsoft.directory/applications/credentials/update").privileged)
        self.assertTrue(directory("Microsoft.Directory/Users/Password/Update").privileged)
        self.assertFalse(directory("microsoft.directory/applications/standard/read").privileged)
        self.assertFalse(directory().privileged)

    def test_a_long_delegated_grant_loses_none_of_its_scopes(self) -> None:
        # The scopes are one text; it is longer than any one value may be.
        reads = " ".join(f"Thing{n}.Read.All" for n in range(20))
        self.assertGreater(len(reads), identity.MAX_TEXT_LENGTH)
        grant = {
            "consentType": "AllPrincipals",
            "resourceId": "sp-graph",
            "scope": f"{reads} Directory.ReadWrite.All RoleManagement.ReadWrite.Directory",
        }
        resources = identity.Resources.of([GRAPH_SP])
        found = identity.granted_permissions({}, [grant], resources)
        self.assertEqual(len(found), 22)
        self.assertEqual(found[-1].value, "RoleManagement.ReadWrite.Directory")
        fields = identity.privilege_fields(found, [], [])
        self.assertEqual(fields["identity_privilege"], "High privilege")
        self.assertEqual(fields["identity_permission_count"], 22)
        self.assertEqual(len(fields["identity_high_privilege"]), 2)
        # One scope is bounded; a scope that is no text is no scope.
        long = identity.granted_permissions({}, [{"scope": "x" * 999}], resources)
        self.assertEqual(len(long[0].value), identity.MAX_TEXT_LENGTH)
        self.assertEqual(identity.granted_permissions({}, [{"scope": None}], resources), [])
        with patch.object(identity, "MAX_GRANT_SCOPES", 3):
            self.assertEqual(len(identity.granted_permissions({}, [grant], resources)), 3)

    def test_conditional_access_coverage(self) -> None:
        def policy(
            state: str,
            include: List[str],
            exclude: Tuple[str, ...] = (),
            rule: Optional[Dict[str, Any]] = None,
        ) -> Dict[str, Any]:
            clients = {
                "includeServicePrincipals": include,
                "excludeServicePrincipals": list(exclude),
                "servicePrincipalFilter": rule,
            }
            return {
                "displayName": f"{state} policy",
                "state": state,
                "conditions": {"clientApplications": clients},
            }

        covered = identity.conditional_access_fields
        everyone = "ServicePrincipalsInMyTenant"
        self.assertEqual(covered("sp", None), {"entra_conditional_access": "Not reported"})
        self.assertEqual(
            covered("sp", []), {"entra_conditional_access": "No Conditional Access policy"}
        )
        self.assertEqual(
            covered("sp", [policy("enabled", [everyone])])["entra_conditional_access"], "Covered"
        )
        self.assertEqual(
            covered("sp", [policy("enabled", ["sp"])])["entra_conditional_access_policies"],
            ["enabled policy"],
        )
        self.assertEqual(
            covered("sp", [policy("enabled", ["another"])])["entra_conditional_access"],
            "No Conditional Access policy",
        )
        excluded = covered("sp", [policy("enabled", [everyone], ("sp",))])
        self.assertEqual(excluded["entra_conditional_access"], "No Conditional Access policy")
        report_only = covered("sp", [policy("enabledForReportingButNotEnforced", ["sp"])])
        self.assertEqual(report_only["entra_conditional_access"], "Report only")
        self.assertEqual(
            covered(
                "sp", [policy("disabled", [everyone]), {"conditions": None}, {"conditions": {}}]
            ),
            {"entra_conditional_access": "No Conditional Access policy"},
        )
        # A filter on attributes the source does not read decides it: not known.
        filtered = policy("enabled", [everyone], rule={"mode": "include", "rule": "x"})
        self.assertEqual(covered("sp", [filtered]), {"entra_conditional_access": "Not reported"})
        self.assertEqual(
            covered("sp", [filtered, policy("enabled", ["sp"])])["entra_conditional_access"],
            "Covered",
        )
        # Only a single-tenant application of this tenant can be covered at all.
        self.assertEqual(
            covered("sp", [policy("enabled", [everyone])], in_scope=False),
            {"entra_conditional_access": "Not applicable"},
        )

    def test_a_policy_for_users_does_not_cover_a_workload_identity(self) -> None:
        # Every user signing in to every application: none of it governs the
        # application's own service principal.
        for_users = {
            "displayName": "Require MFA for all users",
            "state": "enabled",
            "conditions": {
                "users": {"includeUsers": ["All"]},
                "applications": {"includeApplications": ["All", "aaaa-pay"]},
                "clientApplications": None,
            },
        }
        self.assertIsNone(identity.policy_workloads(for_users))
        for name in ("sp-pay", "aaaa-pay"):
            self.assertEqual(
                identity.conditional_access_fields(name, [for_users]),
                {"entra_conditional_access": "No Conditional Access policy"},
            )
        empty: Dict[str, Any] = {"state": "enabled", "conditions": {"clientApplications": {}}}
        self.assertIsNone(identity.policy_workloads(empty))

    def test_sign_in_activity(self) -> None:
        def record(when: object) -> Dict[str, Dict[str, Any]]:
            return {"app": {"lastSignInActivity": {"lastSignInDateTime": when}}}

        fields = identity.sign_in_fields
        self.assertEqual(fields("app", None, NOW), {"identity_activity": "Not reported"})
        self.assertEqual(fields("app", {}, NOW), {"identity_activity": "No sign-in recorded"})
        self.assertEqual(
            fields("app", record(None), NOW), {"identity_activity": "No sign-in recorded"}
        )
        self.assertEqual(
            fields("app", record("2026-12-01T00:00:00Z"), NOW),
            {"identity_last_used": "2026-12-01", "identity_activity": "Active"},
        )
        self.assertEqual(
            fields("app", record("2026-06-01T00:00:00"), NOW)["identity_activity"], "Unused"
        )

    def test_whose_an_application_is(self) -> None:
        self.assertEqual(
            identity.home_tenant({"appOwnerOrganizationId": TENANT.upper()}, TENANT), "This tenant"
        )
        self.assertEqual(
            identity.home_tenant({"appOwnerOrganizationId": None}, TENANT), "This tenant"
        )
        self.assertEqual(
            identity.home_tenant({"appOwnerOrganizationId": MICROSOFT_TENANT}, TENANT), "Microsoft"
        )
        self.assertEqual(
            identity.home_tenant({"appOwnerOrganizationId": "x"}, TENANT), "Another tenant"
        )

    def test_a_managed_identity_names_its_azure_resource(self) -> None:
        self.assertEqual(
            identity.managed_identity_fields(MANAGED_SP),
            {
                "identity_kind": "Managed identity, system assigned",
                "entra_azure_resource_id": RESOURCE_ID,
            },
        )
        self.assertEqual(
            identity.managed_identity_fields({"alternativeNames": ["isExplicit=True"]}),
            {"identity_kind": "Managed identity, user assigned"},
        )
        self.assertEqual(
            identity.managed_identity_fields({"alternativeNames": None}),
            {"identity_kind": "Managed identity, system assigned"},
        )

    def test_values_that_are_not_what_they_should_be_are_empty(self) -> None:
        self.assertEqual(identity.text_of(7), "")
        self.assertEqual(identity.records_of("x"), [])
        self.assertEqual(identity.records_of([1, {"a": 1}]), [{"a": 1}])
        self.assertIsNone(identity.moment_of(""))
        self.assertIsNone(identity.moment_of("not a date"))
        self.assertEqual(identity.tags_of({"tags": ["a", 1]}), ["a"])


class TestTree(unittest.TestCase):
    def test_the_tree_is_the_tenant_its_registrations_and_their_identities(self) -> None:
        nodes = tree()
        shape = {
            key: (node.resource_type, node.depth, node.parent_id) for key, node in nodes.items()
        }
        tenant = f"entraid-tenant-{TENANT}"
        self.assertEqual(
            shape,
            {
                tenant: ("EntraTenant", 0, None),
                "entraid-application-app-old": ("EntraApplication", 1, tenant),
                "entraid-application-app-pay": ("EntraApplication", 1, tenant),
                "entraid-principal-sp-cli": ("EntraServicePrincipal", 1, tenant),
                "entraid-principal-sp-mi": ("EntraManagedIdentity", 1, tenant),
                "entraid-principal-sp-old": (
                    "EntraServicePrincipal",
                    2,
                    "entraid-application-app-old",
                ),
                "entraid-principal-sp-pay": (
                    "EntraServicePrincipal",
                    2,
                    "entraid-application-app-pay",
                ),
                "entraid-principal-sp-saas": ("EntraServicePrincipal", 1, tenant),
                "entraid-principal-sp-graph": ("EntraApi", 1, tenant),
                "entraid-policy-pol-1": ("EntraConditionalAccessPolicy", 1, tenant),
            },
        )
        self.assertEqual(nodes[tenant].name, "Contoso")
        # A parent comes before its children.
        order = list(nodes)
        for key, node in nodes.items():
            if node.parent_id:
                self.assertLess(order.index(node.parent_id), order.index(key))

    def test_a_microsoft_application_is_shown_only_when_it_holds_something(self) -> None:
        nodes = tree()
        self.assertNotIn("entraid-principal-sp-ms", nodes)
        held = nodes["entraid-principal-sp-cli"].extra_fields
        self.assertEqual(held["entra_home_tenant"], "Microsoft")
        self.assertEqual(held["identity_privilege"], "High privilege")
        self.assertEqual(
            held["identity_permissions"],
            [
                "Microsoft Graph: Directory.ReadWrite.All (delegated, all users)",
                "Microsoft Graph: User.Read (delegated, all users)",
            ],
        )

    def test_an_app_registration_carries_what_an_architect_acts_on(self) -> None:
        nodes = tree()
        payments = nodes["entraid-application-app-pay"].extra_fields
        self.assertEqual(payments["entra_app_id"], "aaaa-pay")
        self.assertEqual(payments["identity_created"], "2026-03-01")
        self.assertEqual(payments["identity_kind"], "App registration")
        # An app registration has no state to be enabled or not: none is said.
        self.assertNotIn("identity_enabled", payments)
        self.assertEqual(payments["identity_ownership"], "Owned")
        self.assertEqual(payments["entra_owners"], ["Ada Byron"])
        self.assertEqual(payments["identity_credential_status"], "Expires soon")
        self.assertEqual(payments["identity_credential_expires"], "2027-01-01")
        self.assertEqual(payments["dog_tag_apm"], "APM10001")
        self.assertEqual(payments["identity_privilege"], "No permissions")
        legacy = nodes["entraid-application-app-old"]
        self.assertEqual(legacy.extra_fields["identity_ownership"], "No owner")
        self.assertEqual(legacy.extra_fields["identity_credential_status"], "Expired")
        self.assertEqual(legacy.extra_fields["identity_privilege"], "High privilege requested")
        self.assertEqual(
            legacy.extra_fields["identity_high_privilege"],
            ["Microsoft Graph: Directory.ReadWrite.All (requested, application)"],
        )
        self.assertNotIn("dog_tag_apm", legacy.extra_fields)
        self.assertEqual(legacy.connections, ["entraid-principal-sp-graph"])
        # What a registration asks for is not what it was granted: it states no grant.
        self.assertNotIn("access_grants", legacy.extra_fields)

    def test_a_service_principal_carries_its_permissions_roles_cover_and_use(self) -> None:
        nodes = tree()
        payments = nodes["entraid-principal-sp-pay"]
        self.assertEqual(
            payments.extra_fields["identity_permissions"],
            ["Microsoft Graph: User.Read.All (application)"],
        )
        self.assertEqual(
            payments.extra_fields["entra_directory_roles"], ["Directory Readers on /au-1"]
        )
        self.assertEqual(
            payments.extra_fields["entra_azure_roles"],
            ["Named values reader on /subscriptions/0000/resourceGroups/rg-pay"],
        )
        # It reads every user of the tenant as itself: not standard, and why is said.
        self.assertEqual(payments.extra_fields["identity_privilege"], "Broad read")
        # The estate's one policy is for users signing in to it, which is not cover.
        self.assertEqual(
            payments.extra_fields["entra_conditional_access"], "No Conditional Access policy"
        )
        self.assertNotIn("entra_conditional_access_policies", payments.extra_fields)
        self.assertEqual(payments.extra_fields["identity_activity"], "Active")
        self.assertEqual(payments.extra_fields["identity_last_used"], "2026-12-10")
        self.assertIs(payments.extra_fields["identity_enabled"], True)
        self.assertEqual(payments.extra_fields["identity_kind"], "Service principal")
        self.assertEqual(payments.connections, ["entraid-principal-sp-graph"])
        # What was consented to is a grant, and the principal says which.
        self.assertEqual(payments.extra_fields["access_grants"], ["entraid-principal-sp-graph"])
        # It names no application itself, so it takes its registration's tag.
        self.assertEqual(payments.extra_fields["dog_tag_apm"], "APM10001")
        legacy = nodes["entraid-principal-sp-old"].extra_fields
        self.assertEqual(legacy["identity_privilege"], "High privilege")
        self.assertEqual(
            legacy["identity_high_privilege"],
            [
                "Directory role: Global Administrator",
                "Microsoft Graph: Directory.ReadWrite.All (application)",
            ],
        )
        self.assertEqual(legacy["entra_conditional_access"], "No Conditional Access policy")
        self.assertEqual(legacy["identity_activity"], "Unused")
        vendor = nodes["entraid-principal-sp-saas"].extra_fields
        self.assertEqual(vendor["entra_home_tenant"], "Another tenant")
        self.assertEqual(vendor["identity_privilege"], "Standard")
        self.assertEqual(vendor["identity_activity"], "No sign-in recorded")
        # Another organisation's application is beyond this tenant's policies.
        self.assertEqual(vendor["entra_conditional_access"], "Not applicable")

    def test_a_tag_of_its_own_wins_over_the_registration_s(self) -> None:
        held = estate()
        held["/v1.0/servicePrincipals"] = [
            GRAPH_SP,
            {**PAYMENTS_SP, "tags": ["dog-tag-apm20002"], "accountEnabled": None},
        ]
        fields = tree(held)["entraid-principal-sp-pay"].extra_fields
        self.assertEqual(fields["dog_tag_apm"], "APM20002")
        self.assertNotIn("identity_enabled", fields)

    def test_a_managed_identity_is_azure_s_to_own_and_renew(self) -> None:
        managed = tree()["entraid-principal-sp-mi"].extra_fields
        self.assertEqual(managed["identity_kind"], "Managed identity, system assigned")
        self.assertEqual(managed["entra_azure_resource_id"], RESOURCE_ID)
        self.assertEqual(managed["identity_ownership"], "Not applicable")
        self.assertEqual(managed["identity_credential_status"], "Managed by Azure")
        self.assertEqual(managed["entra_conditional_access"], "Not applicable")
        self.assertNotIn("identity_credentials", managed)
        self.assertEqual(managed["entra_azure_roles"], ["Owner on /subscriptions/0000"])
        self.assertEqual(managed["identity_privilege"], "High privilege")

    def test_a_policy_names_its_state_its_reach_and_what_it_names(self) -> None:
        nodes = tree()
        policy = nodes["entraid-policy-pol-1"]
        self.assertEqual(
            policy.extra_fields,
            {
                "entra_policy_state": "enabled",
                "entra_policy_scope": "Users of selected applications",
                "entra_policy_controls": ["mfa"],
            },
        )
        self.assertEqual(policy.connections, ["entraid-principal-sp-pay"])
        # A policy is scoped to a principal; it is granted nothing of it.
        self.assertNotIn("access_grants", policy.extra_fields)
        held = estate()
        held["/v1.0/identity/conditionalAccess/policies"] = [
            {
                "id": "pol-all",
                "state": "enabled",
                "conditions": {"applications": {"includeApplications": ["All"]}},
            },
            {"id": "pol-none", "state": "disabled", "grantControls": {"builtInControls": []}},
            {"id": ""},
        ]
        nodes = tree(held)
        self.assertEqual(
            nodes["entraid-policy-pol-all"].extra_fields["entra_policy_scope"],
            "Users of all applications",
        )
        self.assertEqual(nodes["entraid-policy-pol-all"].name, "pol-all")
        self.assertEqual(
            nodes["entraid-policy-pol-none"].extra_fields["entra_policy_scope"], "No applications"
        )
        self.assertEqual(sum(1 for key in nodes if key.startswith("entraid-policy-")), 2)

    def test_a_policy_for_workload_identities_covers_the_service_principals_it_names(self) -> None:
        def workload(policy_id: str, state: str, *named: str) -> Dict[str, Any]:
            return {
                "id": policy_id,
                "displayName": policy_id,
                "state": state,
                "conditions": {
                    "applications": {"includeApplications": ["All"]},
                    "clientApplications": {
                        "includeServicePrincipals": list(named),
                        "excludeServicePrincipals": ["sp-old"],
                    },
                },
                "grantControls": {"builtInControls": ["block"]},
            }

        held = estate()
        held["/v1.0/identity/conditionalAccess/policies"] = [
            POLICY,
            workload("pol-one", "enabled", "sp-pay", "sp-gone"),
            workload("pol-all", "enabledForReportingButNotEnforced", "ServicePrincipalsInMyTenant"),
        ]
        nodes = tree(held)
        payments = nodes["entraid-principal-sp-pay"].extra_fields
        self.assertEqual(payments["entra_conditional_access"], "Covered")
        self.assertEqual(payments["entra_conditional_access_policies"], ["pol-all", "pol-one"])
        # Excluded from both, and named by the users' policy only as an application.
        self.assertEqual(
            nodes["entraid-principal-sp-old"].extra_fields["entra_conditional_access"],
            "No Conditional Access policy",
        )
        # Neither a managed identity nor another organisation's application is in reach.
        for outside in ("entraid-principal-sp-mi", "entraid-principal-sp-saas"):
            self.assertEqual(
                nodes[outside].extra_fields["entra_conditional_access"], "Not applicable"
            )
        one = nodes["entraid-policy-pol-one"]
        self.assertEqual(one.extra_fields["entra_policy_scope"], "Selected service principals")
        self.assertEqual(one.connections, ["entraid-principal-sp-pay"])
        self.assertNotIn("access_grants", one.extra_fields)
        every = nodes["entraid-policy-pol-all"]
        self.assertEqual(
            every.extra_fields["entra_policy_scope"], "All service principals of this tenant"
        )
        self.assertEqual(every.connections, [])
        # A multi-tenant application registered here is not in reach either.
        held = estate()
        held["/v1.0/applications"] = [{**PAYMENTS_APP, "signInAudience": "AzureADMultipleOrgs"}]
        held["/v1.0/identity/conditionalAccess/policies"] = [
            workload("pol-all", "enabled", "ServicePrincipalsInMyTenant")
        ]
        nodes = tree(held)
        self.assertEqual(
            nodes["entraid-principal-sp-pay"].extra_fields["entra_conditional_access"],
            "Not applicable",
        )

    def test_two_reads_give_the_same_tree_and_nothing_secret(self) -> None:
        first = [vars(node) for node in tree().values()]
        second = [vars(node) for node in tree().values()]
        self.assertEqual(first, second)
        text = json.dumps(first, default=str)
        # Every credential of the fake holds a hint, a label, a thumbprint, a key and
        # a value, and every owner an address: none of it is anywhere in the tree.
        for never in (*NEVER_KEPT, TOKEN, "customKeyIdentifier", "CN="):
            self.assertNotIn(never, text)
        self.assertIn(KEY_1, text)
        self.assertIn(CERT_2, text)

    def test_refused_conditional_access_names_its_policies_as_unread(self) -> None:
        source = connector(FakeSession(estate()))
        source.fetch_resource_tree()
        self.assertEqual(source.read_report().unread_resource_types, frozenset())
        held = estate()
        held["/v1.0/identity/conditionalAccess/policies"] = 403
        source = connector(FakeSession(held))
        with self.assertLogs(LOGGER, "WARNING"):
            nodes = source.fetch_resource_tree()
        # The policies Ardoq holds are kept: the listing said nothing of them.
        self.assertEqual(
            source.read_report().unread_resource_types, frozenset({"EntraConditionalAccessPolicy"})
        )
        self.assertFalse([n for n in nodes if n.resource_type == "EntraConditionalAccessPolicy"])

    def test_with_names_hidden_an_owner_is_counted_and_not_named(self) -> None:
        shown = tree()["entraid-application-app-pay"].extra_fields
        self.assertEqual(shown["entra_owners"], ["Ada Byron"])
        flags = FakeFlags(
            **{FF_FEATURE_ENTRA_SIGN_IN_ACTIVITY: True, FF_FEATURE_IDENTITY_HIDE_NAMES: True}
        )
        nodes = tree(flags=flags)
        hidden = nodes["entraid-application-app-pay"].extra_fields
        self.assertNotIn("entra_owners", hidden)
        self.assertEqual((hidden["entra_owner_count"], hidden["identity_ownership"]), (1, "Owned"))
        self.assertNotIn("Ada Byron", json.dumps([vars(n) for n in nodes.values()], default=str))

    def test_what_the_tenant_does_not_offer_is_not_reported_and_the_run_goes_on(self) -> None:
        held = estate()
        held["/v1.0/identity/conditionalAccess/policies"] = 403
        held["/v1.0/roleManagement/directory/roleAssignments"] = 403
        held["/beta/reports/servicePrincipalSignInActivities"] = 400
        held[f"arm:{ROLE_DEFINITIONS}"] = 403
        with self.assertLogs(LOGGER, "WARNING") as logged:
            nodes = tree(held)
        self.assertEqual(len(logged.records), 4)
        fields = nodes["entraid-principal-sp-old"].extra_fields
        self.assertEqual(fields["entra_conditional_access"], "Not reported")
        self.assertEqual(fields["identity_activity"], "Not reported")
        self.assertNotIn("entra_directory_roles", fields)
        # It was granted a permission that writes: that much is known, and is high.
        self.assertEqual(fields["identity_privilege"], "High privilege")
        managed = nodes["entraid-principal-sp-mi"].extra_fields
        self.assertNotIn("entra_azure_roles", managed)
        # It is Owner of a subscription, which this read could not see: it does not
        # say it holds nothing.
        self.assertEqual(managed["identity_privilege"], "Not reported")
        self.assertEqual(
            nodes["entraid-principal-sp-pay"].extra_fields["identity_privilege"], "Not reported"
        )
        # An app registration holds no roles: what it requests is all there is.
        self.assertEqual(
            nodes["entraid-application-app-pay"].extra_fields["identity_privilege"],
            "No permissions",
        )
        self.assertFalse(any(key.startswith("entraid-policy-") for key in nodes))

    def test_azure_roles_are_not_reported_when_any_part_is_refused(self) -> None:
        for refused in (f"arm:{GRAPH_QUERY}:roleassignments", f"arm:{GRAPH_QUERY}:roledefinitions"):
            held = estate()
            held[refused] = 403
            with self.subTest(refused=refused), self.assertLogs(LOGGER, "WARNING"):
                self.assertNotIn(
                    "entra_azure_roles", tree(held)["entraid-principal-sp-mi"].extra_fields
                )
        self.assertNotIn(
            "entra_azure_roles", tree(arm=False)["entraid-principal-sp-mi"].extra_fields
        )
        held = estate()
        held["/v1.0/roleManagement/directory/roleDefinitions"] = 403
        with self.assertLogs(LOGGER, "WARNING"):
            self.assertNotIn(
                "entra_directory_roles", tree(held)["entraid-principal-sp-old"].extra_fields
            )

    def test_the_sign_in_report_is_read_only_with_its_flag(self) -> None:
        for flags in (FakeFlags(), None):
            session = FakeSession(estate())
            built = EntraIdConnector(
                reader(session), None, flags=flags, session=session, clock=lambda: NOW
            )
            nodes = {node.id: node for node in built.fetch_resource_tree()}
            self.assertFalse(any("/beta/" in key for _, key, _ in session.requested))
            self.assertEqual(
                nodes["entraid-principal-sp-pay"].extra_fields["identity_activity"], "Not reported"
            )

    def test_an_empty_sign_in_report_is_not_reported(self) -> None:
        # Seen live: a tenant without a premium licence is answered 200 and no rows.
        held = estate()
        held["/beta/reports/servicePrincipalSignInActivities"] = []
        session = FakeSession(held)
        with self.assertLogs(entra.__name__, level="WARNING") as caught:
            nodes = {node.id: node for node in connector(session).fetch_resource_tree()}
        self.assertEqual(len(caught.records), 1)
        self.assertIn("sign-in report holds no record", caught.output[0])
        for key in ("entraid-principal-sp-pay", "entraid-principal-sp-old"):
            fields = nodes[key].extra_fields
            self.assertEqual(fields["identity_activity"], "Not reported")
            self.assertNotIn("identity_last_used", fields)

    def test_a_relation_that_may_have_been_cut_short_is_read_whole(self) -> None:
        many = [{"id": f"u-{n}", "displayName": f"Owner {n:02d}"} for n in range(25)]
        held = estate()
        held["/v1.0/applications"] = [{**PAYMENTS_APP, "owners": many[: entra.EXPAND_LIMIT]}]
        held["/v1.0/applications/app-pay/owners"] = many
        held["/v1.0/servicePrincipals"] = [
            GRAPH_SP,
            {**PAYMENTS_SP, "owners": many[: entra.EXPAND_LIMIT]},
        ]
        held["/v1.0/servicePrincipals/sp-pay/owners"] = many[:22]
        session = FakeSession(held)
        nodes = {node.id: node for node in connector(session).fetch_resource_tree()}
        self.assertEqual(nodes["entraid-application-app-pay"].extra_fields["entra_owner_count"], 25)
        self.assertEqual(nodes["entraid-principal-sp-pay"].extra_fields["entra_owner_count"], 22)
        asked = [(key, params) for _, key, params in session.requested if key.endswith("/owners")]
        self.assertEqual(
            asked,
            [
                ("/v1.0/applications/app-pay/owners", {"$select": "id,displayName"}),
                ("/v1.0/servicePrincipals/sp-pay/owners", {"$select": "id,displayName"}),
            ],
        )

    def test_one_relation_is_expanded_in_each_listing(self) -> None:
        session = FakeSession(estate())
        connector(session).fetch_resource_tree()
        expands = [
            params.get("$expand") for _, _, params in session.requested if "$expand" in params
        ]
        self.assertEqual(
            expands,
            [
                "owners($select=id,displayName)",
                "appRoleAssignments",
                "owners($select=id,displayName)",
                "principal",
            ],
        )
        selected = " ".join(str(params.get("$select", "")) for _, _, params in session.requested)
        for never in ("hint", "secretText", "mail", "userPrincipalName"):
            self.assertNotIn(never, selected)
        self.assertTrue(all(verb in ("GET", "POST") for verb, _, _ in session.requested))
        posts = [key for verb, key, _ in session.requested if verb == "POST"]
        self.assertTrue(all(key.startswith(f"arm:{GRAPH_QUERY}") for key in posts))

    def test_a_tenant_that_cannot_be_named_or_listed_fails_the_source(self) -> None:
        for path, held_value in (
            ("/v1.0/organization", []),
            ("/v1.0/organization", [{"id": ""}]),
            ("/v1.0/applications", 403),
            ("/v1.0/servicePrincipals", 500),
            ("/v1.0/oauth2PermissionGrants", 403),
        ):
            held = estate()
            held[path] = held_value
            with self.subTest(path=path), self.assertRaises(APIError):
                connector(FakeSession(held)).fetch_resource_tree()

    def test_azure_that_cannot_be_signed_in_to_is_not_reported_and_the_run_goes_on(self) -> None:
        def refuse() -> str:
            raise RuntimeError("AADSTS500011 no resource principal\nERROR forged line")

        refused_sign_in = FakeSession(estate())
        no_token = FakeSession(estate())
        unauthorised = FakeSession({**estate(), f"arm:{GRAPH_QUERY}:roleassignments": 401})
        cases = (
            (refused_sign_in, reader(refused_sign_in, ARM_BASE_URL, required=False, token=refuse)),
            (no_token, reader(no_token, ARM_BASE_URL, required=False, token=lambda: "")),
            (unauthorised, reader(unauthorised, ARM_BASE_URL, required=False)),
        )
        for session, arm in cases:
            built = EntraIdConnector(reader(session), arm, session=session, clock=lambda: NOW)
            with self.assertLogs(LOGGER, "WARNING") as logged:
                nodes = {node.id: node for node in built.fetch_resource_tree()}
            # Said once.
            self.assertEqual(len(logged.records), 1)
            self.assertEqual(logged.records[0].levelname, "WARNING")
            # What the sign-in answered is logged as one line, whatever it holds.
            self.assertNotIn("\n", logged.records[0].getMessage())
            managed = nodes["entraid-principal-sp-mi"].extra_fields
            self.assertNotIn("entra_azure_roles", managed)
            self.assertEqual(managed["identity_privilege"], "Not reported")
            self.assertEqual(len(nodes), 10)
        # The sign-in was tried once, not once for each of the three Azure listings.
        self.assertFalse(any(key.startswith("arm:") for _, key, _ in refused_sign_in.requested))
        # Microsoft Graph is what the source reads: there a 401 is a failure.
        with self.assertRaises(APIError), self.assertLogs(LOGGER, "ERROR"):
            tree({**estate(), "/v1.0/identity/conditionalAccess/policies": 401})

    def test_owners_that_were_not_returned_are_not_reported_as_no_owner(self) -> None:
        held = estate()
        unexpanded = {key: value for key, value in PAYMENTS_APP.items() if key != "owners"}
        held["/v1.0/applications"] = [unexpanded, LEGACY_APP]
        # The owners listing of service principals leaves one out and returns
        # another without the relation it was asked to expand.
        held["/v1.0/servicePrincipals#owners"] = [
            {"id": "sp-old", "owners": []},
            {"id": "sp-saas"},
            {"id": "sp-graph", "owners": []},
        ]
        nodes = tree(held)
        payments = nodes["entraid-application-app-pay"].extra_fields
        self.assertEqual(payments["identity_ownership"], "Not reported")
        self.assertNotIn("entra_owner_count", payments)
        # One whose owners came back empty has none, and says so.
        self.assertEqual(
            nodes["entraid-application-app-old"].extra_fields["identity_ownership"], "No owner"
        )
        self.assertEqual(
            nodes["entraid-principal-sp-old"].extra_fields["identity_ownership"], "No owner"
        )
        for left_out in ("entraid-principal-sp-pay", "entraid-principal-sp-saas"):
            fields = nodes[left_out].extra_fields
            self.assertEqual(fields["identity_ownership"], "Not reported")
            self.assertNotIn("entra_owner_count", fields)
        # A managed identity is still Azure's to own.
        self.assertEqual(
            nodes["entraid-principal-sp-mi"].extra_fields["identity_ownership"], "Not applicable"
        )

    def test_a_service_principal_without_its_app_roles_is_asked_for_them_alone(self) -> None:
        def unexpanded() -> Dict[str, Any]:
            return {k: v for k, v in PAYMENTS_SP.items() if k != "appRoleAssignments"}

        held = estate()
        held["/v1.0/servicePrincipals"] = [GRAPH_SP, unexpanded(), LEGACY_SP]
        held["/v1.0/servicePrincipals/sp-pay/appRoleAssignments"] = [
            {
                "resourceId": "sp-graph",
                "resourceDisplayName": "Microsoft Graph",
                "appRoleId": WRITE_ROLE,
            }
        ]
        nodes = tree(held)
        payments = nodes["entraid-principal-sp-pay"].extra_fields
        self.assertEqual(
            payments["identity_permissions"],
            ["Microsoft Graph: Directory.ReadWrite.All (application)"],
        )
        self.assertEqual(payments["identity_privilege"], "High privilege")
        # The others are read as before: one record does not fail the source.
        self.assertEqual(
            nodes["entraid-principal-sp-old"].extra_fields["identity_privilege"], "High privilege"
        )
        # Only when its own listing fails too does the read fail.
        for failure in (500, None):
            held = estate()
            held["/v1.0/servicePrincipals"] = [GRAPH_SP, unexpanded()]
            if failure is not None:
                held["/v1.0/servicePrincipals/sp-pay/appRoleAssignments"] = failure
            with self.subTest(failure=failure), self.assertRaises(APIError):
                with self.assertLogs(LOGGER, "ERROR"):
                    tree(held)

    def test_a_role_whose_definition_was_not_returned_is_still_classed(self) -> None:
        held = estate()
        held["/v1.0/roleManagement/directory/roleDefinitions"] = []
        held[f"arm:{ROLE_DEFINITIONS}"] = []
        held[f"arm:{GRAPH_QUERY}:roledefinitions"] = []
        nodes = tree(held)
        legacy = nodes["entraid-principal-sp-old"].extra_fields
        self.assertEqual(legacy["entra_directory_roles"], [GLOBAL_ADMINISTRATOR])
        self.assertIn(f"Directory role: {GLOBAL_ADMINISTRATOR}", legacy["identity_high_privilege"])
        managed = nodes["entraid-principal-sp-mi"].extra_fields
        self.assertEqual(managed["entra_azure_roles"], [f"{OWNER_ROLE} on /subscriptions/0000"])
        self.assertEqual(managed["identity_privilege"], "High privilege")
        # Its two roles are not known by ID, and what they allow was not returned.
        payments = nodes["entraid-principal-sp-pay"].extra_fields
        self.assertEqual(payments["entra_directory_roles"], [f"{DIRECTORY_READERS} on /au-1"])
        self.assertEqual(payments["identity_privilege"], "Not reported")

    def test_a_custom_role_is_classed_in_the_tree_by_what_it_allows(self) -> None:
        def payments(*actions: str) -> Dict[str, Any]:
            held = estate()
            # Its template ID is a built-in's, which a custom role's author may give it.
            held["/v1.0/roleManagement/directory/roleDefinitions"] = [
                {
                    **directory_role("custom-1", "Tenant keys", *actions, built_in=False),
                    "templateId": GLOBAL_ADMINISTRATOR,
                }
            ]
            held["/v1.0/roleManagement/directory/roleAssignments"] = [
                {"principalId": "sp-pay", "roleDefinitionId": "custom-1", "directoryScopeId": None}
            ]
            return tree(held)["entraid-principal-sp-pay"].extra_fields

        allowed = payments("microsoft.directory/applications/credentials/update")
        self.assertEqual(allowed["entra_directory_roles"], ["Tenant keys"])
        self.assertEqual(allowed["identity_high_privilege"], ["Directory role: Tenant keys"])
        reads = payments("microsoft.directory/applications/standard/read")
        self.assertEqual(reads["entra_directory_roles"], ["Tenant keys"])
        self.assertEqual(reads["identity_privilege"], "Broad read")
        # An Azure custom role that allows everything, over a subscription.
        held = estate()
        held[f"arm:{GRAPH_QUERY}:roleassignments"] = [
            azure_assignment("sp-pay", CUSTOM_ROLE, "/subscriptions/0000")
        ]
        for actions, level in (
            (("*",), "High privilege"),
            (("Microsoft.Authorization/*",), "High privilege"),
            (("Microsoft.Storage/*",), "Broad read"),
        ):
            held[f"arm:{GRAPH_QUERY}:roledefinitions"] = [
                custom_role(CUSTOM_ROLE, "Custom everything", *actions)
            ]
            with self.subTest(actions=actions):
                fields = tree(held)["entraid-principal-sp-pay"].extra_fields
                self.assertEqual(fields["identity_privilege"], level)
                self.assertEqual(
                    fields["entra_azure_roles"], ["Custom everything on /subscriptions/0000"]
                )
        query = entra._CUSTOM_ROLE_QUERY  # pyright: ignore[reportPrivateUsage]
        self.assertIn("permissions = properties.permissions", query)

    def test_azure_roles_read_from_only_some_subscriptions_are_not_the_whole(self) -> None:
        # Resource Graph answers 200 with what the identity may see. Only one
        # that may list the assignments at the tenant root sees them all.
        held = estate()
        held[ROOT_ASSIGNMENTS] = 403
        with self.assertLogs(level="WARNING") as logged:
            nodes = tree(held)
        self.assertEqual(len(logged.records), 2)
        self.assertIn("tenant root management group", logged.output[0])
        self.assertIn("Reader on the tenant root management group", logged.output[1])
        # It may be Owner of a subscription this read could not see.
        payments = nodes["entraid-principal-sp-pay"].extra_fields
        self.assertEqual(payments["identity_privilege"], "Not reported")
        self.assertEqual(
            payments["entra_azure_roles"],
            ["Named values reader on /subscriptions/0000/resourceGroups/rg-pay"],
        )
        self.assertEqual(
            nodes["entraid-principal-sp-saas"].extra_fields["identity_privilege"], "Not reported"
        )
        # What was found and is high is high.
        self.assertEqual(
            nodes["entraid-principal-sp-mi"].extra_fields["identity_privilege"], "High privilege"
        )
        # An app registration holds no Azure role.
        self.assertEqual(
            nodes["entraid-application-app-pay"].extra_fields["identity_privilege"],
            "No permissions",
        )

    def test_azure_roles_at_the_tenant_root_are_read_with_the_rest(self) -> None:
        held = estate()
        first = held[f"arm:{GRAPH_QUERY}:roleassignments"][0]
        held[ROOT_ASSIGNMENTS] = [
            {
                "id": f"{ROOT_GROUP}/providers/Microsoft.Authorization/roleAssignments/r-1",
                "properties": {
                    "principalId": "sp-saas",
                    "principalType": "ServicePrincipal",
                    "roleDefinitionId": f"{BUILT_IN_ROLES}/{OWNER_ROLE}",
                    "scope": ROOT_GROUP,
                },
            },
            {
                "id": "/providers/Microsoft.Authorization/roleAssignments/r-2",
                "properties": {
                    "principalId": "u-1",
                    "principalType": "User",
                    "roleDefinitionId": f"{BUILT_IN_ROLES}/{OWNER_ROLE}",
                    "scope": "/",
                },
            },
            # Resource Graph gave this one too: it is one assignment, not two.
            {
                "id": first["id"].upper(),
                "properties": {k: v for k, v in first.items() if k != "id"},
            },
        ]
        session = FakeSession(held)
        nodes = {node.id: node for node in connector(session).fetch_resource_tree()}
        vendor = nodes["entraid-principal-sp-saas"].extra_fields
        self.assertEqual(vendor["entra_azure_roles"], [f"Owner on {ROOT_GROUP}"])
        self.assertEqual(vendor["identity_privilege"], "High privilege")
        self.assertEqual(
            nodes["entraid-principal-sp-mi"].extra_fields["entra_azure_roles"],
            ["Owner on /subscriptions/0000"],
        )
        self.assertEqual(
            nodes["entraid-principal-sp-pay"].extra_fields["identity_privilege"], "Broad read"
        )
        asked = {
            key: (params, sent)
            for (_, key, params), sent in zip(session.requested, session.kwargs, strict=True)
        }
        self.assertEqual(
            asked[ROOT_ASSIGNMENTS][0], {"api-version": "2022-04-01", "$filter": "atScope()"}
        )
        # The query is scoped to the tenant's root management group and all beneath.
        scoped = asked[f"arm:{GRAPH_QUERY}:roleassignments"][1]["json"]
        self.assertEqual(scoped["managementGroups"], [TENANT])
        self.assertNotIn("=~ 'ServicePrincipal'", scoped["query"])
        self.assertIn("principalType !~ 'User'", scoped["query"])

    def test_a_role_held_through_a_group_is_its_members(self) -> None:
        def held_with(members: Any) -> Dict[str, Any]:
            held = estate()
            held["/v1.0/roleManagement/directory/roleAssignments"] = [
                {
                    "principalId": "grp-1",
                    "roleDefinitionId": GLOBAL_ADMINISTRATOR,
                    "directoryScopeId": "/",
                    "principal": {**GROUP, "id": "grp-1"},
                }
            ]
            held[f"arm:{GRAPH_QUERY}:roleassignments"] = [
                azure_assignment("grp-1", OWNER_ROLE, "/subscriptions/0000", "Group"),
                azure_assignment("sp-old", READER_ROLE, "/subscriptions/0000"),
            ]
            held[f"arm:{ROLE_DEFINITIONS}"].append(
                {
                    "name": READER_ROLE,
                    "properties": {"roleName": "Reader", "permissions": [{"actions": ["*/read"]}]},
                }
            )
            if members is not None:
                held["/v1.0/groups/grp-1/transitiveMembers"] = members
            return held

        members = [
            {**SERVICE_PRINCIPAL, "id": "sp-pay"},
            {"@odata.type": "#microsoft.graph.user", "id": "u-1"},
            {**GROUP, "id": "grp-nested"},
        ]
        session = FakeSession(held_with(members))
        nodes = {node.id: node for node in connector(session).fetch_resource_tree()}
        payments = nodes["entraid-principal-sp-pay"].extra_fields
        self.assertEqual(
            payments["entra_directory_roles"], ["Global Administrator, through group grp-1"]
        )
        self.assertEqual(
            payments["entra_azure_roles"], ["Owner on /subscriptions/0000, through group grp-1"]
        )
        self.assertEqual(
            payments["identity_high_privilege"],
            [
                "Azure role: Owner on /subscriptions/0000, through group grp-1",
                "Directory role: Global Administrator, through group grp-1",
            ],
        )
        # One who is not a member holds neither, and what it holds itself is all.
        legacy = nodes["entraid-principal-sp-old"].extra_fields
        self.assertNotIn("entra_directory_roles", legacy)
        self.assertEqual(legacy["entra_azure_roles"], ["Reader on /subscriptions/0000"])
        # The group's members are listed once, for both kinds of role.
        listings = [key for _, key, _ in session.requested if "transitiveMembers" in key]
        self.assertEqual(listings, ["/v1.0/groups/grp-1/transitiveMembers"])
        # Members that cannot be read: anyone may hold the role through the group.
        for refusal in (403, None):
            with self.subTest(refusal=refusal), self.assertLogs(LOGGER, "WARNING") as logged:
                nodes = tree(held_with(refusal))
            self.assertIn("members of a group that holds a role", logged.output[0])
            for name in ("sp-pay", "sp-mi", "sp-saas"):
                self.assertEqual(
                    nodes[f"entraid-principal-{name}"].extra_fields["identity_privilege"],
                    "Not reported",
                )
            # It was granted a permission that writes: that much is known.
            self.assertEqual(
                nodes["entraid-principal-sp-old"].extra_fields["identity_privilege"],
                "High privilege",
            )

    def test_azure_that_fails_is_not_reported_and_the_run_goes_on(self) -> None:
        failures: Tuple[Tuple[str, Any], ...] = (
            (f"arm:{GRAPH_QUERY}:roleassignments", 500),
            (f"arm:{GRAPH_QUERY}:roledefinitions", 503),
            (f"arm:{ROLE_DEFINITIONS}", requests.ConnectionError("reset\nERROR forged line")),
            (ROOT_ASSIGNMENTS, requests.Timeout("timed out")),
            (ROOT_ASSIGNMENTS, 500),
        )
        for key, failure in failures:
            held = estate()
            held[key] = failure
            with self.subTest(key=key), self.assertLogs(level="WARNING") as logged:
                nodes = tree(held)
            # Said once, as a warning, on one line.
            self.assertEqual([record.levelname for record in logged.records], ["WARNING"])
            self.assertIn("could not read Azure roles", logged.output[0])
            self.assertNotIn("\n", logged.records[0].getMessage())
            self.assertEqual(len(nodes), 10)
            managed = nodes["entraid-principal-sp-mi"].extra_fields
            self.assertNotIn("entra_azure_roles", managed)
            self.assertEqual(managed["identity_privilege"], "Not reported")
            self.assertEqual(
                nodes["entraid-principal-sp-old"].extra_fields["identity_privilege"],
                "High privilege",
            )

    def test_a_long_delegated_grant_is_high_in_the_tree(self) -> None:
        held = estate()
        reads = " ".join(f"Thing{n}.Read.All" for n in range(20))
        held["/v1.0/oauth2PermissionGrants"] = [
            {
                "clientId": "sp-saas",
                "consentType": "AllPrincipals",
                "resourceId": "sp-graph",
                "scope": f"{reads} Directory.ReadWrite.All",
            }
        ]
        vendor = tree(held)["entraid-principal-sp-saas"].extra_fields
        self.assertEqual(vendor["identity_privilege"], "High privilege")
        self.assertEqual(vendor["identity_permission_count"], 21)

    def test_records_without_an_id_are_left_out(self) -> None:
        held = estate()
        held["/v1.0/applications"] = [PAYMENTS_APP, {"displayName": "no id"}]
        held["/v1.0/servicePrincipals"] = [
            GRAPH_SP,
            PAYMENTS_SP,
            {"displayName": "no id", "appRoleAssignments": []},
        ]
        nodes = tree(held)
        self.assertEqual(
            sum(1 for node in nodes.values() if node.resource_type == "EntraApplication"), 1
        )
        self.assertEqual(connector(FakeSession(held)).fetch_data(), [])


class TestCreate(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        Config.IDENTITY_ARDOQ_WORKSPACE_ID = "ws-identity"
        Config.ENTRA_GRAPH_BASE_URL = None
        self.enabled = FakeFlags(**{FF_CONNECTOR_ENTRA_ID: True})
        self.credential = MagicMock()
        self.credential.get_token.return_value = MagicMock(token=TOKEN)
        patcher = patch("azure.identity.DefaultAzureCredential", return_value=self.credential)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_off_unless_the_flag_is_on_and_the_workspace_is_set(self) -> None:
        self.assertIsNone(EntraIdConnector.create(FakeFlags(), session=MagicMock()))
        Config.IDENTITY_ARDOQ_WORKSPACE_ID = None
        Config.ARDOQ_WORKSPACE_ID = "ws-default"
        self.assertIsNone(EntraIdConnector.create(self.enabled, session=MagicMock()))

    def test_created_it_signs_in_for_graph_and_for_resource_manager(self) -> None:
        session = FakeSession(estate())
        created = EntraIdConnector.create(self.enabled, session=session)
        assert isinstance(created, EntraIdConnector)
        self.assertEqual(created.get_ardoq_workspace_id(), "ws-identity")
        self.assertEqual(created.source_name, "EntraID")
        self.assertGreater(len(created.fetch_resource_tree()), 1)
        scopes = {call.args[0] for call in self.credential.get_token.call_args_list}
        self.assertEqual(scopes, {f"{GRAPH}/.default", f"{ARM_BASE_URL}/.default"})
        # Azure is beside the point of the source: its reader is not a required one.
        arm = created._arm  # pyright: ignore[reportPrivateUsage]
        assert arm is not None
        self.assertEqual(arm._not_offered, {400, 401, 403, 404})  # pyright: ignore[reportPrivateUsage]
        self.assertNotIn(TOKEN, repr(Config.current()))
        created.close()
        self.credential.close.assert_called_once_with()

    def test_a_national_cloud_is_read_at_its_own_address(self) -> None:
        Config.ENTRA_GRAPH_BASE_URL = "https://graph.microsoft.us/"
        own = MagicMock(spec=requests.Session)
        own.request.return_value = FakeResponse(200, {"value": []})
        with patch.object(entra, "create_session_with_retries", return_value=own):
            created = EntraIdConnector.create(self.enabled)
        assert isinstance(created, EntraIdConnector)
        with self.assertRaises(APIError):
            created.fetch_resource_tree()
        self.assertEqual(
            own.request.call_args.args[1], "https://graph.microsoft.us/v1.0/organization"
        )
        self.credential.get_token.assert_called_with("https://graph.microsoft.us/.default")
        # The global Azure Resource Manager is not a national cloud's: no reader is
        # built for it, no token is asked for it and nothing is sent to it.
        self.assertIsNone(created._arm)  # pyright: ignore[reportPrivateUsage]
        asked = {call.args[0] for call in self.credential.get_token.call_args_list}
        self.assertEqual(asked, {"https://graph.microsoft.us/.default"})
        for call in own.request.call_args_list:
            self.assertTrue(call.args[1].startswith("https://graph.microsoft.us/"))

    def test_an_address_that_is_not_safe_to_call_stops_the_run(self) -> None:
        for unsafe in ("http://graph.microsoft.com", "https://graph.microsoft.com/?x=1"):
            Config.ENTRA_GRAPH_BASE_URL = unsafe
            with self.subTest(unsafe=unsafe), self.assertRaises(ConfigurationError):
                EntraIdConnector.create(self.enabled, session=MagicMock())

    def test_a_credential_that_cannot_be_closed_still_closes_the_session(self) -> None:
        session = MagicMock()
        built = EntraIdConnector(reader(session), None, session=session, credential=object())
        built.close()
        session.close.assert_called_once_with()
        failing = MagicMock()
        failing.close.side_effect = RuntimeError("gone")
        built = EntraIdConnector(reader(session), None, session=session, credential=failing)
        with self.assertRaises(RuntimeError):
            built.close()
        self.assertEqual(session.close.call_count, 2)


if __name__ == "__main__":
    unittest.main()
