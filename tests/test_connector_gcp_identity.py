"""The Google Cloud identity source (ADR 0055): what it asks Cloud Asset
Inventory for, what each fact about a service account becomes, the tree one read
gives and what is never carried. The fakes answer in the shapes the live searches
returned on 2026-12-19: a service account's result names it by its unique ID and
its document by its email, a key's result is found under the account's unique ID
with its parent written by email, a key that never expires ends in the year 9999,
and the permission search names, for each role, the permissions it matched."""

import json
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple
from unittest.mock import MagicMock, patch

from _testsupport import ConfigSandbox, FakeFlags, FakeResponse

from ardoq_sync import identity_attributes as identity
from ardoq_sync.config import Config
from ardoq_sync.connectors import gcp, gcp_identity, gcp_tags
from ardoq_sync.connectors import gcp_identity_facts as facts
from ardoq_sync.connectors import identity_values as values
from ardoq_sync.connectors.gcp import GCPConnector
from ardoq_sync.connectors.gcp_identity import (
    ACCOUNT_ACTIVITY,
    ACTIVITY_HOST,
    KEY_ACTIVITY,
    RESOURCE_READ_MASK,
    GcpIdentityConnector,
)
from ardoq_sync.connectors.gcp_identity_tree import Estate, Reads, node_id
from ardoq_sync.connectors.gcp_role_rules import rules as role_rules
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.gcp_identity_attributes import (
    ACCOUNT_TYPE,
    EXTERNAL_ACCOUNT_TYPE,
    GCP_IDENTITY_ATTRIBUTE_FIELDS,
    GCP_IDENTITY_NODE_ATTRIBUTES,
    KEY_TYPE,
    PROJECT_TYPE,
    SOURCE,
)
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.flag_keys import (
    FF_CONNECTOR_GCP_IDENTITY,
    FF_FEATURE_GCP_IDENTITY_ACTIVITY,
    FF_FEATURE_GCP_RESOURCE_MANAGER_TAGS,
    FF_FEATURE_IDENTITY_HIDE_NAMES,
)

LOGGER = "ardoq_sync.connectors.gcp_identity.GcpIdentityConnector"
NOW = datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc)
PROJECT = "pay-prod-123456"
NUMBER = "123456789012"
SCOPE = f"projects/{PROJECT}"
PROJECT_RESOURCE = f"//cloudresourcemanager.googleapis.com/projects/{PROJECT}"
FOLDER = "folders/400000000001"
ORGANISATION = "organizations/500000000001"
BUCKET = "//storage.googleapis.com/pay-ledger"
APP = f"pay-api@{PROJECT}.iam.gserviceaccount.com"
BATCH = f"pay-batch@{PROJECT}.iam.gserviceaccount.com"
READER = f"estate-reader@{PROJECT}.iam.gserviceaccount.com"
DEFAULT = f"{NUMBER}-compute@developer.gserviceaccount.com"
OUTSIDE = "deployer@ci-tools-987654.iam.gserviceaccount.com"
AGENT = f"service-{NUMBER}@compute-system.iam.gserviceaccount.com"
PERSON = "ada@example.com"
KEY_ID = "0123456789abcdef0123456789abcdef01234567"
TOKEN = "gcp-identity-test-bearer-value"
PRIVATE_KEY = "PRIVATEKEYDATATUlJQ0lq"
NEVER_KEPT = (PERSON, "example.com", PRIVATE_KEY, "privateKeyData", TOKEN)
UNIQUE_IDS = {APP: "100000000000000000001", BATCH: "100000000000000000002"}
OWNER_ALLOWS = ["resourcemanager.projects.setIamPolicy", "iam.serviceAccounts.actAs"]
EDITOR_ALLOWS = ["iam.serviceAccounts.actAs", "iam.serviceAccountKeys.create"]
# What the permission search explains for each predefined role the rule file
# says it must, as `gcloud iam roles describe` listed them on 2026-12-19.
_SA = "iam.serviceAccounts"
_RM = "resourcemanager"
_SET = [f"{_RM}.{kind}.setIamPolicy" for kind in ("folders", "organizations", "projects")]
MATCHED: Dict[str, List[str]] = {
    "roles/owner": OWNER_ALLOWS,
    "roles/editor": EDITOR_ALLOWS,
    "roles/iam.serviceAccountUser": [f"{_SA}.actAs"],
    "roles/iam.serviceAccountTokenCreator": [
        f"{_SA}.getAccessToken",
        f"{_SA}.getOpenIdToken",
        f"{_SA}.implicitDelegation",
        f"{_SA}.signBlob",
        f"{_SA}.signJwt",
    ],
    "roles/iam.workloadIdentityUser": [f"{_SA}.getAccessToken", f"{_SA}.getOpenIdToken"],
    "roles/iam.serviceAccountOpenIdTokenCreator": [f"{_SA}.getOpenIdToken"],
    "roles/iam.serviceAccountKeyAdmin": ["iam.serviceAccountKeys.create"],
    "roles/iam.serviceAccountAdmin": [f"{_SA}.setIamPolicy"],
    "roles/iam.securityAdmin": [f"{_SA}.setIamPolicy", *_SET],
    "roles/resourcemanager.projectIamAdmin": [f"{_RM}.projects.setIamPolicy"],
    "roles/resourcemanager.folderIamAdmin": [f"{_RM}.folders.setIamPolicy"],
    "roles/resourcemanager.folderAdmin": [
        f"{_RM}.folders.setIamPolicy",
        f"{_RM}.projects.setIamPolicy",
    ],
    "roles/resourcemanager.organizationAdmin": _SET,
    "roles/compute.osAdminLogin": ["compute.instances.osAdminLogin", "compute.instances.osLogin"],
    "roles/secretmanager.secretAccessor": ["secretmanager.versions.access"],
}


def unique_id(email: str) -> str:
    return UNIQUE_IDS.get(email, "100000000000000000009")


def resource(asset_type: str, name: str, document: Mapping[str, Any], **more: Any) -> Any:
    """One result of a resource search, with the fields the read mask asks for."""
    fields: Dict[str, Any] = {
        "name": name,
        "asset_type": asset_type,
        "display_name": name.rsplit("/", 1)[-1],
        "description": "",
        "state": "",
        "project": f"projects/{NUMBER}",
        "folders": [],
        "organization": "",
        "labels": {},
        "parent_full_resource_name": PROJECT_RESOURCE,
        "versioned_resources": [SimpleNamespace(version="v1", resource=dict(document))],
        "tags": [],
        "effective_tags": [],
    }
    fields.update(more)
    return SimpleNamespace(**fields)


def account(email: str, description: str = "", disabled: bool = False, **more: Any) -> Any:
    document: Dict[str, Any] = {
        "email": email,
        "name": f"projects/{PROJECT}/serviceAccounts/{email}",
        "projectId": PROJECT,
        "uniqueId": unique_id(email),
        "oauth2ClientId": unique_id(email),
    }
    if disabled:
        document["disabled"] = True
    fields: Dict[str, Any] = {
        "display_name": email.split("@", 1)[0],
        "description": description,
        "state": "DISABLED" if disabled else "ENABLED",
    }
    fields.update(more)
    return resource(
        facts.ACCOUNT_ASSET,
        f"//iam.googleapis.com/projects/{PROJECT}/serviceAccounts/{unique_id(email)}",
        document,
        **fields,
    )


def key(
    email: str,
    key_id: str = KEY_ID,
    created: str = "2026-12-01T10:00:00Z",
    expires: str = "9999-12-31T23:59:59Z",
    **document: Any,
) -> Any:
    held: Dict[str, Any] = {
        "keyAlgorithm": "KEY_ALG_RSA_2048",
        "keyOrigin": "GOOGLE_PROVIDED",
        "keyType": "USER_MANAGED",
        "validAfterTime": created,
        "validBeforeTime": expires,
    }
    held.update(document)
    return resource(
        facts.KEY_ASSET,
        f"//iam.googleapis.com/projects/{PROJECT}/serviceAccounts/{unique_id(email)}/keys/{key_id}",
        held,
        display_name=email,
        parent_full_resource_name=(
            f"//iam.googleapis.com/projects/{PROJECT}/serviceAccounts/{email}"
        ),
    )


def instance(name: str, runs_as: str, labels: Optional[Dict[str, str]] = None) -> Any:
    return resource(
        "compute.googleapis.com/Instance",
        f"//compute.googleapis.com/projects/{PROJECT}/zones/us-central1-a/instances/{name}",
        {"serviceAccounts": [{"email": runs_as, "scopes": ["cloud-platform"]}]},
        labels=labels or {},
    )


def policy(
    where: str,
    asset_type: str,
    bindings: Mapping[str, Sequence[str]],
    matched: Optional[Mapping[str, Sequence[str]]] = None,
    conditional: Sequence[str] = (),
    **more: Any,
) -> Any:
    """One result of a policy search; ``matched`` is what a permission query explains."""
    fields: Dict[str, Any] = {
        "resource": where,
        "asset_type": asset_type,
        "project": f"projects/{NUMBER}",
        "folders": [],
        "organization": "",
        "policy": SimpleNamespace(
            bindings=[
                SimpleNamespace(
                    role=role,
                    members=list(members),
                    condition=SimpleNamespace(expression="x" if role in conditional else ""),
                )
                for role, members in bindings.items()
            ]
        ),
        "explanation": SimpleNamespace(
            matched_permissions={
                role: SimpleNamespace(permissions=list(names))
                for role, names in (matched or {}).items()
            }
        ),
    }
    fields.update(more)
    return SimpleNamespace(**fields)


def project_policy(bindings: Mapping[str, Sequence[str]], **more: Any) -> Any:
    return policy(PROJECT_RESOURCE, facts.PROJECT_ASSET, bindings, **more)


def member(email: str) -> str:
    return f"serviceAccount:{email}"


class Refused(Exception):
    """A Google client error, which carries its HTTP status as ``code``."""

    def __init__(self, code: int) -> None:
        super().__init__(f"{code} refused")
        self.code = code


Answer = Callable[[Dict[str, Any]], Any]


class FakeAssets:
    """Cloud Asset's two searches. A policy search is answered by its scope, and
    a permission query by the roles it explains; an answer that is an exception
    is raised."""

    def __init__(
        self,
        resources: Sequence[Any] = (),
        policies: Optional[Mapping[str, Any]] = None,
        matched: Any = None,
    ) -> None:
        self.resources: Any = list(resources)
        self.policies: Dict[str, Any] = dict(policies or {})
        self.matched: Any = MATCHED if matched is None else matched
        # What the search of the custom roles in use returns for each.
        self.custom: Any = {}
        self.resource_requests: List[Dict[str, Any]] = []
        self.policy_requests: List[Dict[str, Any]] = []
        self.timeouts: List[float] = []
        self.transport = SimpleNamespace(close=MagicMock())

    def search_all_resources(self, request: Dict[str, Any], timeout: float) -> Any:
        self.resource_requests.append(request)
        self.timeouts.append(timeout)
        if isinstance(self.resources, Exception):
            raise self.resources
        return iter(self.resources)

    def search_all_iam_policies(self, request: Dict[str, Any], timeout: float) -> Any:
        self.policy_requests.append(request)
        self.timeouts.append(timeout)
        scope = str(request["scope"])
        query = str(request.get("query", ""))
        if " AND roles:(" in query:
            # Restricted to the custom roles it names, as the live search is: a
            # role whose definition the reader may not get is not returned.
            named = query.rsplit("roles:(", 1)[1].rstrip(")").split(" OR ")
            if isinstance(self.custom, Exception):
                raise self.custom
            found = {role: held for role, held in self.custom.items() if role in named}
            # As seen live on 2026-12-19: the policy comes back with only the
            # bindings of the roles named, and what each of them matched.
            bound: Dict[str, List[str]] = {}
            answered: Any = self.policies.get(scope, [])
            results: List[Any] = [] if isinstance(answered, Exception) else list(answered)
            for held in results:
                bindings: List[Any] = list(held.policy.bindings)
                for binding in bindings:
                    role = str(binding.role)
                    if role in found:
                        bound.setdefault(role, []).extend(str(m) for m in binding.members)
            return iter([policy(scope, facts.PROJECT_ASSET, bound, matched=found)])
        if query:
            if isinstance(self.matched, Exception):
                raise self.matched
            return iter([policy(scope, facts.PROJECT_ASSET, {}, matched=self.matched)])
        answer = self.policies.get(scope, [])
        if isinstance(answer, Exception):
            raise answer
        return iter(answer)


def field_mask(paths: List[str]) -> SimpleNamespace:
    return SimpleNamespace(paths=paths)


class IdentityCase(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        Config.IDENTITY_ARDOQ_WORKSPACE_ID = "ws-identity"
        # The mask's module comes with the Google client, which the tests do not need.
        patcher = patch.object(
            gcp_identity, "field_mask_pb2", SimpleNamespace(FieldMask=field_mask)
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def connector(
        self,
        assets: FakeAssets,
        *on: str,
        credentials: Any = None,
        session: Any = None,
    ) -> GcpIdentityConnector:
        flags = FakeFlags(**{FF_CONNECTOR_GCP_IDENTITY: True, **{flag: True for flag in on}})
        return GcpIdentityConnector(
            assets, PROJECT, flags, credentials=credentials, session=session, clock=lambda: NOW
        )

    def tree(self, assets: FakeAssets, *on: str) -> Dict[str, ResourceNode]:
        return {node.name: node for node in self.connector(assets, *on).fetch_resource_tree()}

    def fields(self, assets: FakeAssets, email: str, *on: str) -> Dict[str, Any]:
        return self.tree(assets, *on)[email].extra_fields


def estate() -> FakeAssets:
    """A project as the test project stood: an account an application owns with
    one key, the Compute Engine default account with Editor, a reader, and an
    instance and a node pool that run as the default account."""
    return FakeAssets(
        [
            account(APP, description="Payments API dog-tag-apm10001"),
            account(DEFAULT),
            account(READER),
            key(APP),
            instance("pay-vm", DEFAULT, {"dog-tag": "apm10002"}),
            resource(
                "container.googleapis.com/NodePool",
                f"//container.googleapis.com/projects/{PROJECT}/locations/us/clusters/c/nodePools/p",
                {"config": {"serviceAccount": "default"}},
            ),
        ],
        {
            SCOPE: [
                project_policy(
                    {
                        "roles/owner": [f"user:{PERSON}"],
                        "roles/editor": [member(DEFAULT)],
                        "roles/cloudasset.viewer": [member(READER)],
                        "roles/compute.serviceAgent": [member(AGENT)],
                    }
                ),
                policy(BUCKET, "storage.googleapis.com/Bucket", {"roles/x.viewer": [member(APP)]}),
            ]
        },
    )


class TestTheTree(IdentityCase):
    def test_a_project_becomes_its_accounts_and_their_keys(self) -> None:
        nodes = self.connector(estate()).fetch_resource_tree()
        self.assertEqual(
            [(node.depth, node.resource_type, node.name) for node in nodes],
            [
                (0, PROJECT_TYPE, f"Google Cloud IAM ({PROJECT})"),
                (1, ACCOUNT_TYPE, DEFAULT),
                (1, ACCOUNT_TYPE, READER),
                (1, ACCOUNT_TYPE, APP),
                (2, KEY_TYPE, f"{APP} key {KEY_ID[:12]}"),
            ],
        )
        root, key_node = nodes[0], nodes[-1]
        self.assertEqual({node.source for node in nodes}, {SOURCE})
        self.assertEqual({node.parent_id for node in nodes[1:4]}, {root.id})
        self.assertEqual(key_node.parent_id, node_id("account", APP))
        self.assertEqual(len({node.id for node in nodes}), len(nodes))
        # Google's service agent holds a role of its own service: not an identity to show.
        self.assertNotIn(AGENT, json.dumps([node.name for node in nodes]))

    def test_a_unique_id_is_ascii_digits_or_is_not_kept(self) -> None:
        # ``str.isdigit`` is true of both, and neither is an ID Google issues.
        for unique in ("10000000000000000000\u00b2", "\u0661\u0660\u0660"):
            with self.subTest(unique=unique.encode("unicode_escape")):
                assets = estate()
                held = next(a for a in assets.resources if a.display_name == APP.split("@")[0])
                held.versioned_resources[0].resource["uniqueId"] = unique
                self.assertNotIn("gcp_service_account_id", self.fields(assets, APP))

    def test_the_account_an_application_owns(self) -> None:
        fields = self.fields(estate(), APP)
        self.assertEqual(fields["identity_kind"], facts.USER_MANAGED)
        self.assertEqual(fields["gcp_service_account"], APP)
        self.assertEqual(fields["gcp_service_account_id"], unique_id(APP))
        self.assertIs(fields["identity_enabled"], True)
        self.assertEqual(fields["gcp_default_account"], facts.NOT_DEFAULT)
        self.assertEqual(fields["identity_ownership"], identity.OWNED)
        self.assertEqual(fields["dog_tag_apm"], "APM10001")
        # A role on one bucket is listed and is not a role on the project.
        self.assertEqual(fields["identity_permissions"], ["roles/x.viewer on pay-ledger"])
        self.assertEqual(fields["identity_permission_count"], 1)
        self.assertEqual(fields["identity_privilege"], identity.STANDARD)
        self.assertNotIn("identity_high_privilege", fields)
        self.assertEqual(fields["identity_credential_count"], 1)
        self.assertEqual(fields["identity_credentials"], [f"key {KEY_ID} expires never"])
        self.assertEqual(fields["identity_credential_status"], identity.VALID)
        self.assertNotIn("identity_credential_expires", fields)
        self.assertEqual(fields["gcp_key_age_days"], 18)
        self.assertEqual(fields["gcp_key_age_status"], facts.KEY_RECENT)
        # The owner is a person, named by what stands before the @ of the address
        # and never by the address; Editor acts as every account.
        self.assertEqual(fields["gcp_impersonator_count"], 2)
        self.assertEqual(
            fields["gcp_impersonated_by"],
            [
                f"{DEFAULT} (roles/editor on project {PROJECT})",
                f"user ada (roles/owner on project {PROJECT})",
            ],
        )
        self.assertEqual(fields["gcp_used_by_count"], 0)
        self.assertNotIn("gcp_used_by", fields)
        self.assertEqual(fields[facts.RUNNER_NAMES_FIELD], [])
        self.assertEqual(fields["identity_activity"], identity.NOT_REPORTED)

    def test_the_default_account_with_editor_is_high_privilege(self) -> None:
        fields = self.fields(estate(), DEFAULT)
        self.assertEqual(fields["identity_kind"], facts.DEFAULT_ACCOUNT_KIND)
        self.assertEqual(fields["gcp_default_account"], facts.DEFAULT_WITH_EDITOR)
        self.assertEqual(fields["identity_privilege"], identity.HIGH_PRIVILEGE)
        self.assertEqual(fields["identity_high_privilege"], [f"roles/editor on project {PROJECT}"])
        self.assertEqual(
            fields["gcp_can_impersonate"], [f"every service account of project {PROJECT}"]
        )
        # The instance, and the node pool that names it only as "default".
        self.assertEqual(fields["gcp_used_by_count"], 2)
        self.assertEqual(fields["gcp_used_by"], ["Instance pay-vm", "NodePool p"])
        # It states no application; the instance that runs as it does.
        self.assertEqual(fields["dog_tag_apm"], "APM10002")
        self.assertEqual(fields["identity_ownership"], identity.OWNED)
        self.assertEqual(fields["identity_credential_status"], identity.NO_CREDENTIALS)
        self.assertEqual(fields["gcp_key_age_status"], facts.NO_KEYS)

    def test_a_reader_of_the_whole_project_is_broad_read_and_ownerless(self) -> None:
        fields = self.fields(estate(), READER)
        self.assertEqual(fields["identity_privilege"], identity.BROAD_READ)
        self.assertEqual(fields["identity_ownership"], identity.NO_OWNER)
        self.assertNotIn("dog_tag_apm", fields)

    def test_a_key_says_its_dates_and_state_and_inherits_its_accounts_tag(self) -> None:
        assets = estate()
        assets.resources.append(
            key(BATCH, "ab" * 20, created="2026-01-01T00:00:00Z", expires="2027-01-05T00:00:00Z")
        )
        assets.resources.append(account(BATCH))
        tree = self.tree(assets)
        fields = tree[f"{APP} key {KEY_ID[:12]}"].extra_fields
        self.assertEqual(fields["gcp_service_account"], APP)
        self.assertEqual(fields["identity_created"], "2026-12-01")
        self.assertEqual(fields["identity_credential_status"], identity.VALID)
        self.assertEqual(fields["gcp_key_age_status"], facts.KEY_RECENT)
        self.assertEqual(fields["gcp_key_algorithm"], "KEY_ALG_RSA_2048")
        self.assertEqual(fields["gcp_key_origin"], "GOOGLE_PROVIDED")
        self.assertIs(fields["identity_enabled"], True)
        self.assertEqual(fields["dog_tag_apm"], "APM10001")
        old = tree[f"{BATCH} key {'ab' * 6}"].extra_fields
        self.assertEqual(old["identity_credential_expires"], "2027-01-05")
        self.assertEqual(old["identity_credential_status"], identity.EXPIRES_SOON)
        self.assertEqual(old["gcp_key_age_status"], facts.KEY_OLD)
        self.assertEqual(old["gcp_key_age_days"], 352)
        self.assertNotIn("dog_tag_apm", old)
        batch = tree[BATCH].extra_fields
        self.assertEqual(batch["identity_credential_status"], identity.EXPIRES_SOON)
        self.assertEqual(batch["identity_credential_expires"], "2027-01-05")
        self.assertEqual(batch["gcp_key_age_status"], facts.KEY_OLD)

    def test_every_field_is_one_the_registry_names_and_two_reads_are_equal(self) -> None:
        first = self.connector(estate()).fetch_resource_tree()
        second = self.connector(estate()).fetch_resource_tree()
        self.assertEqual(first, second)
        dog_tag = {"dog_tag_apm", "dog_tag_apm_all", "dog_tag_raw"}
        # What the links are made from: fields of no Ardoq name, which are not pushed.
        unpushed = {
            facts.RUNNER_NAMES_FIELD,
            facts.RUNNER_TOTAL_FIELD,
            facts.RUNNER_DEFAULTS_FIELD,
            facts.RUNNERS_READ_FIELD,
        }
        self.assertFalse(unpushed & set(GCP_IDENTITY_ATTRIBUTE_FIELDS))
        for node in first:
            self.assertLessEqual(
                set(node.extra_fields),
                set(GCP_IDENTITY_NODE_ATTRIBUTES) | dog_tag | unpushed,
                node.name,
            )

    def test_no_person_and_no_key_material_reaches_a_node(self) -> None:
        assets = estate()
        assets.resources.append(key(APP, "cd" * 20, privateKeyData=PRIVATE_KEY))
        assets.policies[SCOPE].append(
            policy(
                f"//iam.googleapis.com/projects/{PROJECT}/serviceAccounts/{APP}",
                facts.ACCOUNT_ASSET,
                {
                    "roles/iam.serviceAccountTokenCreator": [
                        f"user:{PERSON}",
                        "group:ops@example.org",
                    ]
                },
            )
        )
        nodes = self.connector(assets).fetch_resource_tree()
        written = json.dumps([[n.id, n.name, n.description, n.extra_fields] for n in nodes])
        for text in NEVER_KEPT:
            self.assertNotIn(text, written)
        fields = next(node for node in nodes if node.name == APP).extra_fields
        on_account = f"roles/iam.serviceAccountTokenCreator on {APP}"
        # One entry for each holder, with every role that lets it: the list and
        # the count agree.
        self.assertEqual(
            fields["gcp_impersonated_by"],
            [
                f"{DEFAULT} (roles/editor on project {PROJECT})",
                f"group ops ({on_account})",
                f"user ada ({on_account}; roles/owner on project {PROJECT})",
            ],
        )
        self.assertEqual(fields["gcp_impersonator_count"], 3)

    def test_with_names_hidden_people_and_groups_are_counted_and_none_is_named(self) -> None:
        assets = estate()
        assets.policies[SCOPE].append(
            project_policy({"roles/owner": ["group:ops@example.org", "user:grace@example.com"]})
        )
        hide = FF_FEATURE_IDENTITY_HIDE_NAMES
        fields = self.fields(assets, APP, hide)
        self.assertEqual(
            fields["gcp_impersonated_by"],
            [
                f"{DEFAULT} (roles/editor on project {PROJECT})",
                "2 users, 1 group (names hidden)",
            ],
        )
        # The count beside it is of every holder, exact.
        self.assertEqual(fields["gcp_impersonator_count"], 4)
        # No digest of an address stands in for a name.
        self.assertNotRegex(" ".join(fields["gcp_impersonated_by"]), r"\b[0-9a-f]{8}\b")
        # The one flag of every identity source decides it; off, names are shown.
        self.assertIn("user ada", " ".join(self.fields(assets, APP)["gcp_impersonated_by"]))

    def test_an_address_in_any_free_text_is_withheld(self) -> None:
        assets = estate()
        assets.resources[0] = account(
            APP,
            description="dog-tag-ask-grace@example.com dog-tag-apm10001",
            display_name="Owned by grace@example.com\x07\u202e, or " + BATCH,
        )
        assets.resources.append(
            resource(
                "compute.googleapis.com/Instance",
                f"//compute.googleapis.com/projects/{PROJECT}/zones/z/instances/vm-2",
                {"serviceAccounts": [{"email": APP}]},
                display_name="vm of grace@example.com",
            )
        )
        node = self.tree(assets)[APP]
        written = json.dumps([node.description, node.extra_fields])
        self.assertNotIn("grace", written)
        self.assertNotIn("\\u0007", written)
        self.assertNotIn("\\u202e", written)
        # A service account's address is the identifier of a resource and is kept.
        self.assertEqual(node.description, f"Owned by {facts.WITHHELD}, or {BATCH}")
        self.assertEqual(node.extra_fields["gcp_used_by"], [f"Instance vm of {facts.WITHHELD}"])
        self.assertEqual(node.extra_fields["dog_tag_apm"], "APM10001")


class TestTheSearches(IdentityCase):
    def test_one_resource_search_and_the_policy_searches_are_made(self) -> None:
        assets = estate()
        connector = self.connector(assets)
        connector.fetch_resource_tree()
        (request,) = assets.resource_requests
        self.assertEqual(request["scope"], SCOPE)
        self.assertEqual(
            request["asset_types"],
            [facts.ACCOUNT_ASSET, facts.KEY_ASSET, *facts.RUNS_AS_ASSET_TYPES],
        )
        self.assertEqual(list(request["read_mask"].paths), list(RESOURCE_READ_MASK))
        self.assertEqual(request["page_size"], gcp_identity.ASSET_PAGE_SIZE)
        self.assertEqual(
            assets.policy_requests,
            [
                {"scope": SCOPE, "page_size": gcp_identity.ASSET_PAGE_SIZE},
                {
                    "scope": SCOPE,
                    "page_size": gcp_identity.ASSET_PAGE_SIZE,
                    "query": role_rules().permission_query,
                },
            ],
        )
        self.assertEqual(set(assets.timeouts), {gcp_identity.SEARCH_TIMEOUT_SECONDS})
        # Whole words of a permission: Cloud Asset refuses a suffix wildcard.
        self.assertNotIn("*", role_rules().permission_query)
        self.assertEqual(connector.fetch_data(), [])
        self.assertEqual(connector.get_ardoq_workspace_id(), "ws-identity")

    def test_without_the_mask_module_the_search_is_made_unmasked(self) -> None:
        assets = estate()
        with patch.object(gcp_identity, "field_mask_pb2", None):
            self.connector(assets).fetch_resource_tree()
        self.assertNotIn("read_mask", assets.resource_requests[0])

    def test_a_refused_or_failed_required_search_fails_the_source(self) -> None:
        for error in (Refused(403), Refused(500), RuntimeError("socket closed")):
            for broken in ("resources", "policies"):
                assets = estate()
                if broken == "resources":
                    assets.resources = error
                else:
                    assets.policies[SCOPE] = error
                with (
                    self.subTest(error=str(error), broken=broken),
                    self.assertLogs(LOGGER, "ERROR") as logs,
                    self.assertRaises(APIError) as raised,
                ):
                    self.connector(assets).fetch_resource_tree()
                self.assertIn(f"{SOURCE} Fetch Failed", str(raised.exception))
                self.assertIn(SOURCE, "".join(logs.output))

    def test_a_search_that_never_ends_fails_the_source(self) -> None:
        assets = estate()
        with (
            patch.object(GcpIdentityConnector, "MAX_RESULTS", 2),
            self.assertRaisesRegex(APIError, "more than 2 service accounts"),
        ):
            self.connector(assets).fetch_resource_tree()

    def test_a_refused_permission_search_leaves_what_it_would_say_not_reported(self) -> None:
        for status in (400, 403, 404):
            assets = estate()
            assets.matched = Refused(status)
            assets.policies[SCOPE].append(
                project_policy({"roles/custom.deployer": [member(APP)]}),
            )
            with self.subTest(status=status), self.assertLogs(LOGGER, "WARNING") as logs:
                tree = self.tree(assets)
            self.assertIn("Not reported", "".join(logs.output))
            # Editor is high by its ID; what a custom role allows was not read.
            self.assertEqual(
                tree[DEFAULT].extra_fields["identity_privilege"], identity.HIGH_PRIVILEGE
            )
            self.assertEqual(tree[APP].extra_fields["identity_privilege"], identity.NOT_REPORTED)
            self.assertEqual(tree[READER].extra_fields["identity_privilege"], identity.NOT_REPORTED)

    def test_a_permission_search_that_fails_otherwise_fails_the_source(self) -> None:
        assets = estate()
        assets.matched = Refused(503)
        with self.assertLogs(LOGGER, "ERROR"), self.assertRaises(APIError):
            self.connector(assets).fetch_resource_tree()

    def test_a_custom_role_is_classed_by_what_cloud_asset_says_it_allows(self) -> None:
        assets = estate()
        assets.matched = {**MATCHED, "projects/p/roles/granter": ["storage.buckets.setIamPolicy"]}
        assets.policies[SCOPE].append(
            project_policy(
                {"projects/p/roles/granter": [member(APP)], "roles/x.dataAdmin": [member(READER)]}
            )
        )
        tree = self.tree(assets)
        self.assertEqual(
            tree[APP].extra_fields["identity_high_privilege"],
            [f"projects/p/roles/granter on project {PROJECT}"],
        )
        # A predefined role that administers its service, by its ID.
        self.assertEqual(tree[READER].extra_fields["identity_privilege"], identity.HIGH_PRIVILEGE)


class TestAboveTheProject(IdentityCase):
    def above(self) -> FakeAssets:
        assets = estate()
        assets.resources[0] = account(
            APP, description="dog-tag-apm10001", folders=[FOLDER], organization=ORGANISATION
        )
        assets.policies[FOLDER] = [
            policy(
                f"//cloudresourcemanager.googleapis.com/{FOLDER}",
                facts.FOLDER_ASSET,
                {"roles/resourcemanager.folderAdmin": [member(APP)]},
            ),
            # A policy beneath the folder, which the project's own search holds.
            policy("//storage.googleapis.com/other", "t", {"roles/owner": [member(READER)]}),
        ]
        assets.policies[ORGANISATION] = [
            policy(
                f"//cloudresourcemanager.googleapis.com/{ORGANISATION}",
                facts.ORGANISATION_ASSET,
                {"roles/viewer": [member(BATCH)]},
            )
        ]
        return assets

    def test_the_folders_and_the_organisation_are_searched_for_their_own_policy(self) -> None:
        assets = self.above()
        tree = self.tree(assets)
        asked = [(r["scope"], r.get("asset_types"), "query" in r) for r in assets.policy_requests]
        self.assertEqual(
            asked,
            [
                (SCOPE, None, False),
                (FOLDER, [facts.FOLDER_ASSET], False),
                (ORGANISATION, [facts.ORGANISATION_ASSET], False),
                (SCOPE, None, True),
                (FOLDER, [facts.FOLDER_ASSET], True),
                (ORGANISATION, [facts.ORGANISATION_ASSET], True),
            ],
        )
        self.assertEqual(
            tree[APP].extra_fields["identity_high_privilege"],
            ["roles/resourcemanager.folderAdmin on folder 400000000001"],
        )
        self.assertEqual(tree[APP].extra_fields["identity_permission_count"], 2)
        self.assertEqual(tree[READER].extra_fields["identity_privilege"], identity.BROAD_READ)
        # An account that is not the project's and holds a role only above it
        # reaches the project: it is a node, so the reports show it.
        above = tree[BATCH]
        self.assertEqual(above.resource_type, EXTERNAL_ACCOUNT_TYPE)
        self.assertEqual(above.extra_fields["identity_privilege"], identity.BROAD_READ)
        self.assertEqual(
            above.extra_fields["identity_permissions"],
            ["roles/viewer on organisation 500000000001"],
        )

    def test_a_service_agent_above_the_project_is_hidden_only_with_its_own_role(self) -> None:
        def held(role: str) -> Dict[str, ResourceNode]:
            assets = self.above()
            assets.policies[ORGANISATION][0] = policy(
                f"//cloudresourcemanager.googleapis.com/{ORGANISATION}",
                facts.ORGANISATION_ASSET,
                {role: [member(AGENT)]},
            )
            return self.tree(assets)

        self.assertNotIn(AGENT, held("roles/compute.serviceAgent"))
        # Any other role is not what Google gives an agent: it is shown.
        viewer = held("roles/viewer")[AGENT]
        self.assertEqual(viewer.resource_type, EXTERNAL_ACCOUNT_TYPE)
        self.assertEqual(viewer.extra_fields["identity_kind"], facts.GOOGLE_MANAGED)
        self.assertEqual(viewer.extra_fields["identity_privilege"], identity.BROAD_READ)
        editor = held("roles/editor")[AGENT]
        self.assertEqual(editor.extra_fields["identity_privilege"], identity.HIGH_PRIVILEGE)

    def test_what_is_held_above_is_said_of_an_account_the_project_shows(self) -> None:
        assets = self.above()
        assets.policies[SCOPE].append(
            project_policy({"roles/storage.objectViewer": [member(OUTSIDE)]})
        )
        assets.policies[ORGANISATION][0] = policy(
            f"//cloudresourcemanager.googleapis.com/{ORGANISATION}",
            facts.ORGANISATION_ASSET,
            {"roles/viewer": [member(OUTSIDE)]},
        )
        outside = self.tree(assets)[OUTSIDE]
        self.assertEqual(outside.resource_type, EXTERNAL_ACCOUNT_TYPE)
        self.assertEqual(outside.extra_fields["identity_kind"], facts.ANOTHER_PROJECT)
        self.assertEqual(outside.extra_fields["identity_privilege"], identity.BROAD_READ)
        self.assertEqual(outside.extra_fields["identity_ownership"], identity.NOT_APPLICABLE)
        self.assertEqual(outside.extra_fields["identity_credential_status"], identity.NOT_REPORTED)
        self.assertEqual(
            outside.extra_fields["identity_permissions"],
            [
                "roles/storage.objectViewer on project pay-prod-123456",
                "roles/viewer on organisation 500000000001",
            ],
        )

    def test_a_refused_search_above_stages_no_disappearance(self) -> None:
        whole = self.above()
        whole.policies[SCOPE].append(project_policy({"roles/viewer": [member(OUTSIDE)]}))
        read = self.connector(whole)
        names = sorted(node.name for node in read.fetch_resource_tree())
        self.assertEqual(read.read_report().unread_resource_types, frozenset())
        refused = self.above()
        refused.policies[SCOPE].append(project_policy({"roles/viewer": [member(OUTSIDE)]}))
        refused.policies[FOLDER] = Refused(403)
        refused.policies[ORGANISATION] = Refused(403)
        refused.matched = Refused(403)
        connector = self.connector(refused)
        with self.assertLogs(LOGGER, "WARNING"):
            tree = {node.name: node for node in connector.fetch_resource_tree()}
        # Only the account known by its role above the project is missing, and
        # its kind is named as unread, so the aligner keeps its component.
        self.assertEqual(sorted([*tree, BATCH]), names)
        self.assertEqual(connector.read_report().unread_resource_types, {EXTERNAL_ACCOUNT_TYPE})
        for name, node in tree.items():
            if node.resource_type != EXTERNAL_ACCOUNT_TYPE:
                self.assertIn(name, names)
        reader = tree[READER].extra_fields
        # No count passes for the whole, and each list says that more may exist.
        self.assertNotIn("identity_permission_count", reader)
        self.assertEqual(reader["identity_permissions"][-1], facts.MORE_NOT_REPORTED)
        self.assertNotIn("gcp_impersonator_count", reader)
        self.assertEqual(reader["gcp_impersonated_by"][-1], facts.MORE_NOT_REPORTED)
        self.assertEqual(reader["gcp_can_impersonate"], [facts.MORE_NOT_REPORTED])
        self.assertEqual(reader["identity_privilege"], identity.NOT_REPORTED)
        # The default account holds Editor on the project: that was read.
        default = tree[DEFAULT].extra_fields
        self.assertEqual(default["gcp_default_account"], facts.DEFAULT_WITH_EDITOR)

    def test_a_default_account_is_not_said_to_hold_no_basic_role_on_a_partial_read(self) -> None:
        assets = self.above()
        assets.policies[SCOPE][0] = project_policy({"roles/viewer": [member(DEFAULT)]})
        self.assertEqual(self.fields(assets, DEFAULT)["gcp_default_account"], facts.DEFAULT_ACCOUNT)
        assets.policies[FOLDER] = Refused(403)
        with self.assertLogs(LOGGER, "WARNING"):
            fields = self.fields(assets, DEFAULT)
        self.assertEqual(fields["gcp_default_account"], identity.NOT_REPORTED)
        # Nor when a group, whose members are not read, holds one.
        grouped = estate()
        grouped.policies[SCOPE][0] = project_policy({"roles/editor": ["group:all@example.org"]})
        self.assertEqual(
            self.fields(grouped, DEFAULT)["gcp_default_account"], identity.NOT_REPORTED
        )

    def test_more_ancestors_than_the_cap_are_not_searched_and_nothing_passes_for_whole(
        self,
    ) -> None:
        assets = estate()
        folders = [f"folders/{600000000000 + n}" for n in range(gcp_identity.MAX_ANCESTORS + 5)]
        assets.resources[0] = account(APP, folders=folders)
        with self.assertLogs(LOGGER, "WARNING") as logs:
            tree = self.tree(assets)
        self.assertIn("the rest are not searched", "".join(logs.output))
        searched = {r["scope"] for r in assets.policy_requests} - {SCOPE}
        self.assertLessEqual(len(searched), gcp_identity.MAX_ANCESTORS)
        self.assertEqual(tree[READER].extra_fields["identity_privilege"], identity.NOT_REPORTED)
        self.assertNotIn("identity_permission_count", tree[READER].extra_fields)

    def test_a_role_with_more_permissions_than_are_read_grants_and_acts(self) -> None:
        # Every permission the search matches grants access or acts as an
        # account, so a role with more of them than are read does both.
        assets = estate()
        assets.matched = {
            **MATCHED,
            "roles/big.operator": ["a.b.setIamPolicy", "c.d.setIamPolicy", "e.f.setIamPolicy"],
        }
        assets.policies[SCOPE].append(project_policy({"roles/big.operator": [member(READER)]}))
        with patch.object(gcp_identity, "MAX_MEMBERS", 2):
            fields = self.fields(assets, READER)
        self.assertEqual(fields["identity_privilege"], identity.HIGH_PRIVILEGE)
        self.assertEqual(
            fields["gcp_can_impersonate"], [f"every service account of project {PROJECT}"]
        )

    def test_a_binding_with_more_members_than_are_read_is_not_whole(self) -> None:
        assets = estate()
        many = [f"serviceAccount:a{n}@{PROJECT}.iam.gserviceaccount.com" for n in range(4)]
        assets.policies[SCOPE].append(project_policy({"roles/viewer": many}))
        with patch.object(gcp_identity, "MAX_MEMBERS", 3):
            with self.assertLogs(LOGGER, "WARNING") as logs:
                fields = self.fields(assets, APP)
        self.assertIn("was not read whole", "".join(logs.output))
        self.assertEqual(fields["identity_privilege"], identity.NOT_REPORTED)
        self.assertNotIn("identity_permission_count", fields)

    def test_an_ancestor_the_reader_may_not_search_leaves_privilege_not_reported(self) -> None:
        assets = self.above()
        assets.policies[ORGANISATION] = Refused(403)
        with self.assertLogs(LOGGER, "WARNING") as logs:
            tree = self.tree(assets)
        self.assertIn(f"the policy of {ORGANISATION}", "".join(logs.output))
        asked = [r["scope"] for r in assets.policy_requests if "query" in r]
        self.assertEqual(asked, [SCOPE, FOLDER])
        # What was found high stays high; nothing else is called Standard.
        self.assertEqual(tree[APP].extra_fields["identity_privilege"], identity.HIGH_PRIVILEGE)
        self.assertEqual(tree[DEFAULT].extra_fields["identity_privilege"], identity.HIGH_PRIVILEGE)
        self.assertEqual(tree[READER].extra_fields["identity_privilege"], identity.NOT_REPORTED)

    def test_an_ancestor_search_that_fails_otherwise_fails_the_source(self) -> None:
        assets = self.above()
        assets.policies[FOLDER] = Refused(500)
        with self.assertLogs(LOGGER, "ERROR"), self.assertRaises(APIError):
            self.connector(assets).fetch_resource_tree()

    def test_a_name_that_is_no_folder_or_organisation_is_not_searched(self) -> None:
        assets = estate()
        assets.resources[0] = account(APP, folders=["folders/../x", 7], organization="orgs/1")
        self.tree(assets)
        self.assertEqual({r["scope"] for r in assets.policy_requests}, {SCOPE})


class TestWhoMayActAsWhom(IdentityCase):
    def acting(self) -> FakeAssets:
        """The application's account may act as the batch account, which is an
        owner; another project's deployer may act as the application's."""
        assets = estate()
        assets.resources.append(account(BATCH))

        def on(email: str, bindings: Mapping[str, Sequence[str]]) -> Any:
            return policy(
                f"//iam.googleapis.com/projects/{PROJECT}/serviceAccounts/{unique_id(email)}",
                facts.ACCOUNT_ASSET,
                bindings,
            )

        assets.policies[SCOPE] += [
            project_policy({"roles/owner": [member(BATCH)]}),
            on(BATCH, {"roles/iam.serviceAccountUser": [member(APP)]}),
            on(APP, {"roles/iam.workloadIdentityUser": [member(OUTSIDE), member(APP)]}),
        ]
        return assets

    def test_acting_as_a_high_account_is_high_through_every_step(self) -> None:
        tree = self.tree(self.acting())
        app = tree[APP]
        self.assertEqual(app.extra_fields["gcp_can_impersonate"], [BATCH])
        self.assertEqual(app.extra_fields["identity_privilege"], identity.HIGH_PRIVILEGE)
        self.assertEqual(
            app.extra_fields["identity_high_privilege"],
            [f"May act as {BATCH}, which is high privilege"],
        )
        self.assertEqual(app.connections, [node_id("account", BATCH)])
        # An account it may act as is a grant, and its record says which.
        self.assertEqual(app.extra_fields["access_grants"], app.connections)
        self.assertNotIn("access_grants", tree[BATCH].extra_fields)
        outside = tree[OUTSIDE]
        self.assertEqual(outside.resource_type, EXTERNAL_ACCOUNT_TYPE)
        self.assertEqual(outside.connections, [node_id("account", APP)])
        self.assertEqual(outside.extra_fields["access_grants"], outside.connections)
        self.assertEqual(
            outside.extra_fields["identity_high_privilege"],
            [f"May act as {APP}, which is high privilege"],
        )
        # An account acting as itself is nobody else: it is not listed.
        named = " ".join(app.extra_fields["gcp_impersonated_by"])
        self.assertIn(f"{OUTSIDE} (roles/iam.workloadIdentityUser on", named)
        self.assertNotIn(f"{APP} (roles/iam.workloadIdentityUser", named)

    def test_a_service_agent_with_a_basic_role_that_writes_is_shown_and_listed(self) -> None:
        assets = estate()
        self.assertNotIn(AGENT, self.tree(assets))
        assets.policies[SCOPE].append(project_policy({"roles/editor": [member(AGENT)]}))
        tree = self.tree(assets)
        agent = tree[AGENT]
        self.assertEqual(agent.extra_fields["identity_kind"], facts.GOOGLE_MANAGED)
        self.assertEqual(agent.extra_fields["identity_privilege"], identity.HIGH_PRIVILEGE)
        # Editor acts as every account: the agent is named, as an agent, among
        # those who may act as one, and is counted.
        app = tree[APP].extra_fields
        self.assertIn(
            f"Google service agent {AGENT} (roles/editor on project {PROJECT})",
            app["gcp_impersonated_by"],
        )
        self.assertEqual(app["gcp_impersonator_count"], len(app["gcp_impersonated_by"]))

    def test_a_group_with_a_higher_role_leaves_a_lower_account_not_reported(self) -> None:
        assets = estate()
        assets.policies[SCOPE].append(
            project_policy({"roles/viewer": ["group:readers@example.org"]})
        )
        with self.assertLogs(LOGGER, "INFO") as logs:
            tree = self.tree(assets)
        self.assertIn("hold a role here", "".join(logs.output))
        # The application's account may be in the group: more than Standard is possible.
        self.assertEqual(tree[APP].extra_fields["identity_privilege"], identity.NOT_REPORTED)
        self.assertEqual(tree[READER].extra_fields["identity_privilege"], identity.BROAD_READ)
        self.assertEqual(tree[DEFAULT].extra_fields["identity_privilege"], identity.HIGH_PRIVILEGE)

    def test_a_role_given_to_everyone_is_every_accounts(self) -> None:
        assets = estate()
        assets.policies[SCOPE] += [
            project_policy({"roles/viewer": ["allAuthenticatedUsers"]}),
            policy(BUCKET, "storage.googleapis.com/Bucket", {"roles/owner": ["allUsers"]}),
        ]
        fields = self.fields(assets, APP)
        self.assertEqual(fields["identity_privilege"], identity.BROAD_READ)
        self.assertIn(f"roles/viewer on project {PROJECT}", fields["identity_permissions"])
        self.assertEqual(fields["identity_permission_count"], 2)


class TestOwnership(IdentityCase):
    def tag(self, value: str) -> SimpleNamespace:
        return SimpleNamespace(
            tag_key=f"{PROJECT}/dog-tag", tag_value=f"{PROJECT}/dog-tag/{value}", tag_key_id="k"
        )

    def test_a_tag_of_the_accounts_own_names_its_application(self) -> None:
        own = self.tag("APM10005")
        held = SimpleNamespace(attached_resource="self", effective_tags=[own])
        assets = FakeAssets([account(APP, tags=[own], effective_tags=[held])], {SCOPE: []})
        fields = self.fields(assets, APP, FF_FEATURE_GCP_RESOURCE_MANAGER_TAGS)
        self.assertEqual(fields["dog_tag_apm"], "APM10005")
        self.assertEqual(fields["identity_ownership"], identity.OWNED)
        mask = list(assets.resource_requests[0]["read_mask"].paths)
        self.assertEqual(mask, [*RESOURCE_READ_MASK, *gcp_tags.SEARCH_FIELDS])

    def test_an_inherited_tag_names_it_only_when_nothing_nearer_does(self) -> None:
        inherited = SimpleNamespace(
            attached_resource=PROJECT_RESOURCE, effective_tags=[self.tag("APM10006")]
        )
        assets = FakeAssets(
            [
                account(APP, effective_tags=[inherited]),
                account(BATCH, effective_tags=[inherited]),
                instance("vm", BATCH, {"dog-tag": "apm10007"}),
            ],
            {SCOPE: []},
        )
        tree = self.tree(assets, FF_FEATURE_GCP_RESOURCE_MANAGER_TAGS)
        self.assertEqual(tree[APP].extra_fields["dog_tag_apm"], "APM10006")
        self.assertEqual(tree[BATCH].extra_fields["dog_tag_apm"], "APM10007")

    def test_with_the_tags_flag_off_no_tag_is_asked_for_or_read(self) -> None:
        own = self.tag("APM10005")
        assets = FakeAssets([account(APP, tags=[own])], {SCOPE: []})
        fields = self.fields(assets, APP)
        self.assertEqual(fields["identity_ownership"], identity.NO_OWNER)
        self.assertEqual(
            list(assets.resource_requests[0]["read_mask"].paths), list(RESOURCE_READ_MASK)
        )

    def test_a_tag_that_names_no_application_is_no_owner(self) -> None:
        assets = FakeAssets(
            [account(APP, description="dog-tag-trmp20001 dog-tag-oops")], {SCOPE: []}
        )
        fields = self.fields(assets, APP)
        self.assertEqual(fields["identity_ownership"], identity.NO_OWNER)
        self.assertEqual(fields["dog_tag_trmp"], "TRMP20001")

    def test_a_disabled_account_says_so(self) -> None:
        assets = FakeAssets([account(APP, disabled=True)], {SCOPE: []})
        self.assertIs(self.fields(assets, APP)["identity_enabled"], False)

    def test_an_account_whose_state_was_not_returned_is_not_said_to_be_enabled(self) -> None:
        reads = Reads(
            resources=[{"assetType": facts.ACCOUNT_ASSET, "name": f"//iam/serviceAccounts/{APP}"}],
            policies=[],
        )
        fields = Estate(PROJECT, reads, NOW).nodes()[1].extra_fields
        self.assertNotIn("identity_enabled", fields)

    def test_an_account_returned_without_its_document_is_a_kind_that_was_not_read(self) -> None:
        # Its address is in its document only. The tree lacks it, and names the
        # accounts and the keys beneath them as unread, so the aligner keeps the
        # components Ardoq holds of them and nothing is staged for deletion.
        bare = account(APP, versioned_resources=[])
        assets = FakeAssets([bare, account(BATCH), key(APP)], {SCOPE: []})
        connector = self.connector(assets)
        with self.assertLogs(LOGGER, "WARNING") as logs:
            nodes = connector.fetch_resource_tree()
        self.assertIn("1 service accounts were returned without", "".join(logs.output))
        self.assertEqual([node.name for node in nodes][1:], [BATCH])
        # One that holds a role would have been shown as another project's.
        self.assertEqual(
            connector.read_report().unread_resource_types,
            {ACCOUNT_TYPE, KEY_TYPE, EXTERNAL_ACCOUNT_TYPE},
        )
        # The next read that is whole says so again.
        assets.resources[0] = account(APP)
        connector.fetch_resource_tree()
        self.assertEqual(connector.read_report().unread_resource_types, frozenset())

    def test_a_read_that_fails_names_nothing_as_unread(self) -> None:
        connector = self.connector(FakeAssets([account(APP, versioned_resources=[])], {SCOPE: []}))
        connector.fetch_resource_tree()
        self.assertTrue(connector.read_report().unread_resource_types)
        connector.client = MagicMock(
            search_all_resources=MagicMock(side_effect=RuntimeError("down"))
        )
        with self.assertLogs(LOGGER, "ERROR"), self.assertRaises(APIError):
            connector.fetch_resource_tree()
        self.assertEqual(connector.read_report().unread_resource_types, frozenset())


class TestWhatWasNotReadWhole(IdentityCase):
    def test_a_key_with_no_readable_date_is_not_a_key_that_never_lapses(self) -> None:
        assets = FakeAssets(
            [
                account(APP),
                key(APP, expires="not a date"),
                resource(
                    facts.KEY_ASSET,
                    f"//iam.googleapis.com/projects/{PROJECT}/serviceAccounts/{unique_id(APP)}"
                    f"/keys/{'cd' * 20}",
                    {},
                    versioned_resources=[],
                    parent_full_resource_name=(
                        f"//iam.googleapis.com/projects/{PROJECT}/serviceAccounts/{APP}"
                    ),
                ),
            ],
            {SCOPE: []},
        )
        tree = self.tree(assets)
        fields = tree[APP].extra_fields
        self.assertEqual(fields["identity_credential_status"], identity.NOT_REPORTED)
        self.assertNotIn("identity_expired_credentials", fields)
        self.assertEqual(fields["identity_credential_count"], 2)
        self.assertEqual(
            fields["identity_credentials"],
            [f"key {KEY_ID} expiry not reported", f"key {'cd' * 20} expiry not reported"],
        )
        undated = tree[f"{APP} key {KEY_ID[:12]}"].extra_fields
        self.assertEqual(undated["identity_credential_status"], identity.NOT_REPORTED)
        self.assertIs(undated["identity_enabled"], True)
        unread = tree[f"{APP} key {'cd' * 6}"].extra_fields
        self.assertEqual(unread["gcp_key_age_status"], identity.NOT_REPORTED)
        # A key whose document was not returned is not said to be in force.
        self.assertNotIn("identity_enabled", unread)

    def test_a_key_is_placed_by_a_unique_id_of_ascii_digits_only(self) -> None:
        # ``str.isdigit`` is true of each, and neither is an ID Google issues: a
        # key whose path ends in one is not taken for the account's.
        for unique in ("10000000000000000000\u00b2", "\u0661\u0660\u0660"):
            with self.subTest(unique=unique.encode("unicode_escape")):
                held = account(APP)
                held.versioned_resources[0].resource["uniqueId"] = unique
                stray = resource(
                    facts.KEY_ASSET,
                    f"//iam.googleapis.com/projects/{PROJECT}/serviceAccounts/{unique}/keys/"
                    + "ef" * 20,
                    {"keyType": "USER_MANAGED"},
                    parent_full_resource_name="",
                )
                connector = self.connector(FakeAssets([held, stray], {SCOPE: []}))
                with self.assertLogs(LOGGER, "WARNING") as logs:
                    tree = {node.name: node for node in connector.fetch_resource_tree()}
                self.assertIn("1 keys name no service account", "".join(logs.output))
                self.assertEqual(connector.read_report().unread_resource_types, {KEY_TYPE})
                self.assertNotIn("identity_credential_count", tree[APP].extra_fields)
                self.assertEqual([n for n in tree if " key " in n], [])

    def test_a_key_no_account_could_be_given_leaves_no_account_without_keys(self) -> None:
        stray = resource(
            facts.KEY_ASSET,
            f"//iam.googleapis.com/projects/{PROJECT}/serviceAccounts/100000000000000000777/keys/"
            + "ef" * 20,
            {"keyType": "USER_MANAGED"},
            parent_full_resource_name="",
        )
        assets = FakeAssets([account(APP), account(BATCH), key(APP), stray], {SCOPE: []})
        connector = self.connector(assets)
        with self.assertLogs(LOGGER, "WARNING") as logs:
            tree = {node.name: node for node in connector.fetch_resource_tree()}
        self.assertIn("1 keys name no service account", "".join(logs.output))
        self.assertEqual(connector.read_report().unread_resource_types, {KEY_TYPE})
        batch = tree[BATCH].extra_fields
        self.assertEqual(batch["identity_credential_status"], identity.NOT_REPORTED)
        self.assertEqual(batch["gcp_key_age_status"], identity.NOT_REPORTED)
        self.assertNotIn("identity_credential_count", batch)
        app = tree[APP].extra_fields
        self.assertNotIn("identity_credential_count", app)
        self.assertEqual(app["identity_credentials"][-1], facts.MORE_NOT_REPORTED)

    def test_a_resource_that_did_not_say_its_account_leaves_no_count_and_no_clean_owner(
        self,
    ) -> None:
        assets = estate()
        assets.resources.append(
            resource(
                "compute.googleapis.com/Instance",
                f"//compute.googleapis.com/projects/{PROJECT}/zones/z/instances/unread",
                {},
                versioned_resources=[],
            )
        )
        connector = self.connector(assets)
        with self.assertLogs(LOGGER, "WARNING") as logs:
            nodes = connector.fetch_resource_tree()
        self.assertIn("1 resources returned no document", "".join(logs.output))
        # An account of another project is a component here for what runs as it.
        self.assertEqual(connector.read_report().unread_resource_types, {EXTERNAL_ACCOUNT_TYPE})
        tree = {node.name: node for node in nodes}
        self.assertIs(nodes[0].extra_fields[facts.RUNNERS_READ_FIELD], False)
        reader = tree[READER].extra_fields
        self.assertNotIn("gcp_used_by_count", reader)
        self.assertEqual(reader["gcp_used_by"], [facts.MORE_NOT_REPORTED])
        # It may have named the reader's application.
        self.assertEqual(reader["identity_ownership"], identity.NOT_REPORTED)
        default = tree[DEFAULT].extra_fields
        self.assertNotIn("gcp_used_by_count", default)
        self.assertEqual(
            default["gcp_used_by"], ["Instance pay-vm", "NodePool p", facts.MORE_NOT_REPORTED]
        )
        self.assertEqual(default[facts.RUNNER_TOTAL_FIELD], 2)

    def test_a_service_that_names_no_account_runs_as_the_documented_default(self) -> None:
        assets = estate()
        for kind, name in (("Service", "services/api"), ("Job", "jobs/nightly")):
            assets.resources.append(
                resource(
                    f"run.googleapis.com/{kind}",
                    f"//run.googleapis.com/projects/{PROJECT}/locations/us/{name}",
                    {"template": {"containers": []}},
                )
            )
        nodes = self.connector(assets).fetch_resource_tree()
        tree = {node.name: node for node in nodes}
        self.assertIs(nodes[0].extra_fields[facts.RUNNERS_READ_FIELD], True)
        default = tree[DEFAULT].extra_fields
        self.assertEqual(default["gcp_used_by_count"], 4)
        self.assertEqual(
            default["gcp_used_by"],
            [
                "Instance pay-vm",
                f"Job nightly ({facts.BY_DEFAULT})",
                "NodePool p",
                f"Service api ({facts.BY_DEFAULT})",
            ],
        )
        self.assertEqual(default[facts.RUNNER_DEFAULTS_FIELD], 2)
        self.assertEqual(len(default[facts.RUNNER_NAMES_FIELD]), 4)
        self.assertEqual(tree[READER].extra_fields[facts.RUNNER_DEFAULTS_FIELD], 0)
        # An instance that names no account runs as none, and hides nothing.
        whole = estate()
        whole.resources.append(
            resource("compute.googleapis.com/Instance", "//compute.googleapis.com/x/vm", {"a": 1})
        )
        nodes = self.connector(whole).fetch_resource_tree()
        self.assertIs(nodes[0].extra_fields[facts.RUNNERS_READ_FIELD], True)

    def test_a_function_that_names_no_account_runs_as_its_generations_default(self) -> None:
        app_engine = f"{PROJECT}@appspot.gserviceaccount.com"
        v1 = "cloudfunctions.googleapis.com/CloudFunction"
        v2 = "cloudfunctions.googleapis.com/Function"
        cases: List[Tuple[str, Dict[str, Any], str, str, str]] = [
            (v1, {"runtime": "python312"}, NUMBER, PROJECT, app_engine),
            (v2, {"environment": "GEN_1"}, NUMBER, PROJECT, app_engine),
            (v2, {"environment": "GEN_2"}, NUMBER, PROJECT, DEFAULT),
            ("run.googleapis.com/Service", {"a": 1}, NUMBER, PROJECT, DEFAULT),
            # The rule cannot be applied to what was read: nothing is guessed.
            (v2, {"runtime": "python312"}, NUMBER, PROJECT, ""),
            (v2, {"environment": 2}, NUMBER, PROJECT, ""),
            (v2, {"environment": "GEN_2"}, "", PROJECT, ""),
            ("run.googleapis.com/Job", {"a": 1}, "", PROJECT, ""),
            (v1, {"a": 1}, NUMBER, "example.com:pay-prod", ""),
            ("compute.googleapis.com/Instance", {"a": 1}, NUMBER, PROJECT, ""),
        ]
        for asset_type, document, number, project, expected in cases:
            with self.subTest(asset_type=asset_type, document=document, project=project):
                self.assertEqual(
                    facts.documented_default(asset_type, document, number, project), expected
                )

    def test_a_function_whose_generation_is_not_stated_stays_unresolved(self) -> None:
        assets = estate()
        assets.resources.append(account(f"{PROJECT}@appspot.gserviceaccount.com"))
        assets.resources.append(
            resource(
                "cloudfunctions.googleapis.com/CloudFunction",
                f"//cloudfunctions.googleapis.com/projects/{PROJECT}/locations/us/functions/old",
                {"runtime": "python312"},
            )
        )
        assets.resources.append(
            resource(
                "cloudfunctions.googleapis.com/Function",
                f"//cloudfunctions.googleapis.com/projects/{PROJECT}/locations/us/functions/new",
                {"runtime": "python312"},
            )
        )
        with self.assertLogs(LOGGER, "WARNING") as logs:
            nodes = self.connector(assets).fetch_resource_tree()
        self.assertIn("1 name no account and run as a default one", "".join(logs.output))
        tree = {node.name: node for node in nodes}
        self.assertIs(nodes[0].extra_fields[facts.RUNNERS_READ_FIELD], False)
        # The first generation's default is the App Engine default account.
        app_engine = tree[f"{PROJECT}@appspot.gserviceaccount.com"].extra_fields
        self.assertEqual(
            app_engine["gcp_used_by"],
            [f"CloudFunction old ({facts.BY_DEFAULT})", facts.MORE_NOT_REPORTED],
        )
        # The other may run as either default: neither is counted.
        self.assertNotIn("gcp_used_by_count", app_engine)
        self.assertNotIn("gcp_used_by_count", tree[DEFAULT].extra_fields)
        # An account that is no default is not the one it runs as.
        self.assertEqual(tree[READER].extra_fields["gcp_used_by_count"], 0)

    def test_a_resource_here_that_runs_as_another_projects_account_shows_it(self) -> None:
        assets = estate()
        assets.resources.append(instance("ci-vm", OUTSIDE))
        outside = self.tree(assets)[OUTSIDE]
        self.assertEqual(outside.resource_type, EXTERNAL_ACCOUNT_TYPE)
        self.assertEqual(outside.extra_fields["gcp_used_by"], ["Instance ci-vm"])
        self.assertEqual(outside.extra_fields["gcp_used_by_count"], 1)
        self.assertEqual(
            outside.extra_fields[facts.RUNNER_NAMES_FIELD],
            [f"//compute.googleapis.com/projects/{PROJECT}/zones/us-central1-a/instances/ci-vm"],
        )

    def test_a_group_that_may_act_as_an_account_leaves_whom_one_may_act_as_open(self) -> None:
        assets = estate()
        assets.policies[SCOPE].append(
            policy(
                f"//iam.googleapis.com/projects/{PROJECT}/serviceAccounts/{APP}",
                facts.ACCOUNT_ASSET,
                {"roles/iam.serviceAccountUser": ["group:deployers@example.org"]},
            )
        )
        # The reader may be in the group, whose members are not read.
        self.assertEqual(
            self.fields(assets, READER)["gcp_can_impersonate"], [facts.MORE_NOT_REPORTED]
        )
        self.assertNotIn("gcp_can_impersonate", self.fields(estate(), READER))

    def test_what_the_sdk_says_reaches_no_log_through_a_chained_traceback(self) -> None:
        assets = estate()
        assets.resources = Refused(500)
        with self.assertLogs(LOGGER, "ERROR"), self.assertRaises(APIError) as raised:
            self.connector(assets).fetch_resource_tree()
        self.assertIsNone(raised.exception.__cause__)
        self.assertTrue(raised.exception.__suppress_context__)
        refused = estate()
        refused.policies[SCOPE] = Refused(403)
        with self.assertLogs(LOGGER, "ERROR"), self.assertRaises(APIError) as raised:
            self.connector(refused).fetch_resource_tree()
        self.assertIsNone(raised.exception.__cause__)
        self.assertTrue(raised.exception.__suppress_context__)


class FakeCredentials:
    def __init__(self, token: Any = TOKEN, error: Optional[Exception] = None) -> None:
        self.token = token
        self.error = error
        self.scopes: List[str] = []

    def with_scopes(self, scopes: List[str]) -> "FakeCredentials":
        self.scopes = scopes
        return self

    def refresh(self, request: Any) -> None:
        if self.error is not None:
            raise self.error


def activity_name(email: str, key_id: str = "") -> str:
    name = f"//iam.googleapis.com/projects/{PROJECT}/serviceAccounts/{email}"
    return f"{name}/keys/{key_id}" if key_id else name


def activities(*entries: Tuple[str, Any], token: str = "") -> Dict[str, Any]:
    body: Dict[str, Any] = {
        "activities": [
            {
                "fullResourceName": name,
                "activityType": "serviceAccountLastAuthentication",
                "observationPeriod": {"startTime": "2026-09-01T07:00:00Z"},
                "activity": {"lastAuthenticatedTime": when} if when else {},
            }
            for name, when in entries
        ]
    }
    if token:
        body["nextPageToken"] = token
    return body


class TestActivity(IdentityCase):
    def setUp(self) -> None:
        super().setUp()
        transport = SimpleNamespace(Request=MagicMock())
        patcher = patch.object(gcp_identity, "google_transport", transport)
        patcher.start()
        self.addCleanup(patcher.stop)

    def read(self, *responses: Any, credentials: Any = None) -> Tuple[Dict[str, ResourceNode], Any]:
        session = MagicMock()
        session.get.side_effect = list(responses)
        connector = self.connector(
            estate(),
            FF_FEATURE_GCP_IDENTITY_ACTIVITY,
            credentials=credentials or FakeCredentials(),
            session=session,
        )
        return {node.name: node for node in connector.fetch_resource_tree()}, session

    def test_off_no_request_is_made_and_activity_is_not_reported(self) -> None:
        session = MagicMock()
        connector = self.connector(estate(), credentials=FakeCredentials(), session=session)
        nodes = connector.fetch_resource_tree()
        session.get.assert_not_called()
        self.assertEqual(
            {node.extra_fields["identity_activity"] for node in nodes[1:]}, {identity.NOT_REPORTED}
        )

    def test_the_two_reports_say_when_each_account_and_key_last_authenticated(self) -> None:
        accounts = [
            FakeResponse(
                payload=activities((activity_name(APP), "2026-12-18T08:00:00Z"), token="n")
            ),
            FakeResponse(
                payload=activities(
                    (activity_name(DEFAULT), "2026-06-01T08:00:00Z"),
                    (activity_name(READER), None),
                    ("//iam.googleapis.com/other", "2026-12-18T08:00:00Z"),
                )
            ),
        ]
        keys = FakeResponse(
            payload=activities((activity_name(APP, KEY_ID), "2026-12-10T08:00:00Z"))
        )
        credentials = FakeCredentials()
        tree, session = self.read(*accounts, keys, credentials=credentials)
        self.assertEqual(tree[APP].extra_fields["identity_last_used"], "2026-12-18")
        self.assertEqual(tree[APP].extra_fields["identity_activity"], identity.ACTIVE)
        self.assertEqual(tree[DEFAULT].extra_fields["identity_activity"], identity.UNUSED)
        self.assertEqual(tree[READER].extra_fields["identity_activity"], identity.NO_SIGN_IN)
        self.assertNotIn("identity_last_used", tree[READER].extra_fields)
        key_fields = tree[f"{APP} key {KEY_ID[:12]}"].extra_fields
        self.assertEqual(key_fields["identity_last_used"], "2026-12-10")
        self.assertEqual(key_fields["identity_activity"], identity.ACTIVE)
        self.assertEqual(credentials.scopes, [gcp_identity.ACTIVITY_SCOPE])
        urls = [call.args[0] for call in session.get.call_args_list]
        base = f"{ACTIVITY_HOST}/v1/projects/{PROJECT}/locations/global/activityTypes"
        self.assertEqual(
            urls,
            [f"{base}/{ACCOUNT_ACTIVITY}/activities:query"] * 2
            + [f"{base}/{KEY_ACTIVITY}/activities:query"],
        )
        first, second = (call.kwargs for call in session.get.call_args_list[:2])
        self.assertEqual(first["params"], {})
        self.assertEqual(second["params"], {"pageToken": "n"})
        self.assertEqual(first["headers"]["Authorization"], f"Bearer {TOKEN}")
        self.assertIs(first["allow_redirects"], False)
        self.assertEqual(first["timeout"], gcp_identity.HTTP_TIMEOUT_SECONDS)

    def test_a_date_that_cannot_be_read_is_not_an_account_never_used(self) -> None:
        accounts = FakeResponse(
            payload=activities(
                (activity_name(APP), "the day before yesterday"),
                (activity_name(READER), None),
            )
        )
        keys = FakeResponse(payload=activities((activity_name(APP, KEY_ID), 7)))
        tree, _ = self.read(accounts, keys)
        self.assertEqual(tree[APP].extra_fields["identity_activity"], identity.NOT_REPORTED)
        self.assertEqual(tree[READER].extra_fields["identity_activity"], identity.NO_SIGN_IN)
        key_fields = tree[f"{APP} key {KEY_ID[:12]}"].extra_fields
        self.assertEqual(key_fields["identity_activity"], identity.NOT_REPORTED)

    def test_a_report_that_is_not_offered_never_fails_the_source(self) -> None:
        # The live answer while the Policy Analyzer API is not enabled: 403.
        disabled = {"error": {"code": 403, "status": "PERMISSION_DENIED"}}
        answers: List[Tuple[str, List[Any]]] = [
            ("answered 403", [FakeResponse(403, disabled)] * 2),
            ("answered 302", [FakeResponse(302)] * 2),
            ("no JSON", [MagicMock(status_code=200, json=MagicMock(side_effect=ValueError))] * 2),
            ("no list of activities", [FakeResponse(payload={"activities": "x"})] * 2),
            ("holds no record", [FakeResponse(payload={})] * 2),
            ("the request failed (RuntimeError)", [RuntimeError(f"closed {TOKEN}")] * 2),
            (
                "more than",
                [FakeResponse(payload=activities((activity_name(APP), None), token="n"))] * 4,
            ),
        ]
        for expected, responses in answers:
            with (
                self.subTest(expected=expected),
                patch.object(gcp_identity, "ACTIVITY_MAX_PAGES", 2),
                self.assertLogs(LOGGER, "WARNING") as logs,
            ):
                tree, _ = self.read(*responses)
            self.assertIn(expected, "".join(logs.output))
            self.assertNotIn(TOKEN, "".join(logs.output))
            # The live answer once the API was on and the role held: an empty
            # object. Its warning sends nobody after a role that is in place.
            self.assertEqual(
                "activityAnalysisViewer" in "".join(logs.output), expected != "holds no record"
            )
            self.assertEqual(len([line for line in logs.output if "WARNING" in line]), 2)
            self.assertEqual(tree[APP].extra_fields["identity_activity"], identity.NOT_REPORTED)
            self.assertNotIn("identity_last_used", tree[APP].extra_fields)

    def test_without_a_token_the_reports_are_not_read(self) -> None:
        cases: List[Tuple[str, Any]] = [
            ("gave no token", FakeCredentials(token=None)),
            ("no token was given (RuntimeError)", FakeCredentials(error=RuntimeError(TOKEN))),
        ]
        for expected, credentials in cases:
            with self.subTest(expected=expected), self.assertLogs(LOGGER, "WARNING") as logs:
                tree, session = self.read(credentials=credentials)
            session.get.assert_not_called()
            self.assertIn(expected, "".join(logs.output))
            self.assertEqual(tree[APP].extra_fields["identity_activity"], identity.NOT_REPORTED)
        connector = self.connector(estate(), FF_FEATURE_GCP_IDENTITY_ACTIVITY)
        with self.assertLogs(LOGGER, "WARNING") as logs:
            connector.fetch_resource_tree()
        self.assertIn("no Google credential", "".join(logs.output))

    def test_a_session_is_made_through_the_retrying_factory_when_none_is_given(self) -> None:
        made = MagicMock()
        made.get.return_value = FakeResponse(payload=activities((activity_name(APP), None)))
        connector = self.connector(
            estate(), FF_FEATURE_GCP_IDENTITY_ACTIVITY, credentials=FakeCredentials()
        )
        with patch.object(
            gcp_identity, "create_session_with_retries", return_value=made
        ) as factory:
            nodes = connector.fetch_resource_tree()
        factory.assert_called_once_with()
        fields = next(node for node in nodes if node.name == APP).extra_fields
        self.assertEqual(fields["identity_activity"], identity.NO_SIGN_IN)
        # An account the report does not name is not called unused.
        reader = next(node for node in nodes if node.name == READER).extra_fields
        self.assertEqual(reader["identity_activity"], identity.NOT_REPORTED)


class TestCreate(ConfigSandbox):
    CREDENTIAL = json.dumps({"project_id": PROJECT, "client_email": READER})

    def create(self, document: Optional[str], on: bool = True, workspace: str = "ws") -> Any:
        Config.IDENTITY_ARDOQ_WORKSPACE_ID = workspace
        self.sdk = {"asset_v1": MagicMock(), "gcp_service_account": MagicMock()}
        with (
            patch.multiple(gcp_identity, **self.sdk),
            patch.object(EngineSettings, "get", return_value=document),
        ):
            return GcpIdentityConnector.create(FakeFlags(**{FF_CONNECTOR_GCP_IDENTITY: on}))

    def test_it_is_built_from_the_google_cloud_sources_own_credential(self) -> None:
        created = self.create(self.CREDENTIAL)
        self.assertIsInstance(created, GcpIdentityConnector)
        self.assertEqual(created.project_id, PROJECT)
        self.assertEqual(created.source_name, SOURCE)
        self.assertEqual(created.get_ardoq_workspace_id(), "ws")
        build = self.sdk["gcp_service_account"].Credentials.from_service_account_info
        build.assert_called_once_with(json.loads(self.CREDENTIAL))
        self.sdk["asset_v1"].AssetServiceClient.assert_called_once_with(
            credentials=build.return_value
        )

    def test_off_or_unconfigured_nothing_is_built_and_no_credential_is_read(self) -> None:
        self.assertIsNone(self.create(self.CREDENTIAL, on=False))
        self.assertIsNone(self.create(self.CREDENTIAL, workspace=""))
        self.assertIsNone(self.create(None))
        self.sdk["gcp_service_account"].Credentials.from_service_account_info.assert_not_called()

    def test_a_credential_that_names_no_project_turns_the_source_off(self) -> None:
        for document in ('{"client_email": "sa@x"}', '{"project_id": "P/../x"}', "[]"):
            with self.subTest(document=document), self.assertLogs(LOGGER, "ERROR"):
                self.assertIsNone(self.create(document))

    def test_without_the_google_sdk_the_source_is_skipped_with_a_warning(self) -> None:
        Config.IDENTITY_ARDOQ_WORKSPACE_ID = "ws"
        flags = FakeFlags(**{FF_CONNECTOR_GCP_IDENTITY: True})
        with (
            patch.multiple(gcp_identity, asset_v1=None, gcp_service_account=None),
            self.assertLogs(LOGGER, "WARNING") as logs,
        ):
            self.assertIsNone(GcpIdentityConnector.create(flags))
        self.assertIn("not installed", "".join(logs.output))

    def test_close_closes_the_transport_or_the_client(self) -> None:
        assets = FakeAssets()
        GcpIdentityConnector(assets, PROJECT).close()
        assets.transport.close.assert_called_once_with()
        client = SimpleNamespace(close=MagicMock())
        GcpIdentityConnector(client, PROJECT).close()
        client.close.assert_called_once_with()


class TestFacts(unittest.TestCase):
    def test_a_member_is_read_by_its_kind(self) -> None:
        self.assertEqual(facts.member_parts("allUsers"), ("allUsers", ""))
        self.assertEqual(facts.member_parts("deleted:user:x?uid=1"), ("deleted", "user:x"))
        self.assertEqual(facts.account_of(member(APP)), APP)
        self.assertEqual(facts.account_of(f"user:{PERSON}"), "")
        self.assertEqual(facts.account_of("serviceAccount:p.svc.id.goog[ns/sa]"), "")
        self.assertTrue(facts.is_service_agent(f"{NUMBER}@cloudservices.gserviceaccount.com"))
        self.assertFalse(facts.is_service_agent(APP))

    def test_a_role_is_classed_by_its_id_and_what_it_allows(self) -> None:
        classes = facts.role_classes(
            {"roles/custom": ["x.y.setIamPolicy"], "roles/act": ["iam.serviceAccounts.signJwt"]}
        )
        for role in ("roles/owner", "roles/editor", "roles/storage.admin", "roles/custom"):
            self.assertTrue(classes.high(role), role)
        for role in (
            "roles/iam.serviceAccountUser",
            "roles/iam.serviceAccountTokenCreator",
            "roles/act",
        ):
            self.assertTrue(classes.acts(role), role)
            self.assertTrue(classes.high(role), role)
        for role in ("roles/viewer", "roles/storage.objectViewer", "projects/p/roles/myadmin"):
            self.assertFalse(classes.high(role), role)
        self.assertFalse(classes.acts("roles/custom"))
        self.assertTrue(classes.known)
        self.assertFalse(facts.role_classes(None).known)
        # Viewer holds a permission whose name contains actAs and is none of them.
        viewer = facts.role_classes({"roles/viewer": ["appengine.runtimes.actAsAdmin"]})
        self.assertFalse(viewer.high("roles/viewer"))

    def test_the_kind_and_the_default_state_of_an_account(self) -> None:
        self.assertEqual(facts.account_kind(DEFAULT, True), facts.DEFAULT_ACCOUNT_KIND)
        self.assertEqual(
            facts.account_kind(f"{PROJECT}@appspot.gserviceaccount.com", True),
            facts.DEFAULT_ACCOUNT_KIND,
        )
        self.assertEqual(facts.account_kind(DEFAULT, False), facts.ANOTHER_PROJECT)
        self.assertEqual(facts.account_kind(AGENT, False), facts.GOOGLE_MANAGED)
        status = facts.default_account_status
        self.assertEqual(
            status(facts.DEFAULT_ACCOUNT_KIND, ["roles/owner"], False), facts.DEFAULT_WITH_OWNER
        )
        self.assertEqual(status(facts.DEFAULT_ACCOUNT_KIND, [], True), facts.DEFAULT_ACCOUNT)
        self.assertEqual(status(facts.DEFAULT_ACCOUNT_KIND, [], False), identity.NOT_REPORTED)
        self.assertEqual(status(facts.USER_MANAGED, ["roles/editor"], True), facts.NOT_DEFAULT)
        self.assertEqual(facts.project_number("projects/12"), "12")
        self.assertEqual(facts.project_number("projects/x"), "")
        self.assertEqual(facts.project_number(None), "")

    def test_a_key_google_manages_is_no_key_of_the_accounts(self) -> None:
        self.assertIsNone(facts.key_of("k/keys/aa", {"keyType": "SYSTEM_MANAGED"}))
        odd = facts.key_of("k/keys/NOT A KEY ID", {})
        assert odd is not None
        self.assertEqual((odd.key_id, odd.created, odd.expires), ("", None, None))
        self.assertEqual(facts.key_fields(odd, NOW)["gcp_key_age_status"], identity.NOT_REPORTED)

    def test_the_standing_of_an_accounts_keys(self) -> None:
        def made(
            created: Optional[str], expires: Optional[str], disabled: bool = False
        ) -> facts.Key:
            return facts.Key(
                "ab" * 10,
                values.moment_of(created),
                values.moment_of(expires),
                disabled,
                never=expires is None,
            )

        none = facts.account_key_fields([], NOW)
        self.assertEqual(none["identity_credential_status"], identity.NO_CREDENTIALS)
        self.assertEqual(none["identity_credential_count"], 0)
        off = facts.account_key_fields([made("2026-01-01T00:00:00Z", None, True)], NOW)
        self.assertEqual(off["identity_credential_status"], identity.NO_CREDENTIALS)
        self.assertEqual(off["gcp_key_age_status"], facts.NO_KEYS)
        self.assertEqual(off["identity_credentials"], [f"key {'ab' * 10} expires never disabled"])
        lapsed = facts.account_key_fields(
            [made("2026-01-01T00:00:00Z", "2026-06-01T00:00:00Z")], NOW
        )
        self.assertEqual(lapsed["identity_credential_status"], identity.EXPIRED)
        self.assertEqual(lapsed["identity_expired_credentials"], 1)
        self.assertEqual(lapsed["identity_credential_expires"], "2026-06-01")
        self.assertEqual(lapsed["gcp_key_age_status"], facts.NO_KEYS)
        mixed = facts.account_key_fields(
            [
                made("2026-01-01T00:00:00Z", "2026-06-01T00:00:00Z"),
                made("2026-12-01T00:00:00Z", "2027-06-01T00:00:00Z"),
            ],
            NOW,
        )
        self.assertEqual(mixed["identity_credential_status"], identity.VALID)
        self.assertEqual(mixed["identity_credential_expires"], "2027-06-01")
        self.assertEqual(mixed["gcp_key_age_days"], 18)
        undated = facts.account_key_fields([made(None, None)], NOW)
        self.assertEqual(undated["gcp_key_age_status"], identity.NOT_REPORTED)
        expired = facts.key_fields(made("2026-01-01T00:00:00Z", "2026-06-01T00:00:00Z"), NOW)
        self.assertEqual(expired["identity_credential_status"], identity.EXPIRED)

    def test_who_may_act_as_an_account_names_every_holder_and_no_address(self) -> None:
        def grant(who: str) -> facts.Binding:
            return facts.Binding("roles/iam.serviceAccountUser", who, "//x/sa", facts.ACCOUNT_ASSET)

        grants = [
            grant(f"user:{PERSON}"),
            grant("user:grace@example.com"),
            grant("group:ops@example.org"),
            grant("serviceAccount:pool.svc.id.goog[ns/ksa]"),
            grant("domain:example.org"),
            grant("allUsers"),
            grant(
                "principalSet://iam.googleapis.com/projects/1/locations/global/"
                "workloadIdentityPools/ci/attribute.repository/org/repo"
            ),
            grant(
                "principal://iam.googleapis.com/locations/global/workforcePools/staff/"
                "subject/linus@example.net"
            ),
            grant(member(AGENT)),
            grant(member(APP)),
            grant("serviceAccount:not an account"),
            grant("projectViewer:other-project-1"),
            grant("deleted:serviceAccount:gone@p.iam.gserviceaccount.com?uid=1"),
        ]
        fields = facts.impersonator_fields(grants, own=frozenset({APP}))
        # Nobody is left out: the list and the count agree.
        self.assertEqual(fields["gcp_impersonator_count"], len(grants))
        self.assertEqual(len(fields["gcp_impersonated_by"]), len(grants))
        text = " ".join(fields["gcp_impersonated_by"])
        for withheld in ("@example.com", "@example.net", "example.net", "projects/1/"):
            self.assertNotIn(withheld, text)
        role = "(roles/iam.serviceAccountUser on sa)"
        for expected in (
            f"pool.svc.id.goog[ns/ksa] {role}",
            f"domain example.org {role}",
            f"allUsers {role}",
            f"user ada {role}",
            f"user grace {role}",
            f"group ops {role}",
            f"federated identity ci/attribute.repository/org/repo {role}",
            # A subject that is an address is cut at its @ like any other.
            f"federated identity staff/subject/linus {role}",
            f"Google service agent {AGENT} {role}",
            f"{APP} {role}",
            f"viewers of project other-project-1 {role}",
        ):
            self.assertIn(expected, fields["gcp_impersonated_by"])
        # A kind this source does not read is listed as that, twice here.
        self.assertEqual(fields["gcp_impersonated_by"].count(f"{facts.UNKNOWN_KIND} {role}"), 2)
        self.assertEqual(facts.impersonator_fields([]), {"gcp_impersonator_count": 0})
        partial = facts.impersonator_fields([grant(member(APP))], whole=False)
        self.assertNotIn("gcp_impersonator_count", partial)
        self.assertEqual(partial["gcp_impersonated_by"][-1], facts.MORE_NOT_REPORTED)
        self.assertEqual(
            facts.impersonator_fields([], whole=False),
            {"gcp_impersonated_by": [facts.MORE_NOT_REPORTED]},
        )

    def test_with_names_hidden_holders_are_counted_by_kind(self) -> None:
        def grant(who: str) -> facts.Binding:
            return facts.Binding("roles/iam.serviceAccountUser", who, "//x/sa", facts.ACCOUNT_ASSET)

        grants = [
            grant(f"user:{PERSON}"),
            grant("user:grace@example.com"),
            grant("user:linus@example.com"),
            grant("group:ops@example.org"),
            grant("domain:example.org"),
            grant("principal://iam.googleapis.com/x/workforcePools/staff/subject/a@example.net"),
            grant("principalSet://iam.googleapis.com/x/workloadIdentityPools/ci/attribute.a/b"),
            grant(member(APP)),
        ]
        fields = facts.impersonator_fields(grants, hidden=True, own=frozenset({APP}))
        self.assertEqual(
            fields["gcp_impersonated_by"],
            [
                f"{APP} (roles/iam.serviceAccountUser on sa)",
                "3 users, 1 group, 1 domain, 2 federated identities (names hidden)",
            ],
        )
        self.assertEqual(fields["gcp_impersonator_count"], 8)
        for name in ("ada", "grace", "linus", "ops", "example", "staff", "ci/"):
            self.assertNotIn(name, fields["gcp_impersonated_by"][1])

    def test_a_person_is_named_by_the_part_before_the_at_and_by_no_digest(self) -> None:
        label = facts.principal_label
        self.assertEqual(label("user", PERSON), "user ada")
        # A part that is not a plain name is never shown as it was written, and
        # no digest of the address stands in for it.
        self.assertEqual(label("group", "a b<script>@example.com"), "group (name not shown)")
        self.assertFalse(hasattr(facts, "nameless_label"))
        self.assertNotIn("hashlib", vars(facts))

    def test_text_is_cut_before_it_is_read_and_loses_its_control_characters(self) -> None:
        self.assertEqual(facts.text(" a\x00b\x1b[31m\u202ec\n "), "ab[31mc")
        self.assertEqual(facts.text(7), "")
        self.assertEqual(len(facts.text("x" * 5000)), values.MAX_TEXT_LENGTH)
        self.assertEqual(len(facts.text("x" * 5000, 512)), 512)
        self.assertEqual(
            facts.redacted(f"ask ada@example.com or {APP}"), f"ask {facts.WITHHELD} or {APP}"
        )
        long = facts.redacted("a@" * 4000)
        self.assertLessEqual(len(long), values.MAX_TEXT_LENGTH * len(facts.WITHHELD))
        self.assertNotRegex(long, r"[a-z]@[a-z]")
        # A document's text is cut before a pattern is tried on it.
        document = {"serviceAccountEmail": "x" * 100_000 + "@y.gserviceaccount.com"}
        self.assertEqual(
            facts.runs_as("cloudfunctions.googleapis.com/CloudFunction", document, NUMBER), {}
        )

    def test_a_list_longer_than_its_bound_says_how_many_it_leaves_out(self) -> None:
        many = [f"v{n:03d}" for n in range(values.MAX_LIST_LENGTH + 5)]
        listed = values.bounded(many)
        self.assertEqual(len(listed), values.MAX_LIST_LENGTH + 1)
        self.assertEqual(listed[-1], "... and 5 more")
        self.assertEqual(values.bounded(["b", "", "a", "a"]), ["a", "a", "b"])
        held = [
            facts.Binding(f"roles/r{n:03d}", member(APP), PROJECT_RESOURCE, facts.PROJECT_ASSET)
            for n in range(values.MAX_LIST_LENGTH + 5)
        ]
        fields = facts.privilege_fields(held, [], facts.Reach())
        self.assertEqual(fields["identity_permission_count"], len(held))
        self.assertEqual(fields["identity_permissions"][-1], "... and 5 more")

    def test_privilege_with_nothing_held_is_no_permissions(self) -> None:
        fields = facts.privilege_fields([], [], facts.Reach())
        self.assertEqual(
            fields, {"identity_permission_count": 0, "identity_privilege": identity.NO_PERMISSIONS}
        )
        conditional = facts.Binding(
            "roles/viewer", member(APP), PROJECT_RESOURCE, facts.PROJECT_ASSET, True
        )
        self.assertEqual(conditional.text, f"roles/viewer on project {PROJECT} (conditional)")

    def test_the_account_a_resource_runs_as_is_read_from_its_own_document(self) -> None:
        cases: List[Tuple[str, Dict[str, Any]]] = [
            ("compute.googleapis.com/Instance", {"serviceAccounts": [{"email": APP}]}),
            (
                "compute.googleapis.com/InstanceTemplate",
                {"properties": {"serviceAccounts": [{"email": APP}]}},
            ),
            ("container.googleapis.com/NodePool", {"config": {"serviceAccount": APP}}),
            (
                "run.googleapis.com/Service",
                {"spec": {"template": {"spec": {"serviceAccountName": APP}}}},
            ),
            ("run.googleapis.com/Service", {"template": {"serviceAccount": APP}}),
            ("run.googleapis.com/Job", {"template": {"template": {"serviceAccount": APP}}}),
            ("cloudfunctions.googleapis.com/CloudFunction", {"serviceAccountEmail": APP}),
            (
                "cloudfunctions.googleapis.com/Function",
                {"serviceConfig": {"serviceAccountEmail": APP}},
            ),
        ]
        for asset_type, document in cases:
            with self.subTest(asset_type=asset_type):
                self.assertEqual(
                    facts.runs_as(asset_type, document, NUMBER), {"gcp_service_account": APP}
                )
        cluster = {
            "nodeConfig": {"serviceAccount": "default"},
            "workloadIdentityConfig": {"workloadPool": f"{PROJECT}.svc.id.goog"},
        }
        self.assertEqual(
            facts.runs_as("container.googleapis.com/Cluster", cluster, NUMBER),
            {
                "gcp_service_account": DEFAULT,
                "gcp_workload_identity_pool": f"{PROJECT}.svc.id.goog",
            },
        )
        # Nothing is guessed: no project number, no account; a word that is no
        # account, a type that runs as none and a pool that is no pool say nothing.
        nothing: List[Tuple[str, Dict[str, Any]]] = [
            ("container.googleapis.com/Cluster", {"nodeConfig": {"serviceAccount": "default"}}),
            ("run.googleapis.com/Service", {"template": {"serviceAccount": "default"}}),
            ("compute.googleapis.com/Instance", {"serviceAccounts": "x"}),
            ("storage.googleapis.com/Bucket", {"serviceAccountEmail": APP}),
            (
                "container.googleapis.com/Cluster",
                {"workloadIdentityConfig": {"workloadPool": "not a pool"}},
            ),
        ]
        for asset_type, document in nothing:
            with self.subTest(asset_type=asset_type, document=document):
                number = "" if "nodeConfig" in document else NUMBER
                self.assertEqual(facts.runs_as(asset_type, document, number), {})

    def test_the_estate_reads_records_without_a_client(self) -> None:
        reads = Reads(
            resources=[
                {"assetType": facts.ACCOUNT_ASSET, "name": f"//iam/serviceAccounts/{APP}"},
                {"assetType": facts.ACCOUNT_ASSET, "name": "//iam/serviceAccounts/not-an-account"},
                {"assetType": facts.KEY_ASSET, "name": "//iam/serviceAccounts/unknown/keys/aa"},
            ],
            policies=[],
        )
        built = Estate(PROJECT, reads, NOW)
        self.assertEqual((built.account_count, built.key_count), (1, 0))
        self.assertEqual((built.unplaced_keys, built.unread_accounts), (1, 1))
        self.assertEqual([node.name for node in built.nodes()][1:], [APP])


class TestTheGoogleCloudSource(ConfigSandbox):
    """With the identity source on, the Google Cloud source says which account
    each of its own resources runs as, from the page it already reads."""

    def nodes(self, on: bool) -> Tuple[List[ResourceNode], List[str]]:
        Config.GCP_ARDOQ_WORKSPACE_ID = "ws-gcp"
        client = MagicMock()
        client.search_all_resources.return_value = iter(
            [
                SimpleNamespace(
                    name=f"//compute.googleapis.com/projects/{PROJECT}/zones/z/instances/vm",
                    asset_type="compute.googleapis.com/Instance",
                    display_name="vm",
                    location="us-central1-a",
                    labels={},
                    project=f"projects/{NUMBER}",
                    versioned_resources=[
                        SimpleNamespace(resource={"serviceAccounts": [{"email": "default"}]})
                    ],
                ),
                SimpleNamespace(
                    name=f"//container.googleapis.com/projects/{PROJECT}/locations/l/clusters/c",
                    asset_type="container.googleapis.com/Cluster",
                    display_name="c",
                    location="us-central1",
                    labels={},
                    project=f"projects/{NUMBER}",
                    versioned_resources=[
                        SimpleNamespace(
                            resource={
                                "nodeConfig": {"serviceAccount": APP},
                                "workloadIdentityConfig": {
                                    "workloadPool": f"{PROJECT}.svc.id.goog"
                                },
                            }
                        )
                    ],
                ),
                SimpleNamespace(
                    name="//storage.googleapis.com/bucket",
                    asset_type="storage.googleapis.com/Bucket",
                    display_name="bucket",
                    location="us",
                    labels={},
                    project=f"projects/{NUMBER}",
                    versioned_resources=[],
                ),
            ]
        )
        flags = FakeFlags(**({FF_CONNECTOR_GCP_IDENTITY: True} if on else {}))
        masks = SimpleNamespace(FieldMask=field_mask)
        with patch.object(gcp, "field_mask_pb2", masks):
            found = GCPConnector(client, PROJECT, flags=flags).fetch_resource_tree()
        mask = list(client.search_all_resources.call_args.kwargs["request"]["read_mask"].paths)
        return [node for node in found if node.depth == 2], mask

    def test_on_each_resource_names_its_account_and_a_cluster_its_pool(self) -> None:
        nodes, mask = self.nodes(on=True)
        by_name = {node.name: node.extra_fields for node in nodes}
        self.assertEqual(by_name["vm"]["gcp_service_account"], DEFAULT)
        self.assertEqual(by_name["c"]["gcp_service_account"], APP)
        self.assertEqual(by_name["c"]["gcp_workload_identity_pool"], f"{PROJECT}.svc.id.goog")
        self.assertNotIn("gcp_service_account", by_name["bucket"])
        self.assertEqual(mask, [*gcp.SEARCH_READ_MASK, gcp.PROJECT_FIELD])
        self.assertEqual(GCPConnector(MagicMock(), PROJECT).identity_on(), False)

    def test_off_nothing_is_asked_for_and_no_node_changes(self) -> None:
        nodes, mask = self.nodes(on=False)
        self.assertEqual(mask, list(gcp.SEARCH_READ_MASK))
        for node in nodes:
            self.assertNotIn("gcp_service_account", node.extra_fields)
            self.assertNotIn("gcp_workload_identity_pool", node.extra_fields)


if __name__ == "__main__":
    unittest.main()
