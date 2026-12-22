"""The rules the Google Cloud identity source holds to (ADR 0055): who is Google's
and who only looks it, which role is high privilege, what a member this source
does not read leaves open, what a read that was not whole may say, and what is
kept of a document. Every tree here is built by the connector from search
results in the shape the live searches returned, never from records written by
hand."""

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from unittest.mock import MagicMock, patch

from _testsupport import FakeFlags, FakeResponse
from test_connector_gcp_identity import (
    AGENT,
    APP,
    BATCH,
    DEFAULT,
    FOLDER,
    KEY_ID,
    LOGGER,
    MATCHED,
    NOW,
    NUMBER,
    ORGANISATION,
    OUTSIDE,
    OWNER_ALLOWS,
    PERSON,
    PROJECT,
    READER,
    SCOPE,
    FakeAssets,
    FakeCredentials,
    IdentityCase,
    Refused,
    account,
    activity_name,
    estate,
    instance,
    key,
    member,
    policy,
    project_policy,
    resource,
    unique_id,
)

from ardoq_sync import identity_attributes as identity
from ardoq_sync.architecture.ardoq_blueprint import build_blueprint, render_guide
from ardoq_sync.architecture.ardoq_use_cases import (
    BROADCASTS,
    GCP_IDENTITY,
    IDENTITY_SOURCES,
    REPORTS,
    wanted,
)
from ardoq_sync.connectors import gcp as gcp_source
from ardoq_sync.connectors import gcp_identity, gcp_role_rules
from ardoq_sync.connectors import gcp_identity_facts as facts
from ardoq_sync.connectors.gcp_identity import GcpIdentityConnector, resource_record
from ardoq_sync.connectors.gcp_identity_tree import DOCUMENT_READ, Estate
from ardoq_sync.connectors.gcp_role_rules import rules as role_rules
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.gcp_identity_attributes import (
    ACCOUNT_TYPE,
    EXTERNAL_ACCOUNT_TYPE,
    GCP_IDENTITY_ATTRIBUTE_FIELDS,
    GCP_IDENTITY_BROADCASTS,
    GCP_IDENTITY_REPORTS,
    KEY_TYPE,
)
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.gcp_identity_links import (
    LINK_STATUS_FIELD,
    LINKED,
    NO_RESOURCES,
    runner_link_plans,
    stamp_runner_links,
)
from ardoq_sync.sync.mapper import ArdoqModelMapper
from ardoq_sync.utils.feature_flags import (
    FF_CONNECTOR_GCP_IDENTITY,
    FF_FEATURE_GCP_IDENTITY_ACTIVITY,
    FF_FEATURE_IDENTITY_HIDE_NAMES,
)

LOOKALIKE = f"service-1234567@{PROJECT}.iam.gserviceaccount.com"
OUTSIDE_LOOKALIKE = "service-1234567@any-project-1.iam.gserviceaccount.com"
CONTAINER_AGENT = f"service-{NUMBER}@container-engine-robot.iam.gserviceaccount.com"
CUSTOM = f"projects/{PROJECT}/roles/deployer"
VM = f"//compute.googleapis.com/projects/{PROJECT}/zones/us-central1-a/instances/pay-vm"


def on_account(email: str, bindings: Mapping[str, Sequence[str]], **more: Any) -> Any:
    """The policy set on one service account, named by unique ID as it is live."""
    return policy(
        f"//iam.googleapis.com/projects/{PROJECT}/serviceAccounts/{unique_id(email)}",
        facts.ACCOUNT_ASSET,
        bindings,
        **more,
    )


def with_owner(assets: FakeAssets, email: str) -> FakeAssets:
    assets.policies[SCOPE].append(project_policy({"roles/owner": [member(email)]}))
    return assets


class TestWhoIsGoogles(IdentityCase):
    def test_an_account_of_the_project_named_like_an_agent_is_the_projects_own(self) -> None:
        assets = estate()
        assets.resources.append(account(LOOKALIKE))
        assets.policies[SCOPE].append(project_policy({"roles/editor": [member(LOOKALIKE)]}))
        tree = self.tree(assets)
        node = tree[LOOKALIKE]
        self.assertEqual(node.resource_type, ACCOUNT_TYPE)
        self.assertEqual(node.extra_fields["identity_kind"], facts.USER_MANAGED)
        self.assertEqual(node.extra_fields["identity_privilege"], identity.HIGH_PRIVILEGE)
        # Listed by its address among those who may act as an account, not as an agent.
        listed = tree[APP].extra_fields["gcp_impersonated_by"]
        self.assertIn(f"{LOOKALIKE} (roles/editor on project {PROJECT})", listed)
        self.assertNotIn("Google service agent", " ".join(listed))

    def test_another_projects_account_named_like_an_agent_is_shown_as_another_projects(
        self,
    ) -> None:
        assets = estate()
        assets.policies[SCOPE].append(
            project_policy({"roles/compute.serviceAgent": [member(OUTSIDE_LOOKALIKE)]})
        )
        node = self.tree(assets)[OUTSIDE_LOOKALIKE]
        self.assertEqual(node.resource_type, EXTERNAL_ACCOUNT_TYPE)
        self.assertEqual(node.extra_fields["identity_kind"], facts.ANOTHER_PROJECT)

    def test_only_a_domain_google_keeps_for_its_agents_makes_an_agent(self) -> None:
        for email in (
            AGENT,
            CONTAINER_AGENT,
            f"service-{NUMBER}@gcp-sa-pubsub.iam.gserviceaccount.com",
            f"service-{NUMBER}@gcp-ri-aiplatform.iam.gserviceaccount.com",
            f"{NUMBER}@cloudservices.gserviceaccount.com",
        ):
            self.assertTrue(facts.is_service_agent(email), email)
            self.assertEqual(facts.account_kind(email, False), facts.GOOGLE_MANAGED)
            # Read as an account of the project, it is the project's whatever its name.
            self.assertNotEqual(facts.account_kind(email, True), facts.GOOGLE_MANAGED)
        for email in (LOOKALIKE, OUTSIDE_LOOKALIKE, OUTSIDE, "x@gcp-sa-pubsub.example.com"):
            self.assertFalse(facts.is_service_agent(email), email)

    def test_an_agent_that_may_act_as_an_account_is_shown_listed_and_counted(self) -> None:
        assets = estate()
        assets.policies[SCOPE].append(
            on_account(APP, {"roles/iam.serviceAccountTokenCreator": [member(AGENT)]})
        )
        tree = self.tree(assets)
        self.assertEqual(tree[AGENT].extra_fields["identity_kind"], facts.GOOGLE_MANAGED)
        self.assertEqual(tree[AGENT].extra_fields["gcp_can_impersonate"], [APP])
        app = tree[APP].extra_fields
        self.assertIn(
            f"Google service agent {AGENT} "
            f"(roles/iam.serviceAccountTokenCreator on {unique_id(APP)})",
            app["gcp_impersonated_by"],
        )
        self.assertEqual(app["gcp_impersonator_count"], 3)
        self.assertEqual(len(app["gcp_impersonated_by"]), 3)

    def test_an_agent_whose_own_role_grants_access_is_shown_as_googles_and_high(self) -> None:
        assets = estate()
        assets.matched = {
            **MATCHED,
            "roles/container.serviceAgent": ["resourcemanager.projects.setIamPolicy"],
        }
        assets.policies[SCOPE].append(
            project_policy({"roles/container.serviceAgent": [member(CONTAINER_AGENT)]})
        )
        tree = self.tree(assets)
        # The compute agent's own role grants nothing: it stays out.
        self.assertNotIn(AGENT, tree)
        fields = tree[CONTAINER_AGENT].extra_fields
        self.assertEqual(fields["identity_kind"], facts.GOOGLE_MANAGED)
        # What the role allows is said; the level is Google's, not the estate's.
        self.assertEqual(fields["identity_privilege"], facts.MANAGED_BY_GOOGLE)
        self.assertEqual(
            fields["identity_high_privilege"],
            [f"roles/container.serviceAgent on project {PROJECT}"],
        )

    def test_an_external_account_is_a_kind_not_read_when_no_role_was_classed(self) -> None:
        # An agent is shown for a role that grants access; a run that could not
        # class the roles must not mark the one it showed before as gone.
        assets = estate()
        assets.matched = Exception("refused")
        assets.matched.code = 403
        connector = self.connector(assets)
        with self.assertLogs(LOGGER, "WARNING"):
            connector.fetch_resource_tree()
        self.assertEqual(connector.read_report().unread_resource_types, {EXTERNAL_ACCOUNT_TYPE})


class TestWhichRoleIsHigh(IdentityCase):
    def test_one_file_names_the_roles_and_each_high_role_says_why(self) -> None:
        data = json.loads(gcp_role_rules.ROLE_CLASSES_FILE.read_text(encoding="utf-8"))
        self.assertEqual(set(data["high_roles"]), set(role_rules().high_roles))
        for role, reason in data["high_roles"].items():
            self.assertTrue(role.startswith("roles/") and len(reason) > 10, role)
        self.assertEqual(set(data["act_as_permissions"]), set(role_rules().act_as_permissions))
        self.assertIn("iam.serviceAccounts.setIamPolicy", role_rules().act_as_permissions)
        self.assertIn("Standard", " ".join(data["about"]))

    def test_a_role_that_administers_owns_or_reads_secrets_is_high_by_its_id(self) -> None:
        classes = facts.role_classes({})
        for role in (
            "roles/compute.instanceAdmin.v1",
            "roles/compute.instanceAdmin",
            "roles/compute.osAdminLogin",
            "roles/datastore.owner",
            "roles/secretmanager.secretAccessor",
            "roles/storage.admin",
            "roles/iam.securityAdmin",
        ):
            self.assertTrue(classes.high(role), role)
        for role in ("roles/storage.objectViewer", "roles/compute.osLogin", "roles/x.v1"):
            self.assertFalse(classes.high(role), role)
        # A custom role is its author's to name: never classed by its ID.
        self.assertFalse(classes.high("projects/p/roles/admin"))
        self.assertTrue(classes.unread("projects/p/roles/admin"))

    def custom(self, allows: Any, read: int = gcp_identity.MAX_MEMBERS) -> Dict[str, ResourceNode]:
        assets = estate()
        assets.custom = allows
        assets.policies[SCOPE].append(project_policy({CUSTOM: [member(APP)]}))
        with patch.object(gcp_identity, "MAX_MEMBERS", read):
            return self.tree(assets)

    def test_a_custom_role_is_classed_by_the_permissions_it_holds(self) -> None:
        reads = self.custom({CUSTOM: ["storage.buckets.get", "compute.instances.list"]})
        self.assertEqual(reads[APP].extra_fields["identity_privilege"], identity.STANDARD)
        one = self.custom({CUSTOM: ["storage.buckets.create", "storage.objects.delete"]})
        self.assertEqual(one[APP].extra_fields["identity_privilege"], identity.STANDARD)
        broad = self.custom(
            {CUSTOM: ["storage.buckets.create", "compute.instances.delete", "pubsub.topics.update"]}
        )
        self.assertEqual(broad[APP].extra_fields["identity_privilege"], identity.HIGH_PRIVILEGE)
        grants = self.custom({CUSTOM: ["storage.buckets.setIamPolicy"]})
        self.assertEqual(grants[APP].extra_fields["identity_privilege"], identity.HIGH_PRIVILEGE)
        acts = self.custom({CUSTOM: ["iam.serviceAccounts.actAs"]})
        self.assertEqual(
            acts[APP].extra_fields["gcp_can_impersonate"],
            [f"every service account of project {PROJECT}"],
        )

    def test_a_custom_role_the_search_does_not_return_is_not_reported(self) -> None:
        # Cloud Asset drops a role whose definition the reader may not get.
        with self.assertLogs(LOGGER, "WARNING") as logs:
            tree = self.custom({})
        self.assertIn("1 custom roles in use allow was not returned", "".join(logs.output))
        self.assertIn("iam.roles.get", "".join(logs.output))
        fields = tree[APP].extra_fields
        self.assertEqual(fields["identity_privilege"], identity.NOT_REPORTED)
        # It may let its holder act as an account: no list and no count is whole.
        self.assertEqual(fields["gcp_can_impersonate"], [facts.MORE_NOT_REPORTED])
        self.assertNotIn(
            "gcp_impersonator_count", tree[BATCH if BATCH in tree else READER].extra_fields
        )
        # An account that is high otherwise stays so.
        self.assertEqual(tree[DEFAULT].extra_fields["identity_privilege"], identity.HIGH_PRIVILEGE)

    def test_a_custom_role_with_more_permissions_than_are_read_writes_broadly(self) -> None:
        tree = self.custom({CUSTOM: ["a.b.get", "a.c.get", "a.d.get"]}, read=2)
        self.assertEqual(tree[APP].extra_fields["identity_privilege"], identity.HIGH_PRIVILEGE)

    def test_the_custom_roles_beyond_the_bound_are_not_read_and_say_so(self) -> None:
        assets = estate()
        roles = [f"projects/{PROJECT}/roles/r{number:02d}" for number in range(22)]
        assets.custom = {role: ["storage.buckets.get"] for role in roles}
        assets.policies[SCOPE].append(
            project_policy({role: [member(APP)] for role in roles[:21]}),
        )
        assets.policies[SCOPE].append(project_policy({roles[21]: [member(READER)]}))
        with self.assertLogs(LOGGER, "WARNING") as logs:
            tree = self.tree(assets)
        self.assertIn("more than 20 custom roles are in use", "".join(logs.output))
        (asked,) = [
            str(r["query"]) for r in assets.policy_requests if "roles:(" in str(r.get("query"))
        ]
        self.assertIn(roles[19], asked)
        self.assertNotIn(roles[20], asked)
        self.assertEqual(tree[APP].extra_fields["identity_privilege"], identity.NOT_REPORTED)

    def test_the_custom_search_names_only_custom_roles_and_only_safe_names(self) -> None:
        self.assertEqual(facts.custom_role_query(["roles/owner", "x) OR roles:(roles/owner"]), "")
        query = facts.custom_role_query([CUSTOM, "organizations/12/roles/auditor", CUSTOM])
        self.assertTrue(query.startswith("policy.role.permissions:("))
        self.assertTrue(query.endswith(f"AND roles:(organizations/12/roles/auditor OR {CUSTOM})"))

    def test_a_search_that_explains_nothing_for_owner_classed_no_role(self) -> None:
        # Owner grants access. A search of what roles allow that matched nothing
        # for it did not answer, and no role is taken for Standard on its word.
        assets = estate()
        assets.matched = {}
        with self.assertLogs(LOGGER, "WARNING") as logs:
            tree = self.tree(assets)
        self.assertIn("left out a role that grants access", "".join(logs.output))
        self.assertEqual(tree[APP].extra_fields["identity_privilege"], identity.NOT_REPORTED)
        self.assertEqual(tree[READER].extra_fields["identity_privilege"], identity.NOT_REPORTED)
        self.assertEqual(tree[DEFAULT].extra_fields["identity_privilege"], identity.HIGH_PRIVILEGE)

    def test_a_role_that_sets_an_accounts_policy_lets_its_holder_act_as_it(self) -> None:
        assets = with_owner(estate(), APP)
        assets.matched = {
            **MATCHED,
            "roles/x.accountPolicySetter": ["iam.serviceAccounts.setIamPolicy"],
        }
        assets.policies[SCOPE].append(
            on_account(APP, {"roles/x.accountPolicySetter": [member(READER)]})
        )
        tree = self.tree(assets)
        reader = tree[READER]
        self.assertEqual(reader.extra_fields["gcp_can_impersonate"], [APP])
        self.assertEqual(reader.extra_fields["identity_privilege"], identity.HIGH_PRIVILEGE)
        self.assertIn(
            f"{READER} (roles/x.accountPolicySetter on {unique_id(APP)})",
            tree[APP].extra_fields["gcp_impersonated_by"],
        )

    def test_a_default_account_with_owner_is_broadcast_as_one_with_editor_is(self) -> None:
        values = {(field, value) for _, _, _, field, _, value, _ in GCP_IDENTITY_BROADCASTS}
        self.assertIn(("GCP_Default_Service_Account", facts.DEFAULT_WITH_OWNER), values)
        self.assertIn(("GCP_Default_Service_Account", facts.DEFAULT_WITH_EDITOR), values)
        # The report shows, among an account's reasons, that anyone may act as it.
        columns = {name: held for name, _, held in GCP_IDENTITY_REPORTS}[
            "Service Account Keys and Impersonation"
        ]
        self.assertIn("Identity_High_Privilege", columns)


class TestMembersThatAreNotRead(IdentityCase):
    def test_a_group_that_may_act_as_a_high_account_leaves_the_others_not_reported(self) -> None:
        assets = with_owner(estate(), APP)
        assets.policies[SCOPE].append(
            on_account(APP, {"roles/iam.serviceAccountUser": ["group:ops@example.org"]})
        )
        with self.assertLogs(LOGGER, "INFO") as logs:
            tree = self.tree(assets)
        self.assertIn("may act as a high privilege account", "".join(logs.output))
        # The reader may be in the group, and so may act as an owner.
        reader = tree[READER].extra_fields
        self.assertEqual(reader["identity_privilege"], identity.NOT_REPORTED)
        self.assertEqual(reader["gcp_can_impersonate"], [facts.MORE_NOT_REPORTED])
        self.assertEqual(tree[APP].extra_fields["identity_privilege"], identity.HIGH_PRIVILEGE)
        self.assertEqual(tree[DEFAULT].extra_fields["identity_privilege"], identity.HIGH_PRIVILEGE)

    def test_a_group_that_may_act_as_a_low_account_changes_no_level(self) -> None:
        assets = estate()
        assets.policies[SCOPE].append(
            on_account(APP, {"roles/iam.serviceAccountUser": ["group:ops@example.org"]})
        )
        tree = self.tree(assets)
        self.assertEqual(tree[READER].extra_fields["identity_privilege"], identity.BROAD_READ)
        # Whom the reader may act as is still open: it may be in the group.
        self.assertEqual(
            tree[READER].extra_fields["gcp_can_impersonate"], [facts.MORE_NOT_REPORTED]
        )

    def test_anyone_acting_as_a_high_account_makes_every_account_high_and_says_so(self) -> None:
        for public in ("allUsers", "allAuthenticatedUsers"):
            assets = with_owner(estate(), APP)
            assets.policies[SCOPE].append(
                on_account(APP, {"roles/iam.serviceAccountTokenCreator": [public]})
            )
            tree = self.tree(assets)
            loud = (
                f"{facts.PUBLIC_MAY_ACT}: {public} holds "
                f"roles/iam.serviceAccountTokenCreator on {unique_id(APP)}"
            )
            with self.subTest(public=public):
                self.assertIn(loud, tree[APP].extra_fields["identity_high_privilege"])
                reader = tree[READER].extra_fields
                self.assertEqual(reader["identity_privilege"], identity.HIGH_PRIVILEGE)
                self.assertEqual(
                    reader["identity_high_privilege"],
                    [f"May act as {APP}, which is high privilege"],
                )
                # The level and whom it may act as say the same.
                self.assertEqual(reader["gcp_can_impersonate"], [APP])
                self.assertIn(node_of(tree, APP).id, node_of(tree, READER).connections)
                # A grant to everyone shows no agent of Google's for it.
                self.assertNotIn(AGENT, tree)

    def test_anyone_acting_as_a_low_account_is_said_on_it_and_raises_no_level(self) -> None:
        assets = estate()
        assets.policies[SCOPE].append(
            on_account(APP, {"roles/iam.serviceAccountUser": ["allUsers"]})
        )
        tree = self.tree(assets)
        app = tree[APP].extra_fields
        self.assertEqual(app["identity_privilege"], identity.STANDARD)
        self.assertEqual(
            app["identity_high_privilege"],
            [
                f"{facts.PUBLIC_MAY_ACT}: allUsers holds "
                f"roles/iam.serviceAccountUser on {unique_id(APP)}"
            ],
        )
        self.assertEqual(tree[READER].extra_fields["identity_privilege"], identity.BROAD_READ)
        self.assertEqual(tree[READER].extra_fields["gcp_can_impersonate"], [APP])

    def test_the_viewers_of_the_project_are_the_holders_its_policy_names(self) -> None:
        assets = with_owner(estate(), APP)
        assets.policies[SCOPE] += [
            project_policy({"roles/viewer": [member(READER)]}),
            on_account(APP, {"roles/iam.serviceAccountUser": [f"projectViewer:{PROJECT}"]}),
        ]
        tree = self.tree(assets)
        reader = tree[READER]
        self.assertEqual(reader.extra_fields["gcp_can_impersonate"], [APP])
        self.assertEqual(reader.extra_fields["identity_privilege"], identity.HIGH_PRIVILEGE)
        app = tree[APP].extra_fields
        self.assertIn(
            f"viewers of project {PROJECT} (roles/iam.serviceAccountUser on {unique_id(APP)})",
            app["gcp_impersonated_by"],
        )
        self.assertEqual(app["gcp_impersonator_count"], len(app["gcp_impersonated_by"]))

    def test_the_editors_of_another_project_and_an_unknown_kind_are_not_read(self) -> None:
        for holder, shown in (
            ("projectEditor:other-project-1", "editors of project other-project-1"),
            ("futureKind:whatever", facts.UNKNOWN_KIND),
            ("serviceAccount:not an account", facts.UNKNOWN_KIND),
        ):
            assets = with_owner(estate(), APP)
            assets.policies[SCOPE].append(
                on_account(APP, {"roles/iam.serviceAccountUser": [holder]})
            )
            tree = self.tree(assets)
            app = tree[APP].extra_fields
            with self.subTest(holder=holder):
                self.assertIn(
                    f"{shown} (roles/iam.serviceAccountUser on {unique_id(APP)})",
                    app["gcp_impersonated_by"],
                )
                self.assertEqual(app["gcp_impersonator_count"], len(app["gcp_impersonated_by"]))
                # The reader may be among them.
                self.assertEqual(
                    tree[READER].extra_fields["identity_privilege"], identity.NOT_REPORTED
                )

    def test_a_role_held_with_and_without_a_condition_is_held_without_one(self) -> None:
        def held(*conditional: bool) -> List[str]:
            assets = estate()
            assets.policies[SCOPE] += [
                project_policy(
                    {"roles/storage.objectViewer": [member(APP)]},
                    conditional=["roles/storage.objectViewer"] if each else [],
                )
                for each in conditional
            ]
            return list(self.fields(assets, APP)["identity_permissions"])

        plain = f"roles/storage.objectViewer on project {PROJECT}"
        self.assertIn(plain, held(True, False))
        self.assertIn(plain, held(False, True))
        self.assertIn(f"{plain} (conditional)", held(True))


def node_of(tree: Mapping[str, ResourceNode], name: str) -> ResourceNode:
    return tree[name]


class TestAReadThatWasNotWhole(IdentityCase):
    def stray(self) -> Any:
        return resource(
            facts.KEY_ASSET,
            f"//iam.googleapis.com/projects/{PROJECT}/serviceAccounts/100000000000000000777/keys/"
            + "ef" * 20,
            {"keyType": "USER_MANAGED"},
            parent_full_resource_name="",
        )

    def test_a_key_no_account_could_be_given_leaves_standing_and_age_not_reported(self) -> None:
        assets = FakeAssets([account(APP), account(BATCH), key(APP), self.stray()], {SCOPE: []})
        with self.assertLogs(LOGGER, "WARNING"):
            tree = self.tree(assets)
        # The stray key may be the application's, and may be older or lapsed.
        app = tree[APP].extra_fields
        self.assertEqual(app["identity_credential_status"], identity.NOT_REPORTED)
        self.assertEqual(app["gcp_key_age_status"], identity.NOT_REPORTED)
        self.assertNotIn("gcp_key_age_days", app)
        self.assertNotIn("identity_expired_credentials", app)
        batch = tree[BATCH].extra_fields
        self.assertNotEqual(batch["gcp_key_age_status"], facts.NO_KEYS)
        self.assertNotEqual(batch["identity_credential_status"], identity.NO_CREDENTIALS)

    def test_the_worst_there_is_to_show_is_shown_whatever_was_not_placed(self) -> None:
        old = key(APP, created="2026-01-01T00:00:00Z", expires="2026-12-25T00:00:00Z")
        assets = FakeAssets([account(APP), old, self.stray()], {SCOPE: []})
        with self.assertLogs(LOGGER, "WARNING"):
            app = self.fields(assets, APP)
        self.assertEqual(app["identity_credential_status"], identity.EXPIRES_SOON)
        self.assertEqual(app["gcp_key_age_status"], facts.KEY_OLD)
        self.assertEqual(app["gcp_key_age_days"], 352)

    def test_an_organisation_whose_own_policy_is_not_returned_was_not_read(self) -> None:
        assets = estate()
        assets.resources[0] = account(APP, organization=ORGANISATION)
        # The search answers, with policies beneath the organisation only.
        assets.policies[ORGANISATION] = [
            policy("//storage.googleapis.com/other", "t", {"roles/owner": [member(READER)]})
        ]
        connector = self.connector(assets)
        with self.assertLogs(LOGGER, "WARNING") as logs:
            tree = {node.name: node for node in connector.fetch_resource_tree()}
        self.assertIn("returned no policy for the organisation itself", "".join(logs.output))
        reader = tree[READER].extra_fields
        self.assertEqual(reader["identity_privilege"], identity.NOT_REPORTED)
        self.assertNotIn("identity_permission_count", reader)
        self.assertEqual(connector.read_report().unread_resource_types, {EXTERNAL_ACCOUNT_TYPE})

    def test_a_default_alias_without_the_projects_number_leaves_the_default_uncounted(
        self,
    ) -> None:
        assets = estate()
        assets.resources.append(
            resource(
                "compute.googleapis.com/Instance",
                f"//compute.googleapis.com/projects/{PROJECT}/zones/z/instances/nameless",
                {"serviceAccounts": [{"email": "default"}]},
                project="",
            )
        )
        with self.assertLogs(LOGGER, "WARNING"):
            tree = self.tree(assets)
        default = tree[DEFAULT].extra_fields
        self.assertNotIn("gcp_used_by_count", default)
        self.assertEqual(default["gcp_used_by"][-1], facts.MORE_NOT_REPORTED)
        # It can only be the default account's: another account is still counted.
        self.assertEqual(tree[APP].extra_fields["gcp_used_by_count"], 0)

    def test_an_account_whose_document_is_not_returned_names_the_external_kind_too(self) -> None:
        bare = account(APP, versioned_resources=[])
        connector = self.connector(FakeAssets([bare, account(BATCH)], {SCOPE: []}))
        with self.assertLogs(LOGGER, "WARNING"):
            connector.fetch_resource_tree()
        self.assertEqual(
            connector.read_report().unread_resource_types,
            {ACCOUNT_TYPE, KEY_TYPE, EXTERNAL_ACCOUNT_TYPE},
        )


class TestOwnershipByWhatRunsAsIt(IdentityCase):
    def runners(self, *order: int) -> Dict[str, Any]:
        made = [
            instance("a-vm", BATCH, {"dog-tag": "apm20002"}),
            instance("b-vm", BATCH, {"dog-tag": "apm10005"}),
            instance("c-vm", BATCH, {"dog-tag": "apm30003"}),
        ]
        assets = FakeAssets([account(BATCH), *(made[index] for index in order)], {SCOPE: []})
        return self.fields(assets, BATCH)

    def test_what_an_account_takes_from_its_runners_follows_no_search_order(self) -> None:
        first, second = self.runners(0, 1, 2), self.runners(2, 1, 0)
        self.assertEqual(first, second)
        self.assertEqual(first["dog_tag_raw"], "apm20002, apm10005, apm30003")
        self.assertEqual(first["gcp_used_by"], ["Instance a-vm", "Instance b-vm", "Instance c-vm"])

    def test_an_account_several_applications_run_as_says_it_is_shared(self) -> None:
        fields = self.runners(0, 1, 2)
        self.assertEqual(fields["identity_ownership"], facts.SHARED_OWNERSHIP)
        # Its application is the first of the keys in order, as for every source,
        # and every key is beside it.
        self.assertEqual(fields["dog_tag_apm"], "APM10005")
        self.assertEqual(fields["dog_tag_apm_all"], ["APM10005", "APM20002", "APM30003"])
        one = self.runners(1)
        self.assertEqual(one["identity_ownership"], identity.OWNED)

    def test_an_account_that_states_its_application_is_owned_whoever_runs_as_it(self) -> None:
        assets = FakeAssets(
            [
                account(BATCH, description="dog-tag-apm10001"),
                instance("a-vm", BATCH, {"dog-tag": "apm20002"}),
                instance("b-vm", BATCH, {"dog-tag": "apm10005"}),
            ],
            {SCOPE: []},
        )
        fields = self.fields(assets, BATCH)
        self.assertEqual(fields["identity_ownership"], identity.OWNED)
        self.assertEqual(fields["dog_tag_apm_all"], ["APM10001"])


class TestNamesHidden(IdentityCase):
    def assets(self) -> FakeAssets:
        assets = estate()
        assets.resources[0] = account(APP, display_name="Ada's payments account")
        assets.resources[4] = resource(
            "compute.googleapis.com/Instance",
            VM,
            {"serviceAccounts": [{"email": DEFAULT}]},
            display_name="Ada's machine",
        )
        assets.policies[SCOPE].append(
            on_account(APP, {"roles/iam.serviceAccountUser": ["domain:example.org"]})
        )
        return assets

    def test_hidden_a_domain_is_counted_and_a_display_name_is_not_kept(self) -> None:
        tree = self.tree(self.assets(), FF_FEATURE_IDENTITY_HIDE_NAMES)
        self.assertEqual(tree[APP].description, "Google Cloud service account")
        self.assertEqual(
            tree[DEFAULT].extra_fields["gcp_used_by"], ["Instance pay-vm", "NodePool p"]
        )
        listed = tree[APP].extra_fields["gcp_impersonated_by"]
        self.assertEqual(listed[-1], "1 user, 1 domain (names hidden)")
        written = json.dumps([[n.name, n.description, n.extra_fields] for n in tree.values()])
        for name in ("Ada", "ada", "example.org"):
            self.assertNotIn(name, written)

    def test_shown_the_domain_and_the_display_names_stay(self) -> None:
        tree = self.tree(self.assets())
        self.assertEqual(tree[APP].description, "Ada's payments account")
        self.assertIn("Instance Ada's machine", tree[DEFAULT].extra_fields["gcp_used_by"])
        self.assertIn(
            f"domain example.org (roles/iam.serviceAccountUser on {unique_id(APP)})",
            tree[APP].extra_fields["gcp_impersonated_by"],
        )


class TestWhatIsKeptOfADocument(IdentityCase):
    def test_a_record_keeps_the_few_values_it_needs_and_not_the_document(self) -> None:
        document = {
            "serviceAccounts": [{"email": DEFAULT, "scopes": ["cloud-platform"]}],
            "metadata": {"items": [{"key": "startup-script", "value": "export PASSWORD=hunter2"}]},
            "networkInterfaces": [{"networkIP": "10.0.0.5"}],
        }
        record = resource_record(
            resource("compute.googleapis.com/Instance", VM, document), False, PROJECT
        )
        self.assertEqual(
            record["document"],
            {
                facts.RUNS_AS_ACCOUNT: DEFAULT,
                facts.RUNS_AS_DEFAULT: False,
                facts.RUNS_AS_UNDECIDED: False,
            },
        )
        self.assertIs(record[DOCUMENT_READ], True)
        written = json.dumps(record)
        for dropped in ("hunter2", "startup-script", "10.0.0.5", "scopes"):
            self.assertNotIn(dropped, written)

    def test_of_an_account_and_a_key_only_the_named_values_are_kept(self) -> None:
        held = resource_record(account(APP, privateKeyData="x"), False, PROJECT)["document"]
        self.assertEqual(held, {"email": APP, "uniqueId": unique_id(APP), "disabled": False})
        kept = resource_record(key(APP, privateKeyData="SECRET"), False, PROJECT)["document"]
        self.assertEqual(
            sorted(kept),
            [
                "disabled",
                "keyAlgorithm",
                "keyOrigin",
                "keyType",
                "validAfterTime",
                "validBeforeTime",
            ],
        )
        self.assertNotIn("SECRET", json.dumps(kept))
        bare = resource_record(account(APP, versioned_resources=[]), False, PROJECT)
        self.assertEqual((bare["document"], bare[DOCUMENT_READ]), ({}, False))

    def test_each_result_is_made_a_record_as_the_pager_yields_it(self) -> None:
        # The connector never holds a result: the pager is read one at a time,
        # and what it yields is turned into its record before the next is asked.
        seen: List[str] = []
        held: List[Any] = []

        def pager() -> Any:
            for number in range(3):
                seen.append(f"asked {number}")
                yield account(f"a{number}@{PROJECT}.iam.gserviceaccount.com")

        def record(result: Any) -> Dict[str, Any]:
            seen.append("recorded")
            held.append(result)
            return resource_record(result, False, PROJECT)

        connector = self.connector(FakeAssets())
        records = connector._paged(pager, "accounts", record)  # pyright: ignore[reportPrivateUsage]
        self.assertEqual(
            seen, ["asked 0", "recorded", "asked 1", "recorded", "asked 2", "recorded"]
        )
        self.assertTrue(all("versioned_resources" not in json.dumps(r) for r in records))


class TestTheLinksOfARealTree(IdentityCase):
    """The links, planned from nodes the connector built and never from nodes
    written with the fields a plan needs."""

    def identity_tree(self, runs_as: str) -> List[ResourceNode]:
        assets = FakeAssets(
            [account(APP), account(BATCH), instance("pay-vm", runs_as)],
            {
                SCOPE: [
                    project_policy(
                        {
                            "roles/owner": [f"user:{PERSON}"],
                            # Google's own agent with Editor: an external account
                            # nothing runs as.
                            "roles/editor": [member(f"{NUMBER}@cloudservices.gserviceaccount.com")],
                        }
                    )
                ]
            },
        )
        return self.connector(assets).fetch_resource_tree()

    def gcp_tree(self) -> List[ResourceNode]:
        return [
            ResourceNode(
                id="gcp#pay-vm",
                name="pay-vm",
                depth=2,
                source="GCP",
                resource_type="compute.googleapis.com/Instance",
                extra_fields={"full_name": VM},
            )
        ]

    def plan(self, runs_as: str) -> Any:
        nodes = self.identity_tree(runs_as)
        external = [node for node in nodes if node.resource_type == EXTERNAL_ACCOUNT_TYPE]
        self.assertEqual(len(external), 1)
        pushed = {"GCP": self.gcp_tree()}
        stamp_runner_links("GCPIdentity", nodes, pushed, True)
        self.assertEqual(external[0].extra_fields[LINK_STATUS_FIELD], NO_RESOURCES)
        plans = runner_link_plans(nodes, pushed, lambda source: "ws-gcp")
        return nodes, plans["ws-gcp"]

    def test_an_instance_moved_to_another_account_loses_its_link_to_the_first(self) -> None:
        _, before = self.plan(APP)
        self.assertEqual(
            [(link.source.name, link.target.name) for link in before.links], [(APP, "pay-vm")]
        )
        nodes, after = self.plan(BATCH)
        self.assertEqual(
            [(link.source.name, link.target.name) for link in after.links], [(BATCH, "pay-vm")]
        )
        # Whole: with nothing unresolved the reconciler deletes the link the
        # first account held. An external account nothing runs as leaves it so.
        self.assertEqual(after.unresolved, [])
        by_name = {node.name: node for node in nodes}
        self.assertEqual(by_name[BATCH].extra_fields[LINK_STATUS_FIELD], LINKED)
        self.assertEqual(by_name[APP].extra_fields[LINK_STATUS_FIELD], NO_RESOURCES)

    def test_every_account_the_connector_builds_says_what_runs_as_it(self) -> None:
        for node in self.identity_tree(APP):
            if node.resource_type in (ACCOUNT_TYPE, EXTERNAL_ACCOUNT_TYPE):
                self.assertIsInstance(node.extra_fields[facts.RUNNER_TOTAL_FIELD], int, node.name)
                self.assertIsInstance(node.extra_fields[facts.RUNNER_NAMES_FIELD], list)

    def test_the_fields_the_links_are_made_from_are_not_pushed_to_ardoq(self) -> None:
        nodes = self.identity_tree(APP)
        helpers = (
            facts.RUNNER_NAMES_FIELD,
            facts.RUNNER_TOTAL_FIELD,
            facts.RUNNER_DEFAULTS_FIELD,
            facts.RUNNERS_READ_FIELD,
        )
        carried = {name for node in nodes for name in node.extra_fields}
        self.assertTrue(set(helpers) <= carried)
        pushed = json.dumps(ArdoqModelMapper().build_ops(nodes, "ws-identity"))
        for name in helpers:
            self.assertNotIn(name, pushed)
        # The resource names they hold reach Ardoq only as the references made of them.
        self.assertNotIn(VM, pushed)
        self.assertEqual(len([node for node in nodes if node.resource_type == KEY_TYPE]), 0)


class TestTheActivityWindow(IdentityCase):
    def setUp(self) -> None:
        super().setUp()
        patcher = patch.object(
            gcp_identity, "google_transport", SimpleNamespace(Request=MagicMock())
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def entry(self, email: str, since: Optional[str], when: Optional[str] = None) -> Dict[str, Any]:
        found: Dict[str, Any] = {
            "fullResourceName": activity_name(email),
            "activity": {"lastAuthenticatedTime": when} if when else {},
        }
        if since is not None:
            found["observationPeriod"] = {"startTime": since}
        return found

    def read(self, *entries: Dict[str, Any]) -> Dict[str, ResourceNode]:
        session = MagicMock()
        session.get.side_effect = [
            FakeResponse(payload={"activities": list(entries)}),
            FakeResponse(payload={"activities": [self.entry(APP, None, "2026-12-01T07:00:00Z")]}),
        ]
        connector = self.connector(
            estate(),
            FF_FEATURE_GCP_IDENTITY_ACTIVITY,
            credentials=FakeCredentials(),
            session=session,
        )
        with self.assertLogs(LOGGER, "INFO") as logs:
            tree = {node.name: node for node in connector.fetch_resource_tree()}
        self.logged = "".join(logs.output)
        return tree

    def test_no_sign_in_is_said_only_of_ninety_days_google_observed(self) -> None:
        self.assertEqual(NOW.date().isoformat(), "2026-12-19")
        tree = self.read(
            # Observed since before the ninety days: never used in them.
            self.entry(READER, "2026-09-01T07:00:00Z"),
            # Observed for a month, and for a period that is not given: unknown.
            self.entry(APP, "2026-11-20T07:00:00Z"),
            self.entry(DEFAULT, None),
        )
        self.assertEqual(tree[READER].extra_fields["identity_activity"], identity.NO_SIGN_IN)
        self.assertEqual(tree[APP].extra_fields["identity_activity"], identity.NOT_REPORTED)
        self.assertEqual(tree[DEFAULT].extra_fields["identity_activity"], identity.NOT_REPORTED)
        # The run says from when the report observes.
        self.assertIn("report observes from 2026-09-01 at the earliest", self.logged)

    def test_a_last_use_is_said_whatever_the_period(self) -> None:
        tree = self.read(
            self.entry(READER, "2026-12-01T07:00:00Z", "2026-12-10T07:00:00Z"),
            self.entry(DEFAULT, "2025-06-01T07:00:00Z", "2026-06-01T07:00:00Z"),
        )
        self.assertEqual(tree[READER].extra_fields["identity_activity"], identity.ACTIVE)
        self.assertEqual(tree[DEFAULT].extra_fields["identity_activity"], identity.UNUSED)
        self.assertEqual(tree[DEFAULT].extra_fields["identity_last_used"], "2026-06-01")


class TestKeyOfAnotherAccount(unittest.TestCase):
    def test_no_keys_is_said_only_of_a_whole_read(self) -> None:
        self.assertEqual(facts.account_key_fields([], NOW)["gcp_key_age_status"], facts.NO_KEYS)
        partial = facts.account_key_fields([], NOW, whole=False)
        self.assertEqual(partial["gcp_key_age_status"], identity.NOT_REPORTED)
        self.assertEqual(partial["identity_credential_status"], identity.NOT_REPORTED)
        self.assertNotIn("identity_credential_count", partial)
        self.assertEqual(KEY_ID, KEY_ID.lower())
        self.assertEqual(OWNER_ALLOWS[0], "resourcemanager.projects.setIamPolicy")


def ardoq_fields(node: ResourceNode) -> Dict[str, Any]:
    """A node's fields by the names Ardoq has for them."""
    names = {**identity.SHARED_IDENTITY_FIELDS, **GCP_IDENTITY_ATTRIBUTE_FIELDS}
    return {names[key]: value for key, value in node.extra_fields.items() if key in names}


def meets(fields: Mapping[str, Any], field: str, operator: str, value: str) -> bool:
    """Whether a component meets a broadcast's or a report's condition."""
    held = fields.get(field)
    if operator == "is":
        return held == value
    if operator == "is not":
        return held != value
    return value in (held if isinstance(held, list) else str(held or ""))


def like_the_live_project() -> FakeAssets:
    """The test project as it was read on 2026-12-19: the default account with
    Editor, and Google's agents whose own roles act as an account or grant
    access."""
    assets = estate()
    assets.matched = {
        **MATCHED,
        "roles/container.serviceAgent": [
            "resourcemanager.projects.setIamPolicy",
            "iam.serviceAccounts.actAs",
        ],
        "roles/compute.serviceAgent": ["iam.serviceAccounts.actAs"],
    }
    assets.policies[SCOPE].append(
        project_policy({"roles/container.serviceAgent": [member(CONTAINER_AGENT)]})
    )
    return assets


class TestTheKindIsOneOfTheSharedList(IdentityCase):
    def test_every_account_says_a_kind_every_identity_source_shares(self) -> None:
        tree = self.tree(like_the_live_project())
        kinds = {
            node.extra_fields["identity_kind"]
            for node in tree.values()
            if node.resource_type in ("GcpServiceAccount", "GcpExternalServiceAccount")
        }
        self.assertGreaterEqual(len(kinds), 3)
        self.assertLessEqual(kinds, set(identity.IDENTITY_KINDS))
        for name in ("gcp_identity_kind", "gcp_identity_enabled", "gcp_key_created"):
            self.assertFalse([node for node in tree.values() if name in node.extra_fields])
        self.assertEqual(
            {
                facts.USER_MANAGED,
                facts.DEFAULT_ACCOUNT_KIND,
                facts.GOOGLE_MANAGED,
                facts.ANOTHER_PROJECT,
            },
            # Google Cloud's four, together, wherever another source's follow them.
            set(identity.IDENTITY_KINDS[identity.IDENTITY_KINDS.index(facts.USER_MANAGED) :][:4]),
        )


class TestGooglesAgentsApart(IdentityCase):
    def agents(self, tree: Mapping[str, ResourceNode]) -> List[ResourceNode]:
        return [
            node
            for node in tree.values()
            if node.extra_fields.get("identity_kind") == facts.GOOGLE_MANAGED
        ]

    def test_no_default_report_or_broadcast_holds_an_agent(self) -> None:
        tree = self.tree(like_the_live_project())
        agents = self.agents(tree)
        self.assertEqual({node.name for node in agents}, {AGENT, CONTAINER_AGENT})
        for node in agents:
            fields = ardoq_fields(node)
            self.assertEqual(fields["Identity_Privilege"], facts.MANAGED_BY_GOOGLE)
            # Whoever lists the high privilege identities by their level.
            self.assertFalse(meets(fields, "Identity_Privilege", "is", identity.HIGH_PRIVILEGE))
            for broadcast in BROADCASTS:
                if wanted(broadcast.products, IDENTITY_SOURCES) and broadcast.products:
                    with self.subTest(agent=node.name, broadcast=broadcast.name):
                        self.assertFalse(
                            meets(fields, broadcast.field, broadcast.operator, broadcast.value)
                        )
        mine = [report for report in REPORTS if report.products == (GCP_IDENTITY,)]
        self.assertEqual(
            [report.name for report in mine], [name for name, _, _ in GCP_IDENTITY_REPORTS]
        )
        listed = {
            report.name: {
                node.name for node in tree.values() if meets(ardoq_fields(node), *report.scope)
            }
            for report in mine
        }
        own = "Google-managed agents and what they may act as"
        self.assertEqual(listed.pop(own), {AGENT, CONTAINER_AGENT})
        for name, names in listed.items():
            with self.subTest(report=name):
                self.assertFalse(names & {AGENT, CONTAINER_AGENT})
                self.assertIn(DEFAULT, names)
        # The estate's own account with Editor is still high and still listed.
        self.assertEqual(tree[DEFAULT].extra_fields["identity_privilege"], identity.HIGH_PRIVILEGE)
        # And an agent is still named on each account it may act as.
        self.assertTrue(
            any(CONTAINER_AGENT in entry for entry in tree[APP].extra_fields["gcp_impersonated_by"])
        )

    def test_an_agent_the_estate_gave_more_is_high_like_any_other(self) -> None:
        for grant in ("project", "account"):
            assets = like_the_live_project()
            if grant == "project":
                with_owner(assets, CONTAINER_AGENT)
            else:
                assets.policies[SCOPE].append(
                    on_account(
                        DEFAULT, {"roles/iam.serviceAccountTokenCreator": [member(CONTAINER_AGENT)]}
                    )
                )
            tree = self.tree(assets)
            with self.subTest(grant=grant):
                fields = ardoq_fields(tree[CONTAINER_AGENT])
                self.assertEqual(fields["Identity_Privilege"], identity.HIGH_PRIVILEGE)
                self.assertTrue(
                    meets(fields, *REPORTS_BY_NAME["Service Account Keys and Impersonation"].scope)
                )

    def test_the_setup_guide_says_which_components_a_report_lists(self) -> None:
        guide = render_guide(build_blueprint(products=(GCP_IDENTITY,)))
        self.assertIn("; only where `Identity_Kind` is `Service account, Google managed` |", guide)
        self.assertIn("; only where `Identity_Privilege` is not `Managed by Google` |", guide)
        self.assertNotIn("only where", render_guide(build_blueprint()))


REPORTS_BY_NAME = {report.name: report for report in REPORTS}


class TestAGrantToEveryone(IdentityCase):
    BROADCAST = next(row for row in GCP_IDENTITY_BROADCASTS if row[3] == "GCP_Public_Access")

    def fires(self, node: ResourceNode) -> bool:
        return meets(ardoq_fields(node), *self.BROADCAST[3:6])

    def test_an_account_anyone_may_act_as_is_broadcast(self) -> None:
        assets = estate()
        assets.policies[SCOPE].append(
            on_account(APP, {"roles/iam.serviceAccountTokenCreator": ["allUsers"]})
        )
        tree = self.tree(assets)
        self.assertEqual(tree[APP].extra_fields["gcp_public_access"], facts.PUBLIC)
        self.assertTrue(self.fires(tree[APP]))
        self.assertEqual(tree[READER].extra_fields["gcp_public_access"], facts.NOT_PUBLIC)
        self.assertFalse(self.fires(tree[READER]))

    def test_a_project_where_everyone_holds_a_role_is_broadcast(self) -> None:
        root = f"Google Cloud IAM ({PROJECT})"
        tree = self.tree(estate())
        self.assertEqual(tree[root].extra_fields["gcp_public_access"], facts.NOT_PUBLIC)
        self.assertFalse(self.fires(tree[root]))
        assets = estate()
        assets.policies[SCOPE].append(
            project_policy({"roles/storage.objectViewer": ["allAuthenticatedUsers"]})
        )
        tree = self.tree(assets)
        self.assertEqual(tree[root].extra_fields["gcp_public_access"], facts.PUBLIC)
        self.assertEqual(
            tree[root].extra_fields["identity_high_privilege"],
            [f"allAuthenticatedUsers holds roles/storage.objectViewer on project {PROJECT}"],
        )
        self.assertTrue(self.fires(tree[root]))

    def test_no_public_grant_is_said_only_of_a_whole_read(self) -> None:
        assets = estate()
        assets.matched = Exception("refused")
        assets.matched.code = 403
        with self.assertLogs(LOGGER, "WARNING"):
            tree = self.tree(assets)
        self.assertEqual(tree[APP].extra_fields["gcp_public_access"], identity.NOT_REPORTED)

    def test_the_broadcast_is_as_often_as_the_one_for_owner(self) -> None:
        owner = next(
            row for row in GCP_IDENTITY_BROADCASTS if row[5] == "Default account with Owner"
        )
        self.assertEqual(self.BROADCAST[0], "Service account or project open to everyone")
        self.assertEqual(self.BROADCAST[6], owner[6])


RUN_SERVICE = "run.googleapis.com/Service"
GROUP = "group:ops@example.org"
IMPOSTER = "robot@gcp-sa-evil.iam.gserviceaccount.com"


def bare(bindings: Mapping[str, Sequence[str]]) -> FakeAssets:
    """A project of three accounts with one policy, on the project."""
    return FakeAssets(
        [account(APP), account(BATCH), account(READER)], {SCOPE: [project_policy(bindings)]}
    )


class TestACustomRoleThatWasNotRead(IdentityCase):
    def unread(self, more: Mapping[str, Sequence[str]]) -> Dict[str, ResourceNode]:
        assets = bare({CUSTOM: [member(BATCH)], "roles/viewer": [member(READER)], **more})
        assets.custom = {}
        with self.assertLogs(LOGGER, "WARNING"):
            return self.tree(assets)

    def test_whoever_may_act_as_its_holder_is_not_reported_through_every_step(self) -> None:
        assets = bare({CUSTOM: [member(BATCH)], "roles/viewer": [member(READER)]})
        assets.custom = {}
        assets.policies[SCOPE] += [
            on_account(BATCH, {"roles/iam.serviceAccountUser": [member(APP)]}),
            on_account(APP, {"roles/iam.serviceAccountUser": [member(READER)]}),
        ]
        with self.assertLogs(LOGGER, "WARNING"):
            tree = self.tree(assets)
        for email in (BATCH, APP, READER):
            with self.subTest(email=email):
                self.assertEqual(
                    tree[email].extra_fields["identity_privilege"], identity.NOT_REPORTED
                )

    def test_with_the_role_read_the_same_accounts_say_what_they_hold(self) -> None:
        assets = bare({CUSTOM: [member(BATCH)], "roles/viewer": [member(READER)]})
        assets.custom = {CUSTOM: ["storage.buckets.get"]}
        assets.policies[SCOPE] += [
            on_account(BATCH, {"roles/iam.serviceAccountUser": [member(APP)]}),
            on_account(APP, {"roles/iam.serviceAccountUser": [member(READER)]}),
        ]
        tree = self.tree(assets)
        self.assertEqual(tree[BATCH].extra_fields["identity_privilege"], identity.STANDARD)
        self.assertEqual(tree[READER].extra_fields["identity_privilege"], identity.BROAD_READ)

    def test_held_by_members_that_are_not_read_it_leaves_every_account_not_reported(self) -> None:
        assets = bare({CUSTOM: [GROUP], "roles/viewer": [member(READER)]})
        assets.custom = {}
        with self.assertLogs(LOGGER, "WARNING"):
            tree = self.tree(assets)
        self.assertEqual(tree[READER].extra_fields["identity_privilege"], identity.NOT_REPORTED)
        self.assertEqual(tree[APP].extra_fields["identity_privilege"], identity.NOT_REPORTED)
        read = bare({CUSTOM: [GROUP], "roles/viewer": [member(READER)]})
        read.custom = {CUSTOM: ["storage.buckets.get"]}
        self.assertEqual(
            self.tree(read)[READER].extra_fields["identity_privilege"], identity.BROAD_READ
        )


class TestEveryWitnessIsExplained(IdentityCase):
    BOUND: Mapping[str, Sequence[str]] = {
        "roles/run.developer": [member(APP)],
        "roles/resourcemanager.projectIamAdmin": [member(READER)],
    }

    def test_a_search_that_explains_no_role_that_must_be_classes_none(self) -> None:
        # Owner is bound nowhere in this scope: the witness is the role the rule
        # file says holds a permission the search asks for.
        assets = bare(self.BOUND)
        assets.matched = {}
        with self.assertLogs(LOGGER, "WARNING") as logs:
            tree = self.tree(assets)
        self.assertIn("left out a role that grants access", "".join(logs.output))
        self.assertEqual(tree[APP].extra_fields["identity_privilege"], identity.NOT_REPORTED)

    def test_each_role_the_file_names_is_a_witness(self) -> None:
        for role in sorted({*role_rules().act_as_roles, *role_rules().high_roles}):
            assets = bare({role: [member(READER)], "roles/run.developer": [member(APP)]})
            assets.matched = {name: held for name, held in MATCHED.items() if name != role}
            with self.subTest(role=role), self.assertLogs(LOGGER, "WARNING"):
                tree = self.tree(assets)
                self.assertEqual(
                    tree[APP].extra_fields["identity_privilege"], identity.NOT_REPORTED
                )

    def test_explained_the_roles_are_classed_and_who_sets_the_policy_may_act(self) -> None:
        tree = self.tree(bare(self.BOUND))
        self.assertEqual(tree[APP].extra_fields["identity_privilege"], identity.STANDARD)
        reader = tree[READER].extra_fields
        self.assertEqual(reader["identity_privilege"], identity.HIGH_PRIVILEGE)
        # Who sets the project's policy can give itself any role on its accounts.
        self.assertEqual(
            reader["gcp_can_impersonate"], [f"every service account of project {PROJECT}"]
        )
        self.assertIn(
            f"{READER} (roles/resourcemanager.projectIamAdmin on project {PROJECT})",
            tree[APP].extra_fields["gcp_impersonated_by"],
        )


class TestTheRuleFile(IdentityCase):
    def data(self) -> Dict[str, Any]:
        loaded: Dict[str, Any] = json.loads(
            gcp_role_rules.ROLE_CLASSES_FILE.read_text(encoding="utf-8")
        )
        return loaded

    def test_the_packaged_file_is_whole(self) -> None:
        self.assertEqual(gcp_role_rules.checked(self.data()), role_rules())

    def test_a_file_that_would_disable_a_rule_is_refused_by_the_key(self) -> None:
        broken: List[Tuple[str, Any]] = [
            ("act_as_roles", []),
            ("act_as_permissions", []),
            ("high_id_endings", []),
            ("high_roles", {}),
            ("high_permissions", ["compute.instances.osLogin"]),
            ("permission_words", "actAs"),
            ("custom_role_broad_write_services", 0),
            ("custom_role_broad_write_services", True),
            ("custom_role_broad_write_services", "3"),
            ("act_as_roles", ["roles/iam.serviceAccountUser", 7]),
            ("broad_read_roles", ["viewer"]),
            ("service_agent_roles", []),
            ("service_agent_domains", {"names": []}),
            ("service_agent_domains", {"names": ["gcp-sa-x.iam.example.com"]}),
        ]
        for name, value in broken:
            with self.subTest(key=name, value=value):
                with self.assertRaises(gcp_role_rules.RoleRulesError) as raised:
                    gcp_role_rules.checked({**self.data(), name: value})
                self.assertIn(name, str(raised.exception))

    def test_a_missing_or_an_unknown_key_is_named(self) -> None:
        for name in ("act_as_roles", "high_permissions", "service_agent_domains"):
            data = self.data()
            del data[name]
            with self.assertRaises(gcp_role_rules.RoleRulesError) as raised:
                gcp_role_rules.checked(data)
            self.assertIn(f"{name} is missing", str(raised.exception))
        cases: List[Dict[str, Any]] = [
            {**self.data(), "high_role": {}},
            {**self.data(), "service_agent_domains": {"names": ["a.gserviceaccount.com"], "x": 1}},
            {**self.data(), "custom_role_words": {"read": ["get"], "write": ["set"], "all": []}},
        ]
        for data, name in zip(
            cases, ("high_role", "service_agent_domains.x", "custom_role_words.all"), strict=True
        ):
            with self.assertRaises(gcp_role_rules.RoleRulesError) as raised:
                gcp_role_rules.checked(data)
            self.assertIn(f"{name} is not a key", str(raised.exception))
        with self.assertRaises(gcp_role_rules.RoleRulesError):
            gcp_role_rules.checked([])

    def test_every_ending_of_an_agents_role_is_honoured(self) -> None:
        data = self.data()
        data["service_agent_roles"]["id_endings"] = ["serviceAgent", "Robot"]
        with patch.object(gcp_role_rules, "rules", return_value=gcp_role_rules.checked(data)):
            with patch.object(facts, "rules", gcp_role_rules.rules):
                self.assertTrue(facts.agent_role("roles/compute.serviceAgent"))
                self.assertTrue(facts.agent_role("roles/thing.buildRobot"))
                self.assertFalse(facts.agent_role("roles/thing.builder"))

    def broken_file(self) -> Any:
        folder = self.enterContext(tempfile.TemporaryDirectory())
        path = Path(folder) / "gcp_role_classes.json"
        data = self.data()
        del data["act_as_roles"]
        path.write_text(json.dumps(data), encoding="utf-8")
        gcp_role_rules.rules.cache_clear()
        self.addCleanup(gcp_role_rules.rules.cache_clear)
        return patch.object(gcp_role_rules, "ROLE_CLASSES_FILE", path)

    def test_a_broken_file_turns_the_identity_source_off_and_says_which_key(self) -> None:
        credential = json.dumps({"project_id": PROJECT})
        flags = FakeFlags(**{FF_CONNECTOR_GCP_IDENTITY: True})
        with (
            self.broken_file(),
            patch.multiple(gcp_identity, asset_v1=MagicMock(), gcp_service_account=MagicMock()),
            patch.object(EngineSettings, "get", return_value=credential),
            self.assertLogs(LOGGER, "ERROR") as logs,
        ):
            self.assertIsNone(GcpIdentityConnector.create(flags))
        self.assertIn("act_as_roles is missing", "".join(logs.output))

    def test_a_broken_file_does_not_stop_the_google_cloud_source(self) -> None:
        # The source imports the identity rules for the run-as stamp; neither
        # the import nor the stamp reads the file.
        with self.broken_file():
            held = gcp_source.GCPConnector
            # A second copy of the module, run from its file: reloading the one
            # every other test holds would give it a new connector class.
            spec = importlib.util.find_spec("ardoq_sync.connectors.gcp")
            assert spec is not None and spec.loader is not None
            again = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(again)
            self.assertTrue(hasattr(again, "GCPConnector"))
            self.assertIsNot(again.GCPConnector, held)
            self.assertIs(gcp_source.GCPConnector, held)
            stamped = facts.runs_as(
                "compute.googleapis.com/Instance", {"serviceAccounts": [{"email": APP}]}, NUMBER
            )
            self.assertEqual(stamped, {"gcp_service_account": APP})
            with self.assertRaises(gcp_role_rules.RoleRulesError):
                role_rules()


class TestAStatedAccountThatCannotBeRead(IdentityCase):
    def test_nothing_is_guessed_for_a_value_that_is_no_address(self) -> None:
        for stated in ("pay-api", "sa@example.com", 7, {"email": APP}):
            document = {"template": {"serviceAccount": stated}}
            with self.subTest(stated=stated):
                kept = facts.kept_document(RUN_SERVICE, document, NUMBER, PROJECT)
                self.assertEqual(kept[facts.RUNS_AS_ACCOUNT], "")
                self.assertFalse(kept[facts.RUNS_AS_DEFAULT])
                self.assertTrue(kept[facts.RUNS_AS_UNDECIDED])
        # One that names none still runs as the documented default.
        kept = facts.kept_document(RUN_SERVICE, {"template": {}}, NUMBER, PROJECT)
        self.assertEqual(kept[facts.RUNS_AS_ACCOUNT], DEFAULT)

    def test_the_default_account_is_not_given_the_resource_and_no_link_is_whole(self) -> None:
        assets = estate()
        assets.resources.append(
            resource(
                RUN_SERVICE,
                f"//run.googleapis.com/projects/{PROJECT}/locations/us/services/pay",
                {"template": {"serviceAccount": "pay-api"}},
            )
        )
        tree = self.tree(assets)
        default = tree[DEFAULT].extra_fields
        self.assertNotIn("gcp_used_by_count", default)
        self.assertFalse(any("pay" == entry.split()[-1] for entry in default["gcp_used_by"][:-1]))
        self.assertEqual(default["gcp_used_by"][-1], facts.MORE_NOT_REPORTED)
        root = tree[f"Google Cloud IAM ({PROJECT})"].extra_fields
        self.assertFalse(root[facts.RUNNERS_READ_FIELD])


def by_email(email: str, bindings: Mapping[str, Sequence[str]]) -> Any:
    """The policy set on one service account, named by its address."""
    return policy(
        f"//iam.googleapis.com/projects/{PROJECT}/serviceAccounts/{email}",
        facts.ACCOUNT_ASSET,
        bindings,
    )


class TestTheCostOfManyAccounts(IdentityCase):
    def test_the_work_grows_with_the_accounts_and_not_with_their_square(self) -> None:
        def calls(count: int) -> int:
            emails = [f"a{n}@{PROJECT}.iam.gserviceaccount.com" for n in range(count)]
            chain = [
                by_email(emails[n], {"roles/iam.serviceAccountUser": [member(emails[n + 1])]})
                for n in range(count - 1)
            ]
            assets = FakeAssets(
                [account(email) for email in emails],
                {
                    SCOPE: [
                        project_policy({"roles/owner": [member(emails[0])]}),
                        by_email(emails[1], {"roles/iam.serviceAccountUser": ["allUsers"]}),
                        *chain,
                    ]
                },
            )
            counted = {"n": 0}
            reaches = Estate._targets_of
            known = Estate._known

            def targets(estate_: Estate, email: str) -> Any:
                counted["n"] += 1
                return reaches(estate_, email)

            def every(estate_: Estate) -> Any:
                counted["n"] += count
                return known(estate_)

            with (
                patch.object(Estate, "_targets_of", targets),
                patch.object(Estate, "_known", every),
            ):
                tree = self.tree(assets)
            self.assertEqual(
                tree[emails[-1]].extra_fields["identity_privilege"], identity.HIGH_PRIVILEGE
            )
            return counted["n"]

        small, large = calls(50), calls(400)
        # Eight times the accounts: the work is eight times, give or take, and
        # nowhere near sixty-four.
        self.assertLess(large, small * 12)


class TestCustomRolesByNamedPermissions(IdentityCase):
    def test_a_custom_role_of_one_service_that_reads_secrets_or_reaches_hosts_is_high(self) -> None:
        for permission in sorted(role_rules().high_permissions):
            assets = bare({CUSTOM: [member(APP)]})
            assets.custom = {CUSTOM: [permission]}
            with self.subTest(permission=permission):
                fields = self.tree(assets)[APP].extra_fields
                self.assertEqual(fields["identity_privilege"], identity.HIGH_PRIVILEGE)
        # The words the search is asked for hold the last word of each.
        self.assertTrue({"access", "setMetadata", "osLogin"} <= set(role_rules().custom_words))
        self.assertIn(" OR osAdminLogin", role_rules().permission_query)

    def test_a_predefined_role_that_holds_one_is_high_too(self) -> None:
        assets = bare({"roles/compute.osLogin": [member(APP)]})
        assets.matched = {**MATCHED, "roles/compute.osLogin": ["compute.instances.osLogin"]}
        self.assertEqual(
            self.tree(assets)[APP].extra_fields["identity_privilege"], identity.HIGH_PRIVILEGE
        )


class TestADomainThatOnlyLooksLikeGoogles(IdentityCase):
    def test_an_unlisted_domain_is_another_projects_and_classed_by_its_roles(self) -> None:
        self.assertFalse(facts.is_service_agent(IMPOSTER))
        assets = estate()
        assets.matched = {**MATCHED, "roles/thing.serviceAgent": ["iam.serviceAccounts.actAs"]}
        assets.policies[SCOPE].append(
            project_policy({"roles/thing.serviceAgent": [member(IMPOSTER)]})
        )
        fields = self.tree(assets)[IMPOSTER].extra_fields
        self.assertEqual(fields["identity_kind"], facts.ANOTHER_PROJECT)
        # Never Google's level: it is high like any account that holds the role.
        self.assertEqual(fields["identity_privilege"], identity.HIGH_PRIVILEGE)
        # And one that holds a harmless role is shown, not hidden as an agent is.
        quiet = estate()
        quiet.policies[SCOPE].append(
            project_policy({"roles/pubsub.serviceAgent": [member(IMPOSTER)]})
        )
        self.assertIn(IMPOSTER, self.tree(quiet))

    def test_every_listed_domain_is_one_google_documents(self) -> None:
        names = role_rules().agent_domains
        self.assertGreater(len(names), 250)
        self.assertIn("gcp-sa-pubsub.iam.gserviceaccount.com", names)
        self.assertTrue(all(name.endswith(".gserviceaccount.com") for name in names))


class TestTheHoldersOfABasicRole(IdentityCase):
    def assets(self, above: Any) -> FakeAssets:
        found = bare({"roles/viewer": [member(READER)]})
        found.resources[0] = account(APP, folders=[FOLDER])
        found.policies[SCOPE].append(
            on_account(APP, {"roles/iam.serviceAccountUser": [f"projectOwner:{PROJECT}"]})
        )
        found.policies[FOLDER] = above
        return found

    def test_one_who_holds_the_role_on_a_folder_above_is_among_them(self) -> None:
        folder = policy(
            f"//cloudresourcemanager.googleapis.com/{FOLDER}",
            facts.FOLDER_ASSET,
            {"roles/owner": [member(BATCH)]},
        )
        tree = self.tree(self.assets([folder]))
        self.assertIn(APP, tree[BATCH].extra_fields["gcp_can_impersonate"])
        self.assertNotIn(
            facts.MORE_NOT_REPORTED, tree[READER].extra_fields.get("gcp_can_impersonate", [])
        )

    def test_where_the_folder_was_not_read_the_holders_are_not_reported(self) -> None:
        with self.assertLogs(LOGGER, "WARNING"):
            tree = self.tree(self.assets(Refused(403)))
        self.assertEqual(
            tree[READER].extra_fields["gcp_can_impersonate"], [facts.MORE_NOT_REPORTED]
        )


class TestAReportWithoutAScopeIsUnchanged(IdentityCase):
    def test_every_other_report_is_written_as_it_was(self) -> None:
        others = ["identity", "aws_identity", "kubernetes", "vmware"]
        blueprint = build_blueprint(products=others)
        for report in blueprint["reports"]:
            self.assertEqual(sorted(report), ["columns", "name", "workspace"])
        table = render_guide(blueprint).split("## Reports", 1)[1]
        for report in blueprint["reports"]:
            columns = ", ".join(f"`{column}`" for column in report["columns"])
            self.assertIn(f"| {report['name']} | {report['workspace']} | {columns} |", table)
