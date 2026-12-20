"""How far a Google Cloud identity reaches when part of it was not read, whose a
service agent is, and what the role classes file refuses (ADR 0055). Every tree
is built by the connector from search results in the shape the live searches
returned."""

import json
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Sequence, Tuple
from unittest.mock import MagicMock, patch

from _testsupport import FakeFlags
from test_connector_gcp_identity import (
    AGENT,
    APP,
    BATCH,
    FOLDER,
    LOGGER,
    MATCHED,
    NUMBER,
    PROJECT,
    READER,
    SCOPE,
    FakeAssets,
    IdentityCase,
    Refused,
    account,
    member,
    policy,
    project_policy,
    resource,
)
from test_gcp_identity_rules import (
    CONTAINER_AGENT,
    CUSTOM,
    GROUP,
    bare,
    like_the_live_project,
    on_account,
)

from ardoq_sync import identity_attributes as identity
from ardoq_sync.connectors import gcp_identity, gcp_role_rules
from ardoq_sync.connectors import gcp_identity_facts as facts
from ardoq_sync.connectors.gcp_identity import GcpIdentityConnector
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils import identity_names
from ardoq_sync.utils.feature_flags import (
    FF_CONNECTOR_GCP_IDENTITY,
    FF_FEATURE_IDENTITY_HIDE_NAMES,
)

ROOT = f"Google Cloud IAM ({PROJECT})"
GHOST = f"//iam.googleapis.com/projects/{PROJECT}/serviceAccounts/100000000000000000777"
ELSEWHERE = "999999999999@cloudbuild.gserviceaccount.com"
AGENT_ALLOWS: Dict[str, List[str]] = {
    **MATCHED,
    "roles/container.serviceAgent": [
        "resourcemanager.projects.setIamPolicy",
        "iam.serviceAccounts.actAs",
    ],
    "roles/compute.serviceAgent": ["iam.serviceAccounts.actAs"],
    "roles/cloudbuild.serviceAgent": ["iam.serviceAccounts.actAs"],
}


def privilege(tree: Mapping[str, ResourceNode], email: str) -> Any:
    return tree[email].extra_fields["identity_privilege"]


class ReachCase(IdentityCase):
    def quiet_tree(self, assets: FakeAssets) -> Dict[str, ResourceNode]:
        """The tree of a read that warns of what it could not read."""
        with self.assertLogs(LOGGER, "WARNING"):
            return self.tree(assets)


class TestAnUnreadRoleOnAnAccountsOwnPolicy(ReachCase):
    """A custom role that was not read may let its holder act as the account
    whose policy it is on."""

    def owner_with(self, holder: str, read: bool = False) -> FakeAssets:
        assets = bare({"roles/owner": [member(BATCH)], "roles/viewer": [member(READER)]})
        assets.policies[SCOPE].append(on_account(BATCH, {CUSTOM: [holder]}))
        assets.custom = {CUSTOM: ["iam.serviceAccounts.get"]} if read else {}
        return assets

    def test_an_account_that_holds_it_on_a_high_account_is_not_reported(self) -> None:
        tree = self.quiet_tree(self.owner_with(member(APP)))
        self.assertEqual(privilege(tree, APP), identity.NOT_REPORTED)
        self.assertEqual(privilege(tree, BATCH), identity.HIGH_PRIVILEGE)
        # Nothing says it may: the grant is listed nowhere as one that does.
        self.assertNotIn(BATCH, tree[APP].extra_fields.get("gcp_can_impersonate", []))
        self.assertEqual(tree[APP].connections, [])
        # The reader holds nothing on any account, and says what it holds.
        self.assertEqual(privilege(tree, READER), identity.BROAD_READ)

    def test_whoever_may_act_as_that_holder_is_not_reported_either(self) -> None:
        assets = self.owner_with(member(APP))
        assets.policies[SCOPE].append(
            on_account(APP, {"roles/iam.serviceAccountUser": [member(READER)]})
        )
        tree = self.quiet_tree(assets)
        self.assertEqual(privilege(tree, READER), identity.NOT_REPORTED)

    def test_with_the_role_read_the_holder_says_what_it_holds(self) -> None:
        tree = self.tree(self.owner_with(member(APP), read=True))
        self.assertEqual(privilege(tree, APP), identity.STANDARD)

    def test_on_an_account_that_holds_nothing_it_leaves_its_holder_as_it_is(self) -> None:
        assets = bare({"roles/viewer": [member(READER)]})
        assets.policies[SCOPE].append(on_account(BATCH, {CUSTOM: [member(READER)]}))
        assets.custom = {}
        tree = self.quiet_tree(assets)
        self.assertEqual(privilege(tree, READER), identity.BROAD_READ)

    def test_held_by_members_that_are_not_read_no_account_is_called_less(self) -> None:
        for holder in (GROUP, f"projectViewer:{PROJECT}-other"):
            with self.subTest(holder=holder):
                tree = self.quiet_tree(self.owner_with(holder))
                self.assertEqual(privilege(tree, APP), identity.NOT_REPORTED)
                self.assertEqual(privilege(tree, READER), identity.NOT_REPORTED)
                self.assertEqual(privilege(tree, BATCH), identity.HIGH_PRIVILEGE)
        read = self.tree(self.owner_with(GROUP, read=True))
        self.assertEqual(privilege(read, APP), identity.NO_PERMISSIONS)
        self.assertEqual(privilege(read, READER), identity.BROAD_READ)

    def test_held_by_everyone_no_account_is_called_less_and_none_is_said_not_public(self) -> None:
        for everyone in ("allUsers", "allAuthenticatedUsers"):
            with self.subTest(everyone=everyone):
                tree = self.quiet_tree(self.owner_with(everyone))
                self.assertEqual(privilege(tree, APP), identity.NOT_REPORTED)
                self.assertEqual(privilege(tree, READER), identity.NOT_REPORTED)
                for name in (ROOT, APP, BATCH, READER):
                    self.assertEqual(
                        tree[name].extra_fields["gcp_public_access"], identity.NOT_REPORTED
                    )
        read = self.tree(self.owner_with("allUsers", read=True))
        self.assertEqual(privilege(read, READER), identity.BROAD_READ)
        self.assertEqual(read[BATCH].extra_fields["gcp_public_access"], facts.NOT_PUBLIC)


class TestMembersThatMayActAsAnAccountOfUnknownReach(ReachCase):
    def holder_of_an_unread_role(self) -> FakeAssets:
        assets = bare({CUSTOM: [member(BATCH)], "roles/viewer": [member(READER)]})
        assets.custom = {}
        return assets

    def test_a_group_that_may_act_as_the_holder_of_an_unread_role(self) -> None:
        assets = self.holder_of_an_unread_role()
        assets.policies[SCOPE].append(on_account(BATCH, {"roles/iam.serviceAccountUser": [GROUP]}))
        tree = self.quiet_tree(assets)
        self.assertEqual(privilege(tree, READER), identity.NOT_REPORTED)
        self.assertEqual(privilege(tree, APP), identity.NOT_REPORTED)

    def test_a_group_that_may_act_as_one_that_may_act_as_that_holder(self) -> None:
        assets = self.holder_of_an_unread_role()
        assets.policies[SCOPE] += [
            on_account(BATCH, {"roles/iam.serviceAccountUser": [member(APP)]}),
            on_account(APP, {"roles/iam.serviceAccountUser": [GROUP]}),
        ]
        tree = self.quiet_tree(assets)
        self.assertEqual(privilege(tree, READER), identity.NOT_REPORTED)

    def test_everyone_may_act_as_the_holder_of_an_unread_role(self) -> None:
        assets = self.holder_of_an_unread_role()
        assets.policies[SCOPE].append(
            on_account(BATCH, {"roles/iam.serviceAccountUser": ["allAuthenticatedUsers"]})
        )
        tree = self.quiet_tree(assets)
        self.assertEqual(privilege(tree, READER), identity.NOT_REPORTED)
        self.assertEqual(privilege(tree, APP), identity.NOT_REPORTED)
        # With the role read, the same grant leaves each account what it holds.
        assets.custom = {CUSTOM: ["storage.buckets.get"]}
        self.assertEqual(privilege(self.tree(assets), READER), identity.BROAD_READ)

    def test_the_holders_of_a_basic_role_stand_unread_where_the_folder_was_not(self) -> None:
        # Who holds Owner above the project was not read, so its holders may
        # be more than the policy read names, and the run says so.
        assets = bare({"roles/owner": [member(BATCH)], "roles/viewer": [member(READER)]})
        assets.resources[0] = account(APP, folders=[FOLDER])
        assets.policies[SCOPE].append(
            on_account(BATCH, {"roles/iam.serviceAccountUser": [f"projectOwner:{PROJECT}"]})
        )
        said = "may act as a high privilege account, and their members are not read"
        assets.policies[FOLDER] = Refused(403)
        with self.assertLogs(LOGGER, "INFO") as logs:
            self.tree(assets)
        self.assertIn(said, "".join(logs.output))
        assets.policies[FOLDER] = []
        with self.assertLogs(LOGGER, "INFO") as logs:
            self.tree(assets)
        self.assertNotIn(said, "".join(logs.output))

    def test_a_custom_role_that_sets_a_policy_above_acts_as_every_account(self) -> None:
        for scope in ("projects", "folders", "organizations"):
            with self.subTest(scope=scope):
                assets = bare({CUSTOM: [member(APP)], "roles/viewer": [member(READER)]})
                assets.custom = {CUSTOM: [f"resourcemanager.{scope}.setIamPolicy"]}
                tree = self.tree(assets)
                self.assertEqual(
                    tree[APP].extra_fields["gcp_can_impersonate"],
                    [f"every service account of project {PROJECT}"],
                )
                listed = tree[READER].extra_fields["gcp_impersonated_by"]
                self.assertTrue([entry for entry in listed if APP in entry], listed)
        # A policy set on something else reaches no account.
        assets = bare({CUSTOM: [member(APP)], "roles/viewer": [member(READER)]})
        assets.custom = {CUSTOM: ["storage.buckets.setIamPolicy"]}
        tree = self.tree(assets)
        self.assertNotIn("gcp_can_impersonate", tree[APP].extra_fields)
        self.assertNotIn("gcp_impersonated_by", tree[READER].extra_fields)


class TestWhoseAnAgentIs(ReachCase):
    def test_a_role_on_an_account_that_was_not_named_is_still_the_estates_doing(self) -> None:
        assets = like_the_live_project()
        assets.resources.append(resource(facts.ACCOUNT_ASSET, GHOST, {}, versioned_resources=[]))
        assets.policies[SCOPE].append(
            policy_on(GHOST, {"roles/iam.serviceAccountTokenCreator": [member(CONTAINER_AGENT)]})
        )
        tree = self.quiet_tree(assets)
        self.assertEqual(privilege(tree, CONTAINER_AGENT), identity.HIGH_PRIVILEGE)
        self.assertEqual(privilege(tree, AGENT), facts.MANAGED_BY_GOOGLE)

    def test_an_agent_with_another_services_role_is_classed_as_it_holds(self) -> None:
        assets = like_the_live_project()
        assets.policies[SCOPE].append(
            project_policy({"roles/container.serviceAgent": [member(AGENT)]})
        )
        tree = self.tree(assets)
        self.assertEqual(privilege(tree, AGENT), identity.HIGH_PRIVILEGE)
        self.assertEqual(privilege(tree, CONTAINER_AGENT), facts.MANAGED_BY_GOOGLE)
        self.assertTrue(
            facts.agents_own_role(CONTAINER_AGENT, "roles/container.serviceAgent"),
        )
        self.assertFalse(facts.agents_own_role(AGENT, "roles/container.serviceAgent"))
        self.assertFalse(facts.agents_own_role(APP, "roles/compute.serviceAgent"))

    def test_an_agent_of_another_project_is_classed_as_it_holds(self) -> None:
        others: Sequence[Tuple[str, str]] = (
            (ELSEWHERE, "roles/cloudbuild.serviceAgent"),
            (
                "service-999999999999@container-engine-robot.iam.gserviceaccount.com",
                "roles/container.serviceAgent",
            ),
            (
                f"service-org-{NUMBER}@container-engine-robot.iam.gserviceaccount.com",
                "roles/container.serviceAgent",
            ),
        )
        for email, role in others:
            with self.subTest(email=email):
                assets = like_the_live_project()
                assets.matched = AGENT_ALLOWS
                assets.policies[SCOPE].append(project_policy({role: [member(email)]}))
                tree = self.tree(assets)
                self.assertEqual(tree[email].extra_fields["identity_kind"], facts.GOOGLE_MANAGED)
                self.assertEqual(privilege(tree, email), identity.HIGH_PRIVILEGE)
                self.assertEqual(privilege(tree, CONTAINER_AGENT), facts.MANAGED_BY_GOOGLE)

    def test_the_address_of_this_projects_agent(self) -> None:
        for name, own in (
            (f"service-{NUMBER}", True),
            (NUMBER, True),
            ("service-999999999999", False),
            (f"service-{NUMBER}9", False),
            (f"service-org-{NUMBER}", False),
            (f"p{NUMBER}-abc", False),
            ("robot", False),
        ):
            email = f"{name}@cloudbuild.gserviceaccount.com"
            self.assertIs(facts.agent_of_project(email, NUMBER), own, email)
        self.assertFalse(facts.agent_of_project(f"service-{NUMBER}@x.gserviceaccount.com", ""))


class TestAGrantOnAnAccountThatWasNotNamed(ReachCase):
    """The search returned an account without the document that names it. Its
    address may hold anything, so a grant on its policy reaches an account of
    unknown privilege."""

    UNNAMED = f"ghost@{PROJECT}.iam.gserviceaccount.com"

    def assets(self, role: str, holder: str, read: bool = True) -> FakeAssets:
        found = bare({"roles/owner": [member(self.UNNAMED)], "roles/viewer": [member(READER)]})
        found.resources.append(resource(facts.ACCOUNT_ASSET, GHOST, {}, versioned_resources=[]))
        found.policies[SCOPE].append(policy_on(GHOST, {role: [holder]}))
        found.custom = {CUSTOM: ["storage.buckets.get"]} if read else {}
        return found

    def test_an_account_that_holds_a_role_on_it_is_not_reported(self) -> None:
        for role, read in (("roles/iam.serviceAccountTokenCreator", True), (CUSTOM, False)):
            with self.subTest(role=role):
                tree = self.quiet_tree(self.assets(role, member(APP), read))
                self.assertEqual(privilege(tree, APP), identity.NOT_REPORTED)
                self.assertEqual(privilege(tree, READER), identity.BROAD_READ)
                # No list of whom an account may act as passes for the whole.
                for email in (APP, READER):
                    self.assertIn(
                        facts.MORE_NOT_REPORTED, tree[email].extra_fields["gcp_can_impersonate"]
                    )
                self.assertEqual(
                    tree[BATCH].extra_fields["gcp_public_access"], identity.NOT_REPORTED
                )

    def test_whoever_may_act_as_that_holder_is_not_reported(self) -> None:
        assets = self.assets("roles/iam.serviceAccountTokenCreator", member(APP))
        assets.policies[SCOPE].append(
            on_account(APP, {"roles/iam.serviceAccountUser": [member(READER)]})
        )
        self.assertEqual(privilege(self.quiet_tree(assets), READER), identity.NOT_REPORTED)

    def test_held_by_a_group_or_everyone_no_account_is_called_less(self) -> None:
        for role, read in (("roles/iam.serviceAccountTokenCreator", True), (CUSTOM, False)):
            for holder in (GROUP, "allUsers"):
                with self.subTest(role=role, holder=holder):
                    tree = self.quiet_tree(self.assets(role, holder, read))
                    for email in (APP, BATCH, READER):
                        self.assertEqual(privilege(tree, email), identity.NOT_REPORTED)
                    for name in (ROOT, APP, BATCH, READER):
                        self.assertEqual(
                            tree[name].extra_fields["gcp_public_access"], identity.NOT_REPORTED
                        )

    def test_a_role_that_neither_acts_nor_is_unread_changes_nothing(self) -> None:
        tree = self.quiet_tree(self.assets("roles/iam.serviceAccountViewer", member(APP)))
        self.assertEqual(privilege(tree, APP), identity.STANDARD)
        self.assertEqual(tree[BATCH].extra_fields["gcp_public_access"], facts.NOT_PUBLIC)
        read = self.quiet_tree(self.assets(CUSTOM, member(APP), read=True))
        self.assertEqual(privilege(read, APP), identity.STANDARD)


class TestAnAgentsRoleAboveTheProject(ReachCase):
    def test_its_own_role_on_a_folder_is_the_estates_doing(self) -> None:
        assets = like_the_live_project()
        assets.resources[0] = account(APP, description="dog-tag-apm10001", folders=[FOLDER])
        assets.policies[FOLDER] = [
            policy(
                f"//cloudresourcemanager.googleapis.com/{FOLDER}",
                facts.FOLDER_ASSET,
                {"roles/compute.serviceAgent": [member(AGENT)]},
            )
        ]
        tree = self.tree(assets)
        self.assertEqual(privilege(tree, AGENT), identity.HIGH_PRIVILEGE)
        self.assertEqual(privilege(tree, CONTAINER_AGENT), facts.MANAGED_BY_GOOGLE)


class TestNoAddressIsEverKeyed(ReachCase):
    """A service account's email is an address, and the key of a person is a
    digest of an identifier that holds none (ADR 0055)."""

    def test_no_identifier_is_keyed_with_names_shown_or_hidden(self) -> None:
        refused = identity_names.PersonalIdentifierError
        with self.assertRaises(refused):
            identity_names.identity_key(APP)
        for flags in ((), (FF_FEATURE_IDENTITY_HIDE_NAMES,)):
            with self.subTest(flags=flags):
                assets = like_the_live_project()
                assets.policies[SCOPE].append(
                    on_account(APP, {"roles/iam.serviceAccountUser": [GROUP, "user:a@b.example"]})
                )
                with patch.object(
                    identity_names, "identity_key", side_effect=AssertionError("keyed")
                ) as keyed:
                    nodes = self.connector(assets, *flags).fetch_resource_tree()
                keyed.assert_not_called()
                for node in nodes:
                    # No key line, no word that the tree hides names and no
                    # type named as a person's: nothing here is renamed.
                    self.assertIsNone(identity_names.description_key(node.description))
                    self.assertNotIn(identity_names.NAMES_HIDDEN_FIELD, node.extra_fields)
                    self.assertNotIn(identity_names.PERSON_TYPES_FIELD, node.extra_fields)

    def test_no_module_of_the_source_takes_the_keying_functions(self) -> None:
        import ardoq_sync.connectors.gcp_identity_tree as tree
        import ardoq_sync.sync.gcp_identity_links as links

        for module in (gcp_identity, facts, tree, links):
            for name in ("identity_key", "keyed_description", "stable_label", "person_name"):
                self.assertFalse(hasattr(module, name), f"{module.__name__}.{name}")


def policy_on(name: str, bindings: Mapping[str, Sequence[str]]) -> Any:
    """The policy set on a service account, by its full resource name."""
    return policy(name, facts.ACCOUNT_ASSET, bindings)


Change = Callable[[Dict[str, Any]], None]


class TestWhatTheRuleFileRefuses(IdentityCase):
    def data(self) -> Dict[str, Any]:
        loaded: Dict[str, Any] = json.loads(
            gcp_role_rules.ROLE_CLASSES_FILE.read_text(encoding="utf-8")
        )
        return loaded

    def refused(self, change: Change) -> str:
        data = self.data()
        change(data)
        with self.assertRaises(gcp_role_rules.RoleRulesError) as raised:
            gcp_role_rules.checked(data)
        return str(raised.exception)

    def file_of(self, text: str) -> Path:
        folder = self.enterContext(tempfile.TemporaryDirectory())
        path = Path(folder) / "gcp_role_classes.json"
        path.write_text(text, encoding="utf-8")
        return path

    def test_a_key_written_twice_is_refused_by_its_name(self) -> None:
        text = gcp_role_rules.ROLE_CLASSES_FILE.read_text(encoding="utf-8").rstrip()
        twice = text.removesuffix("}") + ', "high_id_endings": ["viewer"]}'
        with self.assertRaises(gcp_role_rules.RoleRulesError) as raised:
            gcp_role_rules.load(self.file_of(twice))
        self.assertIn("high_id_endings is written twice", str(raised.exception))
        inner = text.replace('"id_endings": [', '"roles": [], "id_endings": [', 1)
        with self.assertRaises(gcp_role_rules.RoleRulesError) as raised:
            gcp_role_rules.load(self.file_of(inner))
        self.assertIn("roles is written twice", str(raised.exception))
        self.assertEqual(gcp_role_rules.load(self.file_of(text)), gcp_role_rules.rules())

    def test_a_role_is_of_one_class_only(self) -> None:
        def agents_owner(data: Dict[str, Any]) -> None:
            data["service_agent_roles"]["roles"].append("roles/owner")

        def agents_user(data: Dict[str, Any]) -> None:
            data["service_agent_roles"]["roles"].append("roles/iam.serviceAccountUser")

        def high_agent(data: Dict[str, Any]) -> None:
            data["high_roles"]["roles/container.serviceAgent"] = "an agent's role"

        def shared_ending(data: Dict[str, Any]) -> None:
            data["service_agent_roles"]["id_endings"].append("superAdmin")

        def swallowing_ending(data: Dict[str, Any]) -> None:
            data["service_agent_roles"]["id_endings"].append("r")

        for change, key in (
            (agents_owner, "service_agent_roles.roles holds roles/owner"),
            (agents_user, "service_agent_roles.roles holds roles/iam.serviceAccountUser"),
            (high_agent, "service_agent_roles.id_endings would make roles/container.serviceAgent"),
            (shared_ending, "service_agent_roles.id_endings holds superadmin"),
            (swallowing_ending, "service_agent_roles.id_endings"),
        ):
            with self.subTest(key=key):
                self.assertIn(key, self.refused(change))

    def test_a_role_high_by_its_ending_is_no_agents_role(self) -> None:
        for role in ("roles/compute.admin", "roles/storage.objectOwner.v1"):

            def listed(data: Dict[str, Any], role: str = role) -> None:
                data["service_agent_roles"]["roles"].append(role)

            def of_a_domain(data: Dict[str, Any], role: str = role) -> None:
                data["service_agent_roles"]["roles"].append("roles/x.serviceAgent")
                data["service_agent_domains"]["roles"]["cloudservices.gserviceaccount.com"] = [role]

            with self.subTest(role=role):
                self.assertIn(
                    f"service_agent_roles.roles holds {role}, which high_id_endings",
                    self.refused(listed),
                )
                self.assertIn(
                    f"the role {role}, which high_id_endings makes high",
                    self.refused(of_a_domain),
                )
        self.assertEqual(gcp_role_rules.checked(self.data()), gcp_role_rules.rules())

    def test_a_domain_of_a_projects_own_accounts_is_no_agents(self) -> None:
        for domain in (
            "developer.gserviceaccount.com",
            "appspot.gserviceaccount.com",
            "iam.gserviceaccount.com",
        ):

            def named(data: Dict[str, Any], domain: str = domain) -> None:
                data["service_agent_domains"]["names"].append(domain)

            with self.subTest(domain=domain):
                self.assertIn(f"service_agent_domains.names holds {domain}", self.refused(named))

    def test_a_domains_role_must_be_a_listed_domains_and_an_agents(self) -> None:
        def unlisted(data: Dict[str, Any]) -> None:
            data["service_agent_domains"]["roles"]["gcp-sa-new.iam.gserviceaccount.com"] = [
                "roles/new.serviceAgent"
            ]

        def not_an_agents(data: Dict[str, Any]) -> None:
            data["service_agent_domains"]["roles"]["cloudservices.gserviceaccount.com"] = [
                "roles/editor"
            ]

        def empty(data: Dict[str, Any]) -> None:
            data["service_agent_domains"]["roles"]["cloudservices.gserviceaccount.com"] = []

        self.assertIn("service_agent_domains.roles holds gcp-sa-new", self.refused(unlisted))
        self.assertIn("which is no service agent's role", self.refused(not_an_agents))
        self.assertIn(
            "service_agent_domains.roles.cloudservices.gserviceaccount.com must not be empty",
            self.refused(empty),
        )

    def test_a_file_nested_too_deep_is_refused_and_turns_only_the_source_off(self) -> None:
        def nested(data: Dict[str, Any]) -> None:
            data["about"] = [[[[["deep"]]]]]

        self.assertIn("nests deeper", self.refused(nested))
        path = self.file_of("[" * 200_000)
        with self.assertRaises(gcp_role_rules.RoleRulesError) as raised:
            gcp_role_rules.load(path)
        self.assertIn("cannot be read", str(raised.exception))
        gcp_role_rules.rules.cache_clear()
        self.addCleanup(gcp_role_rules.rules.cache_clear)
        credential = json.dumps({"project_id": PROJECT})
        flags = FakeFlags(**{FF_CONNECTOR_GCP_IDENTITY: True})
        with (
            patch.object(gcp_role_rules, "ROLE_CLASSES_FILE", path),
            patch.multiple(gcp_identity, asset_v1=MagicMock(), gcp_service_account=MagicMock()),
            patch.object(EngineSettings, "get", return_value=credential),
            self.assertLogs(LOGGER, "ERROR") as logs,
        ):
            self.assertIsNone(GcpIdentityConnector.create(flags))
        self.assertIn("its role classes cannot be used", "".join(logs.output))

    def test_every_role_the_search_must_explain_is_tied_to_what_it_asks_for(self) -> None:
        rules = gcp_role_rules.rules()
        self.assertEqual(rules.witness_roles, {*rules.high_roles, *rules.act_as_roles})
        asked = rules.permission_query
        for role, permission in rules.witness_permissions.items():
            with self.subTest(role=role):
                self.assertIn(permission, MATCHED[role])
                self.assertIn(permission.rsplit(".", 1)[-1], asked)

        def new_high(data: Dict[str, Any]) -> None:
            data["high_roles"]["roles/thing.operator"] = "runs everything"

        def new_act_as(data: Dict[str, Any]) -> None:
            data["act_as_roles"].append("roles/thing.impersonator")

        def stray(data: Dict[str, Any]) -> None:
            data["witness_permissions"]["roles/viewer"] = "iam.serviceAccounts.actAs"

        def not_asked(data: Dict[str, Any]) -> None:
            data["witness_permissions"]["roles/owner"] = "storage.buckets.get"

        def not_a_permission(data: Dict[str, Any]) -> None:
            data["witness_permissions"]["roles/owner"] = 7

        for change, said in (
            (new_high, "witness_permissions.roles/thing.operator is missing"),
            (new_act_as, "witness_permissions.roles/thing.impersonator is missing"),
            (stray, "witness_permissions.roles/viewer is not a role of"),
            (not_asked, "witness_permissions.roles/owner names a permission the search does not"),
            (not_a_permission, "witness_permissions must give each role one permission"),
        ):
            with self.subTest(said=said):
                self.assertIn(said, self.refused(change))

    def test_a_new_high_role_with_its_permission_is_a_witness(self) -> None:
        data = self.data()
        data["high_roles"]["roles/thing.operator"] = "runs everything"
        data["witness_permissions"]["roles/thing.operator"] = "thing.jobs.actAs"
        self.assertIn("roles/thing.operator", gcp_role_rules.checked(data).witness_roles)
