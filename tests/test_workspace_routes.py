"""Per-environment workspace IDs: an Ardoq environment that is its own organisation
knows each workspace by an ID of its own, set as <setting>_<priority>. The sync keeps
the configured IDs throughout and each environment's client resolves them."""

import unittest
from typing import Any, Dict, List, Mapping, Optional, Sequence
from unittest.mock import MagicMock, patch

import requests
from _fake_ardoq import FakeArdoq, FakeArdoqAdapter
from _testsupport import ConfigSandbox, FakeFlags, make_node

from ardoq_sync import main as cli
from ardoq_sync.config import Config
from ardoq_sync.setting_parsers import WORKSPACE_ID_SETTINGS, load_workspace_routes
from ardoq_sync.settings_sources import EnvironmentSettings
from ardoq_sync.sync.backup import BackupManager
from ardoq_sync.sync.client import ArdoqClient, CrossWorkspaceLink
from ardoq_sync.sync.multi_client import ArdoqMultiClient
from ardoq_sync.utils.exceptions import ConfigurationError

PROD_URL = "https://prod.ardoq.test"
UAT_URL = "https://uat.ardoq.test"


class RecordingSettings(EnvironmentSettings):
    """Environment settings that remember which keys were read."""

    def __init__(self, values: Dict[str, str]) -> None:
        super().__init__(values)
        self.read: List[str] = []

    def get_secret(
        self, key: str, default: Optional[str] = None, required: bool = False
    ) -> Optional[str]:
        self.read.append(key)
        return super().get_secret(key, default, required)


def routes(
    values: Dict[str, str],
    configured: Mapping[str, Optional[str]],
    priorities: Sequence[int] = (4, 3),
) -> Dict[int, Dict[str, str]]:
    return load_workspace_routes(EnvironmentSettings(values), configured, priorities)


class RouteLoadingTest(unittest.TestCase):
    CONFIGURED = {
        "ARDOQ_WORKSPACE_ID": "ws-default",
        "ARCHITECTURE_AS_CODE_ARDOQ_WORKSPACE_ID": "ws-arch",
        "AZURE_ARDOQ_WORKSPACE_ID": None,
    }

    def test_an_override_maps_the_configured_id_to_the_environment_s_own(self) -> None:
        loaded = routes({"ARDOQ_WORKSPACE_ID_3": "uat-default"}, self.CONFIGURED)
        self.assertEqual(loaded, {4: {}, 3: {"ws-default": "uat-default"}})

    def test_only_set_settings_and_configured_priorities_are_read(self) -> None:
        settings = RecordingSettings({})
        load_workspace_routes(settings, self.CONFIGURED, [4, 3])
        self.assertEqual(
            sorted(settings.read),
            [
                "ARCHITECTURE_AS_CODE_ARDOQ_WORKSPACE_ID_3",
                "ARCHITECTURE_AS_CODE_ARDOQ_WORKSPACE_ID_4",
                "ARDOQ_WORKSPACE_ID_3",
                "ARDOQ_WORKSPACE_ID_4",
            ],
        )

    def test_an_override_equal_to_the_configured_id_is_no_route(self) -> None:
        loaded = routes({"ARDOQ_WORKSPACE_ID_4": "ws-default"}, self.CONFIGURED)
        self.assertEqual(loaded[4], {})

    def test_sources_sharing_a_workspace_share_its_override(self) -> None:
        configured = {**self.CONFIGURED, "ACE_ARDOQ_WORKSPACE_ID": "ws-default"}
        loaded = routes(
            {"ARDOQ_WORKSPACE_ID_3": "uat-default", "ACE_ARDOQ_WORKSPACE_ID_3": "uat-default"},
            configured,
        )
        self.assertEqual(loaded[3], {"ws-default": "uat-default"})

    def test_a_malformed_override_stops_the_load(self) -> None:
        with self.assertRaisesRegex(ConfigurationError, "ARDOQ_WORKSPACE_ID_3 must be"):
            routes({"ARDOQ_WORKSPACE_ID_3": "../ws"}, self.CONFIGURED)

    def test_one_workspace_cannot_have_two_ids_in_one_environment(self) -> None:
        configured = {**self.CONFIGURED, "ACE_ARDOQ_WORKSPACE_ID": "ws-default"}
        with self.assertRaisesRegex(ConfigurationError, "two IDs in Ardoq environment 3"):
            routes(
                {"ARDOQ_WORKSPACE_ID_3": "uat-a", "ACE_ARDOQ_WORKSPACE_ID_3": "uat-b"},
                configured,
            )

    def test_an_override_cannot_be_another_configured_workspace(self) -> None:
        with self.assertRaisesRegex(ConfigurationError, "another workspace setting"):
            routes({"ARDOQ_WORKSPACE_ID_3": "ws-arch"}, self.CONFIGURED)

    def test_two_workspaces_cannot_resolve_to_one_id(self) -> None:
        with self.assertRaisesRegex(ConfigurationError, "resolve to one workspace ID"):
            routes(
                {
                    "ARDOQ_WORKSPACE_ID_3": "uat-shared",
                    "ARCHITECTURE_AS_CODE_ARDOQ_WORKSPACE_ID_3": "uat-shared",
                },
                self.CONFIGURED,
            )

    def test_every_workspace_setting_may_be_overridden(self) -> None:
        configured = {key: f"ws-{n}" for n, key in enumerate(WORKSPACE_ID_SETTINGS)}
        values = {f"{key}_2": f"qa-{n}" for n, key in enumerate(WORKSPACE_ID_SETTINGS)}
        loaded = routes(values, configured, priorities=(2,))
        self.assertEqual(len(loaded[2]), len(WORKSPACE_ID_SETTINGS))


class ConfigAccessTest(ConfigSandbox):
    def test_routes_are_a_copy_and_empty_for_an_environment_without_any(self) -> None:
        Config.ARDOQ_WORKSPACE_ROUTES = {3: {"ws": "uat-ws"}}
        copy = Config.current().workspace_routes(3)
        copy["ws"] = "changed"
        self.assertEqual(Config.current().workspace_routes(3), {"ws": "uat-ws"})
        self.assertEqual(Config.current().workspace_routes(2), {})

    def test_the_default_client_takes_the_highest_environment_s_routes(self) -> None:
        Config.ARDOQ_ENVIRONMENTS = {
            4: {"url": PROD_URL, "token": "t", "org_label": None},
            3: {"url": UAT_URL, "token": "t", "org_label": None},
        }
        Config.ARDOQ_WORKSPACE_ROUTES = {4: {"ws": "prod-ws"}, 3: {"ws": "uat-ws"}}
        self.assertEqual(ArdoqClient(session=MagicMock()).resolve_workspace("ws"), "prod-ws")


class EnvironmentTestCase(ConfigSandbox):
    """Two Ardoq organisations whose workspaces have different IDs."""

    def setUp(self) -> None:
        super().setUp()
        Config.TYPE_REGISTRY = {}
        Config.ATTRIBUTE_REGISTRY = {}
        Config.ARDOQ_COMPONENT_TYPE_ID = "ct-general"
        Config.ARDOQ_FALLBACK_COMPONENT_TYPE_ID = "ct-fallback"
        Config.ARDOQ_REFERENCE_TYPE_CONTAINS = "Contains"
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        self.prod, self.uat = FakeArdoq(), FakeArdoq()
        for server, prefix in ((self.prod, "prod"), (self.uat, "uat")):
            for name in ("arch", "github"):
                ws_id = f"{prefix}-{name}"
                server.workspaces[ws_id] = {
                    "_id": ws_id,
                    "name": name,
                    "componentModel": "model-1",
                }
        self.session = requests.Session()
        self.session.mount(PROD_URL, FakeArdoqAdapter(self.prod))
        self.session.mount(UAT_URL, FakeArdoqAdapter(self.uat))
        patcher = patch("ardoq_sync.sync.client.time.sleep")
        patcher.start()
        self.addCleanup(patcher.stop)

    def uat_client(self) -> ArdoqClient:
        return ArdoqClient(
            base_url_override=UAT_URL,
            token_override="t",
            session=self.session,
            workspace_routes={"prod-arch": "uat-arch", "prod-github": "uat-github"},
        )


class ClientResolutionTest(EnvironmentTestCase):
    def test_a_tree_pushed_under_the_configured_id_lands_in_the_environment_s_own(
        self,
    ) -> None:
        client = self.uat_client()
        client.push_model_tree([make_node("a", "Billing", depth=0, source="S")], "prod-arch")
        self.assertIsNotNone(self.uat.component_named("uat-arch", "Billing"))
        self.assertEqual([c["name"] for c in client.fetch_components("prod-arch")], ["Billing"])

    def test_resolving_an_id_twice_gives_the_same_id(self) -> None:
        client = self.uat_client()
        self.assertEqual(client.resolve_workspace("prod-arch"), "uat-arch")
        self.assertEqual(client.resolve_workspace("uat-arch"), "uat-arch")
        self.assertEqual(client.resolve_workspace("elsewhere"), "elsewhere")
        self.assertEqual(client.configured_workspace("uat-arch"), "prod-arch")
        self.assertEqual(client.configured_workspace("elsewhere"), "elsewhere")

    def test_operations_are_resolved_on_copies(self) -> None:
        operation: Dict[str, Any] = {
            "op": "upsert",
            "type": "component",
            "batchId": "b1",
            "match": {"type": "component", "where": {"rootWorkspace": "prod-arch", "name": "X"}},
            "data": {"rootWorkspace": "prod-arch", "name": "X", "typeId": "ct-general"},
        }
        operations = [operation]
        self.uat_client().push_batch(operations, "prod-arch")
        self.assertEqual(operation["data"]["rootWorkspace"], "prod-arch")
        self.assertEqual(operation["match"]["where"]["rootWorkspace"], "prod-arch")
        self.assertIsNotNone(self.uat.component_named("uat-arch", "X"))

    def test_purge_and_delete_act_on_the_environment_s_own_workspace(self) -> None:
        client = self.uat_client()
        client.push_model_tree([make_node("a", "Billing", depth=0, source="S")], "prod-arch")
        client.purge_workspace("prod-arch")
        self.assertEqual(self.uat.components_in("uat-arch"), [])
        client.delete_workspace("prod-github")
        self.assertNotIn("uat-github", self.uat.workspaces)
        self.assertIn("prod-github", self.prod.workspaces)

    def test_links_are_reconciled_between_the_environment_s_own_workspaces(self) -> None:
        client = self.uat_client()
        element = make_node("e", "Orders API", depth=0, source="ArchitectureAsCode")
        repository = make_node("r", "acme/orders", depth=0, source="GitHub")
        client.push_model_tree([element], "prod-arch")
        client.push_model_tree([repository], "prod-github")
        result = client.reconcile_cross_workspace_links(
            [CrossWorkspaceLink(element, repository)], "prod-arch", "prod-github", 7, None
        )
        self.assertEqual((result.created, result.unresolved), (1, []))
        self.assertEqual(len(self.uat.references_in("uat-arch")), 1)


class MultiEnvironmentTest(EnvironmentTestCase):
    def test_each_environment_receives_the_tree_in_its_own_workspace(self) -> None:
        Config.ARDOQ_ENVIRONMENTS = {
            4: {"url": PROD_URL, "token": "t", "org_label": None},
            3: {"url": UAT_URL, "token": "t", "org_label": None},
        }
        Config.ARDOQ_WORKSPACE_ROUTES = {3: {"prod-arch": "uat-arch"}}
        flags = FakeFlags(**{"feature.multi_url_sync.enabled": True})
        multi = ArdoqMultiClient(flags, session=self.session)
        multi.push_model_tree([make_node("a", "Billing", depth=0, source="S")], "prod-arch")
        self.assertIsNotNone(self.prod.component_named("prod-arch", "Billing"))
        self.assertIsNotNone(self.uat.component_named("uat-arch", "Billing"))
        self.assertEqual(self.uat.components_in("prod-arch"), [])
        self.assertTrue(all(not s.drifted for s in multi.environment_statuses()))


class BackupFilingTest(EnvironmentTestCase):
    def test_backups_of_every_workspace_are_filed_under_the_configured_id(self) -> None:
        store = MagicMock()
        store.list_backups.return_value = []
        BackupManager(self.uat_client(), store, priority=3).backup_all()
        filed = sorted(call.args[0] for call in store.save_backup.call_args_list)
        self.assertEqual(filed, ["prod-arch", "prod-github"])

    def test_a_named_backup_finds_the_environment_s_own_workspace(self) -> None:
        store = MagicMock()
        store.list_backups.return_value = []
        manager = BackupManager(self.uat_client(), store, priority=3)
        self.assertTrue(cli._has_workspace(manager, "prod-arch"))
        self.assertTrue(manager.backup_workspace("prod-arch"))
        self.assertEqual(store.save_backup.call_args.args[0], "prod-arch")


if __name__ == "__main__":
    unittest.main()
