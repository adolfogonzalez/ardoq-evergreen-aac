"""The cross-workspace link reconciler on its own, and the sync manager's delegation
to it: names re-exported from the manager, messages on the manager's logger."""

import dataclasses
import logging
import unittest
from typing import Any, List
from unittest.mock import MagicMock, patch

from _testsupport import (
    ConfigSandbox,
    FakeFlags,
    as_mock,
    echo_targets,
    make_node,
    target_calls,
)
from test_manager import StubConnector, bare_manager

from ardoq_sync.config import Config
from ardoq_sync.connectors.architecture_as_code import ArchitectureAsCodeConnector
from ardoq_sync.connectors.github import GitHubConnector
from ardoq_sync.connectors.iriusrisk import IriusRiskConnector
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.link_reconciler import CrossWorkspaceLinkReconciler
from ardoq_sync.sync.link_sets import CrossWorkspaceLink, LinkReconciliation
from ardoq_sync.sync.link_steps import LINK_STEPS_BY_NAME, link_reconciler, reconcile_links
from ardoq_sync.sync.multi_client import ArdoqMultiClient
from ardoq_sync.sync.node_quality import SourceQuality
from ardoq_sync.sync.threat_engine import ThreatMatch
from ardoq_sync.utils.flag_keys import (
    FF_FEATURE_ARCHITECTURE_REPOSITORY_LINKS,
    FF_FEATURE_THREAT_ENGINE_LINKS,
)

LOGGER = "test.LinkReconciler"


def reconciler(connectors: List[Any], **flags: bool) -> CrossWorkspaceLinkReconciler:
    return CrossWorkspaceLinkReconciler(
        MagicMock(), FakeFlags(**flags), connectors, logging.getLogger(LOGGER)
    )


class TestManagerReExports(unittest.TestCase):
    def test_the_reconciler_keeps_no_state_of_its_own(self):
        built = reconciler([])
        self.assertEqual(
            [f.name for f in dataclasses.fields(built)],
            # ``merged`` keeps the links of folded records with the run's state, and
            # ``configured`` is the run's settings: read, never written.
            ["ardoq", "flags", "connectors", "log", "pushed", "merged", "configured"],
        )
        with self.assertRaises(dataclasses.FrozenInstanceError):
            built.connectors = []  # type: ignore[misc]


class TestPushedEnds(unittest.TestCase):
    def test_each_end_is_the_node_this_run_pushed(self):
        # Cleansing replaces a root and the aligner may rename a
        # node, so the node a connector kept named no component Ardoq holds.
        read = make_node("aac-1", "orders", source="ArchitectureAsCode")
        renamed = make_node("aac-1", "Orders (ArchitectureAsCode)", source="ArchitectureAsCode")
        repo = make_node("github-repo-acme/orders", "orders", source="GitHub")
        built = CrossWorkspaceLinkReconciler(
            MagicMock(),
            FakeFlags(),
            [],
            logging.getLogger(LOGGER),
            {("ArchitectureAsCode", "aac-1"): renamed},
        )
        as_mock(built.ardoq.reconcile_cross_workspace_links).return_value.unresolved = []
        built.push_links("failed", [CrossWorkspaceLink(read, repo)], "a", "b", 7, None, "x", [])
        sent = as_mock(built.ardoq.reconcile_cross_workspace_links).call_args.args[0]
        self.assertEqual([(link.source, link.target) for link in sent], [(renamed, repo)])

    def test_the_manager_hands_over_what_it_pushed(self):
        mgr = bare_manager([StubConnector(name="ArchitectureAsCode")])
        node = make_node("aac-1", "Orders", source="ArchitectureAsCode")
        mgr.state.pushed_trees = {"ArchitectureAsCode": [node]}
        self.assertEqual(link_reconciler(mgr.state).pushed, {("ArchitectureAsCode", "aac-1"): node})


class TestRepositoryLinks(ConfigSandbox):
    def setUp(self):
        super().setUp()
        Config.ARCHITECTURE_REPOSITORY_REFERENCE_TYPE = 7
        Config.GITHUB_ARDOQ_WORKSPACE_ID = "ws-gh"
        self.architecture = ArchitectureAsCodeConnector("x", "ws-arch")
        element = ResourceNode(id="aac-orders", name="Orders", depth=0, source="ArchitectureAsCode")
        self.architecture.last_repository_links = [
            (element, "acme/orders-api"),
            (element, "other-org/tool"),
        ]
        self.github = GitHubConnector(MagicMock(), "acme")

    def test_an_out_of_organisation_repository_is_logged_on_the_given_logger(self):
        links = reconciler(
            [self.architecture, self.github], **{FF_FEATURE_ARCHITECTURE_REPOSITORY_LINKS: True}
        )
        with self.assertLogs(LOGGER, "WARNING") as logs:
            links.reconcile_repository_links()
        self.assertIn("other-org/tool", logs.records[0].getMessage())
        sent = as_mock(links.ardoq.reconcile_cross_workspace_links).call_args.args[0]
        self.assertEqual([link.target.name for link in sent], ["orders-api"])

    def test_without_a_numeric_reference_type_nothing_is_sent(self):
        Config.ARCHITECTURE_REPOSITORY_REFERENCE_TYPE = None
        links = reconciler(
            [self.architecture, self.github], **{FF_FEATURE_ARCHITECTURE_REPOSITORY_LINKS: True}
        )
        with self.assertLogs(LOGGER, "WARNING") as logs:
            links.reconcile_repository_links()
        self.assertIn("ARCHITECTURE_REPOSITORY_REFERENCE_TYPE", logs.records[0].getMessage())
        as_mock(links.ardoq.reconcile_cross_workspace_links).assert_not_called()

    def test_a_failing_environment_is_logged_and_never_raised(self):
        links = reconciler(
            [self.architecture, self.github], **{FF_FEATURE_ARCHITECTURE_REPOSITORY_LINKS: True}
        )
        as_mock(links.ardoq.reconcile_cross_workspace_links).side_effect = RuntimeError("down")
        with self.assertLogs(LOGGER, "ERROR") as logs:
            links.reconcile_repository_links()
        self.assertIn("Implemented by repository", logs.records[-1].getMessage())

    def test_links_ardoq_could_not_resolve_are_counted(self):
        links = reconciler(
            [self.architecture, self.github], **{FF_FEATURE_ARCHITECTURE_REPOSITORY_LINKS: True}
        )
        as_mock(links.ardoq.reconcile_cross_workspace_links).return_value = LinkReconciliation(
            unresolved=["Orders -> orders-api (no component in Ardoq)"]
        )
        with self.assertLogs(LOGGER, "WARNING"):
            self.assertEqual(links.reconcile_repository_links(), 1)

    def test_through_every_environment_the_primary_environment_s_count_is_kept(self):
        Config.ARDOQ_ENVIRONMENTS = {
            4: {"url": "https://prod.example.com", "token": "t1", "org_label": "prod"},
            3: {"url": "https://uat.example.com", "token": "t2", "org_label": "uat"},
        }
        prod, uat = MagicMock(), MagicMock()
        prod.reconcile_cross_workspace_links.return_value = LinkReconciliation(
            unresolved=["Orders -> orders-api (no component in Ardoq)"]
        )
        uat.reconcile_cross_workspace_links.return_value = LinkReconciliation()
        with patch("ardoq_sync.sync.multi_client.ArdoqClient", side_effect=[prod, uat]):
            multi = ArdoqMultiClient(FakeFlags())
        links = CrossWorkspaceLinkReconciler(
            multi,
            FakeFlags(**{FF_FEATURE_ARCHITECTURE_REPOSITORY_LINKS: True}),
            [self.architecture, self.github],
            logging.getLogger(LOGGER),
        )
        with self.assertLogs(LOGGER, "WARNING"):
            self.assertEqual(links.reconcile_repository_links(), 1)
        uat.reconcile_cross_workspace_links.assert_called_once()

    def test_the_run_s_evidence_counts_links_ardoq_could_not_resolve(self):
        mgr = bare_manager(
            [self.architecture, self.github],
            FakeFlags(**{FF_FEATURE_ARCHITECTURE_REPOSITORY_LINKS: True}),
        )
        as_mock(mgr.state.ardoq.reconcile_cross_workspace_links).return_value = LinkReconciliation(
            unresolved=["Orders -> orders-api (no component in Ardoq)"]
        )
        mgr.state.node_quality = {"AWS": SourceQuality("AWS")}
        with self.assertLogs("test.SyncManager", "WARNING"):
            reconcile_links([LINK_STEPS_BY_NAME["repository"]], mgr.trees.run)
        mgr.handoff.record_data_quality_evidence()
        content = as_mock(mgr.state.store.write_evidence).call_args.args[2]
        self.assertEqual(content["unresolvedLinks"], 1)

    def test_the_manager_delegates_with_its_own_logger_and_current_connectors(self):
        mgr = bare_manager([], FakeFlags(**{FF_FEATURE_ARCHITECTURE_REPOSITORY_LINKS: True}))
        reconcile_links([LINK_STEPS_BY_NAME["repository"]], mgr.trees.run)
        as_mock(mgr.state.ardoq.reconcile_cross_workspace_links).assert_not_called()
        mgr.state.connectors.extend([self.architecture, self.github])
        with self.assertLogs("test.SyncManager", "WARNING"):
            reconcile_links([LINK_STEPS_BY_NAME["repository"]], mgr.trees.run)
        as_mock(mgr.state.ardoq.reconcile_cross_workspace_links).assert_called_once()


class TestThreatLinkPlans(ConfigSandbox):
    def setUp(self):
        super().setUp()
        Config.THREAT_ENGINE_REFERENCE_TYPE = 11
        Config.IRIUSRISK_ARDOQ_WORKSPACE_ID = "ws-irius"
        self.threat = make_node("t1", "Threat", source="IriusRiskLibrary", resource_type="Threat")
        self.bucket = make_node("b1", "Bucket", source="AWS", resource_type="AWS-S3-Bucket")
        self.vm = make_node("v1", "VM", source="Azure", resource_type="virtualmachine")
        self.aws = StubConnector("AWS", workspace="ws-cloud")
        self.azure = StubConnector("Azure", workspace="ws-cloud")

    def test_sources_are_grouped_by_workspace_and_unknown_threats_are_unresolved(self):
        matches = {
            "AWS": [ThreatMatch(self.bucket, "t1")],
            "Azure": [ThreatMatch(self.vm, "missing")],
        }
        plans = reconciler([self.aws, self.azure]).threat_link_plans(matches, {"t1": self.threat})
        self.assertEqual(list(plans), ["ws-cloud"])
        plan = plans["ws-cloud"]
        self.assertEqual(plan.owners, {"AWS", "Azure"})
        self.assertEqual(
            [(link.source, link.target) for link in plan.links], [(self.threat, self.bucket)]
        )
        self.assertEqual(len(plan.unresolved), 1)
        self.assertIn("missing -> VM", plan.unresolved[0])

    def test_a_source_without_a_connector_has_no_plan(self):
        plans = reconciler([self.aws]).threat_link_plans(
            {"Azure": [ThreatMatch(self.vm, "t1")]}, {"t1": self.threat}
        )
        self.assertEqual(plans, {})

    def iriusrisk(self) -> IriusRiskConnector:
        iriusrisk = IriusRiskConnector("https://irius.example.com", "tok", session=MagicMock())
        stubbed: Any = iriusrisk
        stubbed.fetch_threat_libraries = MagicMock(return_value=[{"ref": "lib"}])
        stubbed.parse_libraries = MagicMock(return_value=[self.threat])
        return iriusrisk

    def test_unknown_threats_and_matches_ardoq_could_not_resolve_are_counted(self):
        links = reconciler([self.aws, self.iriusrisk()], **{FF_FEATURE_THREAT_ENGINE_LINKS: True})
        reconcile = as_mock(links.ardoq.reconcile_link_targets)

        def one_unmatched(_: str, targets: Any) -> List[List[LinkReconciliation]]:
            return [
                [
                    LinkReconciliation(
                        unresolved=[
                            *link_set.known_unresolved,
                            "t1 -> Bucket (no component in Ardoq)",
                        ]
                    )
                    for link_set in sets
                ]
                for _, sets in targets
            ]

        reconcile.side_effect = one_unmatched
        matches = {"AWS": [ThreatMatch(self.bucket, "t1"), ThreatMatch(self.bucket, "missing")]}
        self.assertEqual(links.reconcile_threat_engine_links(matches), 2)
        reconcile.side_effect = echo_targets
        self.assertEqual(links.reconcile_threat_engine_links(matches), 1)

    def test_a_failed_reconciliation_counts_what_could_not_become_links(self):
        links = reconciler([self.aws, self.iriusrisk()], **{FF_FEATURE_THREAT_ENGINE_LINKS: True})
        as_mock(links.ardoq.reconcile_link_targets).side_effect = RuntimeError("down")
        matches = {"AWS": [ThreatMatch(self.bucket, "t1"), ThreatMatch(self.bucket, "missing")]}
        with self.assertLogs(LOGGER, "ERROR") as logs:
            self.assertEqual(links.reconcile_threat_engine_links(matches), 1)
        self.assertIn("Threat-engine link reconciliation failed for ws-cloud", logs.output[0])

    def test_matches_are_reconciled_from_the_threat_to_each_resource(self):
        iriusrisk = self.iriusrisk()
        links = reconciler([self.aws, iriusrisk], **{FF_FEATURE_THREAT_ENGINE_LINKS: True})
        links.reconcile_threat_engine_links({"AWS": [ThreatMatch(self.bucket, "t1")]})
        ((source_ws, target_ws, link_set),) = target_calls(links.ardoq)
        self.assertEqual(
            (source_ws, target_ws, link_set.reference_type, link_set.target_template),
            ("ws-irius", "ws-cloud", 11, None),
        )
        self.assertEqual(link_set.target_owners, ["AWS"])


if __name__ == "__main__":
    unittest.main()
