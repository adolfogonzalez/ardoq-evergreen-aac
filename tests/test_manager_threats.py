"""The sync manager's threat and policy work: threat-rule matches become
knowledge-base threat references, threat intelligence enriches the trees and is
published, policy and risk results are signed as evidence, and threat-intel
components a tree no longer carries are removed with its orphans."""

import unittest
from dataclasses import replace
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import MagicMock, patch

import test_connector_servicenow_vr as vr_fixtures
from _testsupport import ConfigSandbox, FakeFlags, as_mock, make_node, target_calls
from test_manager import StubConnector, TreeStub, bare_manager

from ardoq_sync.config import Config
from ardoq_sync.connectors.servicenow import ServiceNowConnector
from ardoq_sync.intel.enricher import ThreatIntelEnricher
from ardoq_sync.intel.gti import GTIClient
from ardoq_sync.sync.cmdb_steps import SoftwareInventory
from ardoq_sync.sync.link_steps import LINK_STEPS_BY_NAME, reconcile_links
from ardoq_sync.sync.manager import SyncManager
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.flag_keys import (
    FF_CONNECTOR_SERVICENOW,
    FF_FEATURE_MODEL_ALIGNER,
    FF_FEATURE_SERVICENOW_SAM,
    FF_FEATURE_SERVICENOW_VR,
)


class TestThreatEngineLinks(ConfigSandbox):
    """Threat-rule matches become references from knowledge-base threats."""

    def setUp(self):
        super().setUp()
        from ardoq_sync.connectors.iriusrisk import IriusRiskConnector
        from ardoq_sync.sync.threat_engine import ThreatMatch
        from ardoq_sync.utils.flag_keys import FF_FEATURE_THREAT_ENGINE_LINKS

        Config.THREAT_ENGINE_REFERENCE_TYPE = 11
        Config.IRIUSRISK_ARDOQ_WORKSPACE_ID = "ws-irius"
        Config.AWS_ARDOQ_WORKSPACE_ID = "ws-aws"
        self.flag = FF_FEATURE_THREAT_ENGINE_LINKS
        self.iriusrisk = IriusRiskConnector("https://irius.example.com", "tok", session=MagicMock())
        self.threat = make_node(
            "iriusrisk_threat_s3",
            "S3 misconfiguration",
            depth=0,
            source="IriusRiskLibrary",
            resource_type="Threat",
        )
        self.iriusrisk.fetch_threat_libraries = MagicMock(return_value=[{"ref": "lib"}])
        self.iriusrisk.parse_libraries = MagicMock(return_value=[self.threat])
        aws = StubConnector("AWS", workspace="ws-aws")
        self.mgr = bare_manager([aws, self.iriusrisk], FakeFlags(**{self.flag: True}))
        self.bucket = make_node(
            "bucket-1", "Bucket", depth=2, source="AWS", resource_type="AWS-S3-Bucket"
        )
        self.mgr.state.threat_matches = {
            "AWS": [
                ThreatMatch(self.bucket, "iriusrisk_threat_s3"),
                ThreatMatch(self.bucket, "iriusrisk_threat_unknown"),
            ]
        }

    def test_matches_become_links_from_the_threat_and_unknown_threats_block_deletion(self):
        reconcile_links([LINK_STEPS_BY_NAME["threat_engine"]], self.mgr.trees.run)
        ((source_ws, target_ws, link_set),) = target_calls(self.mgr.state.ardoq)
        self.assertEqual(
            [(link.source, link.target) for link in link_set.links], [(self.threat, self.bucket)]
        )
        self.assertEqual(
            (source_ws, target_ws, link_set.reference_type, link_set.target_template),
            ("ws-irius", "ws-aws", 11, None),
        )
        self.assertEqual(link_set.description, "Threatens")
        self.assertIn("iriusrisk_threat_unknown", link_set.known_unresolved[0])
        self.assertEqual(link_set.target_owners, ["AWS"])

    def test_each_missing_precondition_turns_the_links_off_with_one_message(self):
        cases = [
            ("flag", lambda: setattr(self.mgr.state, "flags", FakeFlags(**{self.flag: False}))),
            ("type", lambda: setattr(Config, "THREAT_ENGINE_REFERENCE_TYPE", None)),
            ("iriusrisk", lambda: self.mgr.state.connectors.remove(self.iriusrisk)),
        ]
        for name, disable in cases:
            with self.subTest(name):
                self.setUp()
                disable()
                with self.assertLogs("test.SyncManager", "INFO") as logs:
                    reconcile_links([LINK_STEPS_BY_NAME["threat_engine"]], self.mgr.trees.run)
                as_mock(self.mgr.state.ardoq.reconcile_link_targets).assert_not_called()
                self.assertEqual(len(logs.records), 1)
                self.assertIn("Threat-engine links are off", logs.records[0].getMessage())

    def test_a_run_that_evaluated_no_cloud_source_reconciles_nothing(self):
        self.mgr.state.threat_matches = {}
        reconcile_links([LINK_STEPS_BY_NAME["threat_engine"]], self.mgr.trees.run)
        as_mock(self.iriusrisk.fetch_threat_libraries).assert_not_called()
        as_mock(self.mgr.state.ardoq.reconcile_link_targets).assert_not_called()

    def test_a_source_with_no_matches_left_has_its_last_links_removed(self):
        # It used to be skipped, so a remediated resource kept its threat link for good.
        self.mgr.state.threat_matches = {"AWS": []}
        reconcile_links([LINK_STEPS_BY_NAME["threat_engine"]], self.mgr.trees.run)
        ((_, target_ws, link_set),) = target_calls(self.mgr.state.ardoq)
        self.assertEqual((link_set.links, target_ws), ([], "ws-aws"))
        self.assertEqual((link_set.known_unresolved, link_set.target_owners), ([], ["AWS"]))
        # Nothing to resolve, so the libraries are not read.
        as_mock(self.iriusrisk.fetch_threat_libraries).assert_not_called()

    def test_only_the_evaluated_sources_own_the_links_of_a_shared_workspace(self):
        # A sync limited to Azure must not treat AWS's links in the same workspace as
        # stale: only links to Azure's resources are reconciled.
        from ardoq_sync.sync.threat_engine import ThreatMatch

        Config.AZURE_ARDOQ_WORKSPACE_ID = "ws-cloud"
        azure = StubConnector("Azure", workspace="ws-cloud")
        aws = StubConnector("AWS", workspace="ws-cloud")
        vm = make_node("vm-1", "VM", depth=2, source="Azure", resource_type="virtualmachine")
        mgr = bare_manager([azure, self.iriusrisk], FakeFlags(**{self.flag: True}))
        mgr.state.excluded = [aws]
        mgr.state.threat_matches = {"Azure": [ThreatMatch(vm, "iriusrisk_threat_s3")]}
        reconcile_links([LINK_STEPS_BY_NAME["threat_engine"]], mgr.trees.run)
        ((_, target_ws, link_set),) = target_calls(mgr.state.ardoq)
        self.assertEqual((target_ws, link_set.target_owners), ("ws-cloud", ["Azure"]))

    def test_sources_sharing_a_workspace_are_reconciled_together(self):
        from ardoq_sync.sync.threat_engine import ThreatMatch

        azure = StubConnector("Azure", workspace="ws-aws")
        self.mgr.state.connectors.append(azure)
        vm = make_node("vm-1", "VM", depth=2, source="Azure", resource_type="virtualmachine")
        self.mgr.state.threat_matches["Azure"] = [ThreatMatch(vm, "iriusrisk_threat_s3")]
        reconcile_links([LINK_STEPS_BY_NAME["threat_engine"]], self.mgr.trees.run)
        ((_, _, link_set),) = target_calls(self.mgr.state.ardoq)
        self.assertEqual(link_set.target_owners, ["AWS", "Azure"])
        self.assertEqual({link.target.name for link in link_set.links}, {"Bucket", "VM"})

    def test_matches_count_only_once_the_tree_was_pushed(self):
        source = TreeStub([self.bucket], "AWS", workspace="ws-aws")
        mgr = bare_manager([source])
        with patch("ardoq_sync.sync.manager_trees.ModelAligner") as aligner_cls:
            aligner_cls.return_value.align_workspace.return_value = None
            aligner_cls.return_value.last_withheld = []
            aligner_cls.return_value.last_spared = []
            aligner_cls.return_value.last_push_succeeded = False
            mgr.trees.push_model_trees()
            self.assertEqual(mgr.state.threat_matches, {})
            aligner_cls.return_value.last_push_succeeded = True
            mgr.trees.push_model_trees()
        self.assertEqual(list(mgr.state.threat_matches), ["AWS"])

    def test_only_cloud_sources_are_evaluated(self):
        repo = make_node("repo", "repo", source="GitHub")
        source = TreeStub([repo], "GitHub", workspace="ws-github")
        mgr = bare_manager([source], FakeFlags(**{"feature.model_aligner.enabled": False}))
        mgr.trees.push_model_trees()
        as_mock(mgr.state.threat_engine.process).assert_not_called()
        self.assertEqual(mgr.state.threat_matches, {})

    def test_a_library_read_failure_never_fails_the_run(self):
        as_mock(self.iriusrisk.fetch_threat_libraries).side_effect = RuntimeError("down")
        with self.assertLogs("test.SyncManager", "ERROR"):
            reconcile_links([LINK_STEPS_BY_NAME["threat_engine"]], self.mgr.trees.run)
        as_mock(self.mgr.state.ardoq.reconcile_link_targets).assert_not_called()

    def test_a_read_of_something_of_no_type_leaves_the_source_s_links_alone(self):
        from ardoq_sync.sync.threat_engine import ThreatMatch

        source = TreeStub([self.bucket], "AWS", workspace="ws-aws")
        source._report = replace(source._report, untyped_resources=1)
        mgr = bare_manager(
            [source, self.iriusrisk],
            FakeFlags(**{self.flag: True, "feature.model_aligner.enabled": False}),
        )
        as_mock(mgr.state.threat_engine.process).return_value = [ThreatMatch(self.bucket, "t1")]
        mgr.trees.push_model_trees()
        self.assertEqual((mgr.state.threat_matches, mgr.state.threat_unread), ({}, {}))
        reconcile_links([LINK_STEPS_BY_NAME["threat_engine"]], mgr.trees.run)
        as_mock(mgr.state.ardoq.reconcile_link_targets).assert_not_called()
        # A read that names a type for everything reconciles them again.
        source._report = replace(source._report, untyped_resources=0)
        mgr.trees.push_model_trees()
        self.assertEqual(list(mgr.state.threat_matches), ["AWS"])

    def test_links_to_a_type_the_source_could_not_list_stay(self):
        from ardoq_sync.sync.threat_engine import ThreatMatch

        source = TreeStub([self.bucket], "AWS", workspace="ws-aws")
        source._report = replace(source._report, unread_resource_types=frozenset({"aws-s3-bucket"}))
        source._report = replace(
            source._report, unread_resource_types_by_root={"r": frozenset({"AWS-SQS-Queue"})}
        )
        mgr = bare_manager(
            [source, self.iriusrisk],
            FakeFlags(**{self.flag: True, "feature.model_aligner.enabled": False}),
        )
        as_mock(mgr.state.threat_engine.process).return_value = [
            ThreatMatch(self.bucket, "iriusrisk_threat_s3")
        ]
        mgr.trees.push_model_trees()
        self.assertEqual(
            mgr.state.threat_unread, {"AWS": frozenset({"aws-s3-bucket", "AWS-SQS-Queue"})}
        )
        reconcile_links([LINK_STEPS_BY_NAME["threat_engine"]], mgr.trees.run)
        ((_, target_ws, link_set),) = target_calls(mgr.state.ardoq)
        self.assertEqual(target_ws, "ws-aws")
        self.assertEqual(
            link_set.kept_target_types, {"AWS": frozenset({"aws-s3-bucket", "AWS-SQS-Queue"})}
        )
        self.assertEqual(link_set.case_folded_owners, [])
        # A source that names its types in no set case has them matched so.
        source._report = replace(source._report, case_insensitive_types=True)
        mgr.trees.push_model_trees()
        reconcile_links([LINK_STEPS_BY_NAME["threat_engine"]], mgr.trees.run)
        self.assertEqual(target_calls(mgr.state.ardoq)[-1][2].case_folded_owners, ["AWS"])
        # A source that lists every type keeps no type's links on its own word.
        source._report = replace(
            source._report, unread_resource_types=frozenset(), unread_resource_types_by_root={}
        )
        mgr.trees.push_model_trees()
        self.assertEqual(mgr.state.threat_unread, {})

    def test_tree_pushes_record_matches_and_push_no_threat_components(self):
        from ardoq_sync.sync.threat_engine import ThreatMatch

        source = TreeStub([self.bucket], "AWS", workspace="ws-aws")
        mgr = bare_manager([source], FakeFlags(**{"feature.model_aligner.enabled": False}))
        as_mock(mgr.state.threat_engine.process).return_value = [ThreatMatch(self.bucket, "t1")]
        mgr.trees.push_model_trees()
        pushed = as_mock(mgr.state.ardoq.push_model_tree).call_args.args[0]
        self.assertEqual([n.id for n in pushed], ["bucket-1"])
        self.assertEqual([m.threat_id for m in mgr.state.threat_matches["AWS"]], ["t1"])


class TestIntelEnrichmentRun(unittest.TestCase):
    def setUp(self):
        self.mgr = bare_manager()
        self.mgr.state.intel_enricher = MagicMock(providers=["GTI", "Sentinel"])
        self.limited = MagicMock(providers=["GTI"])
        self.mgr.state.intel_enricher.limited_to.return_value = self.limited

    def test_pushes_model_trees_with_the_requested_providers(self):
        with patch.object(self.mgr.trees, "push_model_trees") as push:
            self.mgr.enrich_model_trees(["GTI"], "job_" + "2" * 32)
        push.assert_called_once_with()
        self.assertIs(self.mgr.state.intel_enricher, self.limited)
        events = [c.args[0] for c in as_mock(self.mgr.state.audit.log).call_args_list]
        self.assertEqual(events, ["intel_enrichment.start", "intel_enrichment.complete"])
        start = as_mock(self.mgr.state.audit.log).call_args_list[0].kwargs
        self.assertEqual((start["providers"], start["request_id"]), (["GTI"], "job_" + "2" * 32))

    def test_failures_are_audited_and_raised(self):
        with (
            patch.object(self.mgr.trees, "push_model_trees", side_effect=RuntimeError("boom")),
            self.assertRaises(RuntimeError),
        ):
            self.mgr.enrich_model_trees()
        self.assertEqual(
            as_mock(self.mgr.state.audit.log).call_args_list[-1].args[0], "intel_enrichment.failure"
        )

    def test_a_full_enrichment_publishes_to_the_canonical_model(self):
        with (
            patch.object(self.mgr.trees, "push_model_trees"),
            patch.object(self.mgr.handoff, "publish_canonical") as publish,
        ):
            self.mgr.enrich_model_trees()
        publish.assert_called_once_with()

    def test_a_partial_enrichment_does_not(self):
        # Exposures of only some providers would replace the others'.
        with (
            patch.object(self.mgr.trees, "push_model_trees"),
            patch.object(self.mgr.handoff, "publish_canonical") as publish,
        ):
            self.mgr.enrich_model_trees(["GTI"])
        publish.assert_not_called()

    def test_needs_an_enricher_and_model_trees(self):
        self.mgr.state.intel_enricher = None
        with self.assertRaises(ConfigurationError):
            self.mgr.enrich_model_trees()

    def test_enrichment_loads_and_saves_state_and_holds_back_restoring_workspaces(self):
        from ardoq_sync.utils.exceptions import APIError

        aws = TreeStub([make_node("a", "App", source="AWS")], name="AWS", workspace="ws-aws")
        mgr = bare_manager([aws])
        mgr.state.intel_enricher = MagicMock(providers=["GTI"])
        as_mock(mgr.state.ardoq.drifted_environments).return_value = [3]
        as_mock(mgr.state.store.load_state).return_value = {
            "drifted_environments": [3],
            "aligner_orphans": {"ws-aws|AWS": {"Old": "2026-12-01T00:00:00+00:00"}},
            "restores_in_progress": {"ws-aws": "2026-12-03T00:00:00+00:00"},
        }
        with (
            self.assertLogs("test.SyncManager", "ERROR"),
            self.assertRaisesRegex(APIError, "Not pushed to Ardoq: AWS"),
        ):
            mgr.enrich_model_trees(["GTI"])
        as_mock(mgr.state.ardoq.carry_drift).assert_called_once_with([3])
        as_mock(mgr.state.ardoq.push_model_tree).assert_not_called()
        saved = as_mock(mgr.state.store.save_state).call_args.args[0]
        self.assertEqual(saved["drifted_environments"], [3])
        self.assertEqual(
            saved["aligner_orphans"], {"ws-aws|AWS": {"Old": "2026-12-01T00:00:00+00:00"}}
        )


class PolicyStub(StubConnector):
    """A source that evaluated architecture policies as it read."""

    def __init__(self, report: Any, summary: Any = None, violations: Any = None) -> None:
        super().__init__("ArchitectureAsCode")
        self.last_policy_report = report
        self.last_risk_summary = summary
        self.last_risk_violations = violations


class TestThreatIntelWiring(unittest.TestCase):
    def setUp(self):
        self.mgr = bare_manager()
        self.mgr.state.intel_enricher = MagicMock()
        self.nodes = [make_node("a", "A")]

    def test_intel_nodes_are_appended_and_signed_evidence_written(self):
        intel_node = make_node("threat-intel-root", "Threat Intelligence")
        report = MagicMock(is_empty=False)
        report.to_evidence.return_value = {"objects": []}
        as_mock(self.mgr.state.intel_enricher).enrich.return_value = ([intel_node], report)
        as_mock(
            self.mgr.state.store.write_evidence
        ).return_value = "/dbfs/evidence/threat_intel/x.json"
        Config.HMAC_SALT_KEY = "salt"
        self.addCleanup(setattr, Config, "HMAC_SALT_KEY", None)
        self.mgr.state.run_id = "20261101T000000Z-abcdef12"

        report.errors = []
        result = self.mgr.trees.threats.apply("ArchitectureAsCode", self.nodes)

        self.assertEqual(result, (self.nodes + [intel_node], True))
        as_mock(self.mgr.state.store.write_evidence).assert_called_once_with(
            "threat_intel",
            "ArchitectureAsCode",
            {"runId": "20261101T000000Z-abcdef12", "objects": []},
            signing_key="salt",
        )

    def test_a_provider_limited_enrichment_never_becomes_the_newest_snapshot(self):
        # Readers take the newest threat_intel envelope for the whole picture; one
        # from Sentinel alone has no exploitation state and would report nothing
        # exploited.
        report = MagicMock(is_empty=False, errors=[])
        report.to_evidence.return_value = {"providers": ["Sentinel"]}
        as_mock(self.mgr.state.intel_enricher).enrich.return_value = ([], report)
        self.mgr.state.intel_limited = True
        _, complete = self.mgr.trees.threats.apply("ArchitectureAsCode", self.nodes)
        self.assertEqual(
            as_mock(self.mgr.state.store.write_evidence).call_args.args[0], "threat_intel_partial"
        )
        self.assertFalse(complete)

    def test_a_provider_error_makes_the_enrichment_incomplete(self):
        report = MagicMock(is_empty=False, errors=["GTI: lookup failed; intel is partial"])
        report.to_evidence.return_value = {}
        as_mock(self.mgr.state.intel_enricher).enrich.return_value = ([], report)
        _, complete = self.mgr.trees.threats.apply("ArchitectureAsCode", self.nodes)
        self.assertFalse(complete)
        self.assertEqual(
            as_mock(self.mgr.state.store.write_evidence).call_args.args[0], "threat_intel"
        )

    def test_a_lookup_a_limit_left_out_does_not_make_the_enrichment_incomplete(self):
        # A large tree meets a limit on every run. Were that an error its exposures
        # would never be staged and its stale intelligence never removed.
        enricher = ThreatIntelEnricher(gti=MagicMock(spec=GTIClient), max_technologies=1)
        as_mock(enricher.gti).search_vulnerabilities.return_value = []
        self.nodes[0].technologies = [{"name": "a"}, {"name": "b"}]
        self.mgr.state.intel_enricher = enricher
        _, complete = self.mgr.trees.threats.apply("ArchitectureAsCode", self.nodes)
        self.assertTrue(complete)
        evidence = as_mock(self.mgr.state.store.write_evidence).call_args.args[2]
        self.assertEqual((evidence["errors"], len(evidence["capped"])), ([], 1))

    def test_policy_evidence_carries_the_risk_summary(self):
        report = MagicMock()
        report.to_dict.return_value = {"passed": True, "violations": []}
        connector = PolicyStub(report, summary={"elevated": 1, "exceptionsExpiring30d": 0})
        self.mgr.state.run_id = "20261101T000000Z-abcdef12"
        self.mgr.handoff.record_policy_evidence(connector)
        content = as_mock(self.mgr.state.store.write_evidence).call_args.args[2]
        self.assertEqual(content["riskPolicy"], {"elevated": 1, "exceptionsExpiring30d": 0})

    def test_policy_evidence_records_risk_breaches_found_at_sync_time(self):
        report = MagicMock()
        report.to_dict.return_value = {"passed": True, "violations": []}
        breach = {"riskId": "RISK-0047", "message": "RISK-0047 cites no controlRefs"}
        connector = PolicyStub(report, violations=[breach])
        self.mgr.state.run_id = "20261101T000000Z-abcdef12"
        self.mgr.handoff.record_policy_evidence(connector)
        content = as_mock(self.mgr.state.store.write_evidence).call_args.args[2]
        self.assertEqual(content["riskPolicyViolations"], [breach])

    def test_architecture_policy_results_are_written_as_evidence(self):
        report = MagicMock()
        report.to_dict.return_value = {"passed": False, "violations": []}
        connector = PolicyStub(report)
        self.mgr.state.run_id = "20261101T000000Z-abcdef12"
        Config.HMAC_SALT_KEY = "salt"
        self.addCleanup(setattr, Config, "HMAC_SALT_KEY", None)
        self.mgr.handoff.record_policy_evidence(connector)
        as_mock(self.mgr.state.store.write_evidence).assert_called_once_with(
            "architecture_policy",
            "ArchitectureAsCode",
            {"runId": "20261101T000000Z-abcdef12", "passed": False, "violations": []},
            signing_key="salt",
        )

    def test_sources_without_a_policy_report_write_no_policy_evidence(self):
        self.mgr.handoff.record_policy_evidence(StubConnector("AWS"))
        as_mock(self.mgr.state.store.write_evidence).assert_not_called()

    def test_empty_report_writes_no_evidence(self):
        as_mock(self.mgr.state.intel_enricher).enrich.return_value = ([], MagicMock(is_empty=True))
        self.assertEqual(self.mgr.trees.threats.apply("X", self.nodes), (self.nodes, True))
        as_mock(self.mgr.state.store.write_evidence).assert_not_called()

    def test_enrichment_failure_keeps_the_original_tree(self):
        as_mock(self.mgr.state.intel_enricher).enrich.side_effect = RuntimeError("boom")
        with self.assertLogs("test.SyncManager", "ERROR"):
            self.assertEqual(self.mgr.trees.threats.apply("X", self.nodes), (self.nodes, False))

    def test_no_enricher_is_a_no_op(self):
        self.mgr.state.intel_enricher = None
        nodes, complete = self.mgr.trees.threats.apply("X", self.nodes)
        self.assertIs(nodes, self.nodes)
        self.assertFalse(complete)


class TestThreatIntelOrphans(ConfigSandbox):
    """Threat-intel components a tree no longer carries are removed with its orphans."""

    def setUp(self):
        super().setUp()
        self.source = TreeStub(
            [make_node("n1", "Billing")], "ArchitectureAsCode", workspace="ws-arch"
        )

    def _also_owned(self, mgr: SyncManager, report: MagicMock):
        mgr.state.intel_enricher = MagicMock()
        mgr.state.intel_enricher.enrich.return_value = ([], report)
        as_mock(mgr.state.store.load_state).return_value = {}
        with patch("ardoq_sync.sync.manager_trees.ModelAligner") as aligner_cls:
            aligner_cls.return_value.align_workspace.return_value = {}
            aligner_cls.return_value.last_withheld = []
            aligner_cls.return_value.last_spared = []
            mgr.run()
        return aligner_cls.return_value.align_workspace.call_args.args[5]

    def test_a_complete_enrichment_owns_the_workspaces_threat_intel(self):
        report = MagicMock(is_empty=False, errors=[])
        report.to_evidence.return_value = {}
        self.assertEqual(self._also_owned(bare_manager([self.source]), report), ("ThreatIntel",))

    def test_a_partial_enrichment_removes_no_threat_intel(self):
        report = MagicMock(is_empty=False, errors=["GTI: request budget exhausted"])
        report.to_evidence.return_value = {}
        self.assertEqual(self._also_owned(bare_manager([self.source]), report), ())

    def test_a_workspace_two_trees_push_to_keeps_its_threat_intel(self):
        # The components do not say which tree they came with, so one missing from
        # this tree may belong to the other.
        report = MagicMock(is_empty=False, errors=[])
        report.to_evidence.return_value = {}
        other = TreeStub([], "GitHub", workspace="ws-arch")
        mgr = bare_manager([self.source])
        mgr.state.excluded = [other]
        self.assertEqual(self._also_owned(mgr, report), ())


class TestVulnerabilityResponseWithoutThreatIntel(ConfigSandbox):
    """Vulnerability Response on and threat intelligence off: the counts reach the
    ServiceNow components and nothing else is made (ADR 0032)."""

    def setUp(self):
        super().setUp()
        Config.SERVICENOW_INSTANCE_URL = vr_fixtures.INSTANCE
        Config.SERVICENOW_ARDOQ_WORKSPACE_ID = "ws-snow"
        patcher = patch.object(ServiceNowConnector, "_today", return_value=vr_fixtures.TODAY)
        patcher.start()
        self.addCleanup(patcher.stop)
        api = vr_fixtures.FakeTableApi(vr_fixtures.vr_rows())
        self.servicenow = vr_fixtures.connector(vr_fixtures.session(api))
        self.cloud = TreeStub(
            [
                make_node(
                    "aws-i-0abc12345def67890",
                    "web01",
                    depth=2,
                    source="AWS",
                    resource_type="AWS-EC2-Instance",
                    extra_fields={"identifier": "i-0abc12345def67890"},
                )
            ],
            "AWS",
            workspace="ws-cloud",
        )
        flags = FakeFlags(**{FF_FEATURE_MODEL_ALIGNER: False, FF_FEATURE_SERVICENOW_VR: True})
        self.mgr = bare_manager([self.cloud, self.servicenow], flags)
        self.mgr.state.intel_enricher = None
        self.mgr.state.canonical = MagicMock()

    def test_no_vulnerability_component_and_no_exposure_row_is_made(self):
        self.mgr.trees.push_model_trees()
        pushed = [
            call.args[0] for call in as_mock(self.mgr.state.ardoq.push_model_tree).call_args_list
        ]
        self.assertEqual([tree[0].source for tree in pushed], ["ServiceNow", "AWS"])
        intel_types = {
            "Vulnerability",
            "Threat Actor",
            "Intrusion Set",
            "Campaign",
            "Malware",
            "Attack Technique",
            "ThreatIntelligence",
        }
        for tree in pushed:
            for node in tree:
                self.assertNotIn(node.resource_type, intel_types)
                self.assertNotEqual(node.source, "ThreatIntel")
        self.assertEqual(self.mgr.state.canonical_exposures, {})
        written = [
            call.args[0] for call in as_mock(self.mgr.state.store.write_evidence).call_args_list
        ]
        self.assertFalse([category for category in written if category.startswith("threat_intel")])
        # The counts are on the item; the cloud node of the same machine has the
        # CVE IDs as an input, and no count.
        item = next(node for node in pushed[0] if node.id == "servicenow-c1")
        self.assertEqual(item.extra_fields["vr_open_vit_count"], 4)
        self.assertEqual(item.extra_fields["vr_exposure_posture"], "SLA Breached")
        (instance,) = pushed[1]
        self.assertEqual(len(instance.known_vulnerabilities), 4)
        self.assertFalse([name for name in instance.extra_fields if name.startswith("vr_")])
        held = repr(pushed)
        for text in (vr_fixtures.SECRET_TEXT, "<script>", "not-a-cve"):
            self.assertNotIn(text, held)


if __name__ == "__main__":
    unittest.main()


class TestSoftwareInputsMissing(ConfigSandbox):
    """A tree that takes ServiceNow's technologies and CVE IDs is enriched in part
    when no ServiceNow tree of the run gave any: its exposures replace nothing."""

    FLAGS = {
        FF_FEATURE_MODEL_ALIGNER: False,
        FF_CONNECTOR_SERVICENOW: True,
        FF_FEATURE_SERVICENOW_SAM: True,
    }

    def setUp(self):
        super().setUp()
        self.cloud = TreeStub(
            [make_node("aws-i-1", "web01", source="AWS", resource_type="AWS-EC2-Instance")],
            "AWS",
            workspace="ws-cloud",
        )
        self.github = TreeStub(
            [make_node("gh-1", "repo", source="GitHub")], "GitHub", workspace="ws-gh"
        )

    def _run(
        self,
        flags: Dict[str, bool],
        connectors: Optional[List[Any]] = None,
        left_out: bool = True,
    ) -> Tuple[List[str], Dict[str, str]]:
        mgr = bare_manager(connectors or [self.cloud, self.github], FakeFlags(**flags))
        if left_out:
            # ServiceNow is a source of the estate that this run was not asked for.
            mgr.state.excluded = [TreeStub([], "ServiceNow", workspace="ws-snow")]
        report = MagicMock(is_empty=False, errors=[])
        report.to_evidence.return_value = {}
        mgr.state.intel_enricher = MagicMock()
        mgr.state.intel_enricher.enrich.return_value = ([], report)
        mgr.state.canonical = MagicMock()
        with patch.object(mgr.state, "exposure_rows", return_value=[]):
            mgr.trees.push_model_trees()
        written = {
            call.args[1]: call.args[0]
            for call in as_mock(mgr.state.store.write_evidence).call_args_list
            if call.args[0].startswith("threat_intel")
        }
        return sorted(mgr.state.canonical_exposures), written

    def test_a_run_without_servicenow_keeps_the_exposures_held_for_the_tree(self):
        # ServiceNow is a source of the estate, and was left out of or failed in
        # this run: the cloud tree has none of the CVE IDs its items would give.
        with self.assertLogs("test.SyncManager", "WARNING") as logs:
            staged, written = self._run(self.FLAGS)
        self.assertEqual(staged, ["GitHub"])
        self.assertEqual(written, {"AWS": "threat_intel_partial", "GitHub": "threat_intel"})
        self.assertTrue([line for line in logs.output if "[AWS] ServiceNow's installed" in line])

    def test_a_servicenow_tree_of_the_run_makes_the_enrichment_whole(self):
        Config.SERVICENOW_INSTANCE_URL = vr_fixtures.INSTANCE
        Config.SERVICENOW_ARDOQ_WORKSPACE_ID = "ws-snow"
        api = vr_fixtures.FakeTableApi(vr_fixtures.vr_rows())
        servicenow = vr_fixtures.connector(vr_fixtures.session(api), FakeFlags(**self.FLAGS))
        staged, written = self._run(self.FLAGS, [self.cloud, servicenow], left_out=False)
        self.assertEqual(staged, ["AWS", "ServiceNow"])
        self.assertEqual(written["AWS"], "threat_intel")

    def test_rows_of_installed_software_held_back_make_it_partial(self):
        """For ServiceNow's own tree and for one that takes them (ADR 0085)."""
        snow = TreeStub(
            [make_node("sn-1", "web01", source="ServiceNow")], "ServiceNow", workspace="ws-snow"
        )
        for held in (True, False):
            snow._state(software_held_back=held)
            exposures, written = self._run(
                self.FLAGS, [snow, self.cloud, self.github], left_out=False
            )
            with self.subTest(held=held):
                kind = "threat_intel_partial" if held else "threat_intel"
                self.assertEqual(
                    written, {"ServiceNow": kind, "AWS": kind, "GitHub": "threat_intel"}
                )
                self.assertEqual(exposures, ["GitHub"] if held else ["AWS", "GitHub", "ServiceNow"])

    def test_a_source_the_run_holds_back_is_enriched_in_part(self):
        """What a breaker held back may lack components, and so their exposures."""
        for withheld in (True, False):
            mgr = bare_manager([self.github], FakeFlags(**self.FLAGS))
            report = MagicMock(is_empty=False, errors=[])
            mgr.state.intel_enricher = MagicMock()
            mgr.state.intel_enricher.enrich.return_value = ([], report)
            mgr.state.canonical = MagicMock()
            if withheld:
                mgr.state.withheld_this_run.add("GitHub")
            with (
                self.subTest(withheld=withheld),
                patch.object(mgr.state, "exposure_rows", return_value=[]),
                patch.object(mgr.state, "store"),
            ):
                _, complete = mgr.trees.threats.apply("GitHub", self.github.fetch_resource_tree())
                self.assertIs(complete, not withheld)
                self.assertEqual(
                    list(mgr.state.canonical_exposures), [] if withheld else ["GitHub"]
                )

    def test_software_on_an_item_the_run_keeps_is_still_in_the_inventory(self):
        """ServiceNow held the item back, and the resource it names still runs it."""
        mgr = bare_manager([self.cloud], FakeFlags())
        kept = make_node("sn-1", "web01", source="ServiceNow")
        kept.technologies = [{"name": "nginx"}]
        kept.extra_fields["runtime_bindings"] = ["aws|i-1"]
        mgr.state.kept_nodes = {"ServiceNow": [kept]}
        SoftwareInventory().stamp(
            MagicMock(state=mgr.state), TreeStub([], "ServiceNow", workspace="ws-snow"), []
        )
        found = mgr.state.runtime_index.software_inputs("aws", ["i-1"])
        assert found is not None
        self.assertEqual(found.technologies, ({"name": "nginx"},))

    def test_an_estate_with_no_servicenow_source_misses_nothing(self):
        # The flags are on and the connector has no instance to read: no run
        # will ever hold its inventory, so no tree waits for it.
        staged, written = self._run(self.FLAGS, left_out=False)
        self.assertEqual(staged, ["AWS", "GitHub"])
        self.assertEqual(written["AWS"], "threat_intel")

    def test_a_servicenow_that_holds_nothing_was_read_whole(self):
        # An empty read of a source with nothing in Ardoq is a whole read: it
        # says nothing is installed, which is an inventory.
        empty = TreeStub([], "ServiceNow", workspace="ws-snow")
        staged, written = self._run(self.FLAGS, [empty, self.cloud], left_out=False)
        self.assertIn("AWS", staged)
        self.assertEqual(written["AWS"], "threat_intel")

    def test_nothing_is_missing_where_servicenow_gives_no_inputs(self):
        for name, flags in (
            ("the connector is off", {**self.FLAGS, FF_CONNECTOR_SERVICENOW: False}),
            ("neither product is read", {**self.FLAGS, FF_FEATURE_SERVICENOW_SAM: False}),
        ):
            with self.subTest(name):
                staged, written = self._run(flags)
                self.assertEqual(staged, ["AWS", "GitHub"])
                self.assertEqual(written["AWS"], "threat_intel")
        staged, _ = self._run(
            {**self.FLAGS, FF_FEATURE_SERVICENOW_SAM: False, FF_FEATURE_SERVICENOW_VR: True}
        )
        self.assertEqual(staged, ["GitHub"])
