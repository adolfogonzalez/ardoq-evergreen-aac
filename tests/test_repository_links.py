"""Architecture elements linked to the GitHub repositories they declare."""

import json
import unittest
from dataclasses import replace
from datetime import date
from typing import Any, Dict, List, Optional, Sequence, Tuple
from unittest.mock import MagicMock, patch

from _fake_ardoq import BASE_URL, FakeArdoq, fake_session
from _testsupport import ConfigSandbox, FakeFlags, as_mock, echo_known_unresolved
from test_manager import bare_manager

from ardoq_sync.config import Config
from ardoq_sync.connectors.architecture_as_code import (
    ArchitectureAsCodeConnector,
    ArchitectureManifestError,
    component_node_id,
)
from ardoq_sync.connectors.github import GitHubConnector, repository_node
from ardoq_sync.models import ResourceNode
from ardoq_sync.setting_parsers import parse_link_reference_type
from ardoq_sync.sync.client import ArdoqClient
from ardoq_sync.sync.link_sets import CrossWorkspaceLink, LinkReconciliation, LinkSet, LinkTarget
from ardoq_sync.sync.link_steps import LINK_STEPS_BY_NAME, reconcile_links
from ardoq_sync.sync.multi_client import ArdoqMultiClient
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.flag_keys import FF_FEATURE_ARCHITECTURE_REPOSITORY_LINKS

LINK_TYPE = 7
OTHER_TYPE = 2


def manifest(**repositories: List[Any]):
    return {
        "schemaVersion": 2,
        "components": [
            {
                "id": element_id,
                "name": element_id.title(),
                "type": "Application",
                "repositories": repos,
            }
            for element_id, repos in repositories.items()
        ],
    }


class TestRepositoryDeclarations(ConfigSandbox):
    def parse(self, document: Dict[str, Any]):
        return ArchitectureAsCodeConnector("x", "ws", today=date(2026, 11, 1)).parse_manifest(
            document
        )

    def test_repositories_are_parsed_per_element(self):
        parsed = self.parse(manifest(orders=["acme/orders-api", "acme/orders-web"]))
        self.assertEqual(parsed.repositories["orders"], ("acme/orders-api", "acme/orders-web"))

    def test_invalid_declarations_are_rejected(self):
        for repos, message in (
            ([], "list of 1-20"),
            (["orders-api"], "owner/name"),
            (["acme/orders api"], "owner/name"),
            (["-acme/x"], "owner/name"),
            (["acme/x", "ACME/X"], "duplicates"),
            ([f"acme/r{i}" for i in range(21)], "list of 1-20"),
        ):
            with (
                self.subTest(repos=repos),
                self.assertRaisesRegex(ArchitectureManifestError, message),
            ):
                self.parse(manifest(orders=repos))

    def test_v1_manifests_cannot_declare_repositories(self):
        document = manifest(orders=["acme/orders"])
        document["schemaVersion"] = 1
        with self.assertRaisesRegex(ArchitectureManifestError, "schemaVersion: 2"):
            self.parse(document)

    def test_link_reference_type_must_be_numeric(self):
        self.assertEqual(parse_link_reference_type("7", "KEY"), 7)
        for raw in (None, "", "Implemented By", "-1"):
            with self.subTest(raw=raw):
                self.assertIsNone(parse_link_reference_type(raw, "KEY"))


class ReconciliationTestCase(ConfigSandbox):
    """Real trees pushed into a fake Ardoq, then linked across workspaces."""

    def setUp(self):
        super().setUp()
        # Repositories map to their own type, so a same-named library is not a match.
        Config.TYPE_REGISTRY = {"GitHub_GitHubRepository_1": "ct-fallback"}
        Config.ATTRIBUTE_REGISTRY = {}
        Config.ARDOQ_COMPONENT_TYPE_ID = "ct-general"
        Config.ARDOQ_FALLBACK_COMPONENT_TYPE_ID = "ct-general"
        Config.ARDOQ_REFERENCE_TYPE_CONTAINS = 1
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = OTHER_TYPE
        self.server = FakeArdoq()
        self.arch_ws = self.server.create_workspace("Architecture")
        self.github_ws = self.server.create_workspace("GitHub")
        self.client = ArdoqClient(
            base_url_override=BASE_URL, token_override="t", session=fake_session(self.server)
        )
        patcher = patch("ardoq_sync.sync.client.time.sleep")
        patcher.start()
        self.addCleanup(patcher.stop)

        self.orders = ResourceNode(
            id=component_node_id("orders"),
            name="Orders",
            depth=0,
            source="ArchitectureAsCode",
            resource_type="Application",
        )
        self.client.push_model_tree([self.orders], self.arch_ws)
        org = ResourceNode(
            id="github-org-acme",
            name="acme",
            depth=0,
            source="GitHub",
            resource_type="GitHubOrganization",
        )
        repos = [
            replace(repository_node("acme/orders-api", "orders-api"), parent_id="github-org-acme"),
            replace(repository_node("acme/python", "python"), parent_id="github-org-acme"),
        ]
        language = ResourceNode(
            id="github-tech-python",
            name="Python",
            depth=3,
            source="GitHub",
            resource_type="ProgrammingLanguage",
        )
        self.client.push_model_tree([org, *repos, language], self.github_ws)

    def reconcile(self, *repos: Any):
        links = [
            CrossWorkspaceLink(self.orders, repository_node(f"acme/{name}", name)) for name in repos
        ]
        return self.client.reconcile_cross_workspace_links(
            links,
            self.arch_ws,
            self.github_ws,
            LINK_TYPE,
            repository_node("acme/template", "template"),
        )

    def links(self):
        return sorted(
            self.server.components[r["target"]]["name"]
            for r in self.server.references_in(self.arch_ws)
            if r.get("type") == LINK_TYPE
        )


class TestReconciliation(ReconciliationTestCase):
    def test_a_declared_link_is_created_once(self):
        with self.assertLogs("ardoq_sync.audit", "INFO") as audit:
            first = self.reconcile("orders-api")
        second = self.reconcile("orders-api")
        self.assertEqual((first.created, second.created, second.kept), (1, 0, 1))
        self.assertEqual(self.links(), ["orders-api"])
        event = json.loads(audit.records[-1].getMessage())
        self.assertEqual(event["event"], "cross_workspace_links.reconciled")

    def test_the_repository_type_tells_a_repo_from_a_same_named_library(self):
        result = self.reconcile("python")
        self.assertEqual(result.unresolved, [])
        self.assertEqual(self.links(), ["python"])

    def test_names_match_case_insensitively(self):
        self.assertEqual(self.reconcile("Orders-API").created, 1)

    def test_a_removed_declaration_deletes_its_link(self):
        self.reconcile("orders-api", "python")
        with self.assertLogs("ardoq_sync.audit", "INFO") as audit:
            result = self.reconcile("python")
        deleted = [
            json.loads(r.getMessage())
            for r in audit.records
            if "ardoq.reference.deleted" in r.getMessage()
        ]
        self.assertEqual(
            [(e["reason"], e["trigger"]) for e in deleted], [("stale_link", "automatic")]
        )
        self.assertEqual(result.deleted, 1)
        self.assertEqual(self.links(), ["python"])

    def test_nothing_is_deleted_when_a_declared_link_cannot_be_resolved(self):
        self.reconcile("orders-api")
        result = self.reconcile("does-not-exist")
        self.assertEqual(len(result.unresolved), 1)
        self.assertEqual(result.deleted, 0)
        self.assertEqual(self.links(), ["orders-api"])

    def test_ambiguous_components_are_skipped_not_sent(self):
        original = self.server.component_named(self.github_ws, "orders-api")
        assert original is not None
        duplicate = dict(original)
        duplicate["_id"] = "c-duplicate"
        self.server.components["c-duplicate"] = duplicate
        before = len(self.server.batch_requests)
        result = self.reconcile("orders-api")
        self.assertIn("2 target matches", result.unresolved[0])
        self.assertEqual(len(self.server.batch_requests), before)

    def test_references_of_other_types_are_never_deleted(self):
        self.reconcile("orders-api")
        api = self.server.component_named(self.github_ws, "orders-api")
        orders = self.server.component_named(self.arch_ws, "Orders")
        assert api is not None and orders is not None
        self.server.references["r-manual"] = {
            "_id": "r-manual",
            "source": orders["_id"],
            "target": api["_id"],
            "type": OTHER_TYPE,
            "rootWorkspace": self.arch_ws,
        }
        self.reconcile()
        self.assertIn("r-manual", self.server.references)
        self.assertEqual(self.links(), [])


class TestReadsAcrossReconciliations(ReconciliationTestCase):
    def test_a_target_workspace_is_read_once_until_it_is_written(self):
        # Every reconciliation read its target workspace again,
        # up to 136 times a run.
        reads: List[str] = []
        original = self.client._fetch_paginated

        def counted(endpoint: str, workspace_id: str, collection: str) -> Any:
            reads.append(f"{endpoint}:{workspace_id}")
            return original(endpoint, workspace_id, collection)

        with patch.object(self.client, "_fetch_paginated", side_effect=counted):
            self.reconcile("orders-api")
            self.reconcile("orders-api")
            self.assertEqual(reads.count(f"components:{self.github_ws}"), 1)
            # A write to the target makes its kept read stale.
            self.client.push_model_tree([self.orders], self.github_ws)
            self.reconcile("orders-api")
        self.assertEqual(reads.count(f"components:{self.github_ws}"), 2)
        self.assertEqual(self.links(), ["orders-api"])


class TestAnyTypeTargets(ReconciliationTestCase):
    def test_without_a_template_every_target_type_is_managed(self):
        language = ResourceNode(
            id="github-tech-python",
            name="Python",
            depth=3,
            source="GitHub",
            resource_type="ProgrammingLanguage",
        )
        repo = repository_node("acme/orders-api", "orders-api")

        def reconcile(*targets: ResourceNode):
            return self.client.reconcile_cross_workspace_links(
                [CrossWorkspaceLink(self.orders, target) for target in targets],
                self.arch_ws,
                self.github_ws,
                LINK_TYPE,
                None,
                description="Threatens",
            )

        self.assertEqual(reconcile(repo, language).created, 2)
        self.assertEqual(self.links(), ["Python", "orders-api"])
        result = reconcile(repo)
        self.assertEqual((result.kept, result.deleted), (1, 1))
        self.assertEqual(self.links(), ["orders-api"])


class TestOwnerScopedTargets(ReconciliationTestCase):
    """Threat-engine links: two cloud sources in one workspace, reconciled one at a time."""

    def setUp(self):
        super().setUp()
        self.cloud_ws = self.server.create_workspace("Cloud inventory")
        self.threat = ResourceNode(
            id="iriusrisk_threat_s3",
            name="Misconfiguration",
            depth=0,
            source="IriusRiskLibrary",
            resource_type="Threat",
        )
        self.vm = ResourceNode(
            id="vm-1",
            name="vm-1",
            depth=0,
            source="Azure",
            resource_type="microsoft.compute/virtualmachines",
        )
        self.bucket = ResourceNode(
            id="bucket-1", name="bucket-1", depth=0, source="AWS", resource_type="AWS-S3-Bucket"
        )
        self.client.push_model_tree([self.threat], self.arch_ws)
        self.client.push_model_tree([self.vm], self.cloud_ws)
        self.client.push_model_tree([self.bucket], self.cloud_ws)
        self.reconcile_owned([self.vm, self.bucket], ["AWS", "Azure"])

    def reconcile_owned(self, resources: List[Any], owners: Optional[List[str]]):
        return self.client.reconcile_cross_workspace_links(
            [CrossWorkspaceLink(self.threat, resource) for resource in resources],
            self.arch_ws,
            self.cloud_ws,
            LINK_TYPE,
            None,
            description="Threatens",
            target_owners=owners,
        )

    def test_a_sync_of_one_source_leaves_the_other_sources_links_alone(self):
        # Without the owners every reference into the workspace counted as managed,
        # so syncing Azure alone deleted the links to AWS's resources.
        result = self.reconcile_owned([self.vm], ["Azure"])
        self.assertEqual((result.kept, result.deleted), (1, 0))
        self.assertEqual(self.links(), ["bucket-1", "vm-1"])

    def test_a_source_with_no_matches_left_loses_only_its_own_links(self):
        result = self.reconcile_owned([], ["Azure"])
        self.assertEqual(result.deleted, 1)
        self.assertEqual(self.links(), ["bucket-1"])

    def test_without_owners_every_link_into_the_workspace_is_reconciled(self):
        result = self.reconcile_owned([], None)
        self.assertEqual(result.deleted, 2)
        self.assertEqual(self.links(), [])

    def test_a_link_to_a_type_its_source_could_not_list_stays(self):
        def reconcile(kept: Dict[str, List[str]], folded: Sequence[str] = ()) -> LinkReconciliation:
            owners = ["AWS", "Azure"]
            link_set = LinkSet([], LINK_TYPE, "Threatens", None, (), owners, kept, folded)
            (result,) = self.client.reconcile_link_sets([link_set], self.arch_ws, self.cloud_ws)
            return result

        vms = "Microsoft.Compute/VirtualMachines"
        # Azure names its types in no set case and could not list its virtual
        # machines: the link to one stays, whatever the case, and AWS's goes.
        result = reconcile({"Azure": [vms], "AWS": ["Other"]}, ["Azure"])
        self.assertEqual((result.kept, result.deleted), (0, 1))
        self.assertEqual(self.links(), ["vm-1"])
        # For a source that names them in a set case, a type in another case
        # is another type.
        result = reconcile({"Azure": [vms]})
        self.assertEqual(result.deleted, 1)
        self.assertEqual(self.links(), [])
        # The type of another source says nothing of Azure's.
        self.reconcile_owned([self.vm], ["Azure"])
        result = reconcile({"AWS": ["microsoft.compute/virtualmachines"]}, ["AWS", "Azure"])
        self.assertEqual(result.deleted, 1)
        self.assertEqual(self.links(), [])

    def test_an_owner_that_names_its_types_in_one_case_keeps_that_case_alone(self):
        instance = ResourceNode(
            id="i-1", name="i-1", depth=0, source="AWS", resource_type="AWS::EC2::Instance"
        )
        self.client.push_model_tree([instance], self.cloud_ws)
        self.reconcile_owned([self.vm, self.bucket, instance], ["AWS", "Azure"])
        self.assertEqual(self.links(), ["bucket-1", "i-1", "vm-1"])

        def reconcile(kind: str) -> LinkReconciliation:
            link_set = LinkSet([], LINK_TYPE, "Threatens", None, (), ["AWS"], {"AWS": [kind]})
            (result,) = self.client.reconcile_link_sets([link_set], self.arch_ws, self.cloud_ws)
            return result

        # AWS, which folds no case, could not list its instances: the link to
        # one stays, and the bucket's goes.
        result = reconcile("AWS::EC2::Instance")
        self.assertEqual((result.kept, result.deleted), (0, 1))
        self.assertEqual(self.links(), ["i-1", "vm-1"])
        # The type in another case is another type: the instance's link goes.
        result = reconcile("aws::ec2::instance")
        self.assertEqual(result.deleted, 1)
        self.assertEqual(self.links(), ["vm-1"])


class TestManagerWiring(ConfigSandbox):
    def setUp(self):
        super().setUp()
        Config.ARCHITECTURE_REPOSITORY_REFERENCE_TYPE = LINK_TYPE
        flags = FakeFlags(**{FF_FEATURE_ARCHITECTURE_REPOSITORY_LINKS: True})
        self.manager = bare_manager(flags=flags)
        self.manager.state.log = MagicMock()
        self.architecture = ArchitectureAsCodeConnector("x", "ws-arch")
        element = ResourceNode(id="aac-orders", name="Orders", depth=0, source="ArchitectureAsCode")
        self.architecture.last_repository_links = [
            (element, "acme/orders-api"),
            (element, "other-org/tool"),
        ]
        self.github = GitHubConnector(MagicMock(), "acme")
        Config.GITHUB_ARDOQ_WORKSPACE_ID = "ws-gh"
        self.manager.state.connectors = [self.architecture, self.github]

    def test_links_in_the_synced_organisation_are_reconciled(self):
        reconcile_links([LINK_STEPS_BY_NAME["repository"]], self.manager.trees.run)
        links, source_ws, target_ws, ref_type, _ = as_mock(
            self.manager.state.ardoq.reconcile_cross_workspace_links
        ).call_args.args
        self.assertEqual([link.target.name for link in links], ["orders-api"])
        self.assertEqual((source_ws, target_ws, ref_type), ("ws-arch", "ws-gh", LINK_TYPE))

    def test_off_by_default(self):
        self.manager.state.flags = FakeFlags()
        reconcile_links([LINK_STEPS_BY_NAME["repository"]], self.manager.trees.run)
        as_mock(self.manager.state.ardoq.reconcile_cross_workspace_links).assert_not_called()

    def test_needs_a_dedicated_reference_type(self):
        Config.ARCHITECTURE_REPOSITORY_REFERENCE_TYPE = None
        reconcile_links([LINK_STEPS_BY_NAME["repository"]], self.manager.trees.run)
        as_mock(self.manager.state.ardoq.reconcile_cross_workspace_links).assert_not_called()
        self.assertIn(
            "ARCHITECTURE_REPOSITORY_REFERENCE_TYPE",
            as_mock(self.manager.state.log.warning).call_args.args,
        )

    def test_repositories_outside_the_organisation_are_warned_about(self):
        reconcile_links([LINK_STEPS_BY_NAME["repository"]], self.manager.trees.run)
        self.assertIn("other-org/tool", as_mock(self.manager.state.log.warning).call_args.args)

    def test_failures_never_fail_the_run(self):
        reconcile = as_mock(self.manager.state.ardoq.reconcile_cross_workspace_links)
        reconcile.side_effect = RuntimeError("down")

        reconcile_links([LINK_STEPS_BY_NAME["repository"]], self.manager.trees.run)
        as_mock(self.manager.state.log.error).assert_called_once()


class TestThreatModelDeclarations(ConfigSandbox):
    def parse(self, references: List[Any]):
        return ArchitectureAsCodeConnector("x", "ws").parse_manifest(
            {
                "schemaVersion": 2,
                "components": [
                    {
                        "id": "orders",
                        "name": "Orders",
                        "type": "Application",
                        "threatModelComponents": references,
                    }
                ],
            }
        )

    def test_references_are_parsed(self):
        parsed = self.parse([{"project": "badger-app", "component": "user-db"}])
        self.assertEqual(parsed.threat_model_components["orders"], (("badger-app", "user-db"),))

    def test_invalid_references_are_rejected(self):
        for references, message in (
            ([], "list of 1-50"),
            ([{"project": "badger-app"}], "exactly project and component"),
            ([{"project": "badger app", "component": "db"}], "referenceId"),
            ([{"project": "p", "component": "c"}] * 2, "duplicates"),
        ):
            with (
                self.subTest(references=references),
                self.assertRaisesRegex(ArchitectureManifestError, message),
            ):
                self.parse(references)


class TestKnownUnresolvedBlocksDeletion(ReconciliationTestCase):
    def test_a_declaration_the_caller_could_not_resolve_keeps_existing_links(self):
        self.reconcile("orders-api")
        result = self.client.reconcile_cross_workspace_links(
            [],
            self.arch_ws,
            self.github_ws,
            LINK_TYPE,
            repository_node("acme/template", "template"),
            known_unresolved=["Orders -> badger-app/user-db (not in IriusRisk)"],
        )
        self.assertEqual(result.deleted, 0)
        self.assertEqual(self.links(), ["orders-api"])

    def test_the_description_names_the_relationship(self):
        self.client.reconcile_cross_workspace_links(
            [CrossWorkspaceLink(self.orders, repository_node("acme/orders-api", "orders-api"))],
            self.arch_ws,
            self.github_ws,
            LINK_TYPE,
            repository_node("acme/template", "template"),
            description="Threat-modelled by",
        )
        created = [r for r in self.server.references_in(self.arch_ws) if r.get("type") == LINK_TYPE]
        self.assertEqual(created[0]["description"], "Threat-modelled by")


class TestSeveralLinkTypesInOnePass(ReconciliationTestCase):
    """Several reference types between two workspaces cost one read and one batch."""

    SECOND_TYPE = 9

    def sets(self, first: Sequence[str], second: Sequence[str]) -> List[LinkSet]:
        template = repository_node("acme/template", "template")

        def links(names: Sequence[str]) -> List[CrossWorkspaceLink]:
            return [
                CrossWorkspaceLink(self.orders, repository_node(f"acme/{name}", name))
                for name in names
            ]

        return [
            LinkSet(links(first), LINK_TYPE, "Implemented by repository", template),
            LinkSet(links(second), self.SECOND_TYPE, "Documented in", template),
        ]

    def typed(self, reference_type: int) -> List[str]:
        names = {str(c["_id"]): c["name"] for c in self.server.components_in(self.github_ws)}
        return sorted(
            names[str(r["target"])]
            for r in self.server.references_in(self.arch_ws)
            if r.get("type") == reference_type
        )

    def test_every_set_is_reconciled_as_on_its_own_in_one_batch(self):
        before = len(self.server.batch_requests)
        with patch.object(
            self.client, "_fetch_paginated", wraps=self.client._fetch_paginated
        ) as read:
            first, second = self.client.reconcile_link_sets(
                self.sets(["orders-api"], ["orders-api", "python"]), self.arch_ws, self.github_ws
            )
        self.assertEqual((first.created, second.created), (1, 2))
        self.assertEqual(len(self.server.batch_requests), before + 1)
        reads = [call.args[:2] for call in read.call_args_list]
        self.assertEqual(reads.count(("references", self.arch_ws)), 1)
        self.assertEqual(self.typed(LINK_TYPE), ["orders-api"])
        self.assertEqual(self.typed(self.SECOND_TYPE), ["orders-api", "python"])

    def test_a_kept_record_keeps_only_the_stale_links_of_its_set(self):
        """Nothing is unresolved for it (ADR 0085)."""
        self.client.reconcile_link_sets(
            self.sets(["orders-api"], ["orders-api", "python"]), self.arch_ws, self.github_ws
        )
        held, whole = self.sets([], ["python"])
        first, second = self.client.reconcile_link_sets(
            [replace(held, kept_records=2), whole], self.arch_ws, self.github_ws
        )
        self.assertEqual(self.typed(LINK_TYPE), ["orders-api"])
        self.assertEqual((first.deleted, first.unresolved), (0, []))
        self.assertEqual(second.deleted, 1)

    def test_an_unresolved_link_of_one_set_keeps_only_that_sets_stale_links(self):
        self.client.reconcile_link_sets(
            self.sets(["orders-api"], ["orders-api", "python"]), self.arch_ws, self.github_ws
        )
        first, second = self.client.reconcile_link_sets(
            self.sets(["missing"], ["python"]), self.arch_ws, self.github_ws
        )
        self.assertEqual((first.deleted, len(first.unresolved)), (0, 1))
        self.assertEqual((second.deleted, second.unresolved), (1, []))
        self.assertEqual(self.typed(LINK_TYPE), ["orders-api"])
        self.assertEqual(self.typed(self.SECOND_TYPE), ["python"])


class TestSeveralTargetWorkspacesInOnePass(ReconciliationTestCase):
    """The links one workspace holds to several others cost one read of its
    references and one batch, where a pass for each target read them again after
    the batch of the target before it."""

    RUNTIME_TYPE = 9

    def setUp(self):
        super().setUp()
        self.cloud_ws = self.server.create_workspace("Cloud")
        self.bucket = ResourceNode(
            id="aws-bucket-1", name="bucket-1", depth=0, source="AWS", resource_type="Bucket"
        )
        self.client.push_model_tree([self.bucket], self.cloud_ws)

    def targets(self, repository: str, resource: ResourceNode) -> List[LinkTarget]:
        repositories = LinkSet(
            [CrossWorkspaceLink(self.orders, repository_node(f"acme/{repository}", repository))],
            LINK_TYPE,
            "Implemented by repository",
            repository_node("acme/template", "template"),
        )
        resources = LinkSet(
            [CrossWorkspaceLink(self.orders, resource)],
            self.RUNTIME_TYPE,
            "Realized by runtime resource",
        )
        return [(self.github_ws, [repositories]), (self.cloud_ws, [resources])]

    def held(self) -> List[Tuple[int, str]]:
        names = {
            str(c["_id"]): c["name"]
            for workspace in (self.github_ws, self.cloud_ws)
            for c in self.server.components_in(workspace)
        }
        return sorted(
            (int(r["type"]), names[str(r["target"])])
            for r in self.server.references_in(self.arch_ws)
            if r.get("type") in (LINK_TYPE, self.RUNTIME_TYPE)
        )

    def test_the_source_workspace_is_read_once_and_written_in_one_batch(self):
        before = len(self.server.batch_requests)
        with patch.object(
            self.client, "_fetch_paginated", wraps=self.client._fetch_paginated
        ) as read:
            (repositories,), (resources,) = self.client.reconcile_link_targets(
                self.arch_ws, self.targets("orders-api", self.bucket)
            )
        self.assertEqual((repositories.created, resources.created), (1, 1))
        self.assertEqual(len(self.server.batch_requests), before + 1)
        reads = [call.args[:2] for call in read.call_args_list]
        self.assertEqual(reads.count(("references", self.arch_ws)), 1)
        self.assertEqual(reads.count(("components", self.arch_ws)), 1)
        self.assertEqual(self.held(), [(LINK_TYPE, "orders-api"), (self.RUNTIME_TYPE, "bucket-1")])

    def test_an_unresolved_link_to_one_workspace_keeps_only_its_stale_links(self):
        self.client.reconcile_link_targets(self.arch_ws, self.targets("orders-api", self.bucket))
        gone = replace(self.bucket, id="aws-bucket-9", name="bucket-9")
        (repositories,), (resources,) = self.client.reconcile_link_targets(
            self.arch_ws, self.targets("python", gone)
        )
        self.assertEqual((repositories.created, repositories.deleted), (1, 1))
        self.assertEqual((resources.deleted, len(resources.unresolved)), (0, 1))
        self.assertEqual(self.held(), [(LINK_TYPE, "python"), (self.RUNTIME_TYPE, "bucket-1")])

    def unreadable_cloud(self) -> Any:
        fetch = self.client._fetch_paginated

        def read(collection: str, workspace: str, *rest: Any) -> Any:
            if workspace == self.cloud_ws:
                raise APIError("cloud workspace is down")
            return fetch(collection, workspace, *rest)

        return patch.object(self.client, "_fetch_paginated", side_effect=read)

    def test_a_target_that_cannot_be_read_costs_the_others_nothing(self):
        self.client.reconcile_link_targets(self.arch_ws, self.targets("orders-api", self.bucket))
        # A write to the cloud workspace: what was read of it is no longer kept.
        self.client.push_model_tree([self.bucket], self.cloud_ws)
        with (
            self.unreadable_cloud() as read,
            self.assertLogs("ardoq_sync.sync.client.ArdoqClient", "ERROR") as logs,
            self.assertRaises(APIError),
        ):
            self.client.reconcile_link_targets(self.arch_ws, self.targets("python", self.bucket))
        self.assertIn("were not reconciled", logs.records[0].getMessage())
        # The readable workspace was written before the pass failed, the link to
        # the one that was down stands, and nothing was read twice.
        self.assertEqual(self.held(), [(LINK_TYPE, "python"), (self.RUNTIME_TYPE, "bucket-1")])
        reads = [call.args[:2] for call in read.call_args_list]
        self.assertEqual(reads.count(("references", self.arch_ws)), 1)

    def test_a_secondary_environment_with_an_unread_target_is_not_in_sync(self):
        # Returned as a whole pass, it was recorded as a push that succeeded: no
        # retry, no drift, and an environment the read model called in sync.
        Config.ARDOQ_ENVIRONMENTS = {
            4: {"url": "https://prod.example.com", "token": "t1", "org_label": "prod"},
            3: {"url": "https://uat.example.com", "token": "t2", "org_label": "uat"},
        }
        prod, uat = MagicMock(), MagicMock()
        prod.reconcile_link_targets.return_value = [[LinkReconciliation(created=1)]]
        uat.reconcile_link_targets.side_effect = APIError("cloud workspace is down")
        with (
            patch("ardoq_sync.sync.multi_client.ArdoqClient", side_effect=[prod, uat]),
            patch("ardoq_sync.sync.multi_client.time.sleep"),
        ):
            multi = ArdoqMultiClient(FakeFlags())
            with self.assertLogs("ardoq_sync.sync.multi_client", "WARNING"):
                multi.reconcile_link_targets(self.arch_ws, self.targets("python", self.bucket))
        self.assertGreater(uat.reconcile_link_targets.call_count, 1)
        statuses = {status.env_id: status for status in multi.environment_statuses()}
        self.assertTrue(statuses[3].drifted)
        self.assertFalse(statuses[4].drifted)

    def test_a_lone_target_that_cannot_be_read_raises(self):
        with (
            self.unreadable_cloud(),
            self.assertLogs("ardoq_sync.sync.client.ArdoqClient", "ERROR"),
            self.assertRaises(APIError),
        ):
            self.client.reconcile_link_targets(
                self.arch_ws, self.targets("orders-api", self.bucket)[1:]
            )

    def test_no_target_writes_nothing(self):
        before = len(self.server.batch_requests)
        self.assertEqual(self.client.reconcile_link_targets(self.arch_ws, []), [])
        self.assertEqual(len(self.server.batch_requests), before)

    def test_every_environment_reconciles_every_target_and_the_primary_answers(self):
        Config.ARDOQ_ENVIRONMENTS = {
            4: {"url": "https://prod.example.com", "token": "t1", "org_label": "prod"},
            3: {"url": "https://uat.example.com", "token": "t2", "org_label": "uat"},
        }
        prod, uat = MagicMock(), MagicMock()
        prod.reconcile_link_targets.return_value = [[LinkReconciliation(created=1)]]
        with patch("ardoq_sync.sync.multi_client.ArdoqClient", side_effect=[prod, uat]):
            multi = ArdoqMultiClient(FakeFlags())
        targets = self.targets("orders-api", self.bucket)
        ((result,),) = multi.reconcile_link_targets(self.arch_ws, targets)
        self.assertEqual(result.created, 1)
        uat.reconcile_link_targets.assert_called_once_with(self.arch_ws, targets)


class TestThreatModelManagerWiring(ConfigSandbox):
    def setUp(self):
        super().setUp()
        from ardoq_sync.connectors.iriusrisk import IriusRiskConnector
        from ardoq_sync.utils.flag_keys import FF_FEATURE_ARCHITECTURE_THREAT_MODEL_LINKS

        Config.ARCHITECTURE_THREAT_MODEL_REFERENCE_TYPE = 9
        Config.IRIUSRISK_ARDOQ_WORKSPACE_ID = "ws-irius"
        flags = FakeFlags(**{FF_FEATURE_ARCHITECTURE_THREAT_MODEL_LINKS: True})
        self.manager = bare_manager(flags=flags)
        self.manager.state.log = MagicMock()
        as_mock(
            self.manager.state.ardoq.reconcile_cross_workspace_links
        ).side_effect = echo_known_unresolved
        architecture = ArchitectureAsCodeConnector("x", "ws-arch")
        element = ResourceNode(id="aac-orders", name="Orders", depth=0, source="ArchitectureAsCode")
        architecture.last_threat_model_links = [
            (element, ("badger-app", "user-db")),
            (element, ("badger-app", "missing")),
        ]
        iriusrisk = IriusRiskConnector("https://irius.example.com", "tok", session=MagicMock())
        self.component = ResourceNode(
            id="iriusrisk-component-c1", name="User Database (Badger)", depth=1, source="IriusRisk"
        )
        iriusrisk.last_component_index = {("badger-app", "user-db"): self.component}
        self.manager.state.connectors = [architecture, iriusrisk]

    def test_found_components_are_linked_and_missing_ones_block_deletion(self):
        reconcile_links([LINK_STEPS_BY_NAME["threat_model"]], self.manager.trees.run)
        call = as_mock(self.manager.state.ardoq.reconcile_cross_workspace_links).call_args
        links, source_ws, target_ws, ref_type, _ = call.args
        self.assertEqual([link.target for link in links], [self.component])
        self.assertEqual((source_ws, target_ws, ref_type), ("ws-arch", "ws-irius", 9))
        self.assertEqual(call.kwargs["description"], "Threat-modelled by")
        self.assertEqual(len(call.kwargs["known_unresolved"]), 1)
        self.assertIn("badger-app/missing", call.kwargs["known_unresolved"][0])
        # Counted for the run's data quality evidence.
        self.assertEqual(self.manager.state.unresolved_links, 1)

    def test_off_without_its_own_reference_type(self):
        Config.ARCHITECTURE_THREAT_MODEL_REFERENCE_TYPE = None
        reconcile_links([LINK_STEPS_BY_NAME["threat_model"]], self.manager.trees.run)
        as_mock(self.manager.state.ardoq.reconcile_cross_workspace_links).assert_not_called()
        self.assertEqual(self.manager.state.unresolved_links, 0)


if __name__ == "__main__":
    unittest.main()
