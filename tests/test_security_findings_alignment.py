"""Cloud security findings through the aligner, the run and the blueprint (ADR 0048).

A stamped tree is pushed through the real aligner against a workspace that
keeps what it is given, so what a findings service that stops answering, a
finding that closes and a resource that goes do to the components in Ardoq is
seen, not assumed.
"""

import json
import logging
import os
import shutil
import tempfile
import unittest
from datetime import date, datetime, timedelta, timezone
from typing import Any, Collection, Dict, List, Mapping, Optional, Sequence, Set, Tuple
from unittest.mock import patch

from _testsupport import ConfigSandbox, FakeFlags, as_mock, every_gated_flag_on, make_node
from test_manager import TreeStub, bare_manager

from ardoq_sync.architecture.ardoq_blueprint import build_blueprint, requirement_for
from ardoq_sync.architecture.ardoq_use_cases import expected_report_names
from ardoq_sync.architecture.scorecard import packaged_rule_book
from ardoq_sync.canonical.bronze_silver import PreparedBatch, prepare_batch
from ardoq_sync.canonical.classification import SECURITY_FINDING_TYPE
from ardoq_sync.config import Config
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.registries import RegistryManager
from ardoq_sync.security_findings import catalog
from ardoq_sync.security_findings.attach import FindingsReader, findings_read_whole, with_findings
from ardoq_sync.security_findings.model import (
    load_mappings,
    mapped_part,
    parse_mappings,
    stamp_findings,
)
from ardoq_sync.security_findings.readers import AwsHubs, FindingsUnavailable
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.sync.aligner import ModelAligner
from ardoq_sync.sync.ardoq_readiness import products_switched_on
from ardoq_sync.sync.calm_identity import Rename
from ardoq_sync.sync.client import ArdoqClient, node_owner, owner_of
from ardoq_sync.sync.cut_name_rename import RenameJournal
from ardoq_sync.sync.gated_defaults import GATED_DEFAULTS, ardoq_settings
from ardoq_sync.sync.link_authorship import StoodFor
from ardoq_sync.sync.manager import SyncManager
from ardoq_sync.sync.mapper import ArdoqModelMapper
from ardoq_sync.sync.multi_client import ArdoqMultiClient
from ardoq_sync.sync.run_records import score_nodes
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.flag_keys import FF_FEATURE_CLOUD_SECURITY_FINDINGS

LOG = logging.getLogger("tests.security_findings_alignment")
ON = FakeFlags(**{FF_FEATURE_CLOUD_SECURITY_FINDINGS: True})
START = datetime(2026, 12, 18, tzinfo=timezone.utc)
OWNER = "AWS security findings"
SEC10 = next(rule for rule in packaged_rule_book().rules if rule.id == "SEC-10")
CLOUDS = ("azure", "aws", "gcp", "oci")


def tree(buckets: int = 10) -> List[ResourceNode]:
    nodes = [
        make_node("aws-us-east-1", "AWS (us-east-1)", 0, "AWS", resource_type="AWSAccount"),
        make_node(
            "type",
            "AWS-S3-Bucket",
            1,
            "AWS",
            parent_id="aws-us-east-1",
            resource_type="AWS-S3-Bucket",
        ),
    ]
    nodes += [
        make_node(
            f"b{n}",
            f"bucket-{n}",
            2,
            "AWS",
            parent_id="type",
            resource_type="AWS-S3-Bucket",
            extra_fields={"identifier": f"bucket-{n}"},
        )
        for n in range(buckets)
    ]
    return nodes


def findings(buckets: int = 10, each: int = 2) -> List[object]:
    return [
        {
            "Id": f"f-{n}-{control}",
            "Title": "never the name",
            "GeneratorId": f"control-{control}",
            "Severity": {"Label": "HIGH"},
            "Workflow": {"Status": "NEW"},
            "RecordState": "ACTIVE",
            "Resources": [{"Id": f"arn:aws:s3:::bucket-{n}"}],
        }
        for n in range(buckets)
        for control in range(each)
    ]


def refused(mapping: Any) -> List[object]:
    raise FindingsUnavailable("AccessDeniedException")


def stamped(records: Any, buckets: int = 10, flags: Any = ON) -> List[ResourceNode]:
    def read(mapping: Any) -> List[object]:
        if callable(records):
            answered: Any = records(mapping)
            return list(answered)
        return list(records)

    return with_findings("aws", tree(buckets), flags, LOG, read, today=date(2026, 12, 18))


FINDING_FIELD_NAMES = frozenset(
    {
        "Finding_Age_Days",
        "Finding_Control",
        "Finding_First_Seen",
        "Finding_Last_Seen",
        "Finding_Severity",
        "Finding_Standard",
        "Finding_Status",
        "Security_Findings_Critical",
        "Security_Findings_High",
        "Security_Findings_Low",
        "Security_Findings_Medium",
        "Security_Findings_Open",
        "Security_Findings_Service",
        "Security_Findings_Status",
        "Security_Findings_Unknown",
        "Security_Findings_Unmatched",
        "Security_Highest_Severity",
        "Security_Oldest_Open_Finding_Days",
        "Security_Secure_Score_Percent",
    }
)


class Workspace:
    """An Ardoq workspace that keeps what is pushed, by name, with the provenance
    line the mapper writes, and deletes only what the named owners own."""

    host = "ardoq.test"
    place = "ardoq.test"

    def __init__(self) -> None:
        self.components: Dict[str, Dict[str, Any]] = {}
        self.deletes: List[Sequence[str]] = []
        self.marked: List[Tuple[List[str], str, Dict[str, str]]] = []
        self.fail_deletes = False
        self.down = False

    def _reach(self) -> None:
        if self.down:
            raise APIError("the environment is down")

    def fetch_components(self, workspace_id: str) -> List[Dict[str, Any]]:
        self._reach()
        return [dict(component) for component in self.components.values()]

    def push_qualified_tree(self, nodes: Sequence[ResourceNode], workspace_id: str) -> None:
        self.push_model_tree(nodes, workspace_id)

    def push_batch(
        self, operations: Sequence[Dict[str, Any]], workspace_id: str, deletion_reason: str = "sync"
    ) -> None:
        gone = {operation["match"]["where"]["_id"] for operation in operations}
        self.components = {n: c for n, c in self.components.items() if c["_id"] not in gone}

    def close(self) -> None:
        pass

    def push_model_tree(self, nodes: Sequence[ResourceNode], workspace_id: str) -> None:
        self._reach()
        ids = {node.id: node.name for node in nodes}
        for node in nodes:
            self.components[node.name] = {
                "_id": f"id:{node.name}",
                "name": node.name,
                "parent": f"id:{ids[node.parent_id]}" if node.parent_id else None,
                "fields": dict(node.extra_fields),
                "description": f"{node.description}\n\nSource: {node.source} | "
                f"Type: {node.resource_type}",
            }

    def delete_owned_components(
        self,
        workspace_id: str,
        names: Sequence[str],
        sources: Sequence[str],
        stood_for: Optional[Mapping[str, StoodFor]] = None,
    ) -> Dict[str, List[str]]:
        self._reach()
        if self.fail_deletes:
            raise RuntimeError("Ardoq said no")
        self.deletes.append(list(names))
        # The client's own rule: a component that holds one the call leaves is left.
        environment: Any = self
        return ArdoqClient.delete_owned_components(
            environment, workspace_id, names, sources, stood_for
        )

    def rename_calm_components(
        self,
        workspace_id: str,
        nodes: Sequence[ResourceNode],
        components: Optional[Sequence[Dict[str, Any]]] = None,
        journal: Optional[RenameJournal] = None,
    ) -> List[Rename]:
        return []

    def settle_renames(self, workspace_id: str, journal: RenameJournal) -> None:
        return None

    def record_places(self) -> Sequence[str]:
        return ()

    def held_as_modelled(
        self, workspace_id: str, nodes: Sequence[ResourceNode]
    ) -> List[Dict[str, Any]]:
        return self.fetch_components(workspace_id)

    def stored_forms(
        self, names: Sequence[str], workspace_id: Optional[str] = None
    ) -> Dict[str, Set[str]]:
        return {name: {name} for name in names}

    def mark_unread_components(
        self, workspace_id: str, names: Sequence[str], source: str, lines: Mapping[str, str]
    ) -> int:
        self.marked.append((list(names), source, dict(lines)))
        return 0

    def reconcile_carried_orphans(
        self,
        workspace_id: str,
        keep_names: Collection[str],
        sources: Sequence[str],
        dependants: Sequence[str] = (),
        stood_for: Optional[Mapping[str, StoodFor]] = None,
    ) -> None:
        """One environment: none missed a delete."""

    def of_findings(self) -> Set[str]:
        return {
            name
            for name, component in self.components.items()
            if owner_of(component["description"]) == OWNER
        }


class TestFindingsThroughTheAligner(unittest.TestCase):
    def setUp(self) -> None:
        self.ardoq = Workspace()
        self.aligner = ModelAligner(self.ardoq)
        self.marks: Dict[str, str] = {}
        self.day = 0

    def run_with(self, nodes: List[ResourceNode], days: int = 1) -> Dict[str, str]:
        """One run: findings read whole replace those in Ardoq, as the run decides."""
        replaced = (OWNER,) if findings_read_whole(nodes) else ()
        updated = self.aligner.align_workspace(
            "ws", nodes, "AWS", self.marks, START + timedelta(days=self.day), (), replaced
        )
        self.day += days
        assert updated is not None
        self.marks = updated
        return updated

    def test_a_finding_component_is_its_own_owner_s_not_the_cloud_s(self) -> None:
        self.run_with(stamped(findings()))
        self.assertEqual(len(self.ardoq.components), 32)
        self.assertEqual(len(self.ardoq.of_findings()), 20)
        self.assertEqual(node_owner("AWS", catalog.FINDING_TYPE), OWNER)
        self.assertEqual(node_owner("AWS", "AWS-S3-Bucket"), "AWS")
        self.assertEqual(catalog.findings_owner("Azure"), "Azure security findings")

    def test_a_service_that_stops_answering_withholds_nothing_and_removes_nothing(self) -> None:
        self.run_with(stamped(findings()))
        before = self.ardoq.of_findings()
        for _ in range(3):
            marks = self.run_with(stamped(refused))
            self.assertEqual(self.aligner.last_withheld, [])
            self.assertEqual(marks, {})
        self.assertEqual(self.ardoq.of_findings(), before)
        self.assertEqual(self.ardoq.deletes, [])
        self.assertEqual(
            self.ardoq.components["bucket-0"]["fields"]["security_findings_status"], "Not reported"
        )

    def test_the_flag_turned_off_withholds_nothing_and_removes_nothing(self) -> None:
        self.run_with(stamped(findings()))
        before = self.ardoq.of_findings()
        marks = self.run_with(stamped(findings(), flags=FakeFlags()))
        self.assertEqual((self.aligner.last_withheld, marks), ([], {}))
        self.assertEqual(self.ardoq.of_findings(), before)

    def test_a_finding_that_closed_is_deleted_in_the_run_that_reads_the_service_whole(
        self,
    ) -> None:
        self.run_with(stamped(findings()))
        still_open = findings()[2:]
        marks = self.run_with(stamped(still_open))
        self.assertEqual(marks, {})
        self.assertEqual(len(self.ardoq.of_findings()), 18)
        self.assertEqual(self.ardoq.deletes, [["control-0 on bucket-0", "control-1 on bucket-0"]])
        self.assertEqual(
            self.ardoq.components["bucket-0"]["fields"]["security_highest_severity"], "None"
        )
        self.assertEqual(
            {
                c["fields"]["finding_status"]
                for n, c in self.ardoq.components.items()
                if " on " in n
            },
            {"Open"},
        )

    def test_a_closed_finding_that_holds_a_component_that_stays_is_left_and_not_counted(
        self,
    ) -> None:
        self.run_with(stamped(findings()))
        under = self.ardoq.components["control-0 on bucket-0"]["_id"]
        self.ardoq.components["note"] = {
            "_id": "id:note",
            "name": "note",
            "parent": under,
            "description": "A person's note",
        }
        with self.assertLogs("ardoq_sync.sync.aligner.ModelAligner", level="INFO") as logs:
            self.run_with(stamped(findings()[2:]))
        # Ardoq keeps the finding a person's note hangs under: only the other
        # one is said to be deleted.
        self.assertIn(
            "deleted 1 component(s) their owner no longer reports", "\n".join(logs.output)
        )
        self.assertEqual(len(self.ardoq.of_findings()), 19)
        self.assertIn("control-0 on bucket-0", self.ardoq.of_findings())

    def test_every_finding_closing_at_once_trips_no_breaker(self) -> None:
        self.run_with(stamped(findings()))
        self.run_with(stamped([]))
        self.assertEqual(self.aligner.last_withheld, [])
        self.assertEqual(self.ardoq.of_findings(), set())
        self.assertEqual(len(self.ardoq.components), 12)

    def test_findings_never_count_among_the_cloud_s_components(self) -> None:
        # Ten buckets and two hundred findings; three buckets gone is three of
        # twelve of the cloud's own, whatever the findings add.
        self.run_with(stamped(findings(each=20)))
        self.assertEqual(len(self.ardoq.of_findings()), 200)
        fewer = stamped(findings(buckets=7, each=20), buckets=7)
        with patch.object(self.aligner, "_audit") as audit:
            self.run_with(fewer)
        self.assertEqual(self.aligner.last_withheld, ["bucket-7", "bucket-8", "bucket-9"])
        tripped = next(
            call for call in audit.log.call_args_list if call.args[0].endswith("breaker.tripped")
        )
        self.assertEqual(tripped.kwargs["previously_active"], 12)
        self.assertEqual(tripped.kwargs["newly_missing"], 3)
        # A read the breaker held back removes no finding either.
        self.assertEqual(len(self.ardoq.of_findings()), 200)
        self.assertEqual(self.ardoq.deletes, [])

    def test_a_resource_that_goes_takes_the_findings_under_it_along(self) -> None:
        self.run_with(stamped(findings(buckets=10, each=1)), days=0)
        without = lambda: stamped(refused, buckets=9)  # noqa: E731
        self.run_with(without(), days=7)
        self.assertEqual(list(self.marks), ["bucket-9"])
        self.assertIn("control-0 on bucket-9", self.ardoq.components)
        self.run_with(without())
        self.assertEqual(self.ardoq.deletes, [["bucket-9", "control-0 on bucket-9"]])
        self.assertNotIn("bucket-9", self.ardoq.components)
        self.assertNotIn("control-0 on bucket-9", self.ardoq.components)
        self.assertEqual(len(self.ardoq.of_findings()), 9)
        self.assertEqual(self.marks, {})

    def test_a_second_run_keeps_every_finding_s_name(self) -> None:
        self.run_with(stamped(findings()))
        first = set(self.ardoq.components)
        self.run_with(stamped(findings()))
        self.assertEqual(set(self.ardoq.components), first)

    def test_with_orphan_deletion_off_no_finding_is_deleted(self) -> None:
        self.run_with(stamped(findings()))
        self.aligner.align_workspace("ws", stamped([]), "AWS", None, START, (), (OWNER,))
        self.assertEqual(len(self.ardoq.of_findings()), 20)
        self.assertEqual(self.ardoq.deletes, [])

    def test_a_delete_ardoq_refuses_is_logged_and_tried_again(self) -> None:
        self.run_with(stamped(findings()))
        self.ardoq.fail_deletes = True
        with self.assertLogs("ardoq_sync.sync.aligner.ModelAligner", "ERROR"):
            self.run_with(stamped([]))
        self.assertEqual(len(self.ardoq.of_findings()), 20)
        self.ardoq.fail_deletes = False
        self.run_with(stamped([]))
        self.assertEqual(self.ardoq.of_findings(), set())

    def test_a_resource_missing_for_a_run_keeps_its_findings_through_its_grace(self) -> None:
        # One bucket of ten is missing: under the breaker, so it is marked and
        # kept. Its findings are kept with it and go when it does.
        self.run_with(stamped(findings()), days=0)
        fewer = lambda: stamped(findings(buckets=9), buckets=9)  # noqa: E731
        self.run_with(fewer(), days=1)
        self.assertEqual(self.aligner.last_withheld, [])
        self.assertEqual(list(self.marks), ["bucket-9"])
        self.assertEqual(self.ardoq.deletes, [])
        self.assertIn("control-0 on bucket-9", self.ardoq.components)
        self.assertEqual(len(self.ardoq.of_findings()), 20)
        # A finding of a bucket that was read still closes at once meanwhile.
        closing = lambda: stamped(findings(buckets=9)[2:], buckets=9)  # noqa: E731
        self.run_with(closing(), days=6)
        self.assertEqual(self.ardoq.deletes, [["control-0 on bucket-0", "control-1 on bucket-0"]])
        self.assertIn("control-1 on bucket-9", self.ardoq.components)
        self.run_with(closing())
        self.assertNotIn("bucket-9", self.ardoq.components)
        self.assertEqual(len(self.ardoq.of_findings()), 16)
        self.assertEqual(self.marks, {})

    def test_a_resource_that_comes_back_still_holds_its_findings(self) -> None:
        self.run_with(stamped(findings()))
        self.run_with(stamped(findings(buckets=9), buckets=9))
        self.run_with(stamped(findings()))
        self.assertEqual(self.marks, {})
        self.assertEqual(self.ardoq.deletes, [])
        self.assertEqual(len(self.ardoq.of_findings()), 20)

    def test_a_finding_under_a_resource_that_was_not_heard_is_left(self) -> None:
        # One read answers for part of a cloud (an Azure subscription that holds
        # no assessment): what Ardoq holds under the rest is not that read's to close.
        self.run_with(stamped(findings()))
        nodes = stamped(findings()[2:])
        unheard = next(node for node in nodes if node.name == "bucket-0")
        unheard.extra_fields["security_findings_status"] = "Not reported"
        self.run_with(nodes)
        self.assertEqual(self.ardoq.deletes, [])
        self.assertEqual(len(self.ardoq.of_findings()), 20)

    def test_whole_is_said_only_by_a_tree_that_reported(self) -> None:
        self.assertTrue(findings_read_whole(stamped([])))
        self.assertFalse(findings_read_whole(stamped(refused)))
        self.assertFalse(findings_read_whole(tree()))


EAST, WEST = "us-east-2", "us-west-2"
ROLE = "arn:aws:iam::111122223333:role/deployer"


def queue(region: str) -> str:
    return f"arn:aws:sqs:{region}:111122223333:orders"


def regional_tree() -> List[ResourceNode]:
    """A queue in each of two regions and a role no region owns."""
    nodes = [make_node("aws", "AWS", 0, "AWS", resource_type="AWSAccount")]
    for name, arn, region in (
        ("queue-east", queue(EAST), EAST),
        ("queue-west", queue(WEST), WEST),
        ("role", ROLE, EAST),
    ):
        nodes.append(
            make_node(
                name,
                name,
                1,
                "AWS",
                parent_id="aws",
                resource_type="AWS-SQS-Queue" if "queue" in name else "AWS-IAM-Role",
                extra_fields={"identifier": name, "region": region, "properties": {"Arn": arn}},
            )
        )
    return nodes


def hub_finding(arn: str, control: str, home: str) -> Dict[str, Any]:
    return {
        "Id": f"arn:aws:securityhub:{home}:111122223333:finding/{control}",
        "Title": "never the name",
        "GeneratorId": control,
        "Severity": {"Label": "CRITICAL"},
        "Workflow": {"Status": "NEW"},
        "RecordState": "ACTIVE",
        "Resources": [{"Id": arn}],
    }


class Hub:
    """One region's Security Hub: its open findings, or the error it answers."""

    def __init__(self, answer: Any) -> None:
        self.answer = answer

    def get_findings(self, **request: Any) -> Any:
        if isinstance(self.answer, Exception):
            raise self.answer
        return {"Findings": list(self.answer)}


class NoHub(Exception):
    """The error of a region whose hub is not there, by the shape that is read."""

    def __init__(self) -> None:
        super().__init__("not subscribed")
        self.response = {
            "Error": {"Code": "InvalidAccessException"},
            "ResponseMetadata": {"HTTPStatusCode": 401},
        }


class TestAwsRegionsThroughTheAligner(unittest.TestCase):
    """What the aligner deletes when the hub of one region goes, or a finding
    closes: nothing, until a run reads every region whole. Any region's hub
    can hold a finding on any resource, so a finding a partial read lacks is
    not known to be closed."""

    def setUp(self) -> None:
        self.ardoq = Workspace()
        self.aligner = ModelAligner(self.ardoq)
        self.marks: Dict[str, str] = {}
        self.day = 0
        self.east_open = hub_finding(queue(EAST), "east-control", EAST)
        self.west_open = hub_finding(queue(WEST), "west-control", WEST)
        self.role_open = hub_finding(ROLE, "role-control", WEST)

    def run_with(self, east: Any, west: Any) -> List[ResourceNode]:
        """One run, as the AWS connector and the sync make it."""
        hubs = AwsHubs({EAST: Hub(east), WEST: Hub(west)})
        nodes = with_findings(
            "aws",
            regional_tree(),
            ON,
            LOG,
            hubs.records,
            today=date(2026, 12, 18),
            reader=FindingsReader(),
            read_regions=hubs.heard,
        )
        replaced = (OWNER,) if findings_read_whole(nodes) else ()
        updated: Optional[Dict[str, str]] = self.aligner.align_workspace(
            "ws", nodes, "AWS", self.marks, START + timedelta(days=self.day), (), replaced
        )
        self.day += 1
        assert updated is not None
        self.marks = updated
        return nodes

    def fields(self, name: str) -> Dict[str, Any]:
        held: Dict[str, Any] = self.ardoq.components[name]["fields"]
        return held

    def status(self, name: str) -> object:
        return self.fields(name)["security_findings_status"]

    def test_a_region_that_goes_off_keeps_the_findings_it_reported(self) -> None:
        everything = {
            "east-control on queue-east",
            "west-control on queue-west",
            "role-control on role",
        }
        self.run_with([self.east_open], [self.west_open, self.role_open])
        self.assertEqual(self.ardoq.of_findings(), everything)
        for _ in range(2):
            self.run_with([self.east_open], NoHub())
            self.assertEqual(self.ardoq.deletes, [])
            self.assertEqual(self.ardoq.of_findings(), everything)
            self.assertEqual(self.marks, {})
        self.assertEqual(self.status("queue-west"), "Service not enabled")
        self.assertEqual(self.status("queue-east"), "Partly reported")
        # The role's finding was the west hub's: nothing read speaks for it.
        self.assertEqual(self.status("role"), "Service not enabled")
        self.assertNotIn("security_highest_severity", self.fields("role"))
        # The region comes back without them: now they are closed.
        self.run_with([self.east_open], [])
        self.assertEqual(
            self.ardoq.deletes, [["role-control on role", "west-control on queue-west"]]
        )
        self.assertEqual(self.ardoq.of_findings(), {"east-control on queue-east"})

    def test_a_finding_that_closes_with_every_region_read_whole_is_deleted(self) -> None:
        self.run_with([self.east_open], [self.west_open, self.role_open])
        self.run_with([self.east_open], [self.role_open])
        self.assertEqual(self.ardoq.deletes, [["west-control on queue-west"]])
        self.assertEqual(self.fields("queue-west")["security_highest_severity"], "None")
        self.assertEqual(self.status("queue-west"), "Reported")

    def test_a_finding_held_by_another_region_s_hub_outlives_that_hub(self) -> None:
        # The east hub alone holds a finding on the west queue. When the east
        # hub goes, the west hub's empty answer does not close it.
        across = hub_finding(queue(WEST), "across-control", EAST)
        self.run_with([across], [])
        self.assertEqual(self.status("queue-west"), "Reported")
        nodes = self.run_with(NoHub(), [])
        self.assertEqual(self.ardoq.deletes, [])
        self.assertEqual(self.ardoq.of_findings(), {"across-control on queue-west"})
        west = next(node for node in nodes if node.name == "queue-west")
        # Its own region answered, with nothing: partial, and no clean bill.
        self.assertEqual(west.extra_fields["security_findings_status"], "Partly reported")
        self.assertIsNone(SEC10.judge(west))
        self.assertFalse(findings_read_whole(nodes))

    def test_nothing_closes_while_a_region_is_off(self) -> None:
        self.run_with([self.east_open], [self.west_open])
        self.run_with([], NoHub())
        self.assertEqual(self.ardoq.deletes, [])
        self.assertEqual(len(self.ardoq.of_findings()), 2)
        self.assertEqual(self.status("queue-east"), "Partly reported")
        # Every region read whole again: what closed meanwhile goes.
        self.run_with([], [self.west_open])
        self.assertEqual(self.ardoq.deletes, [["east-control on queue-east"]])

    def test_a_region_that_does_not_answer_deletes_nothing(self) -> None:
        self.run_with([self.east_open], [self.west_open])
        self.run_with([], TimeoutError("timed out"))
        self.assertEqual(self.ardoq.deletes, [])
        self.assertEqual(len(self.ardoq.of_findings()), 2)
        self.assertEqual(self.status("queue-east"), "Not reported")


class TestAnEnvironmentThatMissedDeletesCatchesUp(ConfigSandbox):
    """Two Ardoq environments, the second unreachable for a while: when it is
    reached again it holds what the first no longer does."""

    def setUp(self) -> None:
        super().setUp()
        Config.ARDOQ_ENVIRONMENTS = {
            4: {"url": "https://prod.example.com", "token": "t1", "org_label": "prod"},
            3: {"url": "https://uat.example.com", "token": "t2", "org_label": "uat"},
        }
        patcher = patch("ardoq_sync.sync.multi_client.time.sleep")
        patcher.start()
        self.addCleanup(patcher.stop)
        self.prod, self.uat = Workspace(), Workspace()
        self.marks: Dict[str, str] = {}
        self.day = 0

    def run_with(self, nodes: List[ResourceNode], days: int = 1, drifted: bool = False) -> None:
        """One run, with a multi-client of its own as every run has."""
        with patch("ardoq_sync.sync.multi_client.ArdoqClient", side_effect=[self.prod, self.uat]):
            multi = ArdoqMultiClient(FakeFlags())
        if drifted:
            multi.carry_drift([3])
        replaced = (OWNER,) if findings_read_whole(nodes) else ()
        updated = ModelAligner(multi).align_workspace(
            "ws", nodes, "AWS", self.marks, START + timedelta(days=self.day), (), replaced
        )
        assert updated is not None
        self.marks = updated
        self.day += days
        self.left_drifted = multi.drifted_environments(full_run=True)

    def test_a_finding_that_closed_while_it_was_away_is_deleted_there_too(self) -> None:
        self.run_with(stamped(findings()))
        self.assertEqual(self.uat.of_findings(), self.prod.of_findings())
        self.uat.down = True
        with self.assertLogs("ardoq_sync.sync.multi_client.ArdoqMultiClient", "WARNING"):
            self.run_with(stamped(findings()[2:]))
        self.assertEqual(self.left_drifted, [3])
        self.assertEqual(len(self.prod.of_findings()), 18)
        self.assertEqual(len(self.uat.of_findings()), 20)
        self.uat.down = False
        # The first environment has nothing left to delete; the second still does.
        self.run_with(stamped(findings()[2:]), drifted=True)
        self.assertEqual(self.uat.of_findings(), self.prod.of_findings())
        self.assertEqual(self.uat.deletes, [["control-0 on bucket-0", "control-1 on bucket-0"]])
        self.assertEqual(self.left_drifted, [])

    def test_a_resource_deleted_while_it_was_away_goes_there_with_its_findings(self) -> None:
        self.run_with(stamped(findings()), days=0)
        self.uat.down = True
        fewer = lambda: stamped(refused, buckets=9)  # noqa: E731
        with self.assertLogs("ardoq_sync.sync.multi_client.ArdoqMultiClient", "WARNING"):
            self.run_with(fewer(), days=7)
            self.run_with(fewer())
        self.assertNotIn("bucket-9", self.prod.components)
        self.assertIn("bucket-9", self.uat.components)
        self.uat.down = False
        # The findings service still refuses: nothing says a finding closed, and
        # the resource is deleted with the findings that would keep it there.
        self.run_with(fewer(), drifted=True)
        self.assertNotIn("bucket-9", self.uat.components)
        self.assertEqual(set(self.uat.components), set(self.prod.components))
        self.assertEqual(
            self.uat.deletes,
            [["bucket-9", "control-0 on bucket-9", "control-1 on bucket-9"]],
        )
        self.assertEqual(len(self.uat.of_findings()), 18)
        self.assertEqual(self.left_drifted, [])

    def test_a_service_that_stopped_answering_removes_no_finding_there(self) -> None:
        self.run_with(stamped(findings()))
        self.run_with(stamped(refused), drifted=True)
        self.assertEqual(len(self.uat.of_findings()), 20)
        self.assertEqual(self.uat.deletes, [])

    def test_a_finding_under_a_resource_in_its_grace_is_kept_there(self) -> None:
        self.run_with(stamped(findings()))
        self.run_with(stamped(findings(buckets=9), buckets=9), drifted=True)
        self.assertEqual(len(self.uat.of_findings()), 20)
        self.assertEqual(self.uat.deletes, [])


class TestFindingsInTheBronzeCopy(ConfigSandbox):
    """What a run hands the Bronze copy and the canonical model, written by the
    real store and split by the real cleansing step."""

    def _handed_over(self, nodes: List[ResourceNode]) -> List[Dict[str, Any]]:
        mgr: SyncManager = bare_manager([TreeStub(nodes, "AWS", workspace="ws-aws")])
        as_mock(mgr.state.store.load_state).return_value = {}
        with patch("ardoq_sync.sync.manager_trees.ModelAligner") as aligner_cls:
            aligner_cls.return_value.align_workspace.return_value = {}
            aligner_cls.return_value.last_withheld = []
            aligner_cls.return_value.last_spared = []
            mgr.run()
        name, records = as_mock(mgr.state.store.write_source_raw).call_args.args
        self.assertEqual(name, "AWS_tree")
        return list(records)

    def _raw_file(self, records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, base, ignore_errors=True)
        DatabricksStore(base, os.path.join(base, "state.json")).write_source_raw(
            "AWS_tree", records
        )
        # The store folds a source's name to lowercase for its file's name.
        name = f"{DatabricksStore.safe_name('AWS_tree')}_raw.json"
        with open(os.path.join(base, name), encoding="utf-8") as handle:
            written: List[Dict[str, Any]] = json.load(handle)
        return written

    def _batch(self, records: List[Dict[str, Any]]) -> PreparedBatch:
        batch = prepare_batch("aws", "20261218T000000Z-0123abcd", records, START)
        self.addCleanup(batch.close)
        return batch

    def test_a_run_with_findings_writes_each_one_with_the_fields_that_are_read(self) -> None:
        records = self._handed_over(stamped(findings(buckets=2, each=2), buckets=2))
        raw = [r for r in self._raw_file(records) if r["resource_type"] == catalog.FINDING_TYPE]
        self.assertEqual(len(raw), 4)
        first = next(r for r in raw if r["name"] == "control-0 on bucket-0")
        self.assertEqual(first["parent_id"], "b0")
        self.assertEqual(first["source"], "AWS")
        as_read = next(
            n for n in stamped(findings(buckets=2, each=2), buckets=2) if n.id == first["id"]
        )
        self.assertEqual(first["extra_fields"], as_read.extra_fields)
        self.assertEqual(
            {name: first["extra_fields"].get(name) for name in catalog.FINDING_ATTRIBUTES},
            {
                "finding_severity": "High",
                "finding_status": "Open",
                "finding_standard": None,
                "finding_control": "control-0",
                "finding_first_seen": None,
                "finding_last_seen": None,
                "finding_age_days": None,
                "security_findings_service": "AWS Security Hub",
            },
        )
        batch = self._batch(records)
        self.assertEqual(batch.quarantined_by_reason(), {})
        self.assertEqual(len(list(batch.bronze)), len(records))
        rows = [r for r in batch.clean if r["entity_type"] == SECURITY_FINDING_TYPE]
        self.assertEqual(len(rows), 4)
        row = next(r for r in rows if r["natural_name"] == "control-0 on bucket-0")
        self.assertEqual(row["source_system"], "aws")
        self.assertEqual(row["source_record_id"], first["id"])
        self.assertEqual(row["parent_source_record_id"], "b0")
        self.assertEqual(json.loads(row["attributes_json"])["extra_fields"], first["extra_fields"])
        bucket = next(r for r in batch.clean if r["source_record_id"] == "b0")
        counts = json.loads(bucket["attributes_json"])["extra_fields"]
        self.assertEqual(counts["security_findings_status"], "Reported")
        self.assertEqual(counts["security_findings_open"], 2)
        self.assertEqual(counts["security_findings_high"], 2)

    def test_with_the_flag_off_no_finding_and_no_findings_field_is_written(self) -> None:
        records = self._handed_over(stamped(findings(buckets=2), buckets=2, flags=FakeFlags()))
        batch = self._batch(records)
        written = [*self._raw_file(records), *batch.bronze, *batch.clean]
        self.assertEqual(len(written), 12)
        text = json.dumps(written)
        self.assertNotIn(catalog.FINDING_TYPE, text)
        self.assertNotIn(SECURITY_FINDING_TYPE, text)
        for name in catalog.ATTRIBUTES:
            self.assertNotIn(name, text)


class TestFindingsAreNotScoredAsResources(unittest.TestCase):
    def test_a_finding_adds_nothing_to_its_source_s_data_quality(self) -> None:
        nodes = tree(1)
        before = vars(score_nodes("AWS", nodes))
        added = stamp_findings(
            nodes, "aws", findings(1, 25), load_mappings(), date(2026, 12, 18), LOG
        )
        self.assertEqual(len(added), 25)
        self.assertIsNone(ArdoqModelMapper.node_quality(added[0]))
        self.assertEqual(vars(score_nodes("AWS", [*nodes, *added])), before)


class TestTheRunSaysWhichFindingsItReplaces(ConfigSandbox):
    def _replaced(self, nodes: List[ResourceNode], tripped: Sequence[str] = ()) -> Any:
        mgr: SyncManager = bare_manager([TreeStub(nodes, "AWS", workspace="ws-aws")])
        as_mock(mgr.state.store.load_state).return_value = {}
        lifecycle: Any = mgr.state.lifecycle
        lifecycle.tripped_sources = frozenset(tripped)
        with patch("ardoq_sync.sync.manager_trees.ModelAligner") as aligner_cls:
            aligner_cls.return_value.align_workspace.return_value = {}
            aligner_cls.return_value.last_withheld = []
            aligner_cls.return_value.last_spared = []
            mgr.run()
        return aligner_cls.return_value.align_workspace.call_args.args[6]

    def test_findings_read_whole_are_replaced(self) -> None:
        self.assertEqual(self._replaced(stamped(findings())), (OWNER,))

    def test_findings_not_reported_or_not_asked_for_are_left(self) -> None:
        self.assertEqual(self._replaced(stamped(refused)), ())
        self.assertEqual(self._replaced(tree()), ())

    def test_a_read_a_breaker_held_back_replaces_nothing(self) -> None:
        self.assertEqual(self._replaced(stamped(findings()), tripped=("AWS",)), ())


class TestTheBlueprintWithTheFlagOff(unittest.TestCase):
    """With the flag off the blueprint and the readiness check ask for nothing of
    this feature: no type, field, report, use case, viewpoint, chart or broadcast."""

    def test_no_requirement_names_the_feature(self) -> None:
        for role in CLOUDS:
            requirement = requirement_for(role)
            self.assertNotIn("Security Finding", requirement.component_types)
            names = {field.name for field in requirement.fields}
            self.assertEqual(names & set(catalog.ATTRIBUTE_REGISTRY.values()), set())
        self.assertFalse([name for name in expected_report_names() if "Security Findings" in name])

    def test_the_built_blueprint_holds_no_trace(self) -> None:
        text = str(build_blueprint())
        for word in (
            "Security_Findings",
            "Security_Highest_Severity",
            "Finding_Severity",
            "Security Finding",
            catalog.USE_CASE,
            catalog.VIEWPOINT_NAME,
            "Critical security finding open",
        ):
            self.assertNotIn(word, text)

    def test_the_flag_is_what_switches_it_on(self) -> None:
        off: Any = FakeFlags()
        on: Any = ON
        self.assertNotIn(catalog.PRODUCT, products_switched_on(off))
        self.assertIn(catalog.PRODUCT, products_switched_on(on))


class TestTheBlueprintWithTheFlagOn(unittest.TestCase):
    def setUp(self) -> None:
        self.blueprint = build_blueprint(products=(catalog.PRODUCT,))

    def test_each_cloud_workspace_needs_the_type_and_the_fields(self) -> None:
        for role in CLOUDS:
            requirement = requirement_for(role, (catalog.PRODUCT,))
            self.assertIn("Security Finding", requirement.component_types)
            fields = {field.name: field.type for field in requirement.fields}
            self.assertLessEqual(set(catalog.ATTRIBUTE_REGISTRY.values()), set(fields))
            self.assertEqual(fields["Security_Findings_Unknown"], "Number")
            self.assertEqual(fields["Security_Highest_Severity"], "List")
            self.assertEqual(fields["Finding_First_Seen"], "Date")
        self.assertEqual(
            len(set(catalog.ATTRIBUTE_REGISTRY.values())), len(catalog.ATTRIBUTE_REGISTRY)
        )

    def test_the_use_case_its_reports_and_its_visuals_are_listed(self) -> None:
        use_case = self.blueprint["useCases"][-1]
        self.assertEqual(use_case["id"], catalog.USE_CASE)
        self.assertEqual(use_case["products"], [catalog.PRODUCT])
        self.assertEqual(len(use_case["reports"]), 4)
        self.assertEqual(sorted(use_case["workspaces"]), sorted(CLOUDS))
        reports = [r["name"] for r in self.blueprint["reports"] if "Security Findings" in r["name"]]
        self.assertEqual(reports, use_case["reports"])
        self.assertIn(
            catalog.VIEWPOINT_NAME,
            [viewpoint["name"] for viewpoint in self.blueprint["viewpoints"]],
        )
        self.assertEqual(
            len([b for b in self.blueprint["broadcasts"] if b["useCase"] == catalog.USE_CASE]), 4
        )
        ciso = next(d for d in self.blueprint["dashboards"] if d["audience"] == "CISO")
        self.assertIn(catalog.USE_CASE, ciso["useCases"])
        charts = [w for w in ciso["widgets"] if w["field"] == "Security_Highest_Severity"]
        self.assertEqual(sorted(w["workspace"] for w in charts), sorted(CLOUDS))

    def test_only_what_the_feature_adds_differs_from_the_flag_off_blueprint(self) -> None:
        bare = build_blueprint()
        self.assertEqual(self.blueprint["useCases"][:-1], bare["useCases"])
        self.assertEqual(self.blueprint["surveys"], bare["surveys"])
        # A workspace no cloud source pushes to is asked for nothing more.
        for role in ("github", "iriusrisk"):
            self.assertEqual(self.blueprint["workspaces"][role], bare["workspaces"][role])


class TestTheFieldsWithTheFlagOff(unittest.TestCase):
    """With the flag off the sync is no owner of the feature's Ardoq fields."""

    FIELDS = set(catalog.ATTRIBUTE_REGISTRY.values())

    def settings(self) -> EngineSettings:
        registry, defaults = RegistryManager.merged_attributes({})
        return EngineSettings(attribute_registry=registry, attribute_registry_defaults=defaults)

    def owned(self, settings: EngineSettings) -> Set[str]:
        return ArdoqModelMapper.owned_fields(settings).union(
            *(ArdoqModelMapper.default_owned_fields(source, settings) for source in catalog.SOURCES)
        )

    def others_on(self, **more: bool) -> FakeFlags:
        rows = every_gated_flag_on()
        return FakeFlags(**{**rows, FF_FEATURE_CLOUD_SECURITY_FINDINGS: False, **more})

    def test_the_sync_neither_writes_nor_empties_a_findings_field(self) -> None:
        full = self.settings()
        self.assertEqual(self.FIELDS, FINDING_FIELD_NAMES)
        self.assertTrue(self.FIELDS <= self.owned(full))
        off = ardoq_settings(self.others_on(), full)
        self.assertEqual(self.owned(off) & self.FIELDS, set())
        self.assertEqual(set(off.attribute_registry.values()) & self.FIELDS, set())
        # Nothing but the feature's own fields left the sync's hands.
        self.assertEqual(self.owned(full) - self.owned(off), self.FIELDS)

    def test_the_flag_on_gives_every_field_back(self) -> None:
        full = self.settings()
        on = ardoq_settings(self.others_on(**{FF_FEATURE_CLOUD_SECURITY_FINDINGS: True}), full)
        self.assertIs(on, full)

    def test_the_gate_names_the_flag_once_with_every_attribute(self) -> None:
        rows = [row for flag, row in GATED_DEFAULTS if flag == FF_FEATURE_CLOUD_SECURITY_FINDINGS]
        self.assertEqual(rows, [catalog.ATTRIBUTES])


class TestMappedPartMergesListPaths(unittest.TestCase):
    def test_two_paths_into_one_list_keep_both_items(self) -> None:
        document: Dict[str, Any] = {
            "node_severities": ["High"],
            "max_nodes_per_resource": 1,
            "providers": {
                name: {
                    "service": name,
                    "id": [["id"]],
                    "resources": [["parts", 2, "name"]],
                    "title": [["parts", 0, "name"]],
                    "severity": [["severity"]],
                    "severities": {"HIGH": "High"},
                    "status": [["status"]],
                    "open": ["OPEN"],
                }
                for name in CLOUDS
            },
        }
        mapping = parse_mappings(document).providers["aws"]
        record = {
            "id": "f",
            "parts": [{"name": "a", "drop": 1}, {"name": "b"}, {"name": "c", "drop": 2}],
        }
        self.assertEqual(
            mapped_part(record, mapping),
            {"id": "f", "parts": [{"name": "a"}, None, {"name": "c"}]},
        )


if __name__ == "__main__":
    unittest.main()
