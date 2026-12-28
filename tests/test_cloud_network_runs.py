"""The cloud network model over several runs, through the real tree stage, the
aligner and the Ardoq client against the fake Ardoq (ADR 0060).

A listing that is refused or cut spares what Ardoq holds of its type, in the
tree it was refused in and no other, wherever a person or another tree has
moved what is above it in Ardoq; a whole listing removes what is gone after
the grace period; and a reference the sync wrote between two components of a
tree read whole, which two whole reads in a row do not state, is deleted, and
no other reference is.
"""

import copy
import json
import logging
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import (
    Any,
    Dict,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
    Type,
    TypeVar,
    Union,
    cast,
)
from unittest.mock import MagicMock, patch

import requests
import test_connector_cloud_network as fixtures
from _catalog_doubles import doubled, scripted
from _fake_ardoq import BASE_URL, FakeArdoq, FakeArdoqAdapter, fake_session
from _testsupport import ConfigSandbox, FakeFlags, as_mock
from test_manager import TreeStub, bare_manager
from test_masked_client import colliding_names
from test_unread_kinds import Memory

from ardoq_sync.architecture import cloud_network_catalogue as names
from ardoq_sync.architecture_decisions import GOVERNS_REFERENCE_SETTING
from ardoq_sync.azure_migrate_fields import DEPENDENCY_REFERENCE_SETTING
from ardoq_sync.config import Config
from ardoq_sync.connectors import cloud_network_aws
from ardoq_sync.connectors.aws import AWSConnector
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.models import ResourceNode, is_found_gone
from ardoq_sync.store.state_file import redact_state
from ardoq_sync.sync.aligner import ORPHAN_STATE_KEY, ModelAligner
from ardoq_sync.sync.client import ArdoqClient
from ardoq_sync.sync.manager_tree_gaps import TREE_COPY_STATE_KEY, TreeGaps, copies_taken_away
from ardoq_sync.sync.mapper import ArdoqModelMapper
from ardoq_sync.sync.multi_client import ArdoqMultiClient
from ardoq_sync.sync.tree_references import (
    MAX_TREE_REFERENCE_DELETIONS,
    OWNED_REFERENCE_SETTINGS,
    TreeReferences,
    is_owned,
    owned_description,
    plan_unstated,
    says_unstated,
    unstated_description,
)
from ardoq_sync.sync.unread_kinds import (
    LISTED_GONE,
    NOT_READ_SINCE_FIELD,
    UNREAD_STATE_KEY,
    copy_digest,
)
from ardoq_sync.utils.exceptions import APIError, IntegrationError
from ardoq_sync.utils.flag_keys import (
    FF_FEATURE_ALIGNER_ORPHAN_DELETION,
    FF_FEATURE_CLOUD_NETWORK_MODEL,
    FF_FEATURE_ENVIRONMENT_MASKING,
    FF_FEATURE_MODEL_ALIGNER,
)
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.security import REDACTED

DAY = datetime(2026, 12, 1, 8, tzinfo=timezone.utc)
EAST, WEST = "us-east-2", "us-west-1"
NOT_READ = "Not read since"
# The connector a run pushes, handed back as it was given.
_Connector = TypeVar("_Connector", bound=SourceConnector)
Clients = Dict[str, Dict[str, Any]]


def refused(operation: str) -> Dict[str, Any]:
    """Every service as it answers, with one EC2 listing refused."""
    return dict(fixtures.services({operation: fixtures._ClientError("UnauthorizedOperation")}))


def every_listing_refused() -> Dict[str, Any]:
    """Every network service of a region, each refusing every listing."""
    unauthorized = fixtures._ClientError("UnauthorizedOperation")
    denied = fixtures._ClientError("AccessDeniedException")
    return {
        "ec2": fixtures._Service({}, {name: unauthorized for name in fixtures.EC2_ANSWERS}),
        "route53": fixtures._Service({}, {name: denied for name in fixtures.ROUTE53_ANSWERS}),
        "directconnect": fixtures._Service(
            {}, {"describe_connections": denied, "describe_direct_connect_gateways": denied}
        ),
        "network-firewall": fixtures._Service({}, {"list_firewalls": denied}),
    }


def with_peering(state: Optional[str]) -> Dict[str, Any]:
    """Every service as it answers, with the peering of the two VPCs in
    ``state``, or as it was first listed when there is none."""
    answers = copy.deepcopy(fixtures.EC2_ANSWERS)
    listing: Dict[str, Any] = answers["describe_vpc_peering_connections"]
    for peering in listing["VpcPeeringConnections"] if state else ():
        if peering["VpcPeeringConnectionId"] == "pcx-1":
            peering["Status"] = {"Code": state}
    return dict(fixtures.services(ec2=answers))


OWNED_SETTING_NAMES = frozenset(
    {
        "cloud_network_reference_type_attached_to",
        "cloud_network_reference_type_governed_by",
        "cloud_network_reference_type_located_in",
        "cloud_network_reference_type_peers_with",
        "cloud_network_reference_type_routes_through",
        "vmware_dependency_reference_type",
        "servicenow_decision_reference_type",
    }
)


class RunsTest(ConfigSandbox):
    """One AWS source pushed run after run into one workspace."""

    # The connector a run reads; a test of a read that goes wrong names its own.
    connector_class: Type[AWSConnector] = AWSConnector

    def setUp(self) -> None:
        super().setUp()
        Config.TYPE_REGISTRY = {}
        Config.ATTRIBUTE_REGISTRY = {}
        Config.ATTRIBUTE_REGISTRY_DEFAULTS = frozenset()
        Config.ARDOQ_COMPONENT_TYPE_ID = "ct-general"
        Config.ARDOQ_FALLBACK_COMPONENT_TYPE_ID = "ct-general"
        Config.ARDOQ_REFERENCE_TYPE_CONTAINS = "Contains"
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        self.server = FakeArdoq()
        self.workspace = self.server.create_workspace("AWS")
        self.client = ArdoqClient(
            base_url_override=BASE_URL, token_override="t", session=fake_session(self.server)
        )
        self.memory = Memory()
        self.unread: Dict[str, Any] = {}
        self.marks: Dict[str, Any] = {}
        self.copies: Dict[str, Any] = {}
        self.disk: Dict[str, Any] = {}
        self.failed: Set[str] = set()
        self.failed_sources: Set[str] = set()
        self.failed_trees: Set[str] = set()
        self.audit = MagicMock()

    def run_once(
        self,
        clients: Clients,
        day: int,
        on: bool = True,
        tripped: bool = False,
        stopped: bool = False,
        fails: bool = False,
        **switches: bool,
    ) -> AWSConnector:
        """One run on ``day``, with the network clients of each region and any
        other flag as ``switches`` set it; ``tripped``, the deletion breaker
        of the catalogue holds the source back, so its tree is pushed and its
        Bronze copy is not written; ``stopped``, the job ends before the run
        saves its state."""
        extra = {region: fixtures.cloud_control({}) for region in clients if region != EAST}
        connector = self.connector_class(
            fixtures.cloud_control(fixtures.AwsTest.INVENTORY),
            EAST,
            flags=fixtures.flags(on),
            additional_clients=extra,
        )
        connector.network_clients = clients
        return self.push(
            connector,
            day,
            FakeFlags(**{FF_FEATURE_CLOUD_NETWORK_MODEL: on, **switches}),
            tripped=tripped,
            stopped=stopped,
            fails=fails,
        )

    def push(
        self,
        connector: _Connector,
        day: int,
        flags: FakeFlags,
        tripped: bool = False,
        stopped: bool = False,
        fails: bool = False,
    ) -> _Connector:
        """One run of ``connector`` on ``day`` with ``flags``, as ``run_once``
        describes it."""
        workspace = self.workspace
        connector.get_ardoq_workspace_id = lambda: workspace  # type: ignore[method-assign]
        manager = bare_manager([connector], flags)
        manager.state.ardoq = self.client  # type: ignore[assignment]
        manager.state.ardoq = self.client  # type: ignore[assignment]
        manager.state.unread_kinds = self.unread
        manager.state.orphan_marks = self.marks
        manager.state.tree_copies = self.copies
        if tripped:
            scripted(manager.state.lifecycle).tripped_sources = frozenset({"AWS"})
        manager.state.canonical = MagicMock()
        manager.state.audit = self.audit
        manager.handoff.keep_canonical = MagicMock()  # type: ignore[method-assign]
        self.handed = as_mock(manager.handoff.keep_canonical)
        self.memory.attach(manager)
        store = doubled(manager.state.store).other
        store.load_state.side_effect = lambda: copy.deepcopy(self.disk)
        store.save_state.side_effect = self.save_state
        self.audit.reset_mock()
        try:
            with (
                patch(
                    "ardoq_sync.sync.manager_trees.utc_now",
                    return_value=DAY + timedelta(days=day),
                ),
                self.assertLogs(level=logging.INFO) as logged,
            ):
                manager.trees.push_model_trees()
        finally:
            # The run saves its state at its end, unless the job was stopped
            # first; the next run starts from what was saved, as it was saved.
            if not stopped:
                self.save_state(
                    {
                        **self.disk,
                        UNREAD_STATE_KEY: self.unread,
                        ORPHAN_STATE_KEY: self.marks,
                        TREE_COPY_STATE_KEY: self.copies,
                    }
                )
            kept: List[Tuple[Any, str]] = [
                (self.unread, UNREAD_STATE_KEY),
                (self.marks, ORPHAN_STATE_KEY),
                (self.copies, TREE_COPY_STATE_KEY),
            ]
            for held, key in kept:
                # A test may take the marks away, as when they cannot be read.
                if held is not None:
                    held.clear()
                    saved: Dict[str, Any] = self.disk.get(key) or {}
                    held.update(copy.deepcopy(saved))
        self.logged = "\n".join(logged.output)
        self.failed_sources = set(manager.state.failed_sources)
        self.failed_trees = set(manager.state.failed_trees)
        self.failed = self.failed_sources | set(manager.state.push_failures)
        if not fails:
            self.assertEqual(self.failed, set())
        return connector

    def save_state(self, state: Mapping[str, Any]) -> None:
        """The state as the real store would hold it, redaction included."""
        self.disk = json.loads(json.dumps(redact_state(state), default=str))

    def events(self, name: str) -> List[Any]:
        return [call.kwargs for call in self.audit.log.call_args_list if call.args[0] == name]

    def held(self) -> Dict[str, Dict[str, Any]]:
        return {str(c["name"]): c for c in self.server.components_in(self.workspace)}

    def marked(self) -> Set[str]:
        return {name for marks in self.marks.values() for name in marks}

    def bronze(self) -> Dict[str, Any]:
        records: Sequence[Mapping[str, Any]] = self.memory.bronze.get("AWS_tree") or []
        return {str(r["name"]): r.get("extra_fields", {}).get("not_read_since") for r in records}

    def found(self) -> Set[str]:
        """The names Bronze keeps as found gone."""
        records: Sequence[Mapping[str, Any]] = self.memory.bronze.get("AWS_tree") or []
        return {str(r["name"]) for r in records if is_found_gone(r)}

    def canonical(self) -> Set[str]:
        """The names the last run handed to the canonical model."""
        return {str(r["name"]) for r in self.handed.call_args.args[1]}

    def trusted(self, copies: Optional[Mapping[str, Any]] = None) -> bool:
        """Whether ``copies``, or the state the last run left, trusts the copy."""
        held: object = (self.copies if copies is None else copies).get(f"{self.workspace}|AWS")
        return is_json_object(held) and held.get("trusted") is True

    def references(self, kind: str) -> List[Tuple[str, str]]:
        named = {str(c["_id"]): str(c["name"]) for c in self.server.components_in(self.workspace)}
        return sorted(
            (named.get(str(r["source"]), "?"), named.get(str(r["target"]), "?"))
            for r in self.server.references_in(self.workspace)
            if r.get("type") == kind
        )

    def described(self, kind: str) -> List[str]:
        return [
            str(r.get("description"))
            for r in self.server.references_in(self.workspace)
            if r.get("type") == kind
        ]

    def removals(self) -> List[Any]:
        return [
            call.kwargs
            for call in self.audit.log.call_args_list
            if call.args[0] == "sync.tree_references.removed"
        ]


class SparingTest(RunsTest):
    def test_a_refused_and_a_cut_listing_spare_and_a_whole_one_removes(self) -> None:
        self.run_once({EAST: dict(fixtures.services())}, 0)
        first = self.held()
        ids = {name: first[name]["_id"] for name in ("subnet-1", "subnet-2")}

        def assert_spared() -> None:
            now = self.held()
            self.assertEqual({name: now[name]["_id"] for name in ids}, ids)
            self.assertFalse({name for name in self.marked() if "subnet" in name})

        # Refused, and still refused a month on: the components stay as they
        # were, say so, and none is marked as an orphan.
        for day in (1, 30):
            self.run_once({EAST: refused("describe_subnets")}, day)
            assert_spared()
            self.assertIn(NOT_READ, self.held()["subnet-2"]["description"])
            self.assertIsNotNone(self.bronze()["subnet-2"])
        # Cut at the page bound with the second subnet beyond it, twice.
        page = {
            "Subnets": [{"SubnetId": "subnet-1", "VpcId": "vpc-a", "CidrBlock": "10.61.1.0/24"}]
        }
        for day in (31, 60):
            endless = [page] * (cloud_network_aws.MAX_PAGES + 2)
            cut = fixtures.services(
                ec2={**fixtures.EC2_ANSWERS, "describe_subnets": endless},
                paged=("describe_subnets",),
            )
            self.run_once({EAST: dict(cut)}, day)
            assert_spared()
        # Listed whole without the second subnet: it is gone, and goes.
        subnets: Dict[str, Any] = fixtures.EC2_ANSWERS["describe_subnets"]
        gone = {**fixtures.EC2_ANSWERS, "describe_subnets": {"Subnets": subnets["Subnets"][:1]}}
        self.run_once({EAST: dict(fixtures.services(ec2=gone))}, 61)
        self.assertIn("subnet-2", self.held())
        self.assertIn("subnet-2", self.marked())
        self.assertNotIn("subnet-2", self.bronze())
        self.run_once({EAST: dict(fixtures.services(ec2=gone))}, 68)
        now = self.held()
        self.assertNotIn("subnet-2", now)
        self.assertEqual(now["subnet-1"]["_id"], ids["subnet-1"])
        self.assertNotIn(NOT_READ, now["subnet-1"]["description"])

    def test_a_subnet_gone_goes_although_its_region_is_refused_now_and_then(self) -> None:
        self.run_once({EAST: dict(fixtures.services())}, 0)
        subnets: Dict[str, Any] = fixtures.EC2_ANSWERS["describe_subnets"]
        gone = {**fixtures.EC2_ANSWERS, "describe_subnets": {"Subnets": subnets["Subnets"][:1]}}
        # Listed whole without the second subnet on day 1, then refused every
        # other day: a refusal spares it and keeps the day its absence began.
        self.run_once({EAST: dict(fixtures.services(ec2=gone))}, 1)
        self.assertIn("subnet-2", self.marked())
        for day in range(2, 9):
            read = day % 2 == 1
            self.run_once(
                {EAST: dict(fixtures.services(ec2=gone)) if read else refused("describe_subnets")},
                day,
            )
            self.assertIn("subnet-2", self.held(), day)
            self.assertIn("subnet-2", self.marked(), day)
        # Day 8, its grace period over, was refused; day 9 reads it and takes it.
        self.run_once({EAST: dict(fixtures.services(ec2=gone))}, 9)
        self.assertNotIn("subnet-2", self.held())
        self.assertNotIn("subnet-2", self.marked())
        self.assertNotIn("subnet-2", self.bronze())
        self.assertIn("subnet-1", self.held())

    def west(self, subnets: Sequence[str]) -> Dict[str, Any]:
        answers: Dict[str, Any] = {name: {} for name in fixtures.EC2_ANSWERS}
        answers["describe_vpcs"] = {"Vpcs": [{"VpcId": "vpc-w", "CidrBlock": "10.70.0.0/16"}]}
        answers["describe_subnets"] = {
            "Subnets": [{"SubnetId": name, "VpcId": "vpc-w"} for name in subnets]
        }
        return dict(fixtures.services(ec2=answers))

    def test_a_listing_refused_in_one_region_holds_no_deletion_in_another(self) -> None:
        both = ("subnet-w1", "subnet-w2")
        self.run_once({EAST: dict(fixtures.services()), WEST: self.west(both)}, 0)
        self.assertLessEqual({"subnet-1", "subnet-2", *both}, set(self.held()))
        # The east is refused its subnets; the west lists its own whole, and
        # one of them is gone.
        connector = self.run_once({EAST: refused("describe_subnets"), WEST: self.west(both[:1])}, 1)
        self.assertEqual(connector.read_report().unread_resource_types, frozenset())
        by_root = connector.read_report().unread_resource_types_by_root
        self.assertIn("AWS-EC2-Subnet", by_root[f"aws-{EAST}"])
        self.assertNotIn("AWS-EC2-Subnet", by_root.get(f"aws-{WEST}", frozenset()))
        now = self.held()
        self.assertIn("subnet-w2", self.marked())
        self.assertNotIn(NOT_READ, now["subnet-w2"]["description"])
        # Bronze keeps its record, saying it was found gone, until Ardoq has
        # deleted it; the canonical model is not given it.
        self.assertIn("subnet-w2", self.found())
        self.assertIsNone(self.bronze()["subnet-w2"])
        self.assertNotIn("subnet-w2", self.canonical())
        # What the east holds of the refused type is spared, and says so.
        self.assertFalse({"subnet-1", "subnet-2"} & self.marked())
        self.assertIn(NOT_READ, now["subnet-1"]["description"])
        self.assertIsNotNone(self.bronze()["subnet-1"])
        self.run_once({EAST: refused("describe_subnets"), WEST: self.west(both[:1])}, 9)
        now = self.held()
        self.assertNotIn("subnet-w2", now)
        self.assertLessEqual({"subnet-1", "subnet-2", "subnet-w1"}, set(now))
        self.assertIn("subnet-w2", self.found())
        self.run_once({EAST: refused("describe_subnets"), WEST: self.west(both[:1])}, 10)
        self.assertNotIn("subnet-w2", self.bronze())

    def refused_in_the_east(self, days: Sequence[int], west: Sequence[str] = ()) -> None:
        """The east is refused its subnets on each of ``days``, past the grace
        period, and keeps every one: in Ardoq, unmarked, and in Bronze."""
        for day in days:
            self.run_once({EAST: refused("describe_subnets"), WEST: self.west(west)}, day)
            now = self.held()
            self.assertLessEqual({"subnet-1", "subnet-2"}, set(now), day)
            self.assertFalse({"subnet-1", "subnet-2"} & self.marked(), day)
            self.assertIn(NOT_READ, now["subnet-1"]["description"])
            self.assertIsNotNone(self.bronze()["subnet-1"])

    def test_another_region_s_first_subnet_takes_nothing_from_the_unread_one(self) -> None:
        # The west has no subnet at first, so the two regions' subnets hang
        # under one node of that name in Ardoq; the west's first subnet then
        # moves that node under the west, with no person involved.
        self.run_once({EAST: dict(fixtures.services()), WEST: self.west(())}, 0)
        self.refused_in_the_east((1, 2, 9, 10, 11), west=("subnet-w1",))
        self.assertIn("subnet-w1", self.held())

    def test_a_root_moved_under_a_parent_made_by_hand_takes_nothing(self) -> None:
        self.run_once({EAST: dict(fixtures.services()), WEST: self.west(())}, 0)
        root = self.held()[f"AWS ({EAST})"]
        self.server.components["c-folder"] = {
            "_id": "c-folder",
            "name": "Cloud estate",
            "typeId": "ct-general",
            "rootWorkspace": self.workspace,
            "description": "Made by an architect.",
        }
        self.server.components[str(root["_id"])]["parent"] = "c-folder"
        self.refused_in_the_east((1, 2, 9, 10))

    def test_a_component_of_the_root_s_name_made_by_hand_takes_nothing(self) -> None:
        self.run_once({EAST: dict(fixtures.services()), WEST: self.west(())}, 0)
        self.server.components["c-twin"] = {
            "_id": "c-twin",
            "name": f"AWS ({EAST})",
            "typeId": "ct-general",
            "rootWorkspace": self.workspace,
            "description": "Made by an architect.",
        }
        self.refused_in_the_east((1, 2, 9, 10))

    def test_an_empty_tree_of_refused_regions_spares_what_they_could_not_list(self) -> None:
        self.run_once({EAST: dict(fixtures.services()), WEST: dict(fixtures.services())}, 0)
        first = self.held()
        instance = {"i-1", "AWS-EC2-Instance"}
        roots = {f"AWS ({EAST})", f"AWS ({WEST})"}
        network = set(first) - instance - roots
        self.assertGreater(len(network), 40)
        # Cloud Control now lists no resource, and both regions refuse every
        # network listing: the tree is empty. What could not be listed is
        # spared and says so; the instance, listed whole and gone, is marked
        # and goes once its grace period is over.
        nothing: Dict[str, List[Any]] = {}
        with patch.object(fixtures.AwsTest, "INVENTORY", nothing):
            for day in (1, 2, 8, 9, 30):
                self.run_once({EAST: every_listing_refused(), WEST: every_listing_refused()}, day)
                now = self.held()
                self.assertLessEqual(network | roots, set(now), day)
                self.assertFalse(network & self.marked(), day)
                for name in network:
                    self.assertIn(NOT_READ, now[name]["description"], (day, name))
                self.assertEqual(instance & set(now), set() if day >= 8 else instance, day)
                self.assertEqual(self.events("aligner.deletion_breaker.tripped"), [], day)
                # The regions' roots hold what is spared, so none is deleted.
                self.assertEqual(
                    {name: now[name]["_id"] for name in roots},
                    {name: first[name]["_id"] for name in roots},
                )

    def deleted(self) -> List[int]:
        """How many orphans the aligner said the last run deleted, and how many
        components Ardoq said it deleted, in that order."""
        said = [
            int(line.split("deleted ", 1)[1].split(" ", 1)[0])
            for line in self.logged.splitlines()
            if "ModelAligner" in line and "AWS orphan(s) missing for" in line
        ]
        done = self.logged.count('"event": "ardoq.component.deleted"')
        return [sum(said), done]

    def test_a_root_that_holds_what_is_spared_is_not_said_to_go(self) -> None:
        self.run_once({EAST: dict(fixtures.services()), WEST: self.west(())}, 0)
        first = self.held()
        roots = {f"AWS ({EAST})", f"AWS ({WEST})"}
        west = {f"AWS ({WEST})", f"AWS-EC2-VPC (AWS ({WEST}))", "vpc-w"}
        self.assertLessEqual(roots | west, set(first))
        # The tree is empty and every listing refused: the regions' roots hold
        # what is spared, so neither is marked nor asked to go, and the run says
        # it deleted only what Ardoq deleted, the instance listed whole.
        nothing: Dict[str, List[Any]] = {}
        with patch.object(fixtures.AwsTest, "INVENTORY", nothing):
            for day in range(1, 17):
                before = set(self.held())
                self.run_once({EAST: every_listing_refused(), WEST: every_listing_refused()}, day)
                now = self.held()
                self.assertFalse(roots & self.marked(), day)
                gone = len(before - set(now))
                self.assertEqual(self.deleted(), [gone, gone], day)
                self.assertEqual(gone, 2 if day == 8 else 0, day)
                self.assertEqual(
                    {name: now[name]["_id"] for name in roots},
                    {name: first[name]["_id"] for name in roots},
                )
            # The east is read whole again and the west has no network left:
            # the west's root is marked with what it held, and goes with it
            # once the grace period is over.
            answers: Dict[str, Any] = {name: {} for name in fixtures.EC2_ANSWERS}
            emptied = dict(fixtures.services(ec2=answers))
            earlier: Set[str] = set()
            names: Set[str] = set()
            for day in range(17, 25):
                earlier = set(self.held())
                self.run_once({EAST: dict(fixtures.services()), WEST: emptied}, day)
                names = set(self.held())
                if day < 24:
                    self.assertLessEqual(west, self.marked() & names, day)
                    self.assertEqual(self.deleted(), [0, 0], day)
            self.assertFalse(west & names)
            self.assertIn(f"AWS ({EAST})", names)
            self.assertEqual(self.deleted(), [len(earlier - names)] * 2)
            self.assertFalse(west & self.marked())

    def test_a_last_copy_that_cannot_be_read_spares_every_region(self) -> None:
        both = ("subnet-w1", "subnet-w2")
        self.run_once({EAST: dict(fixtures.services()), WEST: self.west(both)}, 0)
        with patch.object(self.memory, "read_source_raw", side_effect=APIError("no warehouse")):
            for day in (1, 9):
                self.run_once({EAST: refused("describe_subnets"), WEST: self.west(both[:1])}, day)
                # Nothing places the west's missing subnet under the west, so
                # it stays too, for as long as the copy cannot be read.
                self.assertLessEqual({"subnet-1", "subnet-2", *both}, set(self.held()))
                self.assertFalse(set(both) & self.marked())
                self.assertIn("The last Bronze copy could not be read", self.logged)


FIREWALL = "AWS-NetworkFirewall-Firewall"


def region(
    vpc: str,
    subnets: Sequence[str] = (),
    firewalls: Optional[Sequence[str]] = (),
    subnets_refused: bool = False,
) -> Dict[str, Any]:
    """One region's services: a VPC, its subnets and its firewalls, which are
    named by a name that is unique in their region alone. ``firewalls`` None,
    their listing is refused."""
    answers: Dict[str, Any] = {name: {} for name in fixtures.EC2_ANSWERS}
    answers["describe_vpcs"] = {"Vpcs": [{"VpcId": vpc, "CidrBlock": "10.70.0.0/16"}]}
    answers["describe_subnets"] = {"Subnets": [{"SubnetId": n, "VpcId": vpc} for n in subnets]}
    errors = (
        {"describe_subnets": fixtures._ClientError("UnauthorizedOperation")}
        if subnets_refused
        else None
    )
    services: Dict[str, Any] = dict(fixtures.services(ec2_errors=errors, ec2=answers))
    services["route53"] = fixtures._Service({})
    if firewalls is not None:
        listed = [{"FirewallName": n, "FirewallArn": f"arn:fw/{vpc}/{n}"} for n in firewalls]
        services["network-firewall"] = fixtures._Service(
            {
                "list_firewalls": {"Firewalls": listed},
                "describe_firewall": {"Firewall": {"VpcId": vpc}},
            }
        )
    return services


class RecordsBehindTest(RunsTest):
    """The sync's records place a component under a tree only while they are
    what the last push left in Ardoq; a push they do not hold, a copy that
    cannot be read and a copy that is another spare everything."""

    def both(self, east: Optional[Sequence[str]], west: Optional[Sequence[str]] = ()) -> Clients:
        return {EAST: region("vpc-e", firewalls=east), WEST: region("vpc-w", firewalls=west)}

    def kept_through(self, days: Sequence[int], *named: str) -> None:
        """The east is refused its firewalls on each of ``days``, past the
        grace period, and the components ``named`` stay as they are."""
        ids = {name: self.held()[name]["_id"] for name in named}
        said: List[str] = []
        for day in days:
            self.run_once(self.both(None), day)
            said.append(self.logged)
            now = self.held()
            self.assertEqual({name: now.get(name, {}).get("_id") for name in named}, ids, day)
            self.assertFalse(set(named) & self.marked(), day)
        self.logged = said[0]

    def test_a_tree_pushed_without_its_copy_leaves_the_records_untrusted(self) -> None:
        self.run_once(self.both((), ["edge-fw"]), 0)
        # The firewall of that name now stands in the east; the breaker holds
        # the source back, so the tree is pushed and Bronze keeps the old copy,
        # which still places the name under the west alone.
        self.run_once(self.both(["edge-fw"]), 1, tripped=True)
        self.assertTrue(self.copies)
        self.assertFalse(self.trusted())
        self.kept_through((2, 3, 9, 10, 11), "edge-fw", FIREWALL)
        self.assertIn("no push is known to have left it", self.logged)

    def test_what_an_earlier_run_found_gone_does_not_outlive_such_a_push(self) -> None:
        self.run_once(self.both((), ["edge-fw"]), 0)
        self.run_once(self.both(None), 1)
        # The west listed whole without it: it is marked, and remembered.
        self.assertIn("edge-fw", self.marked())
        self.assertIn("listed_gone", str(self.unread))
        self.run_once(self.both(["edge-fw"]), 2, tripped=True)
        self.assertNotIn("listed_gone", str(self.unread))
        self.kept_through((3, 4, 10, 11, 12), "edge-fw", FIREWALL)

    def test_what_an_earlier_run_found_gone_does_not_outlive_a_push_that_raised(self) -> None:
        self.run_once(self.both((), ["edge-fw"]), 0)
        self.run_once(self.both(None), 1)
        self.assertIn("listed_gone", str(self.unread))
        # The push reached Ardoq, then raised out of the tree stage: the state
        # the run saves no longer says what the west listed whole.
        align = ModelAligner.align_workspace

        def raises(aligner: ModelAligner, *args: Any, **kwargs: Any) -> Any:
            align(aligner, *args, **kwargs)
            raise RuntimeError("boom")

        with patch.object(ModelAligner, "align_workspace", raises):
            self.run_once(self.both(None), 2, fails=True)
        self.assertEqual(self.failed, {"AWS"})
        self.assertFalse(self.trusted())
        self.assertNotIn("listed_gone", str(self.unread))

    def test_a_copy_that_could_not_be_kept_for_one_run_leaves_them_untrusted(self) -> None:
        self.run_once(self.both((), ["edge-fw"]), 0)
        with patch.object(self.memory, "read_source_raw", side_effect=APIError("warehouse down")):
            self.run_once(self.both(["edge-fw"]), 1)
        self.kept_through((2, 9, 10), "edge-fw", FIREWALL)

    def test_a_type_component_another_tree_took_over_stays_with_it(self) -> None:
        # Every region names its type component alike. The west held the
        # only one; a push the records do not hold moves it under the east.
        self.run_once(self.both((), ["fw-w"]), 0)
        self.run_once(self.both(["fw-e"]), 1, tripped=True)
        self.kept_through((2, 3, 9, 10, 11), FIREWALL, "fw-e")

    def test_a_copy_that_cannot_be_read_spares_what_earlier_runs_found_gone_too(self) -> None:
        both = ("subnet-w1", "subnet-w2")

        def run(day: int) -> None:
            clients = {
                EAST: region("vpc-e", subnets_refused=True),
                WEST: region("vpc-w", both[:1]),
            }
            self.run_once(clients, day)

        self.run_once({EAST: region("vpc-e", ["subnet-e1"]), WEST: region("vpc-w", both)}, 0)
        run(1)
        marks = copy.deepcopy(self.marks)
        self.assertIn("subnet-w2", self.marked())
        with patch.object(self.memory, "read_source_raw", side_effect=APIError("no warehouse")):
            for day in (2, 9, 10):
                run(day)
                self.assertIn("subnet-w2", self.held(), day)
                # Spared, it keeps the day its absence was found.
                self.assertEqual(self.marks, marks, day)
                if day == 2:
                    self.assertIn("it could not be read", self.logged)
        # The copies those runs wrote hold it as not read, so it is spared
        # while the east is refused; once every region lists subnets whole it
        # is judged, long after the grace period since that day, and goes.
        run(11)
        self.assertIn("subnet-w2", self.held())
        self.assertEqual(self.marks, marks)
        self.run_once({EAST: region("vpc-e", ["subnet-e1"]), WEST: region("vpc-w", both[:1])}, 12)
        self.assertNotIn("subnet-w2", self.held())
        self.assertLessEqual({"subnet-w1", "subnet-e1"}, set(self.held()))

    def test_a_copy_that_is_not_the_one_the_last_push_left_spares_everything(self) -> None:
        self.run_once(self.both((), ["edge-fw"]), 0)
        before = copy.deepcopy(self.memory.bronze["AWS_tree"])
        self.run_once(self.both(["edge-fw"]), 1)
        # The store is restored to the copy of the day before, which places
        # the name under the west; the state still holds the later digest.
        self.memory.bronze["AWS_tree"] = before
        self.kept_through((2, 3, 9, 10, 11), "edge-fw", FIREWALL)
        self.assertIn("it is not the copy the last push left", self.logged)

    def test_a_job_stopped_after_such_a_push_leaves_no_copy_trusted(self) -> None:
        # The saved state is made to say the copy is not trusted before the
        # tree is pushed, so the run need not live to say its records fell
        # behind.
        self.run_once(self.both((), ["edge-fw"]), 0)
        self.assertTrue(self.trusted(self.disk[TREE_COPY_STATE_KEY]))
        self.run_once(self.both(["edge-fw"]), 1, tripped=True, stopped=True)
        self.assertFalse(self.trusted(self.disk[TREE_COPY_STATE_KEY]))
        self.kept_through((2, 3, 9, 10, 11), "edge-fw", FIREWALL)

    def test_a_job_stopped_after_the_write_ahead_keeps_the_rest_of_the_saved_state(
        self,
    ) -> None:
        # The write ahead of the push changes this source's record and
        # nothing else: what the last run saved of every other key, and of
        # every other source's record, is still there when the job stops.
        self.run_once(self.both((), ["edge-fw"]), 0)
        other: Dict[str, Any] = {"copy": "0" * 64, "trusted": True, "gone": {}, "deleted": {}}
        self.disk[TREE_COPY_STATE_KEY]["ws-other|GCP"] = other
        self.disk[ORPHAN_STATE_KEY]["ws-other|GCP"] = {"vm-1": DAY.isoformat()}
        self.disk[UNREAD_STATE_KEY]["ws-other|GCP"] = {"kinds": {}}
        self.disk["pending_buffers"] = {"GCP": [{"id": "r-1"}]}
        before = copy.deepcopy(self.disk)
        mine = f"{self.workspace}|AWS"
        self.run_once(self.both(["edge-fw"]), 1, stopped=True)
        self.assertEqual(set(self.disk), set(before))
        for key, value in before.items():
            if key != TREE_COPY_STATE_KEY:
                self.assertEqual(self.disk[key], value, key)
        copies = self.disk[TREE_COPY_STATE_KEY]
        self.assertEqual(set(copies), {mine, "ws-other|GCP"})
        self.assertEqual(copies["ws-other|GCP"], other)
        self.assertNotEqual(copies[mine]["copy"], before[TREE_COPY_STATE_KEY][mine]["copy"])
        self.assertFalse(self.trusted(copies))

    def test_a_type_component_moved_by_a_push_of_a_stopped_job_stays(self) -> None:
        self.run_once(self.both((), ["fw-w"]), 0)
        self.run_once(self.both(["fw-e"]), 1, tripped=True, stopped=True)
        self.kept_through((2, 3, 9, 10, 11), FIREWALL, "fw-e")

    def test_a_job_stopped_after_a_copy_could_not_be_kept_leaves_none_trusted(self) -> None:
        self.run_once(self.both((), ["edge-fw"]), 0)
        with patch.object(self.memory, "read_source_raw", side_effect=APIError("warehouse down")):
            self.run_once(self.both(["edge-fw"]), 1, stopped=True)
        self.kept_through((2, 9, 10), "edge-fw", FIREWALL)

    def moved_while_held_back(self) -> Clients:
        """The firewall's name now stands in the east, whose subnets are
        refused, so what Ardoq keeps of them is marked after the push."""
        return {
            EAST: region("vpc-e", (), ["edge-fw"], subnets_refused=True),
            WEST: region("vpc-w", (), ()),
        }

    def test_a_push_that_raises_after_it_reached_ardoq_is_a_push_without_its_copy(self) -> None:
        self.run_once(
            {EAST: region("vpc-e", ["subnet-e1"], ()), WEST: region("vpc-w", (), ["edge-fw"])}, 0
        )
        with patch.object(ArdoqClient, "mark_unread_components", side_effect=RuntimeError("boom")):
            self.run_once(self.moved_while_held_back(), 1, tripped=True, fails=True)
        self.assertEqual(self.failed, {"AWS"})
        self.assertFalse(self.trusted())
        ids = {name: self.held()[name]["_id"] for name in ("edge-fw", FIREWALL)}
        for day in (2, 3, 9, 10):
            self.run_once(
                {EAST: region("vpc-e", ["subnet-e1"], None), WEST: region("vpc-w", (), ())}, day
            )
            now = self.held()
            self.assertEqual({name: now.get(name, {}).get("_id") for name in ids}, ids, day)
            self.assertFalse(set(ids) & self.marked(), day)

    def test_a_state_that_cannot_be_written_first_means_spare_and_never_trust(self) -> None:
        both = ("subnet-w1", "subnet-w2")

        def gap(day: int, **how: bool) -> None:
            clients = {
                EAST: region("vpc-e", subnets_refused=True),
                WEST: region("vpc-w", both[:1]),
            }
            self.run_once(clients, day, **how)

        self.run_once({EAST: region("vpc-e", ["subnet-e1"]), WEST: region("vpc-w", both)}, 0)
        before = copy.deepcopy(self.disk)
        self.save_state = MagicMock(side_effect=IntegrationError("volume full"))  # type: ignore[method-assign]
        # A tree pushed with its copy goes: the state still names the last
        # copy, which this run's is not, so a job stopped now trusts neither.
        gap(1, stopped=True)
        self.assertIn("could not be written before its tree is pushed", self.logged)
        self.assertIn("subnet-w2", self.held())
        self.assertEqual(self.disk, before)
        # A tree that would go without its Bronze copy does not go at all:
        # the record still saved would outlive the push.
        pushed = len(self.server.batch_requests)
        gap(2, tripped=True, stopped=True, fails=True)
        self.assertEqual(self.failed, {"AWS"})
        self.assertEqual(len(self.server.batch_requests), pushed)
        self.assertIn("Not pushed this run", self.logged)
        self.assertEqual(self.disk, before)
        # Once the state can be written a run writes the copy and pushes,
        # and the run after it tells again what is gone. What the stopped
        # job found gone is in a copy the state does not name: it is kept in
        # Bronze as not read, which places nothing, until its type is listed
        # everywhere.
        del self.save_state
        gap(3)
        gap(4)
        self.assertNotIn("subnet-w2", self.marked())
        self.assertTrue(self.copies)
        self.run_once({EAST: region("vpc-e", ["subnet-e1"]), WEST: region("vpc-w", both[:1])}, 5)
        self.assertIn("subnet-w2", self.marked())

    def test_a_name_that_ends_in_a_credential_s_word_is_judged_as_any_other(self) -> None:
        # The state is saved with credential-named values replaced; a name
        # the estate gives is not the name of a field, and its mark and
        # where it was found gone are kept as they are.
        named = ("edge-token", "edge-key", "edge-secret")
        others = [f"w{number}" for number in range(30)]
        self.run_once(self.both((), [*others, *named]), 0)
        # A mark an earlier release saved redacted is no date and would
        # never come due: it starts over.
        self.marks[f"{self.workspace}|AWS"] = {"edge-token": REDACTED}
        self.disk[ORPHAN_STATE_KEY] = copy.deepcopy(self.marks)
        for day in (1, 2, 5):
            self.run_once(self.both(None, others), day)
            self.assertLessEqual(set(named), self.marked(), day)
            self.assertNotIn("REDACTED", json.dumps(self.disk))
            self.assertEqual(
                {self.marks[f"{self.workspace}|AWS"][name][:10] for name in named}, {"2026-12-02"}
            )
        self.run_once(self.both(None, others), 9)
        self.assertFalse(set(named) & set(self.held()))
        self.assertLessEqual(set(others), set(self.held()))

    def test_bronze_keeps_every_component_ardoq_spares(self) -> None:
        # Both regions hold a firewall of one name. The east is refused from
        # day 1, and the west's, still listed, is pushed under the bare name;
        # from day 2 the west's is gone. Which of them Ardoq holds under each
        # name cannot be told, so every one is spared, saying it was not
        # read, and Bronze keeps both records, each saying the same.
        self.run_once(self.both(["edge-fw"], ["edge-fw", "w1"]), 0)
        self.run_once(self.both(None, ["edge-fw", "w1"]), 1)
        for day in (2, 3, 10, 11):
            self.run_once(self.both(None, ["w1"]), day)
            held = self.held()
            spared = {name for name in held if name.startswith("edge-fw")}
            self.assertIn("edge-fw", spared, day)
            self.assertIn(f"edge-fw ({FIREWALL} (AWS ({EAST})))", spared, day)
            self.assertFalse(spared & self.marked(), day)
            for name in spared:
                self.assertIn(NOT_READ, held[name]["description"], (day, name))
            kept = [r for r in self.memory.bronze["AWS_tree"] if r["name"] == "edge-fw"]
            places = sorted(r["id"].split("#")[0] for r in kept)
            self.assertEqual(places, [f"aws-{EAST}", f"aws-{WEST}"], day)
            for record in kept:
                self.assertIn(NOT_READ_SINCE_FIELD, record["extra_fields"], day)

    def test_a_name_a_held_back_push_gave_a_type_s_namesake_takes_nothing(self) -> None:
        # The east holds a subnet "edge"; a push the breaker held back gives
        # it a firewall of that name too, pushed by its parent's name. The
        # east is then refused both, and the west lists a firewall "edge":
        # the name the copy holds is the name as read, and the east's
        # firewall, which is not that name in Ardoq, is spared for good.
        self.run_once({EAST: region("vpc-e", ["edge"], ()), WEST: region("vpc-w", (), ())}, 0)
        self.run_once(
            {EAST: region("vpc-e", ["edge"], ["edge"]), WEST: region("vpc-w", (), ())},
            1,
            tripped=True,
        )
        east = [name for name in self.held() if name.startswith("edge (") and FIREWALL in name]
        self.assertEqual(len(east), 1)
        for day in (2, 3, 4, 10, 11, 12):
            self.run_once(
                {
                    EAST: region("vpc-e", (), None, subnets_refused=True),
                    WEST: region("vpc-w", (), ["edge"]),
                },
                day,
            )
            self.assertLessEqual({*east, "edge"}, set(self.held()), day)
            self.assertFalse({*east, "edge"} & self.marked(), day)

    def test_a_type_component_a_whole_region_no_longer_names_is_spared_for_the_gap(
        self,
    ) -> None:
        # With firewalls in both regions each type component is named by its
        # region. Once the east is refused the tree holds one, under the
        # name alone: the west's old one carries a name no record holds, so
        # it is spared while the gap lasts. Once the east is read again the
        # tree names both by region again, and the one under the name alone
        # is the orphan.
        self.run_once(self.both(["e1"], ["w1"]), 0)
        east, west = f"{FIREWALL} (AWS ({EAST}))", f"{FIREWALL} (AWS ({WEST}))"
        for day in (1, 9):
            self.run_once(self.both(None, ["w1"]), day)
            held = self.held()
            self.assertLessEqual({FIREWALL, east, west, "e1", "w1"}, set(held), day)
            self.assertFalse({east, west, "e1", "w1", FIREWALL} & self.marked(), day)
            self.assertIn(NOT_READ, held[west]["description"], day)
        for day in (10, 17):
            self.run_once(self.both(["e1"], ["w1"]), day)
            self.assertFalse({east, west, "e1", "w1"} & self.marked(), day)
            self.assertEqual(FIREWALL in self.held(), day < 17, day)


PAD = [f"pad{number}" for number in range(40)]


class FoundGoneTest(RunsTest):
    """A component a run found gone under a region that listed its type
    whole keeps its record in Bronze, saying so, until Ardoq has deleted it:
    a run that could not tell what is gone does not leave it spared for good,
    and the record never places a name another tree was given since."""

    def gap(self, west: Sequence[str], east: Optional[Sequence[str]] = None) -> Clients:
        return {EAST: region("vpc-e", PAD, east), WEST: region("vpc-w", PAD, west)}

    def first(self) -> None:
        self.run_once(self.gap(["w1", "w2"], ["e1"]), 0)

    def goes_by(self, last: int, *days: int) -> None:
        """The west's "w2" is still in Ardoq on ``days``, before the last,
        and gone on ``last``; its record goes from Bronze after it."""
        for day in days:
            self.run_once(self.gap(["w1"]), day)
            self.assertIn("w2", self.held(), day)
            self.assertIn("w2", self.found(), day)
            self.assertNotIn("w2", self.canonical(), day)
        self.run_once(self.gap(["w1"]), last)
        self.assertNotIn("w2", self.held())
        self.run_once(self.gap(["w1"]), last + 1)
        self.assertNotIn("w2", self.bronze())
        self.assertLessEqual({"w1", "e1"}, set(self.held()))

    def test_one_found_gone_by_a_job_that_stopped_still_goes(self) -> None:
        self.first()
        self.run_once(self.gap(["w1"]), 1, stopped=True)
        self.assertIn("w2", self.found())
        # The next run trusts no copy, and spares it; the record stays, and
        # the run after places it again.
        self.run_once(self.gap(["w1"]), 2)
        self.assertNotIn("w2", self.marked())
        self.assertIn("no push is known to have left it", self.logged)
        self.goes_by(10, 3, 9)

    def test_one_found_gone_before_a_copy_that_could_not_be_read_still_goes(self) -> None:
        self.first()
        self.run_once(self.gap(["w1"]), 1)
        marks = copy.deepcopy(self.marks)
        self.assertIn("w2", self.marked())
        with patch.object(self.memory, "read_source_raw", side_effect=APIError("warehouse down")):
            self.run_once(self.gap(["w1"]), 2)
        self.assertEqual(self.marks, marks)
        self.run_once(self.gap(["w1"]), 3)
        self.assertEqual(self.marks, marks)
        # Its grace period runs from the day it was found gone.
        self.goes_by(8, 4, 7)

    def test_a_record_found_gone_is_not_counted_as_one_kept_as_not_read(self) -> None:
        self.run_once({EAST: region("vpc-e", PAD, []), WEST: region("vpc-w", PAD, ["w1", "w2"])}, 0)
        self.run_once(self.gap(["w1"]), 1)
        self.assertIn("w2", self.found())
        kinds = self.unread[f"{self.workspace}|AWS"]["kinds"]
        self.assertEqual((kinds[FIREWALL]["state"], kinds[FIREWALL]["count"]), ("absent", 0))

    def test_a_name_a_push_without_its_copy_gave_another_region_is_kept(self) -> None:
        self.first()
        self.run_once(self.gap(["w1"]), 1)
        self.assertIn("w2", self.found())
        # A push the breaker held back gives the east a firewall "w2": the
        # copy no longer vouches for the record of the west's.
        self.run_once(self.gap(["w1"], ["e1", "w2"]), 2, tripped=True)
        ids = {"w2": self.held()["w2"]["_id"]}
        for day in (3, 4, 10, 11, 12):
            self.run_once(self.gap(["w1"]), day)
            self.assertEqual({"w2": self.held().get("w2", {}).get("_id")}, ids, day)
            self.assertNotIn("w2", self.marked(), day)
            self.assertNotIn("w2", self.found(), day)

    def test_a_record_found_gone_in_a_copy_the_state_does_not_name_places_nothing(
        self,
    ) -> None:
        self.first()
        self.run_once(self.gap(["w1"]), 1)
        before = copy.deepcopy(self.memory.bronze["AWS_tree"])
        # The east lists a firewall "w2", read whole: the record goes.
        self.run_once(self.gap(["w1"], ["e1", "w2"]), 2)
        self.assertNotIn("w2", self.found())
        self.assertNotIn("w2", self.marked())
        # The store is restored to the copy of day 1; the state names day 2's.
        self.memory.bronze["AWS_tree"] = before
        for day in (3, 4, 10, 11, 12):
            self.run_once(self.gap(["w1"]), day)
            self.assertIn("w2", self.held(), day)
            self.assertNotIn("w2", self.marked(), day)
            self.assertNotIn("w2", self.found(), day)

    def test_a_copy_restored_under_names_the_state_vouches_for_places_none(self) -> None:
        self.first()
        self.run_once(self.gap(["w1"]), 1)
        before = copy.deepcopy(self.memory.bronze["AWS_tree"])
        # The east lists a firewall "w2" while the west is refused: Ardoq's
        # "w2" is the east's now, and the state vouches for the west's record
        # found gone in a copy that also holds the east's.
        self.run_once(
            {EAST: region("vpc-e", PAD, ["e1", "w2"]), WEST: region("vpc-w", PAD, None)}, 2
        )
        self.assertIn("w2", self.found())
        ids = {"w2": self.held()["w2"]["_id"]}
        # The store is restored to the copy of day 1, which has no record of
        # the east's "w2"; the state names day 2's copy.
        self.memory.bronze["AWS_tree"] = before
        for day in (3, 4, 10, 11, 12):
            self.run_once(self.gap(["w1"]), day)
            self.assertEqual({"w2": self.held().get("w2", {}).get("_id")}, ids, day)
            self.assertNotIn("w2", self.marked(), day)
            self.assertNotIn("w2", self.found(), day)

    def test_a_component_known_by_its_parent_s_name_stays_until_every_root_reads_whole(
        self,
    ) -> None:
        # Two regions read whole hold a firewall "x", so Ardoq knows each by
        # its parent's name too; a third is refused firewalls from day 1. Once
        # the west's is gone the east's is pushed under the bare name, and the
        # names as read give neither of the old ones: both are spared, saying
        # they were not read, while any region is unread for firewalls, and
        # Bronze keeps the west's record as found gone, out of the canonical
        # model. Once every region lists firewalls whole both go after the
        # grace period. Placing them by the name they were pushed under
        # instead was what once deleted a live component.
        third = "eu-west-1"

        def clients(west: Sequence[str], refused: Optional[Sequence[str]] = None) -> Clients:
            return {
                EAST: region("vpc-e", PAD, ["x"]),
                WEST: region("vpc-w", PAD, west),
                third: region("vpc-t", PAD, refused),
            }

        self.run_once(clients(["x", "w1"], ["t1"]), 0)
        old = {f"x ({FIREWALL} (AWS ({where})))" for where in (EAST, WEST)}
        self.assertLessEqual(old, set(self.held()))
        for day in (1, 2, 9, 10, 30):
            self.run_once(clients(["w1"]), day)
            held = self.held()
            self.assertLessEqual({*old, "x"}, set(held), day)
            self.assertFalse({*old, "x"} & self.marked(), day)
            for name in old:
                self.assertIn(NOT_READ, held[name]["description"], (day, name))
            self.assertNotIn(NOT_READ, held["x"]["description"], day)
            records = self.memory.bronze["AWS_tree"]
            places = sorted(r["id"].split("#")[0] for r in records if r["name"] == "x")
            self.assertEqual(places, [f"aws-{EAST}", f"aws-{WEST}"], day)
            self.assertIn("x", self.found(), day)
            handed = [str(r["id"]) for r in self.handed.call_args.args[1] if r["name"] == "x"]
            self.assertEqual([place.split("#")[0] for place in handed], [f"aws-{EAST}"], day)
        for day in (31, 37):
            self.run_once(clients(["w1"], ["t1"]), day)
            self.assertLessEqual(old, self.marked(), day)
            self.assertLessEqual(old, set(self.held()), day)
            self.assertNotIn("x", self.found(), day)
        self.run_once(clients(["w1"], ["t1"]), 38)
        self.assertFalse(old & set(self.held()))
        self.assertIn("x", self.held())
        self.assertNotIn("x", self.marked())

    def test_a_deletion_of_another_type_under_the_name_takes_no_record(self) -> None:
        # The west holds a subnet and a firewall both named "dup"; a third
        # region is refused firewalls from day 1, when the west's firewall
        # goes. Ardoq spares it while the gap lasts, and Bronze keeps its
        # record. The subnet goes on day 10 and is deleted on day 17: that is
        # not the firewall, whose record stays.
        third = "eu-west-1"
        subnets = [*PAD, "dup"]

        def clients(
            west: Sequence[str], refused: Optional[Sequence[str]], held: Sequence[str]
        ) -> Clients:
            return {
                EAST: region("vpc-e", PAD, ["e1"]),
                WEST: region("vpc-w", held, west),
                third: region("vpc-t", PAD, refused),
            }

        self.run_once(clients(["w1", "dup"], ["t1"], subnets), 0)
        firewall = f"dup ({FIREWALL} (AWS ({WEST})))"
        self.assertIn(firewall, self.held())
        for day in (1, 2, 9):
            self.run_once(clients(["w1"], None, subnets), day)
        for day in (10, 16, 17, 18, 30):
            self.run_once(clients(["w1"], None, PAD), day)
            held = self.held()
            self.assertIn(firewall, held, day)
            self.assertIn(NOT_READ, held[firewall]["description"], day)
            self.assertNotIn(firewall, self.marked(), day)
            kept = [r for r in self.memory.bronze["AWS_tree"] if r["name"] == "dup"]
            self.assertEqual([r["resource_type"] for r in kept], [FIREWALL], day)
            self.assertIn("dup", self.found(), day)
            self.assertNotIn("dup", self.canonical(), day)
            self.assertEqual("dup" in held, day < 17, day)
        self.assertEqual({name for name in self.held() if name.startswith("dup")}, {firewall})

    def test_with_orphan_deletion_off_none_is_kept_and_it_goes_once_switched_on(self) -> None:
        # A run that may delete nothing keeps no record as found gone, so
        # neither Bronze nor the state grows while the gap lasts. What the
        # west listed whole without is still remembered with its type, and
        # the first run that may delete marks it and deletes it after the
        # grace period.
        off = {FF_FEATURE_ALIGNER_ORPHAN_DELETION: False}
        self.run_once(self.gap(["w1", "w2"], ["e1"]), 0, **off)
        for day in (1, 2, 5):
            self.run_once(self.gap(["w1"]), day, **off)
            self.assertIn("w2", self.held(), day)
            self.assertEqual(self.found(), set(), day)
            self.assertNotIn("w2", self.bronze(), day)
            self.assertEqual(self.copies[f"{self.workspace}|AWS"]["gone"], {}, day)
            kinds = self.unread[f"{self.workspace}|AWS"]["kinds"]
            self.assertEqual(kinds[FIREWALL]["listed_gone"], {"w2": f"aws-{WEST}"}, day)
        for day in (6, 12):
            self.run_once(self.gap(["w1"]), day)
            self.assertIn("w2", self.marked(), day)
            self.assertIn("w2", self.held(), day)
        self.run_once(self.gap(["w1"]), 13)
        self.assertNotIn("w2", self.held())
        self.assertLessEqual({"w1", "e1"}, set(self.held()))

    def test_with_the_aligner_off_what_went_is_spared_until_the_type_is_read_whole(
        self,
    ) -> None:
        # With the aligner off nothing is remembered of what the west listed
        # whole without: once it is on, that component is spared, saying it
        # was not read, until every region lists firewalls whole again.
        off = {FF_FEATURE_MODEL_ALIGNER: False}
        self.run_once(self.gap(["w1", "w2"], ["e1"]), 0, **off)
        for day in (1, 5):
            self.run_once(self.gap(["w1"]), day, **off)
            self.assertNotIn("w2", self.bronze(), day)
        for day in (6, 13, 30):
            self.run_once(self.gap(["w1"]), day)
            self.assertIn(NOT_READ, self.held()["w2"]["description"], day)
            self.assertNotIn("w2", self.marked(), day)
            self.assertEqual(self.found(), set(), day)
        self.run_once(self.gap(["w1"], ["e1"]), 31)
        self.assertIn("w2", self.marked())
        self.run_once(self.gap(["w1"], ["e1"]), 38)
        self.assertNotIn("w2", self.held())

    def test_a_record_found_gone_is_not_vouched_for_once_the_state_is_reset(self) -> None:
        self.first()
        self.run_once(self.gap(["w1"]), 1)
        self.assertIn("w2", self.found())
        marks = copy.deepcopy(self.marks)
        self.disk.pop(TREE_COPY_STATE_KEY)
        self.copies.clear()
        for day in (2, 3, 10, 11):
            self.run_once(self.gap(["w1"]), day)
            self.assertIn("w2", self.held(), day)
            self.assertEqual(self.marks, marks, day)
            self.assertEqual(self.bronze()["w2"], "unknown", day)
        # Once every region lists firewalls whole it is judged, and its mark
        # is long past its grace period.
        self.run_once(self.gap(["w1"], ["e1"]), 12)
        self.assertNotIn("w2", self.held())
        self.assertLessEqual({"w1", "e1"}, set(self.held()))


class MaskedRuns(RunsTest):
    """Runs through a deployment whose one environment, its primary, is a
    masked DEV tenant (ADR 0061): Ardoq holds each component under a
    pseudonym where the tree and Bronze hold its name."""

    def setUp(self) -> None:
        super().setUp()
        Config.ARDOQ_ENVIRONMENTS = {1: {"url": BASE_URL, "token": "t", "org_label": None}}
        Config.ARDOQ_MASKING_KEY = "11" * 32
        self.masking: Dict[str, Any] = {}
        self.departed: Any = None

    def keep_departed(self, record: Mapping[str, Any]) -> None:
        self.departed = json.loads(json.dumps(record))

    def gap(self, west: Sequence[str], east: Optional[Sequence[str]] = None) -> Clients:
        return {EAST: region("vpc-e", PAD, east), WEST: region("vpc-w", PAD, west)}

    def session(self) -> requests.Session:
        """The session that reaches every environment of the deployment."""
        return fake_session(self.server)

    def masked(self) -> FakeArdoq:
        """A masked environment of the deployment."""
        return self.server

    def run_once(self, clients: Clients, day: int, *args: Any, **how: Any) -> AWSConnector:
        flags = FakeFlags(**{FF_FEATURE_ENVIRONMENT_MASKING: True})
        self.multi = ArdoqMultiClient(flags, session=self.session())
        self.masking = self.multi.masking_states(self.masking)
        today = (DAY + timedelta(days=day)).date()
        self.multi.read_departed_names(self.departed, today, self.keep_departed)
        self.client = self.multi  # type: ignore[assignment]
        connector = super().run_once(clients, day, *args, **how)
        self.masking = self.multi.settled_masking_states(True)
        self.multi.keep_departed_names(True)
        self.assertNotIn(
            "w2", {str(c["name"]) for c in self.masked().components_in(self.workspace)}
        )
        return connector


class MaskedFoundGoneTest(MaskedRuns):
    """One found gone goes from a masked primary as it goes from an unmasked
    one."""

    def test_one_found_gone_goes_from_a_masked_primary_as_from_any(self) -> None:
        self.run_once(self.gap(["w1", "w2"], ["e1"]), 0)
        (w2,) = self.multi._stored_names(self.multi._reader(), ["w2"]) & set(self.held())
        self.run_once(self.gap(["w1"]), 1)
        self.assertIn(w2, self.marked())
        self.assertIn("w2", self.found())
        # The state keeps it by its name, for the runs of its grace period.
        kinds = self.unread[f"{self.workspace}|AWS"]["kinds"]
        self.assertEqual(list(kinds[FIREWALL][LISTED_GONE]), ["w2"])
        self.run_once(self.gap(["w1"]), 8)
        self.assertNotIn(w2, self.held())
        self.assertIn("w2", self.found())
        self.run_once(self.gap(["w1"]), 9)
        self.assertNotIn("w2", self.bronze())
        self.assertEqual(self.found(), set())

    def test_two_names_that_share_a_pseudonym_are_neither_taken_for_gone(self) -> None:
        # Which of the two components is whose is unknown once one name
        # leaves, so each is kept as one of a kind that was not read.
        with colliding_names("w1", "w2"):
            self.run_once(self.gap(["w1", "w2"], ["e1"]), 0)
            held = set(self.held())
            self.run_once(self.gap(["w1"]), 1)
        kinds = self.unread[f"{self.workspace}|AWS"]["kinds"]
        self.assertNotIn(LISTED_GONE, kinds[FIREWALL])
        self.assertEqual(held - set(self.held()), set())
        self.assertEqual(self.marked() & held, set())


class NoTree(AWSConnector):
    """AWS, with a tree read that returns none where it should return a list."""

    def fetch_resource_tree(self) -> Any:
        return None


class MaskedSecondary(MaskedRuns):
    """A deployment that pushes to production and, masked, to a DEV tenant."""

    DEV_URL = "https://dev.ardoq.test"

    def setUp(self) -> None:
        super().setUp()
        self.dev = FakeArdoq()
        self.dev.workspaces[self.workspace] = dict(self.server.workspaces[self.workspace])
        Config.ARDOQ_ENVIRONMENTS = {
            4: {"url": BASE_URL, "token": "t", "org_label": None},
            1: {"url": self.DEV_URL, "token": "t", "org_label": None},
        }

    def session(self) -> requests.Session:
        session = fake_session(self.server)
        session.mount(self.DEV_URL, FakeArdoqAdapter(self.dev))
        return session

    def masked(self) -> FakeArdoq:
        return self.dev


class TreeReadOfNone:
    """A tree read that returns ``None`` is a failed read (ADR 0066): the
    source is recorded as failed, nothing is sent to change any environment,
    and what each holds is as the last whole read left it, however long the
    read goes on returning none. Read as an empty tree, as it was before, the
    read failed nothing and left it to the deletion breaker to hold back the
    deletion of everything the source had pushed."""

    def environments(self) -> List[FakeArdoq]:
        raise NotImplementedError

    def test_it_fails_the_source_and_changes_nothing_in_any_environment(self) -> None:
        test = cast(RunsTest, self)
        clients: Clients = {
            EAST: region("vpc-e", PAD, ["e1"]),
            WEST: region("vpc-w", PAD, ["w1"]),
        }
        test.run_once(clients, 0)
        servers = self.environments()
        held = [copy.deepcopy(server.components_in(test.workspace)) for server in servers]
        test.assertTrue(all(held))
        sent: List[Tuple[Optional[str], Optional[str]]] = []
        for server in servers:
            self.record(server, sent)
        test.connector_class = NoTree
        for day in (1, 40, 80):
            with test.subTest(day=day):
                test.run_once(clients, day, fails=True)
                test.assertIn("AWS", test.failed_sources)
                test.assertIn("AWS", test.failed_trees)
                test.assertIn("Model-tree read failed", test.logged)
                test.assertIn("NoTree reads a tree and returned none", test.logged)
                test.assertNotIn("treated as orphans", test.logged)
                test.assertEqual([request for request in sent if request[0] != "GET"], [])
                now = [server.components_in(test.workspace) for server in servers]
                test.assertEqual(now, held)
                test.assertEqual(test.marked(), set())

    @staticmethod
    def record(server: FakeArdoq, sent: List[Tuple[Optional[str], Optional[str]]]) -> None:
        handle = server.handle

        def recorded(request: requests.PreparedRequest) -> requests.Response:
            sent.append((request.method, request.url))
            return handle(request)

        server.handle = recorded  # type: ignore[method-assign]


class TestATreeReadOfNoneInOneEnvironment(TreeReadOfNone, RunsTest):
    def environments(self) -> List[FakeArdoq]:
        return [self.server]


class TestATreeReadOfNoneWithAMaskedPrimary(TreeReadOfNone, MaskedRuns):
    def environments(self) -> List[FakeArdoq]:
        return [self.server]


class TestATreeReadOfNoneWithAMaskedSecondary(TreeReadOfNone, MaskedSecondary):
    def environments(self) -> List[FakeArdoq]:
        return [self.server, self.dev]

    def test_the_secondary_holds_the_tree_masked(self) -> None:
        self.run_once({EAST: region("vpc-e", PAD, ["e1"])}, 0)
        self.assertIn("e1", self.held())
        masked = {str(c["name"]) for c in self.dev.components_in(self.workspace)}
        self.assertEqual(len(masked), len(self.held()))
        self.assertNotIn("e1", masked)


class SavedDigestTest(ConfigSandbox):
    """The record of a source's Bronze copy through whole runs of the sync:
    read from the saved state, written ahead of a tree pushed with or
    without its copy, and trusted only once a tree was pushed with its copy
    written. A source that says nothing per root keeps none."""

    KEY = "ws-stub|Stub"

    def setUp(self) -> None:
        super().setUp()
        self.disk: Dict[str, Any] = {}
        self.saves: List[Any] = []
        self.failing: Set[int] = set()

    def run_sync(
        self,
        tree: List[ResourceNode],
        push: Any = None,
        roots: bool = True,
        tripped: bool = False,
        load: Any = None,
    ) -> List[Any]:
        """One run; what each save of the state held of the copies, in order.
        ``roots``, the stub says per root what it read."""
        stub = TreeStub(tree)
        if roots:
            stub._report = replace(stub._report, unread_resource_types_by_root={"r": frozenset()})
        manager = bare_manager([stub], FakeFlags(**{FF_FEATURE_MODEL_ALIGNER: False}))
        store = doubled(manager.state.store).other
        store.load_state.side_effect = load or (lambda: copy.deepcopy(self.disk))
        self.saves = []

        def save(state: Mapping[str, Any]) -> None:
            self.saves.append(copy.deepcopy(state.get(TREE_COPY_STATE_KEY)))
            if len(self.saves) in self.failing:
                raise IntegrationError("volume full")
            self.disk = json.loads(json.dumps(redact_state(state), default=str))

        store.save_state.side_effect = save
        store.read_source_raw.return_value = None
        if tripped:
            scripted(manager.state.lifecycle).tripped_sources = frozenset({"Stub"})
        as_mock(manager.state.ardoq.push_model_tree).side_effect = push
        self.pushed = as_mock(manager.state.ardoq.push_model_tree)
        with patch.object(ModelAligner, "source_is_absent", return_value=True):
            manager.run()
        return self.saves

    def enrich(
        self, tree: Union[List[ResourceNode], Exception], tripped: bool = False, load: Any = None
    ) -> None:
        """One enrichment of the trees, with the stub saying per root what it read."""
        stub = TreeStub(tree)
        stub._report = replace(stub._report, unread_resource_types_by_root={"r": frozenset()})
        manager = bare_manager([stub], FakeFlags(**{FF_FEATURE_MODEL_ALIGNER: False}))
        manager.state.intel_enricher = MagicMock(providers=["GTI"])
        as_mock(manager.state.intel_enricher.enrich).return_value = ([], MagicMock(errors=[]))
        store = doubled(manager.state.store).other
        store.load_state.side_effect = load or (lambda: copy.deepcopy(self.disk))

        def save(state: Mapping[str, Any]) -> None:
            self.disk = json.loads(json.dumps(redact_state(state), default=str))

        store.save_state.side_effect = save
        store.read_source_raw.return_value = None
        if tripped:
            scripted(manager.state.lifecycle).tripped_sources = frozenset({"Stub"})
        with patch.object(ModelAligner, "source_is_absent", return_value=True):
            try:
                manager.enrich_model_trees()
            except APIError:
                pass

    def tree(self, *names: str) -> List[ResourceNode]:
        root = ResourceNode(id="r", name="Root", depth=0, source="Stub", resource_type="Root")
        return [root] + [
            ResourceNode(
                id=name, name=name, depth=1, source="Stub", parent_id="r", resource_type="Leaf"
            )
            for name in names
        ]

    def held(self, trusted: bool, *names: str) -> Dict[str, Any]:
        records = [{"id": "r", "parent_id": None, "name": "Root", "resource_type": "Root"}]
        records += [
            {"id": name, "parent_id": "r", "name": name, "resource_type": "Leaf"} for name in names
        ]
        digest = copy_digest(records) if names else copy_digest([])
        return {self.KEY: {"copy": digest, "trusted": trusted, "gone": {}, "deleted": {}}}

    def test_the_record_is_written_ahead_of_the_push_and_trusted_with_the_run(self) -> None:
        # Before the tree is pushed, the saved state names its copy, not
        # trusted; the run's own save trusts it.
        self.assertEqual(
            self.run_sync(self.tree("a")), [self.held(False, "a"), self.held(True, "a")]
        )
        self.assertEqual(
            self.run_sync(self.tree("a", "b")),
            [self.held(False, "a", "b"), self.held(True, "a", "b")],
        )
        self.assertEqual(self.disk[TREE_COPY_STATE_KEY], self.held(True, "a", "b"))

    def test_a_push_that_failed_leaves_the_copy_untrusted(self) -> None:
        self.run_sync(self.tree("a"))
        # Ardoq refuses the tree, and then the push raises something else:
        # either way the run, which fails, leaves the new copy untrusted.
        refusals: List[Exception] = [APIError("Ardoq refused"), RuntimeError("boom")]
        for refusal in refusals:
            with self.assertRaises(APIError), self.assertLogs(level=logging.ERROR):
                self.run_sync(self.tree("a", "b"), push=refusal)
            self.assertEqual(self.saves, [self.held(False, "a", "b")] * 2)

    def test_an_empty_tree_that_is_whole_is_settled_as_any_other(self) -> None:
        self.run_sync(self.tree("a"))
        self.assertEqual(self.run_sync([]), [self.held(False), self.held(True)])
        self.assertNotEqual(copy_digest([]), self.held(True, "a")[self.KEY]["copy"])

    def test_a_tree_pushed_without_its_copy_is_not_pushed_when_that_cannot_be_said(
        self,
    ) -> None:
        self.run_sync(self.tree("a"))
        trusted = self.held(True, "a")
        # The breaker holds the source back: its tree goes without its copy,
        # once the saved state says the copy is not trusted.
        self.assertEqual(
            self.run_sync(self.tree("a", "b"), tripped=True), [self.held(False, "a")] * 2
        )
        self.assertEqual(self.pushed.call_count, 1)
        self.run_sync(self.tree("a"))
        # When that cannot be written, the tree does not go.
        self.failing = {1}
        with self.assertRaises(APIError) as raised, self.assertLogs(level=logging.ERROR) as logs:
            self.run_sync(self.tree("a", "b"), tripped=True)
        self.assertIn("Stub", str(raised.exception))
        self.assertIn("Not pushed this run", "\n".join(logs.output))
        self.assertEqual(self.pushed.call_count, 0)
        self.assertEqual(self.disk[TREE_COPY_STATE_KEY], trusted)

    def test_an_enrichment_reads_the_records_and_saves_what_its_pushes_made_of_them(
        self,
    ) -> None:
        self.run_sync(self.tree("a"))
        # A tree that cannot be read is not pushed: the record stays trusted.
        with self.assertLogs(level=logging.ERROR):
            self.enrich(APIError("down"))
        self.assertEqual(self.disk[TREE_COPY_STATE_KEY], self.held(True, "a"))
        # A tree pushed with its copy is trusted with that copy.
        self.enrich(self.tree("a", "b"))
        self.assertEqual(self.disk[TREE_COPY_STATE_KEY], self.held(True, "a", "b"))
        # One pushed without it leaves the copy untrusted.
        with self.assertLogs(level=logging.WARNING):
            self.enrich(self.tree("a"), tripped=True)
        self.assertEqual(self.disk[TREE_COPY_STATE_KEY], self.held(False, "a", "b"))

    def test_a_run_and_an_enrichment_read_what_the_last_push_named_and_save_it(self) -> None:
        # Beside the copies: the aligner, off here, would have read and written it.
        named = {self.KEY: {"seen": "0a" * 6, "names": {"a": "a (Root)"}}}
        self.disk = {"pushed_names": copy.deepcopy(named)}
        self.run_sync(self.tree("a"))
        self.assertEqual(self.disk["pushed_names"], named)
        self.enrich(self.tree("a"))
        self.assertEqual(self.disk["pushed_names"], named)

    def test_a_record_a_restore_took_away_while_the_run_was_going_is_not_written_back(
        self,
    ) -> None:
        named = {self.KEY: {"seen": "0a" * 6, "names": {"a": "a (Root)"}}}
        self.disk = {"pushed_names": copy.deepcopy(named)}

        def restore(*_args: Any, **_kwargs: Any) -> None:
            # A restore of the workspace resets its sources while the tree is pushed.
            self.disk = {key: value for key, value in self.disk.items() if key != "pushed_names"}

        with self.assertLogs(level=logging.WARNING) as logs:
            self.run_sync(self.tree("a"), push=restore)
        self.assertNotIn("pushed_names", self.disk)
        self.assertIn("a restore took away are not written back", "\n".join(logs.output))
        # One that is still there is saved as ever.
        self.disk = {"pushed_names": copy.deepcopy(named)}
        self.run_sync(self.tree("a"))
        self.assertEqual(self.disk["pushed_names"], named)

    def test_a_copy_record_a_restore_took_away_during_the_push_is_not_written_back(self) -> None:
        """A restore of the workspace resets its sources: no push is known to
        have left its copy, and the next run spares everything. A run that
        was going must not say at its end that its own copy is what Ardoq
        holds."""
        self.run_sync(self.tree("a"))
        self.assertEqual(self.disk[TREE_COPY_STATE_KEY], self.held(True, "a"))

        def restore(*_args: Any, **_kwargs: Any) -> None:
            self.disk = {k: v for k, v in self.disk.items() if k != TREE_COPY_STATE_KEY}

        with self.assertLogs(level=logging.WARNING) as logs:
            self.run_sync(self.tree("a", "b"), push=restore)
        self.assertNotIn(TREE_COPY_STATE_KEY, self.disk)
        self.assertIn(
            "1 record(s) of a tree's Bronze copy that a restore took away are not written back, "
            "and the next run spares what that tree lacks",
            "\n".join(logs.output),
        )
        # The run after starts from no record, and trusts its own push.
        self.run_sync(self.tree("a", "b"))
        self.assertEqual(self.disk[TREE_COPY_STATE_KEY], self.held(True, "a", "b"))

    def test_a_copy_record_a_restore_took_away_before_the_push_is_not_written_ahead(self) -> None:
        self.run_sync(self.tree("a"))
        loads = 0
        whole = self.disk

        def load() -> Dict[str, Any]:
            # The run reads its state; the restore comes right after.
            nonlocal loads
            loads += 1
            if loads == 2:
                self.disk = {k: v for k, v in self.disk.items() if k != TREE_COPY_STATE_KEY}
            return copy.deepcopy(whole if loads == 1 else self.disk)

        with self.assertLogs(level=logging.WARNING):
            saves = self.run_sync(self.tree("a", "b"), load=load)
        # Neither ahead of the push nor at the end.
        self.assertEqual(saves, [None])
        self.assertNotIn(TREE_COPY_STATE_KEY, self.disk)
        self.assertEqual(self.pushed.call_count, 1)

    def test_a_copy_record_the_run_itself_wrote_first_is_not_written_back_either(self) -> None:
        # No record when the run began: it wrote one ahead, and the restore
        # came during the push.
        def restore(*_args: Any, **_kwargs: Any) -> None:
            self.assertIn(TREE_COPY_STATE_KEY, self.disk)
            self.disk = {k: v for k, v in self.disk.items() if k != TREE_COPY_STATE_KEY}

        with self.assertLogs(level=logging.WARNING):
            self.run_sync(self.tree("a"), push=restore)
        self.assertNotIn(TREE_COPY_STATE_KEY, self.disk)

    def test_an_enrichment_going_during_a_restore_writes_no_copy_record_back(self) -> None:
        self.run_sync(self.tree("a"))
        self.assertIn(TREE_COPY_STATE_KEY, self.disk)

        loads = 0
        whole = self.disk

        def load() -> Dict[str, Any]:
            # The enrichment reads its state; the restore comes right after.
            nonlocal loads
            loads += 1
            if loads == 2:
                self.disk = {k: v for k, v in self.disk.items() if k != TREE_COPY_STATE_KEY}
            return copy.deepcopy(whole if loads == 1 else self.disk)

        with self.assertLogs(level=logging.WARNING):
            self.enrich(self.tree("a", "b"), load=load)
        self.assertNotIn(TREE_COPY_STATE_KEY, self.disk)

    def test_a_record_taken_away_does_not_hold_the_tree_back(self) -> None:
        manager = bare_manager([TreeStub(self.tree("a"))], FakeFlags())
        store = doubled(manager.state.store).other
        store.load_state.side_effect = lambda: {"other": 1}
        manager.state.tree_copies_known = {"ws|Stub"}
        gaps = TreeGaps(manager.state)
        with self.assertNoLogs(level=logging.ERROR):
            saved = gaps._save_ahead("Stub", "ws|Stub", None)  # pyright: ignore[reportPrivateUsage]
        self.assertIs(saved, True)
        store.save_state.assert_not_called()

    def test_only_a_record_the_run_knew_and_the_state_lost_is_taken_for_restored(self) -> None:
        held: Dict[str, Any] = {"copy": "0a", "trusted": True, "gone": {}, "deleted": {}}
        copies: Dict[str, Any] = {"ws|A": held, "ws|B": held, "ws|New": held}
        on_disk: Dict[str, Any] = {TREE_COPY_STATE_KEY: {"ws|B": held}}
        self.assertEqual(copies_taken_away(copies, {"ws|A", "ws|B"}, on_disk), ["ws|A"])
        self.assertEqual(copies_taken_away(copies, {"ws|A", "ws|B"}, {}), ["ws|A", "ws|B"])
        self.assertEqual(copies_taken_away(copies, {"ws|A"}, {TREE_COPY_STATE_KEY: 7}), ["ws|A"])
        # In one order from run to run, however the state holds them.
        turned: Dict[str, Any] = {"ws|B": held, "ws|A": held}
        self.assertEqual(copies_taken_away(turned, {"ws|A", "ws|B"}, {}), ["ws|A", "ws|B"])
        # The other trees' records are saved as ever.
        manager = bare_manager([TreeStub(self.tree("a"))], FakeFlags())
        manager.state.tree_copies_known = {"ws|A", "ws|B"}
        state: Dict[str, Any] = {TREE_COPY_STATE_KEY: dict(copies), "other": 1}
        with self.assertLogs(level=logging.WARNING):
            manager._drop_copies_taken_away(state, on_disk)  # pyright: ignore[reportPrivateUsage]
        self.assertEqual(state, {TREE_COPY_STATE_KEY: {"ws|B": held, "ws|New": held}, "other": 1})
        as_mock(manager.state.audit.log).assert_called_once_with(
            "state.tree_copies.dropped", run_id=manager.state.run_id, count=1
        )
        state = {TREE_COPY_STATE_KEY: {"ws|A": held}}
        with self.assertLogs(level=logging.WARNING):
            manager._drop_copies_taken_away(state, on_disk)  # pyright: ignore[reportPrivateUsage]
        self.assertEqual(state, {})
        untouched: List[Dict[str, Any]] = [
            {},
            {TREE_COPY_STATE_KEY: 7},
            {TREE_COPY_STATE_KEY: {"ws|B": held}},
        ]
        for nothing in untouched:
            with self.assertNoLogs(level=logging.WARNING):
                manager._drop_copies_taken_away(  # pyright: ignore[reportPrivateUsage]
                    nothing, on_disk
                )

    def test_a_source_that_says_nothing_per_root_keeps_no_record(self) -> None:
        # One save a run, with no record, and a held-back tree that goes
        # whatever becomes of the save, as before there were records.
        self.assertEqual(self.run_sync(self.tree("a"), roots=False), [None])
        self.assertNotIn(TREE_COPY_STATE_KEY, self.disk)
        self.failing = {1}
        with self.assertRaises(IntegrationError):
            self.run_sync(self.tree("a", "b"), roots=False, tripped=True)
        self.assertEqual(self.pushed.call_count, 1)
        # One that said so before keeps its record no more once it has
        # pushed its copy again.
        self.failing = set()
        self.run_sync(self.tree("a"))
        self.assertEqual(self.run_sync(self.tree("a"), roots=False), [self.held(False, "a"), None])
        self.assertNotIn(TREE_COPY_STATE_KEY, self.disk)


class ReferenceTest(RunsTest):
    PEERED = [("vpc-a", "vpc-b")]
    REMOVED = [{"source": "AWS", "count": 1}]

    def test_a_peering_that_is_deleted_takes_its_reference_after_two_whole_reads(self) -> None:
        connector = self.run_once({EAST: with_peering(None)}, 0)
        self.assertEqual(len(connector.read_report().owned_reference_types), 5)
        self.assertEqual(self.references(names.REFERENCE_PEERS_WITH), self.PEERED)
        self.assertEqual(self.removals(), [])
        written = self.described(names.REFERENCE_PEERS_WITH)
        self.assertEqual(written, [owned_description(names.REFERENCE_PEERS_WITH, "AWS")])
        located = self.references(names.REFERENCE_LOCATED_IN)
        # The first whole read without it: it stays, and says since when.
        self.run_once({EAST: with_peering("deleted")}, 1)
        self.assertEqual(self.references(names.REFERENCE_PEERS_WITH), self.PEERED)
        (said,) = self.described(names.REFERENCE_PEERS_WITH)
        self.assertIn("Not stated since 2026-12-02", said)
        self.assertTrue(is_owned(said, "AWS"))
        self.assertEqual(self.removals(), [])
        # The second: it goes.
        self.run_once({EAST: with_peering("deleted")}, 2)
        self.assertEqual(self.references(names.REFERENCE_PEERS_WITH), [])
        # Every reference the tree still states is where it was, and says nothing.
        self.assertEqual(self.references(names.REFERENCE_LOCATED_IN), located)
        self.assertFalse([d for d in self.described(names.REFERENCE_LOCATED_IN) if "Not " in d])
        self.assertEqual(self.removals(), self.REMOVED)
        self.assertIn("Removed 1 reference(s)", self.logged)
        # And a run that finds nothing to remove says nothing.
        self.run_once({EAST: with_peering("deleted")}, 3)
        self.assertEqual(self.removals(), [])

    def test_a_reference_stated_again_starts_over(self) -> None:
        self.run_once({EAST: with_peering(None)}, 0)
        self.run_once({EAST: with_peering("deleted")}, 1)
        # One read lacked it, as a listing that returned less than there is;
        # the next states it, and the reference is as it was written.
        self.run_once({EAST: with_peering(None)}, 2)
        self.assertEqual(
            self.described(names.REFERENCE_PEERS_WITH),
            [owned_description(names.REFERENCE_PEERS_WITH, "AWS")],
        )
        self.run_once({EAST: with_peering("deleted")}, 3)
        self.assertEqual(self.references(names.REFERENCE_PEERS_WITH), self.PEERED)
        self.assertEqual(self.removals(), [])
        self.run_once({EAST: with_peering("deleted")}, 4)
        self.assertEqual(self.references(names.REFERENCE_PEERS_WITH), [])

    def test_a_peering_asked_for_and_then_rejected_leaves_no_reference(self) -> None:
        self.run_once({EAST: with_peering("pending-acceptance")}, 0)
        self.assertEqual(self.references(names.REFERENCE_PEERS_WITH), self.PEERED)
        self.run_once({EAST: with_peering("rejected")}, 1)
        self.run_once({EAST: with_peering("rejected")}, 2)
        self.assertEqual(self.references(names.REFERENCE_PEERS_WITH), [])

    def test_a_refused_peering_listing_removes_no_reference(self) -> None:
        self.run_once({EAST: with_peering(None)}, 0)
        self.run_once({EAST: with_peering("deleted")}, 1)
        for day in (2, 3):
            connector = self.run_once({EAST: refused("describe_vpc_peering_connections")}, day)
            self.assertNotIn(
                names.REFERENCE_PEERS_WITH, connector.read_report().owned_reference_types
            )
            self.assertIn(names.REFERENCE_LOCATED_IN, connector.read_report().owned_reference_types)
            self.assertEqual(self.references(names.REFERENCE_PEERS_WITH), self.PEERED)
            self.assertEqual(self.removals(), [])

    def test_a_region_not_read_whole_keeps_its_references_beside_one_that_was(self) -> None:
        """Two regions are two network models of one read. The peering of a
        region whose peering listing is refused is not stated and is not
        gone: no read owns its type, whichever region is read first."""
        for unread, whole in ((EAST, WEST), (WEST, EAST)):
            with self.subTest(unread=unread):
                self.setUp()
                other = region("vpc-w", ["w1"], [])
                self.run_once({unread: with_peering(None), whole: other}, 0)
                self.assertEqual(self.references(names.REFERENCE_PEERS_WITH), self.PEERED)
                refused_now = refused("describe_vpc_peering_connections")
                for day in (1, 2, 3):
                    connector = self.run_once({unread: refused_now, whole: other}, day)
                    owned = connector.read_report().owned_reference_types
                    self.assertNotIn(names.REFERENCE_PEERS_WITH, owned)
                    self.assertIn(names.REFERENCE_LOCATED_IN, owned)
                    self.assertEqual(self.references(names.REFERENCE_PEERS_WITH), self.PEERED)
                    self.assertNotIn("Not stated", self.described(names.REFERENCE_PEERS_WITH)[0])
                    self.assertEqual(self.removals(), [])

    def test_with_the_model_off_no_reference_is_owned_or_removed(self) -> None:
        self.run_once({EAST: with_peering(None)}, 0)
        for day in (1, 2):
            connector = self.run_once({EAST: with_peering("deleted")}, day, on=False)
            self.assertEqual(connector.read_report().owned_reference_types, ())
        self.assertEqual(self.references(names.REFERENCE_PEERS_WITH), self.PEERED)

    def test_a_run_that_may_delete_no_component_deletes_no_reference(self) -> None:
        for switch in (FF_FEATURE_ALIGNER_ORPHAN_DELETION, FF_FEATURE_MODEL_ALIGNER):
            with self.subTest(switch):
                self.setUp()
                self.run_once({EAST: with_peering(None)}, 0)
                for day in (1, 2, 3):
                    self.run_once({EAST: with_peering("deleted")}, day, **{switch: False})
                self.assertEqual(self.references(names.REFERENCE_PEERS_WITH), self.PEERED)
                self.assertNotIn("Not stated", self.described(names.REFERENCE_PEERS_WITH)[0])
                self.assertEqual(self.removals(), [])

    def test_orphan_marks_that_could_not_be_read_delete_no_reference(self) -> None:
        self.run_once({EAST: with_peering(None)}, 0)
        self.marks = None  # type: ignore[assignment]
        for day in (1, 2):
            self.run_once({EAST: with_peering("deleted")}, day)
        self.assertEqual(self.references(names.REFERENCE_PEERS_WITH), self.PEERED)

    def seed(self, source: str, target: str, kind: str, description: Optional[str] = None) -> str:
        """A reference made outside the sync, as a person makes one."""
        identifier = f"r-seeded-{len(self.server.references)}"
        self.server.references[identifier] = {
            "_id": identifier,
            "source": source,
            "target": target,
            "type": kind,
            "rootWorkspace": self.workspace,
            **({} if description is None else {"description": description}),
        }
        return identifier

    def test_what_a_person_or_another_source_drew_is_never_removed(self) -> None:
        self.run_once({EAST: with_peering(None)}, 0)
        held = self.held()
        other = "c-other"
        self.server.components[other] = {
            "_id": other,
            "name": "appliance",
            "typeId": "ct-general",
            "rootWorkspace": self.workspace,
            "description": "Somebody else's.\n\nSource: Other | Type: Appliance",
        }
        a, b = str(held["vpc-a"]["_id"]), str(held["vpc-b"]["_id"])
        planned = "Planned peering, drawn by an architect"
        kept = {
            # To a component of another source, in the type the tree owns.
            self.seed(a, other, names.REFERENCE_PEERS_WITH),
            self.seed(other, b, names.REFERENCE_PEERS_WITH),
            # Between the tree's own components, in a type it does not own.
            self.seed(a, b, "Depends On"),
            # Between the tree's own components in a type it owns, which it
            # does not state: drawn by hand, with a description and without.
            self.seed(b, a, names.REFERENCE_PEERS_WITH, planned),
            self.seed(b, a, names.REFERENCE_ATTACHED_TO),
            # Another source's, of the same type, between this tree's components.
            self.seed(b, a, names.REFERENCE_GOVERNED_BY, owned_description("Governed By", "Other")),
        }
        for day in (1, 2, 3):
            self.run_once({EAST: with_peering("deleted")}, day)
            self.assertLessEqual(kept, set(self.server.references), day)
            # Each is counted, every run, in an event of its own; nothing
            # was removed, so no removal is said.
            self.assertEqual(
                self.events("sync.tree_references.by_hand"), [{"source": "AWS", "count": 3}]
            )
            # The sync's own peering goes on the second day; a run that
            # removes nothing says no removal.
            self.assertEqual(self.removals(), [{"source": "AWS", "count": 1}] * (day == 2))
        self.assertIn(planned, self.described(names.REFERENCE_PEERS_WITH))
        self.assertEqual(
            self.references(names.REFERENCE_PEERS_WITH),
            [("appliance", "vpc-b"), ("vpc-a", "appliance"), ("vpc-b", "vpc-a")],
        )
        self.assertIn("Left 3 reference(s)", self.logged)

    def test_a_network_reference_typed_as_the_tree_s_own_removes_no_parent(self) -> None:
        # A workspace whose model names its containment as the network model
        # names a placement: both are then one type in Ardoq.
        Config.CLOUD_NETWORK_REFERENCE_TYPE_LOCATED_IN = "Contains"
        self.run_once({EAST: with_peering(None)}, 0)
        contained = self.references("Contains")
        self.assertGreater(len(contained), 20)
        for day in (1, 2, 3):
            self.run_once({EAST: with_peering(None)}, day)
            self.assertEqual(self.references("Contains"), contained, day)
            self.assertFalse([d for d in self.described("Contains") if "Not stated" in d])
            self.assertEqual(self.removals(), [])

    def test_a_workspace_that_cannot_be_read_fails_no_run_and_removes_nothing(self) -> None:
        self.run_once({EAST: with_peering(None)}, 0)
        self.run_once({EAST: with_peering("deleted")}, 1)
        with patch.object(
            ArdoqClient, "reconcile_tree_references", side_effect=APIError("Ardoq is down")
        ):
            self.run_once({EAST: with_peering("deleted")}, 2)
        self.assertIn("could not be removed; tried again next run", self.logged)
        self.assertEqual(self.references(names.REFERENCE_PEERS_WITH), self.PEERED)
        self.run_once({EAST: with_peering("deleted")}, 3)
        self.assertEqual(self.references(names.REFERENCE_PEERS_WITH), [])

    def environments(self) -> Tuple[ArdoqMultiClient, MagicMock, MagicMock]:
        prod, uat = MagicMock(), MagicMock()
        prod.reconcile_tree_references.return_value = TreeReferences(deleted=2)
        Config.ARDOQ_ENVIRONMENTS = {
            4: {"url": "https://prod.ardoq.test", "token": "t", "org_label": None},
            3: {"url": "https://uat.ardoq.test", "token": "t", "org_label": None},
        }
        with patch("ardoq_sync.sync.multi_client.ArdoqClient", side_effect=[prod, uat]):
            return ArdoqMultiClient(FakeFlags()), prod, uat

    def test_every_environment_removes_its_own(self) -> None:
        multi, prod, uat = self.environments()
        nodes: List[ResourceNode] = []
        asked = ("ws", nodes, "AWS", ("Peers With",), 9, "2026-12-01")
        self.assertEqual(multi.reconcile_tree_references(*asked).deleted, 2)
        for environment in (prod, uat):
            environment.reconcile_tree_references.assert_called_once_with(*asked)
        # A clean-up is no push: no environment is recorded as pushed.
        self.assertFalse([e for e in multi.environment_statuses() if e.attempted])

    def test_a_secondary_that_fails_is_not_drift_and_loses_no_count(self) -> None:
        multi, _, uat = self.environments()
        uat.reconcile_tree_references.side_effect = APIError("UAT is down")
        with self.assertLogs("ardoq_sync.sync.multi_client", "WARNING") as logged:
            result = multi.reconcile_tree_references("ws", [], "AWS", ("Peers With",), 9, "d")
        # What the primary deleted still counts against the run's bound.
        self.assertEqual(result.deleted, 2)
        uat.reconcile_tree_references.assert_called_once()
        said = "\n".join(logged.output)
        self.assertIn("tried again next run", said)
        self.assertNotIn("DRIFT", said)
        self.assertFalse([e for e in multi.environment_statuses() if e.drifted or e.attempted])

    def test_a_primary_that_fails_is_not_called_fatal_and_no_secondary_goes_ahead(self) -> None:
        multi, prod, uat = self.environments()
        prod.reconcile_tree_references.side_effect = APIError("Ardoq is down")
        with self.assertNoLogs("ardoq_sync.sync.multi_client", "ERROR"):
            with self.assertRaises(APIError):
                multi.reconcile_tree_references("ws", [], "AWS", ("Peers With",), 9, "d")
        uat.reconcile_tree_references.assert_not_called()
        self.assertFalse([e for e in multi.environment_statuses() if e.drifted or e.attempted])

    def test_only_a_reference_the_sync_wrote_twice_unstated_is_planned_to_go(self) -> None:
        def node(name: str, **fields: Any) -> ResourceNode:
            return ResourceNode(
                id=name, name=name, depth=1, source="AWS", resource_type="T", extra_fields=fields
            )

        def held(identifier: str, name: str) -> Dict[str, Any]:
            return {"_id": identifier, "name": name, "typeId": "ct-general"}

        written = owned_description("Peers With", "AWS")
        found = unstated_description(written, "AWS", "2026-12-01")

        def link(identifier: str, source: str, target: str, said: object = found) -> Dict[str, Any]:
            return {
                "_id": identifier,
                "source": source,
                "target": target,
                "type": "Peers With",
                "description": said,
            }

        nodes = [node("a"), node("b"), node("twice"), node("old", not_read_since="2026-12-01")]
        components = [
            held("c-a", "a"),
            held("c-b", "b"),
            held("c-1", "twice"),
            held("c-2", "twice"),
            held("c-old", "old"),
        ]
        references = [
            link("r-due", "c-a", "c-b"),
            link("r-new", "c-b", "c-a", written),
            link("r-twice", "c-a", "c-1"),
            link("r-old", "c-old", "c-a"),
            link("r-hand", "c-b", "c-a", "Drawn by hand."),
            link("r-bare", "c-b", "c-a", None),
            link("r-theirs", "c-b", "c-a", unstated_description(written, "Other", "d")),
            {"source": "c-a", "target": "c-b", "type": "Peers With", "description": found},
        ]
        mapper = ArdoqModelMapper()

        def plan(kinds: Tuple[str, ...] = ("Peers With",), limit: int = 9) -> Any:
            return plan_unstated(
                nodes, "AWS", components, references, mapper, kinds, "2026-12-09", limit
            )

        first = plan()
        self.assertEqual(first.delete, ["r-due"])
        self.assertEqual([identifier for identifier, _ in first.mark], ["r-new"])
        marked = first.mark[0][1]
        self.assertIn("Not stated since 2026-12-09", marked)
        self.assertTrue(is_owned(marked, "AWS") and says_unstated(marked))
        self.assertEqual(
            (first.result.deleted, first.result.marked, first.result.by_hand), (1, 1, 3)
        )
        self.assertEqual((first.result.kept, first.result.unresolved), (0, 1))
        # A network's full 3,000 references going at once take three runs.
        many = [link(f"r-{n:04}", "c-a", "c-b") for n in range(3000)]
        bulk = plan_unstated(
            nodes,
            "AWS",
            components,
            many,
            mapper,
            ("Peers With",),
            "d",
            MAX_TREE_REFERENCE_DELETIONS,
        )
        self.assertEqual((len(bulk.delete), bulk.result.left), (1000, 2000))
        # Over the bound, it is left for a later run and said to be.
        self.assertEqual((plan(limit=0).delete, plan(limit=0).result.left), ([], 1))
        # Stated again, it is kept; and with no type to look for nothing is looked at.
        nodes[0].relationships = [("b", "Peers With")]
        again = plan()
        self.assertEqual((again.delete, again.result.kept), ([], 1))
        nothing = plan(())
        self.assertEqual((nothing.delete, nothing.mark, nothing.result.by_hand), ([], [], 0))

    def test_the_line_of_the_sync_is_told_from_any_other_text(self) -> None:
        written = owned_description("Peers With", "AWS")
        self.assertTrue(is_owned(written, "AWS"))
        self.assertFalse(is_owned(written, "Azure"))
        for other in (None, 3, "", "Peers With", "Source: AWS | Synced reference, they say"):
            self.assertFalse(is_owned(other, "AWS"), other)
            self.assertFalse(says_unstated(other))
        once = unstated_description(written, "AWS", "2026-12-01")
        self.assertTrue(once.startswith("Peers With\nNot stated since 2026-12-01"))
        self.assertTrue(is_owned(once, "AWS"))
        # The network model's own, VMware's dependencies (ADR 0064) and what a
        # ServiceNow decision governs (ADR 0084).
        self.assertEqual(set(OWNED_REFERENCE_SETTINGS), OWNED_SETTING_NAMES)
        self.assertEqual(
            set(OWNED_REFERENCE_SETTINGS),
            {
                *names.NETWORK_REFERENCE_SETTINGS.values(),
                DEPENDENCY_REFERENCE_SETTING,
                GOVERNS_REFERENCE_SETTING,
            },
        )

    def test_no_more_than_the_run_s_bound_is_removed(self) -> None:
        self.run_once({EAST: with_peering(None)}, 0)
        held = self.held()
        a, b = str(held["vpc-a"]["_id"]), str(held["vpc-b"]["_id"])
        result = self.client.reconcile_tree_references(
            self.workspace, [], "AWS", ("Peers With",), 5, "2026-12-01"
        )
        self.assertEqual((result.deleted, result.kept), (0, 0))
        due = unstated_description(
            owned_description(names.REFERENCE_ATTACHED_TO, "AWS"), "AWS", "2026-12-01"
        )
        for _ in range(3):
            self.seed(b, a, names.REFERENCE_ATTACHED_TO, due)
        with patch("ardoq_sync.sync.manager_tree_gaps.MAX_TREE_REFERENCE_DELETIONS", 2):
            self.run_once({EAST: with_peering(None)}, 1)
        self.assertEqual(self.removals(), [{"source": "AWS", "count": 2}])
        self.assertEqual(self.references(names.REFERENCE_ATTACHED_TO).count(("vpc-b", "vpc-a")), 1)
        self.assertGreater(MAX_TREE_REFERENCE_DELETIONS, 2)
