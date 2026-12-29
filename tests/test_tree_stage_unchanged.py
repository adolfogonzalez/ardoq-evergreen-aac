"""The tree stage does what it did before the cloud network model (ADR 0060),
wherever the model plays no part.

Two things were added to the stage with the model: a kind may be unread under
some of a source's trees alone, and a source may own references inside its own
tree. A source that says neither must be pushed, aligned, kept in Bronze and
handed on exactly as before. Each scenario here runs the real tree stage, the
aligner and the Ardoq client against the fake Ardoq, run after run, and
reduces everything a run did to digests: the requests the cloud's client was
sent, the requests and batches Ardoq was sent, the components and references
it then held, the orphan marks, the unread state, Bronze, what was kept of an
unread kind, the canonical hand-off, the audit events and the sources held
back or failed.

``data/tree_stage_before_network_model.json`` holds those digests as the code
gave them before the model existed: this module, which uses nothing the model
added, was run against that code with ``TREE_STAGE_RECORD`` naming the file to
write. Record it again only for a change that is meant to alter what one of
these runs does, and say so with the change.

Recorded again for ADR 0087, which asks OCI Resource Search once more for the
settings of the buckets a tenancy holds: what the search was asked differs in
the two OCI runs that hold a bucket, and nothing else of any run does.
"""

import hashlib
import json
import os
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from unittest.mock import MagicMock, patch

from _fake_ardoq import BASE_URL, FakeArdoq, fake_session
from _testsupport import ConfigSandbox, FakeFlags
from test_manager import TreeStub, bare_manager
from test_unread_kinds import Memory

from ardoq_sync.config import Config
from ardoq_sync.connectors.aws import AWSConnector
from ardoq_sync.connectors.azure import AzureConnector
from ardoq_sync.connectors.gcp import GCPConnector
from ardoq_sync.connectors.oci import OCIConnector
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.client import ArdoqClient

RECORDED = Path(__file__).parent / "data" / "tree_stage_before_network_model.json"
DAY = datetime(2026, 12, 1, 8, tzinfo=timezone.utc)
# The day of each run of a cloud: read, a resource gone, its grace period over, back.
CLOUD_DAYS = (0, 1, 9, 10)

Facets = Dict[str, str]
# What a run reads its source through, and what that client was asked.
Source = Tuple[Any, Callable[[], object]]


def digest(value: object) -> str:
    text = json.dumps(value, default=str, sort_keys=True)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


class Stage:
    """One workspace of the fake Ardoq, and the state runs hand to each other."""

    def __init__(self, name: str) -> None:
        self.server = FakeArdoq()
        self.workspace = self.server.create_workspace(name)
        self.client = ArdoqClient(
            base_url_override=BASE_URL, token_override="t", session=fake_session(self.server)
        )
        self.memory = Memory()
        self.unread: Dict[str, Any] = {}
        self.marks: Dict[str, Any] = {}

    def run(self, connector: Any, day: int, asked: Callable[[], object]) -> Facets:
        """Everything one run on ``day`` did, each part as a digest."""
        workspace = self.workspace
        connector.get_ardoq_workspace_id = lambda: workspace
        manager = bare_manager([connector], FakeFlags())
        manager.state.ardoq = self.client  # type: ignore[assignment]
        manager.state.ardoq = self.client  # type: ignore[assignment]
        manager.state.unread_kinds = self.unread
        manager.state.orphan_marks = self.marks
        manager.state.canonical = MagicMock()
        audit = MagicMock()
        manager.state.audit = audit
        keep_canonical = MagicMock()
        manager.handoff.keep_canonical = keep_canonical  # type: ignore[method-assign]
        self.memory.attach(manager)
        server = self.server
        requests, batches = len(server.request_log), len(server.batch_requests)
        with patch("ardoq_sync.sync.manager_trees.utc_now", return_value=DAY + timedelta(days=day)):
            manager.trees.push_model_trees()
        source = connector.source_name
        parts: Dict[str, object] = {
            "asked": asked(),
            "requests": server.request_log[requests:],
            "batches": server.batch_requests[batches:],
            "components": sorted(server.components_in(workspace), key=lambda c: str(c["_id"])),
            "references": sorted(server.references_in(workspace), key=lambda r: str(r["_id"])),
            "marks": self.marks,
            "unread": self.unread,
            "bronze": self.memory.bronze,
            "kept": self.memory.kinds,
            "canonical": [list(call.args) for call in keep_canonical.call_args_list],
            "audit": [[list(call.args), call.kwargs] for call in audit.log.call_args_list],
            "withheld": sorted(manager.state.withheld_this_run),
            "failed": sorted(manager.state.failed_sources),
            "pushed": sorted(view.id for view in manager.state.pushed_trees.get(source, [])),
        }
        return {name: digest(part) for name, part in parts.items()}


# ----- A source that names kinds it may be refused, for the whole of itself -----

IDENTITY, POLICY, GROUP, APP = "CloudIdentity", "Policy", "Group", "App"


def _identity_node(identifier: str, kind: str, **more: Any) -> ResourceNode:
    return ResourceNode(
        id=identifier,
        name=identifier.upper(),
        depth=1,
        source=IDENTITY,
        parent_id="root",
        description=f"A {kind}.",
        resource_type=kind,
        **more,
    )


def _identity_tree() -> List[ResourceNode]:
    return [
        ResourceNode(id="root", name="Tenant", depth=0, source=IDENTITY, resource_type="Tenant"),
        _identity_node("app1", APP, relationships=[("g1", "Member Of")], connections=["p1"]),
        _identity_node("app2", APP),
        _identity_node("p1", POLICY, extra_fields={"state": "on"}),
        _identity_node("p2", POLICY),
        _identity_node("g1", GROUP),
        _identity_node("g2", GROUP),
    ]


def _only(keep: Callable[[ResourceNode], bool], bare: bool = False) -> List[ResourceNode]:
    tree = [node for node in _identity_tree() if keep(node)]
    for node in tree if bare else ():
        node.relationships, node.connections = [], []
    return tree


def identity_runs() -> List[Facets]:
    """Ten runs of a source whose optional kind is refused, carried, lost and
    read again, with components that go while it is."""
    stage = Stage("Identity")
    found: List[Facets] = []

    def run(
        day: int,
        tree: List[ResourceNode],
        unread: Sequence[str] = (),
        optional: Sequence[str] = (POLICY,),
    ) -> None:
        stub = TreeStub(tree, IDENTITY, workspace=stage.workspace)
        stub._report = replace(
            stub._report,
            optional_resource_types=frozenset(optional),
            unread_resource_types=frozenset(unread),
        )
        found.append(stage.run(stub, day, lambda: None))

    def few(node: ResourceNode) -> bool:
        return node.resource_type not in (POLICY, GROUP) and node.id != "app2"

    def most(node: ResourceNode) -> bool:
        return node.id not in ("p2", "g2", "app2")

    run(0, _identity_tree())
    run(1, _only(lambda node: node.resource_type != POLICY), [POLICY])
    run(2, _only(few, bare=True), [POLICY, GROUP])
    run(10, _only(few, bare=True), [POLICY, GROUP])
    run(11, _only(most))
    run(19, _only(most))
    stage.memory.kinds.clear()
    run(20, _only(lambda node: node.id in ("root", "app1", "g1")), [POLICY])
    run(30, _only(lambda node: node.id in ("root", "app1")), [POLICY])
    run(38, _only(lambda node: node.id in ("root", "app1")), [POLICY])
    run(39, _only(lambda node: node.id in ("root", "app1")), [GROUP], optional=())
    return found


# ----- Each cloud with the network model off -----


def cloud_runs(name: str, source_of: Callable[[bool], Source]) -> List[Facets]:
    """Four runs of one cloud: whole, with a resource gone, after its grace
    period, and whole again. ``source_of`` builds the connector over a client
    that answers with or without that resource."""
    stage = Stage(name)
    found: List[Facets] = []
    for day in CLOUD_DAYS:
        connector, asked = source_of(day in (1, 9))
        found.append(stage.run(connector, day, asked))
    return found


def _described(identifier: str, **properties: Any) -> Dict[str, Any]:
    return {"Identifier": identifier, "Properties": json.dumps(properties)}


def _cloud_control(resources: Dict[str, List[Dict[str, Any]]]) -> MagicMock:
    client = MagicMock()

    def paginate(TypeName: str, PaginationConfig: object) -> List[Dict[str, Any]]:
        return [{"TypeName": TypeName, "ResourceDescriptions": resources.get(TypeName, [])}]

    client.get_paginator.return_value.paginate.side_effect = paginate
    return client


def aws(less: bool) -> Source:
    """Two regions with the same inventory, but for what the east loses."""
    tags = [{"Key": "aws:cloudformation:stack-name", "Value": "stack"}]

    def inventory(lost: bool) -> Dict[str, List[Dict[str, Any]]]:
        return {
            "AWS::EC2::Instance": [
                _described("i-1", InstanceId="i-1", SubnetId="subnet-1", VpcId="vpc-a"),
                *([] if lost else [_described("i-2", InstanceId="i-2")]),
            ],
            "AWS::EC2::VPC": [
                _described("vpc-a", VpcId="vpc-a"),
                _described("vpc-b", VpcId="vpc-b"),
            ],
            "AWS::EC2::Subnet": [_described("subnet-1", SubnetId="subnet-1", VpcId="vpc-a")],
            "AWS::EC2::SecurityGroup": [_described("sg-1", GroupId="sg-1", VpcId="vpc-a")],
            "AWS::S3::Bucket": [_described("b1", BucketName="b1", Tags=tags)],
        }

    east, west = _cloud_control(inventory(less)), _cloud_control(inventory(False))
    connector = AWSConnector(
        east, "us-east-2", flags=FakeFlags(), additional_clients={"us-west-1": west}
    )
    return connector, lambda: [str(east.mock_calls), str(west.mock_calls)]


class _Request:
    def __init__(self, **given: Any) -> None:
        self.given = given

    def __getattr__(self, name: str) -> Any:
        return self.given[name]

    def __repr__(self) -> str:
        return f"request({sorted(self.given.items())!r})"


AZURE = "/subscriptions/s1/resourceGroups/rg/providers"


def _azure_resource(path: str, kind: str, properties: Dict[str, Any]) -> Dict[str, Any]:
    identifier = f"{AZURE}/{path}"
    return {
        "id": identifier,
        "name": identifier.rsplit("/", 1)[-1],
        "type": kind,
        "location": "eastus2",
        "resourceGroup": "rg",
        "subscriptionId": "s1",
        "tags": {"Environment": "dev"},
        "properties": properties,
    }


def azure(less: bool) -> Source:
    network = f"{AZURE}/Microsoft.Network/virtualNetworks/vnet-a"
    peer = f"{AZURE}/Microsoft.Network/virtualNetworks/vnet-b"
    page = [
        _azure_resource(
            "Microsoft.Network/virtualNetworks/vnet-a",
            "microsoft.network/virtualnetworks",
            {
                "addressSpace": {"addressPrefixes": ["10.61.0.0/16"]},
                "subnets": [
                    {
                        "id": f"{network}/subnets/app",
                        "name": "app",
                        "properties": {"addressPrefix": "10.61.1.0/24"},
                    }
                ],
                "virtualNetworkPeerings": [
                    {
                        "properties": {
                            "remoteVirtualNetwork": {"id": peer},
                            "peeringState": "Connected",
                        }
                    }
                ],
            },
        ),
        _azure_resource(
            "Microsoft.Network/virtualNetworks/vnet-b",
            "microsoft.network/virtualnetworks",
            {"addressSpace": {"addressPrefixes": ["10.62.0.0/16"]}},
        ),
        _azure_resource(
            "Microsoft.Network/networkSecurityGroups/nsg",
            "microsoft.network/networksecuritygroups",
            {"securityRules": [{"properties": {"direction": "Inbound"}}]},
        ),
        _azure_resource(
            "Microsoft.Network/routeTables/rt",
            "microsoft.network/routetables",
            {"routes": [{"properties": {"addressPrefix": "0.0.0.0/0", "nextHopType": "Internet"}}]},
        ),
        _azure_resource(
            "Microsoft.Compute/virtualMachines/vm",
            "microsoft.compute/virtualmachines",
            {"hardwareProfile": {"vmSize": "Standard_B1s"}},
        ),
        _azure_resource(
            "Microsoft.Storage/storageAccounts/store",
            "microsoft.storage/storageaccounts",
            {"supportsHttpsTrafficOnly": True},
        ),
    ]
    client = MagicMock()
    client.resources.return_value = SimpleNamespace(
        data=[row for row in page if not (less and row["name"] == "vm")],
        skip_token=None,
    )
    connector = AzureConnector(client, "s1", flags=FakeFlags())
    return connector, lambda: str(client.mock_calls)


def _asset(name: str, asset_type: str, document: Dict[str, Any]) -> SimpleNamespace:
    return SimpleNamespace(
        name=f"//compute.googleapis.com/projects/proj/{name}",
        asset_type=asset_type,
        display_name=name.rsplit("/", 1)[-1],
        location="us-central1",
        labels={"environment": "dev"},
        state="",
        project="projects/123",
        versioned_resources=[SimpleNamespace(resource=dict(document))],
    )


def gcp(less: bool) -> Source:
    compute = "https://www.googleapis.com/compute/v1/projects/proj"
    net_a, net_b = f"{compute}/global/networks/net-a", f"{compute}/global/networks/net-b"
    assets = [
        _asset(
            "global/networks/net-a",
            "compute.googleapis.com/Network",
            {"selfLink": net_a, "peerings": [{"network": net_b, "state": "ACTIVE"}]},
        ),
        _asset("global/networks/net-b", "compute.googleapis.com/Network", {"selfLink": net_b}),
        _asset(
            "regions/us-central1/subnetworks/app",
            "compute.googleapis.com/Subnetwork",
            {"network": net_a, "ipCidrRange": "10.61.1.0/24"},
        ),
        _asset(
            "global/firewalls/allow-web",
            "compute.googleapis.com/Firewall",
            {"network": net_a, "direction": "INGRESS"},
        ),
        _asset("zones/us-central1-a/instances/vm", "compute.googleapis.com/Instance", {}),
        _asset("zones/us-central1-a/disks/disk", "compute.googleapis.com/Disk", {}),
    ]
    client = MagicMock()
    client.search_all_resources.return_value = [
        row for row in assets if not (less and row.display_name == "disk")
    ]
    connector = GCPConnector(client, "proj", flags=FakeFlags())
    return connector, lambda: str(client.mock_calls)


def oci(less: bool) -> Source:
    items = [
        ("ocid1.vcn.a", "Vcn", "vcn-a"),
        ("ocid1.vcn.b", "Vcn", "vcn-b"),
        ("ocid1.subnet.s", "Subnet", "app"),
        ("ocid1.routetable.r", "RouteTable", "rt"),
        ("ocid1.securitylist.l", "SecurityList", "list"),
        ("ocid1.localpeeringgateway.la", "LocalPeeringGateway", "lpg-a"),
        ("ocid1.drg.h", "Drg", "drg"),
        ("ocid1.instance.i", "Instance", "vm"),
        ("ocid1.bucket.b", "Bucket", "bucket"),
    ]
    asked: List[Tuple[str, Optional[str]]] = []

    def search(details: Any, page: Optional[str] = None) -> SimpleNamespace:
        asked.append((str(details), page))
        rows = [
            SimpleNamespace(
                identifier=identifier,
                resource_type=kind,
                display_name=name,
                availability_domain=None,
                compartment_id="c1",
                freeform_tags={"environment": "dev"},
                defined_tags=None,
                lifecycle_state="AVAILABLE",
                additional_details={},
            )
            for identifier, kind, name in items
            if not (less and name == "bucket")
        ]
        return SimpleNamespace(
            data=SimpleNamespace(items=rows), has_next_page=False, next_page=None
        )

    client = MagicMock()
    client.search_resources.side_effect = search
    connector = OCIConnector(client, "ocid1.tenancy.oc1..t", flags=FakeFlags(), region="iad")
    return connector, lambda: list(asked)


def every_scenario() -> Dict[str, List[Facets]]:
    """Each scenario's runs. The cloud SDKs' request classes are stood in for,
    so each request is what the connector built and nothing else."""

    def field_mask(paths: Sequence[str]) -> Tuple[str, Tuple[str, ...]]:
        return "mask", tuple(paths)

    mask = SimpleNamespace(FieldMask=field_mask)
    with (
        patch("ardoq_sync.connectors.azure.QueryRequest", _Request),
        patch("ardoq_sync.connectors.azure.QueryRequestOptions", _Request),
        patch("ardoq_sync.connectors.gcp.field_mask_pb2", mask),
        patch("ardoq_sync.connectors.oci.StructuredSearchDetails", _Request),
    ):
        return {
            "identity": identity_runs(),
            "aws": cloud_runs("AWS", aws),
            "azure": cloud_runs("Azure", azure),
            "gcp": cloud_runs("GCP", gcp),
            "oci": cloud_runs("OCI", oci),
        }


class TreeStageUnchangedTest(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        Config.TYPE_REGISTRY = {}
        Config.ATTRIBUTE_REGISTRY = {}
        Config.ATTRIBUTE_REGISTRY_DEFAULTS = frozenset()
        Config.ARDOQ_COMPONENT_TYPE_ID = "ct-general"
        Config.ARDOQ_FALLBACK_COMPONENT_TYPE_ID = "ct-general"
        Config.ARDOQ_REFERENCE_TYPE_CONTAINS = "Contains"
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"

    def test_each_run_does_what_it_did_before_the_network_model(self) -> None:
        found = every_scenario()
        target = os.environ.get("TREE_STAGE_RECORD")
        if target:
            Path(target).write_text(json.dumps(found, indent=1, sort_keys=True) + "\n", "ascii")
            self.skipTest(f"Recorded to {target}; nothing was compared.")
        recorded: Dict[str, List[Facets]] = json.loads(RECORDED.read_text("ascii"))
        self.assertEqual(sorted(found), sorted(recorded))
        for name, runs in found.items():
            self.assertEqual(len(runs), len(recorded[name]), name)
            for number, (now, before) in enumerate(zip(runs, recorded[name], strict=True)):
                changed = sorted(part for part in before if now.get(part) != before[part])
                self.assertEqual(changed, [], f"{name}, run {number}: these parts differ")

    def test_every_run_pushed_its_tree_and_failed_nothing(self) -> None:
        # A scenario that pushed nothing would agree with itself and prove nothing.
        nothing, none = digest([]), digest({})
        for name, runs in every_scenario().items():
            for number, run in enumerate(runs):
                where = f"{name}, run {number}"
                self.assertEqual(run["failed"], nothing, where)
                if run["withheld"] == nothing:
                    self.assertNotEqual(run["pushed"], nothing, where)
                self.assertNotEqual(run["components"], nothing, where)
                self.assertNotEqual(run["bronze"], none, where)
            self.assertGreater(len({run["components"] for run in runs}), 1, name)
            if name != "identity":
                # A cloud's lost resource is deleted, not held by the breaker.
                self.assertEqual({run["withheld"] for run in runs}, {nothing}, name)
