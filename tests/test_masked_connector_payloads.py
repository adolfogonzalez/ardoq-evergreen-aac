"""What the connectors really build, as a masked Ardoq environment is sent it
(ADR 0061).

The classification says of each attribute whether it is sensitive. Whether it
is right is a question about what a connector writes into the attribute, and a
hand-built node with five fields does not ask it: a host's name was sent in a
field listed as plain, and in the description its connector wrote. So each
tree here is built by its connector from the fixture its own tests read, pushed
with the registry a deployment starts with, and what the masked environment
was sent is searched for every host name, address, account number, person and
amount the tree holds anywhere, whichever field it stands in."""

import json
import re
import unittest
from typing import Any, Callable, Dict, Iterable, List, Mapping, Set, Tuple, cast
from unittest.mock import MagicMock

import _seeded_connector_trees as seeded
import test_connector_active_placement as placement
import test_connector_aws_iam as aws_iam
import test_connector_entra as entra
import test_connector_gcp_identity as gcp_identity
import test_connector_kubernetes as kubernetes
import test_connector_network_exposure as exposure
import test_connector_oci_identity as oci_identity
import test_connector_servicenow_placement as servicenow
import test_connector_vmware as vmware
from test_masked_client import DEV, MASKING_ON, PROD, ThreeEnvironments

from ardoq_sync import source_descriptors
from ardoq_sync.config import Config
from ardoq_sync.connectors.vmware import VMwareConnector
from ardoq_sync.default_registries import DEFAULT_ATTRIBUTE_REGISTRY
from ardoq_sync.masking.classification import load_classification
from ardoq_sync.masking.names import is_public_word
from ardoq_sync.masking.pseudonyms import KIND_COST, KIND_PLAIN, KIND_TEXT, split_values
from ardoq_sync.models import REGION_KEYS, ResourceNode
from ardoq_sync.sync.catalog_ops import upsert_operations

_MAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
_IPV4 = re.compile(r"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9.])")
_ACCOUNT = re.compile(r"(?<![0-9])[0-9]{12}(?![0-9])")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# A name with a dot in it that ends as a host's does.
_HOST = re.compile(
    r"(?<![A-Za-z0-9@.-])[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*"
    r"\.(?:example\.com|corp|internal|local|lan|example\.net)(?![A-Za-z0-9-])"
)
_SHAPES = (_MAIL, _IPV4, _ACCOUNT, _UUID, _HOST)
# Addresses that name no machine, and the pseudonyms' own.
_NO_MACHINE = re.compile(
    r"^(0\.0\.0\.0(/0)?|127\.0\.0\.1|10\.\d+\.\d+\.\d+(/\d+)?|255\..*|.*@masked\.invalid)$"
)
# A word a fixture uses twice, once as a name that is masked and once as what
# is no name at all: the type of an Oracle Cloud identity domain called
# Default, and the word the Entra ID connector writes for a tenant that is
# Microsoft's own, which also begins the description it gives every
# directory. A name another name of the tree holds is no such word: a
# namespace is named by its cluster, and is sent with the cluster's pseudonym.
_SAME_WORD: Mapping[str, Set[str]] = {
    "Oracle Cloud identity": {"Default"},
    "Entra ID": {"Microsoft"},
}
_WORD_EDGE = r"(?<![A-Za-z0-9]){}(?![A-Za-z0-9])"


# Where a workload runs. A site is a cloud region, a datacenter or a location
# of the CMDB, none of which is sensitive, and the same value stands in the
# plain region of the same record. The fields are masked all the same, because
# one connector writes its server's host name there, and that is looked for by
# its shape like every other host name.
_SITES = frozenset({"hosting_site", "active_sites"})
# The test cases of other modules set up here, to be cleaned up with the test.
_BORROWED: List[Any] = []


def case_of(module: Any, name: str, method: str) -> Any:
    """A test case of another module, set up, to borrow the tree it builds."""
    case = getattr(module, name)(method)
    case.setUp()
    _BORROWED.append(case)
    return case


def vmware_placed() -> List[ResourceNode]:
    connector = VMwareConnector(
        MagicMock(), "https://vcenter.example.com", token="t", flags=placement.flags(True)
    )
    return connector.resource_tree_from(placement.vmware_records())


def vmware_estate() -> List[ResourceNode]:
    return vmware.connector(vmware.http_session()).fetch_resource_tree()


def ace() -> List[ResourceNode]:
    case = case_of(placement, "AceAndAnsibleTest", "test_ace_reads_the_state_its_listings_gave")
    return list(case.ace_tree(True)[1].values())


def ansible() -> List[ResourceNode]:
    case = case_of(placement, "AceAndAnsibleTest", "test_ace_reads_the_state_its_listings_gave")
    return list(case.ansible_tree(True).values())


def entra_directory() -> List[ResourceNode]:
    return list(entra.tree().values())


def aws_identities() -> List[ResourceNode]:
    return list(aws_iam.tree().values())


def gcp_identities() -> List[ResourceNode]:
    case = case_of(gcp_identity, "IdentityCase", "setUp")
    return list(case.tree(gcp_identity.estate()).values())


def oci_identities() -> List[ResourceNode]:
    return list(oci_identity.tree().values())


def kubernetes_cluster() -> List[ResourceNode]:
    case = case_of(kubernetes, "TestTree", "setUp")
    nodes: List[ResourceNode] = kubernetes.connector(
        case.fake, kubernetes.entry()
    ).fetch_resource_tree()
    return nodes


def servicenow_placed() -> List[ResourceNode]:
    api = servicenow.FakeTableApi(servicenow.placed_rows())
    return list(servicenow.read(api, servicenow.ON).values())


def azure_exposed() -> List[ResourceNode]:
    nodes: List[ResourceNode] = case_of(exposure, "AzureTest", "setUp").fetch(True)[2]
    return nodes


def gcp_exposed() -> List[ResourceNode]:
    nodes: List[ResourceNode] = case_of(exposure, "GcpTest", "setUp").fetch(True)[3]
    return nodes


TREES: Mapping[str, Callable[[], List[ResourceNode]]] = {
    "VMware placement": vmware_placed,
    "VMware estate": vmware_estate,
    "IBM ACE": ace,
    "Ansible": ansible,
    "Entra ID": entra_directory,
    "AWS IAM": aws_identities,
    "Google Cloud identity": gcp_identities,
    "Oracle Cloud identity": oci_identities,
    "Kubernetes": kubernetes_cluster,
    "ServiceNow placement": servicenow_placed,
    "Azure exposure": azure_exposed,
    "Google Cloud exposure": gcp_exposed,
    **seeded.SEEDED,
}
# The trees of each source of the registry (``source_descriptors.SOURCES``). A
# source added there without a tree here fails the test below: nothing a new
# connector builds reaches a masked environment unsearched.
CASES: Mapping[str, Tuple[str, ...]] = {
    "Azure": ("Azure resources", "Azure exposure"),
    "AWS": ("AWS resources",),
    "GCP": ("Google Cloud resources", "Google Cloud exposure"),
    "OCI": ("Oracle Cloud resources",),
    "VMware": ("VMware placement", "VMware estate"),
    "GitHub": ("GitHub",),
    "Collibra": ("Collibra",),
    "IriusRisk": ("IriusRisk",),
    "IriusRiskLibrary": ("IriusRisk library",),
    "Ansible": ("Ansible",),
    "IBM_ACE": ("IBM ACE",),
    "IBM_B2BI": ("IBM B2Bi",),
    "ServiceNow": ("ServiceNow CMDB", "ServiceNow placement"),
    "Lucidchart": ("Lucidchart",),
    "Databricks": ("Databricks",),
    "Kubernetes": ("Kubernetes",),
    "ProductReference": ("Product reference",),
    "ArchitectureScorecard": ("Architecture scorecard",),
    "TerraformCloud": ("Terraform Cloud",),
    "EntraID": ("Entra ID",),
    "AwsIam": ("AWS IAM",),
    "GCPIdentity": ("Google Cloud identity",),
    "OCIIdentity": ("Oracle Cloud identity",),
    "Jira": ("Jira",),
    "ArchitectureAsCode": ("Architecture repository",),
}
# What reaches production of the values each seeded tree holds: a connector
# keeps the fields the registry names and drops the rest, so not every value a
# source reports is pushed anywhere.
CARRIED: Mapping[str, List[str]] = {
    "AWS resources": ["host name", "mail address"],
    "Azure resources": ["host name", "mail address", "subscription"],
    "Google Cloud resources": ["host name"],
    "Oracle Cloud resources": ["host name", "mail address"],
    "GitHub": ["host name", "address", "mail address", "account"],
    "Collibra": ["host name"],
    "IriusRisk": ["host name", "address", "mail address", "account", "tenant"],
    "IriusRisk library": ["host name", "address", "mail address"],
    "IBM B2Bi": ["host name", "address"],
    "ServiceNow CMDB": ["host name", "address", "mail address", "cost"],
    "Lucidchart": ["host name", "address"],
    "Databricks": ["host name", "address", "person", "mail address"],
    "Jira": ["host name", "address", "mail address", "account"],
    "Terraform Cloud": ["host name", "address", "mail address", "account"],
    "Architecture repository": [
        "host name",
        "address",
        "person",
        "mail address",
        "account",
        "cost",
    ],
    "Product reference": ["host name"],
    "Architecture scorecard": ["host name"],
}
# The sources that push a flat catalogue and build no tree, each with the
# items its connector reads.
FLAT: Mapping[str, Callable[[], List[Dict[str, Any]]]] = {"Entrio": seeded.entrio_catalogue}


def texts(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for item in cast(Mapping[str, Any], value).values():
            yield from texts(item)
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in cast(Iterable[Any], value):
            yield from texts(item)


def real_values(nodes: List[ResourceNode]) -> Set[str]:
    """Every host name, address, account number and person a tree holds, by
    its shape, wherever it stands; every name the classification masks; and
    every value of an attribute it calls a name, an address or an identifier.

    Free text is not looked for whole: it keeps its words. A value that is
    also the name of a component the classification keeps, a cloud region for
    one, is not sensitive wherever else it stands, and neither is the name of
    a vendor or a product (the load balancer AKS names ``kubernetes``)."""
    known = load_classification()
    found: Set[str] = set()
    kept: Set[str] = set()
    for node in nodes:
        for text in texts([node.name, node.description, node.extra_fields]):
            for shape in _SHAPES:
                found.update(shape.findall(text))
        name_kind = known.name_kind(node.source, node.resource_type)
        if name_kind == KIND_PLAIN or node.name == node.resource_type:
            # A fixed word, or the heading of a type, which every component
            # of the type shows as its type.
            kept.add(node.name)
        elif name_kind != KIND_TEXT:
            found.add(node.name)
        for attribute, value in node.extra_fields.items():
            kind = known.attribute_kind(attribute)
            if attribute not in DEFAULT_ATTRIBUTE_REGISTRY or kind in (KIND_PLAIN, KIND_TEXT):
                continue
            if attribute in _SITES:
                continue
            if kind == KIND_COST:
                if isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 100:
                    found.add(json.dumps(value))
                continue
            for text in texts(value):
                found.update(split_values(text) if kind.endswith("_list") else (text,))
    return {
        value
        for value in found - kept
        if len(value) >= 4 and not _NO_MACHINE.fullmatch(value) and not is_public_word(value)
    }


class TestWhatEachConnectorBuilds(ThreeEnvironments):
    def setUp(self) -> None:
        super().setUp()
        Config.ATTRIBUTE_REGISTRY = dict(DEFAULT_ATTRIBUTE_REGISTRY)
        self.multi_client = self.multi(MASKING_ON)
        self.addCleanup(self.give_back)

    def give_back(self) -> None:
        while _BORROWED:
            _BORROWED.pop().doCleanups()

    def pushed(self, number: int, nodes: List[ResourceNode]) -> Dict[int, str]:
        """What each environment was sent for ``nodes``, in a workspace of their own."""
        workspace = f"ws-{number}"
        before = {priority: len(server.batch_requests) for priority, server in self.servers.items()}
        for server in self.servers.values():
            server.workspaces[workspace] = {"_id": workspace, "name": "w", "componentModel": "m"}
        self.multi_client.push_model_tree(list(nodes), workspace)
        return {
            priority: json.dumps(server.batch_requests[before[priority] :])
            for priority, server in self.servers.items()
        }

    def test_every_source_of_the_registry_has_a_tree_or_a_flat_catalogue_here(self) -> None:
        registered = {source.name: source for source in source_descriptors.SOURCES}
        self.assertEqual(
            sorted(set(CASES) | set(FLAT)),
            sorted(registered),
            "give each new source a tree its connector builds, in TREES and CASES",
        )
        self.assertEqual(sorted(name for names in CASES.values() for name in names), sorted(TREES))
        flat = {
            name
            for name, source in registered.items()
            if source.sync_mode == source_descriptors.SYNC_MODE_NATIVE_DELTA
        }
        self.assertEqual(set(FLAT), flat)
        for source, names in CASES.items():
            built = {node.source for name in names for node in TREES[name]()}
            with self.subTest(source=source):
                self.assertIn(source, built)

    def test_no_seeded_value_is_sent_to_a_masked_environment(self) -> None:
        carried: Dict[str, List[str]] = {}
        for number, (source, build) in enumerate(seeded.SEEDED.items()):
            sent = self.pushed(number, build())
            carried[source] = [kind for kind, value in seeded.SEEDS.items() if value in sent[PROD]]
            for kind, value in seeded.SEEDS.items():
                with self.subTest(source=source, seeded=kind):
                    self.assertNotIn(value, sent[DEV])
        # What each connector carries of what its source reported, so that the
        # search above is known to have had something to find.
        self.assertEqual(carried, CARRIED)
        # And each kind of value was there to find in what some source sends.
        self.assertEqual({kind for kinds in carried.values() for kind in kinds}, set(seeded.SEEDS))

    def test_a_flat_catalogue_sends_a_masked_environment_no_seeded_value(self) -> None:
        for number, (source, read) in enumerate(FLAT.items()):
            workspace = f"flat-{number}"
            for server in self.servers.values():
                server.workspaces[workspace] = {
                    "_id": workspace,
                    "name": "w",
                    "componentModel": "m",
                }
            items = read()
            self.multi_client.push_batch(upsert_operations(items, workspace, source), workspace)
            sent = {p: json.dumps(server.batch_requests) for p, server in self.servers.items()}
            with self.subTest(source=source):
                self.assertGreater(len(items), 1)
                self.assertGreater(len(sent[DEV]), 2)
            for kind, value in seeded.SEEDS.items():
                with self.subTest(source=source, seeded=kind):
                    self.assertNotIn(value, sent[DEV])
        # The same items from a source nobody listed: its names are masked too.
        unlisted = [{"name": seeded.HOST, "type": "Server"}, {"name": seeded.PERSON}]
        for server in self.servers.values():
            server.workspaces["flat-x"] = {"_id": "flat-x", "name": "w", "componentModel": "m"}
        before = len(self.servers[DEV].batch_requests)
        self.multi_client.push_batch(upsert_operations(unlisted, "flat-x", "NewSource"), "flat-x")
        sent_dev = json.dumps(self.servers[DEV].batch_requests[before:])
        self.assertGreater(len(sent_dev), 2)
        for value in (seeded.HOST, seeded.PERSON):
            self.assertNotIn(value, sent_dev)
            self.assertIn(value, json.dumps(self.servers[PROD].batch_requests))

    def test_nothing_a_tree_holds_is_sent_to_a_masked_environment(self) -> None:
        for number, (source, build) in enumerate(TREES.items()):
            nodes = build()
            real = real_values(nodes)
            sent = self.pushed(number, nodes)
            with self.subTest(source=source):
                self.assertGreater(len(nodes), 1)
                self.assertTrue(real, "the fixture holds nothing to look for")
                self.assertGreater(len(sent[DEV]), 2)
            leaked = sorted(
                value
                for value in real - _SAME_WORD.get(source, set())
                if re.search(_WORD_EDGE.format(re.escape(value)), sent[DEV])
            )
            with self.subTest(source=source, sent="DEV"):
                self.assertEqual(leaked, [])
            # The search finds them where they are sent: production holds them.
            with self.subTest(source=source, sent="PROD"):
                self.assertTrue(any(value in sent[PROD] for value in real))

    def test_no_plain_column_of_a_masked_view_holds_what_a_tree_holds(self) -> None:
        # A masked reader is served a view's plain columns as they are, from
        # its table of masked rows: SQL replaces nothing inside them. So a
        # field a view shows under its own name must not be plain where a
        # connector writes a name, an address or an identifier into it.
        known = load_classification()
        for source, build in TREES.items():
            nodes = build()
            real = real_values(nodes) - _SAME_WORD.get(source, set())
            held: Set[str] = set()
            for node in nodes:
                row: Dict[str, Any] = {
                    **node.extra_fields,
                    "name": node.name,
                    "item_id": node.id,
                    "component_id": node.id,
                    "region": next(
                        (node.extra_fields[key] for key in REGION_KEYS if key in node.extra_fields),
                        None,
                    ),
                }
                for column, value in row.items():
                    if known.column_kind(column) != KIND_PLAIN:
                        continue
                    for text in texts(value):
                        held.update(
                            f"{column}: {found}"
                            for found in real
                            if re.search(_WORD_EDGE.format(re.escape(found)), text)
                        )
            with self.subTest(source=source):
                self.assertEqual(sorted(held), [])

    def test_no_address_of_any_shape_is_sent_but_a_pseudonym(self) -> None:
        for number, (source, build) in enumerate(TREES.items()):
            sent = self.pushed(number, build())[DEV]
            shaped = sorted(
                {
                    value
                    for shape in (_MAIL, _IPV4, _HOST)
                    for value in shape.findall(sent)
                    if not _NO_MACHINE.fullmatch(value)
                }
            )
            with self.subTest(source=source):
                self.assertEqual(shaped, [])


if __name__ == "__main__":
    unittest.main()
