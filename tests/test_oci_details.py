"""What OCI states of a resource beside its name: how resilient it is, the host
name it is reached at and which Kubernetes cluster a machine is a node of. The
shapes are the ones read live on 2026-12-28, with the names replaced."""

import logging
import unittest
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple, cast
from unittest.mock import MagicMock, patch

from _testsupport import FakeFlags, make_node

from ardoq_sync.connectors import oci_details
from ardoq_sync.connectors.managed_clusters import (
    CONTROL_PLANE_FIELD,
    OCI_CLUSTER_TAG,
    SYSTEM_TAGS_FIELD,
    held_name,
    oci_cluster_tag,
    oci_control_plane,
)
from ardoq_sync.connectors.oci import OCIConnector
from ardoq_sync.connectors.oci_details import OciDetails
from ardoq_sync.data_flows.stated_hosts import STATED_HOSTS_FIELD
from ardoq_sync.kubernetes_attributes import CLUSTER_FIELD
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.kubernetes_links import (
    LINKED,
    NOT_CONFIRMED,
    CloudInventory,
    cloud_footing,
    stamp_cloud_footing,
)
from ardoq_sync.sync.runtime_resources import RuntimeResourceIndex
from ardoq_sync.utils.flag_keys import FF_FEATURE_KUBERNETES_CLOUD_LINKS

LOG = logging.getLogger("test.OciDetails")
HOME = "ocid1.compartment.oc1..home"
CLUSTER = "ocid1.cluster.oc1.iad.pay"
OTHER_CLUSTER = "ocid1.cluster.oc1.iad.other"
INSTANCE = "ocid1.instance.oc1.iad.node1"
SERVER = "https://cpay.sub.vcn.oraclevcn.com:6443"
NODE_TAGS = {"orcl-containerengine": {"Cluster": CLUSTER, "NodeType": "oke-managed"}}
HOST = "gabc-paydb.adb.us-ashburn-1.oraclecloudapps.com"


def sdk(**held: Any) -> SimpleNamespace:
    """An item as Oracle's SDK gives it: its values by attribute, and the name its
    API gives each."""

    def named(attribute: str) -> str:
        first, *others = attribute.split("_")
        return first + "".join(word.capitalize() for word in others)

    return SimpleNamespace(**held, attribute_map={name: named(name) for name in held})


def database(**more: Any) -> SimpleNamespace:
    held: Dict[str, Any] = {
        "id": "ocid1.autonomousdatabase.oc1.iad.paydb",
        "backup_retention_period_in_days": 60,
        "is_local_data_guard_enabled": False,
        "is_remote_data_guard_enabled": False,
        "kms_key_id": "ORACLE_MANAGED_KEY",
        "private_endpoint": None,
        "connection_urls": sdk(
            apex_url=f"https://{HOST}/ords/apex", ords_url=f"https://{HOST}/ords/"
        ),
        "admin_password": "never kept",
    }
    return sdk(**{**held, **more})


def managed(ocid: str = CLUSTER, name: str = "pay", **endpoints: Any) -> SimpleNamespace:
    """A cluster as ``list_clusters`` gives it."""
    held: Dict[str, Any] = {
        "kubernetes": None,
        "public_endpoint": None,
        "private_endpoint": "10.98.1.220:6443",
        "vcn_hostname_endpoint": SERVER.removeprefix("https://"),
        "ipv6_endpoint": None,
    }
    return SimpleNamespace(id=ocid, name=name, endpoints=SimpleNamespace(**{**held, **endpoints}))


class Listing:
    """An operation of the SDK that lists a compartment page by page."""

    def __init__(self, **places: Sequence[Sequence[Any]]) -> None:
        self.places = places
        self.asked: List[Tuple[str, int, Optional[str]]] = []

    def __call__(self, compartment: str, limit: int, page: Optional[str] = None) -> Any:
        self.asked.append((compartment, limit, page))
        pages = self.places.get(compartment.rsplit(".", 1)[-1], ())
        at = int(page or "0")
        following = str(at + 1) if at + 1 < len(pages) else None
        return SimpleNamespace(data=pages[at] if pages else None, next_page=following)


def details(
    search: Callable[[str], Mapping[str, object]] = lambda kind: {},
    databases: Optional[Listing] = None,
    clusters: Optional[Listing] = None,
) -> OciDetails:
    return OciDetails(
        search,
        SimpleNamespace(list_autonomous_databases=databases) if databases else None,
        SimpleNamespace(list_clusters=clusters) if clusters else None,
        LOG,
    )


class TestTheReads(unittest.TestCase):
    def test_only_the_types_the_tenancy_holds_are_asked_for(self) -> None:
        asked: List[str] = []

        def search(kind: str) -> Mapping[str, object]:
            asked.append(kind)
            return {"b": {"kmsKeyId": "ocid1.key.oc1.iad.a", "namespace": "x"}, "c": {}, "d": None}

        listed = Listing(home=[[database()]])
        found = details(search, listed, listed).read({"bucket": [HOME], "instance": [HOME]})
        self.assertEqual(found, {"b": {"resiliency": {"kmsKeyId": "ocid1.key.oc1.iad.a"}}})
        self.assertEqual((asked, listed.asked), (["bucket"], []))

    def test_a_database_is_listed_where_one_is_held_and_no_secret_is_kept(self) -> None:
        listed = Listing(home=[[database()], [database(id="second", connection_urls=None)]])
        found = details(databases=listed).read({"autonomousdatabase": [HOME, HOME]})
        self.assertEqual(sorted(found), ["ocid1.autonomousdatabase.oc1.iad.paydb", "second"])
        first = found["ocid1.autonomousdatabase.oc1.iad.paydb"]
        self.assertEqual(first[STATED_HOSTS_FIELD], [HOST])
        self.assertEqual(first["resiliency"]["backupRetentionPeriodInDays"], 60)
        self.assertNotIn(STATED_HOSTS_FIELD, found["second"])
        self.assertNotIn("never kept", repr(found))
        size = oci_details.PAGE_SIZE
        self.assertEqual(listed.asked, [(HOME, size, None), (HOME, size, "1")])

    def test_without_a_client_nothing_is_listed(self) -> None:
        places = {"autonomousdatabase": [HOME], "clusterscluster": [HOME]}
        self.assertEqual(details().read(places), {})

    def test_a_type_that_cannot_be_read_costs_no_other(self) -> None:
        def refused(kind: str) -> Mapping[str, object]:
            raise RuntimeError("secret-looking text")

        with self.assertLogs(LOG, "WARNING") as said:
            found = details(refused, Listing(home=[[database()]])).read(
                {"bucket": [HOME], "autonomousdatabase": [HOME]}
            )
        self.assertEqual(len(found), 1)
        self.assertEqual(len(said.output), 1)
        self.assertIn("bucket", said.output[0])
        self.assertIn("RuntimeError", said.output[0])
        self.assertNotIn("secret-looking", said.output[0])

    def test_a_list_cut_at_a_bound_says_so(self) -> None:
        endless = Listing(home=[[database(id=f"db-{n}")] for n in range(4)])
        with (
            patch.object(oci_details, "MAX_PAGES", 3),
            self.assertLogs(LOG, "WARNING") as said,
        ):
            found = details(databases=endless).read({"autonomousdatabase": [HOME]})
        self.assertEqual((len(found), len(said.output)), (3, 1))
        places = [f"c{n}" for n in range(3)]
        with (
            patch.object(oci_details, "MAX_COMPARTMENTS", 2),
            self.assertLogs(LOG, "WARNING") as said,
        ):
            details(databases=endless).read({"autonomousdatabase": places})
        self.assertIn("cut at a bound", said.output[0])
        # As many as the bounds allow is not a list that was cut.
        with (
            patch.object(oci_details, "MAX_PAGES", 4),
            patch.object(oci_details, "MAX_COMPARTMENTS", 1),
            self.assertNoLogs(LOG, "WARNING"),
        ):
            details(databases=endless).read({"autonomousdatabase": [HOME]})


class TestAClusterOfOracleCloud(unittest.TestCase):
    def test_its_addresses_and_its_name_are_kept(self) -> None:
        listed = Listing(home=[[managed(), managed(OTHER_CLUSTER, private_endpoint=None)]])
        found = details(clusters=listed).read({"clusterscluster": [HOME]})
        self.assertEqual(
            found[CLUSTER][CONTROL_PLANE_FIELD],
            {"endpoints": ["10.98.1.220:6443", SERVER.removeprefix("https://")], "name": "pay"},
        )
        self.assertEqual(held_name(found[CLUSTER]), "pay")

    def test_a_cluster_with_no_address_yet_holds_nothing(self) -> None:
        bare = managed(private_endpoint=None, vcn_hostname_endpoint=None)
        found = details(clusters=Listing(home=[[bare]])).read({"clusterscluster": [HOME]})
        self.assertEqual(found, {})
        self.assertEqual(oci_control_plane(SimpleNamespace(name="pay", endpoints=None)), {})
        self.assertNotIn("name", oci_control_plane(managed(name="")))

    def test_the_tag_oracle_sets_names_the_cluster_and_nothing_else_does(self) -> None:
        self.assertEqual(oci_cluster_tag(NODE_TAGS), {OCI_CLUSTER_TAG: CLUSTER})
        others: Tuple[object, ...] = (
            None,
            "text",
            {},
            {"orcl-containerengine": None},
            {"orcl-containerengine": {"Cluster": ""}},
            {"orcl-containerengine": {"Cluster": 7}},
            {"orcl-containerengine": {"NodePool": CLUSTER}},
            {"orcl-cloud": {"Cluster": CLUSTER}},
        )
        for other in others:
            self.assertEqual(oci_cluster_tag(other), {}, other)


def item(ocid: str, kind: str, name: str, **more: Any) -> SimpleNamespace:
    held: Dict[str, Any] = {
        "identifier": ocid,
        "resource_type": kind,
        "display_name": name,
        "availability_domain": None,
        "compartment_id": HOME,
        "freeform_tags": {},
        "defined_tags": {},
        "system_tags": {},
        "additional_details": None,
        "lifecycle_state": "ACTIVE",
    }
    return SimpleNamespace(**{**held, **more})


ON = {FF_FEATURE_KUBERNETES_CLOUD_LINKS: True}


def tree(
    flags: Mapping[str, bool] = ON,
    clusters: Sequence[Any] = (managed(),),
    tags: object = NODE_TAGS,
    free: Optional[Mapping[str, str]] = None,
) -> List[ResourceNode]:
    """The whole source over a tenancy with one node and its cluster."""
    client = MagicMock()
    client.search_resources.return_value = SimpleNamespace(
        data=SimpleNamespace(
            items=[
                item(INSTANCE, "Instance", "oke-node", system_tags=tags, freeform_tags=free or {}),
                *(item(held.id, "ClustersCluster", held.name) for held in clusters),
            ]
        ),
        has_next_page=False,
    )
    connector = OCIConnector(
        client, "ocid1.tenancy.oc1..t", flags=FakeFlags(**flags), region="us-ashburn-1"
    )
    connector.cluster_client = SimpleNamespace(list_clusters=Listing(home=[list(clusters)]))
    if not flags:
        # As create() leaves it.
        connector.cluster_client = None
    with patch("ardoq_sync.connectors.oci.StructuredSearchDetails", MagicMock()):
        return connector.fetch_resource_tree()


def kubernetes(server: str = SERVER) -> ResourceNode:
    return make_node(
        "k",
        "pay",
        source="Kubernetes",
        resource_type="KubernetesCluster",
        extra_fields={
            "server": server,
            CLUSTER_FIELD: {
                "cloud_provider": "oci",
                "cloud_node_ids": [INSTANCE],
                "cloud_node_counts": [1],
                "cloud_nodes_total": 1,
            },
        },
    )


def inventory(nodes: List[ResourceNode]) -> CloudInventory:
    index = RuntimeResourceIndex()
    index.add_tree("OCI", nodes)
    return CloudInventory(index, {"OCI": nodes})


def stamped(node: ResourceNode, nodes: List[ResourceNode]) -> Dict[str, Any]:
    stamp_cloud_footing("Kubernetes", [node], inventory(nodes), True)
    return cast(Dict[str, Any], node.extra_fields[CLUSTER_FIELD])


class TestTheLink(unittest.TestCase):
    def test_a_cluster_is_linked_to_its_machine_and_its_managed_cluster(self) -> None:
        nodes = tree()
        found = cloud_footing(kubernetes(), inventory(nodes))
        assert found is not None
        self.assertEqual({node.name for node in found.targets}, {"oke-node", "pay"})
        for server in (SERVER, "https://10.98.1.220:6443"):
            fields = stamped(kubernetes(server), nodes)
            self.assertEqual(fields["cloud_link_status"], LINKED)
            # The name a person knows, and the ID that is no other cluster's.
            self.assertEqual(fields["cloud_cluster_name"], "pay")
            self.assertEqual(fields["cloud_cluster_id"], CLUSTER)

    def test_of_two_clusters_of_one_name_the_tag_says_which(self) -> None:
        other = managed(OTHER_CLUSTER, private_endpoint="10.99.0.2:6443")
        fields = stamped(kubernetes(), tree(clusters=(managed(), other)))
        self.assertEqual(fields["cloud_cluster_id"], CLUSTER)

    def test_a_cluster_at_another_address_is_not_confirmed(self) -> None:
        fields = stamped(kubernetes("https://k.attacker.example.com:6443"), tree())
        self.assertEqual(fields["cloud_link_status"], NOT_CONFIRMED)
        self.assertNotIn("cloud_cluster_id", fields)

    def test_a_tag_a_user_can_set_names_no_cluster(self) -> None:
        # Without Oracle's own tag the machine is taken for a self-managed one.
        nodes = tree(tags={}, free={OCI_CLUSTER_TAG: CLUSTER})
        found = cloud_footing(kubernetes(), inventory(nodes))
        assert found is not None
        self.assertEqual((found.cluster, found.cluster_id), (None, None))
        self.assertEqual([node.name for node in found.targets], ["oke-node"])

    def test_with_the_links_off_nothing_is_kept(self) -> None:
        nodes = tree({})
        for name in (SYSTEM_TAGS_FIELD, CONTROL_PLANE_FIELD):
            self.assertFalse(any(name in node.extra_fields for node in nodes), name)


if __name__ == "__main__":
    unittest.main()
