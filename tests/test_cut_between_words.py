"""Fields masked as text, or as a list of addresses, are cut between two words or
two entries: masking finds a host, an address or an identifier only whole, so a
part of one cut short would reach a masked environment as it stands (ADR 0061).
Every value here is a seeded fake."""

import unittest
from typing import Any, Dict, List, Mapping

from test_network_exposure import judged, resource

from ardoq_sync.connectors import aro_clusters, cloud_network
from ardoq_sync.connectors.kubernetes_nodes import MAX_FIELD_TEXT
from ardoq_sync.connectors.network_exposure import MAX_TEXT
from ardoq_sync.models import ResourceNode
from ardoq_sync.openshift_attributes import PLATFORM_FIELD
from ardoq_sync.sync import name_corrections, posture
from ardoq_sync.sync.mapper import MAX_POLICY_VIOLATIONS_TEXT, ArdoqModelMapper

SENSITIVE: Mapping[str, str] = {
    "host": "web01.corp.example.com",
    "mail": "jane.doe@example.com",
    "address": "10.20.30.40",
    "account": "123456789012",
    "arn": "arn:aws:ec2:us-east-1:123456789012:instance/i-0abc123def4567890",
    "uuid": "1b2c3d4e-0000-1111-2222-333344445555",
}


def words(length: int) -> str:
    """Words of one or two letters, each followed by one space: ``length``
    characters in all."""
    head = "aa " if length % 2 else ""
    return head + "a " * ((length - len(head)) // 2)


def across(value: str, kept: int, bound: int, lead: str = "") -> str:
    """``lead``, words, then ``value`` across ``bound`` with ``kept`` of its
    characters before it, then a word."""
    return f"{lead}{words(bound - kept - len(lead))}{value} tail"


def parts_in(value: str, text: str) -> List[str]:
    """The parts of ``value`` four characters long that ``text`` holds."""
    return [
        value[start : start + 4]
        for start in range(len(value) - 3)
        if value[start : start + 4] in text
    ]


class Cases(unittest.TestCase):
    def assert_cut_between_words(self, cut: Dict[str, str], bound: int) -> None:
        """``cut`` holds, by each sensitive value, what a field made of a text
        that crosses ``bound`` inside it."""
        for kind, text in cut.items():
            with self.subTest(kind=kind):
                self.assertLessEqual(len(text), bound)
                self.assertEqual(parts_in(SENSITIVE[kind], text), [])


class TestTheListsOfACloudNetwork(Cases):
    def test_an_address_the_field_has_no_room_for_is_left_out_whole(self) -> None:
        bound = cloud_network.MAX_FIELD_CHARS
        for kind, value in SENSITIVE.items():
            # Routes of 250 characters each, the fourth crossing the bound.
            routes = [f"{n}.0.0.0/8 -> {'x' * (236 - len(str(n)))}" for n in range(3)]
            routes.append(across(value, 9, bound - 3 * 252, "10.9.9.0/24 -> "))
            routes.append("10.8.8.0/24 -> local")
            text = cloud_network.shown(routes)
            with self.subTest(kind=kind):
                self.assertLessEqual(len(text), bound)
                self.assertEqual(parts_in(value, text), [])
                self.assertTrue(text.endswith(" (+2 more)"), text[-40:])
                self.assertEqual(text.split(" (+")[0].split(", "), routes[:3])

    def test_a_list_that_fits_is_as_before(self) -> None:
        many = [f"10.0.{n}.0/24" for n in range(25)]
        self.assertEqual(
            cloud_network.shown(many), ", ".join(many[: cloud_network.MAX_SHOWN]) + " (+5 more)"
        )
        self.assertEqual(cloud_network.shown([]), "")
        self.assertEqual(cloud_network.shown(["x" * 2000]), "(+1 more)")


class TestAnExposurePath(Cases):
    def test_a_path_is_cut_between_words(self) -> None:
        cut: Dict[str, str] = {}
        for kind, value in SENSITIVE.items():
            label = across(value, 5, MAX_TEXT, "Internet -> store (")
            label = label[len("Internet -> store (") :]
            tree = judged(resource("store", {"public": True, "label": label}))
            cut[kind] = tree["store"].extra_fields["exposure_path"]
        self.assert_cut_between_words(cut, MAX_TEXT)
        for path in cut.values():
            self.assertTrue(path.startswith("Internet -> store (a a a"), path[:40])


class TestPolicyViolations(Cases):
    def test_the_violations_are_cut_between_words(self) -> None:
        bound = MAX_POLICY_VIOLATIONS_TEXT
        cut: Dict[str, str] = {}
        for kind, value in SENSITIVE.items():
            node = ResourceNode(
                id="n",
                name="n",
                depth=0,
                source="AWS",
                policy_violations=[across(value, 6, bound - 4)],
            )
            cut[kind] = ArdoqModelMapper._architecture_fields(node)["policy_violations"]
        self.assert_cut_between_words(cut, bound)
        for text in cut.values():
            self.assertTrue(text.endswith(" ..."))


class TestADriftSummary(Cases):
    def test_a_summary_is_cut_between_words(self) -> None:
        bound = posture.MAX_DRIFT_SUMMARY
        cut = {
            kind: posture._bounded([across(value, 6, bound - 4)])
            for kind, value in SENSITIVE.items()
        }
        self.assert_cut_between_words(cut, bound)
        self.assertEqual(posture._bounded(["a", "b"]), "a; b")


class TestARefusedCorrection(Cases):
    def test_a_reason_is_cut_between_words(self) -> None:
        bound = name_corrections.MAX_REASON_LENGTH
        cut = {
            kind: name_corrections._reason(RuntimeError(across(value, 4, bound)))
            for kind, value in SENSITIVE.items()
        }
        self.assert_cut_between_words(cut, bound)
        # A reason that ends on the bound with a whole word keeps it.
        whole = words(bound - 4) + "word"
        self.assertEqual(name_corrections._reason(RuntimeError(whole + " more")), whole)
        self.assertEqual(name_corrections._reason(RuntimeError("Refused.")), "Refused.")


class TestTheWorkerProfilesOfACluster(Cases):
    def test_a_profile_the_field_has_no_room_for_is_left_out_whole(self) -> None:
        bound = MAX_FIELD_TEXT
        cut: Dict[str, str] = {}
        for kind, value in SENSITIVE.items():
            workers = [
                {"name": f"pool-{n}-{'p' * 240}", "count": 1, "vmSize": "Standard_D4s_v3"}
                for n in range(7)
            ]
            workers.append({"name": f"{'q' * 200}-{value}", "count": 1})
            fields = aro_clusters.aro_fields({"workerProfiles": workers})
            cut[kind] = str(fields["aro_worker_profiles"])
        self.assert_cut_between_words(cut, bound)
        for text in cut.values():
            self.assertTrue(text.endswith(" ... and 1 more"), text[-30:])

    def test_a_pool_of_a_hosted_cluster_the_field_has_no_room_for_is_left_out_whole(
        self,
    ) -> None:
        providers = "/subscriptions/s/resourcegroups/rg/providers/"
        cluster = providers + aro_clusters.ARO_HCP_CLUSTER_TYPE
        facts = {"replicas": 1, "vm_size": "Standard_D4s_v3", "encryption": ""}
        cut: Dict[str, str] = {}
        # A pool's name is the last part of its lower-cased ID: no mail address.
        for kind in ("host", "address", "account", "uuid"):
            names = [f"pool-{n}-{'p' * 240}" for n in range(7)]
            names.append(f"{'q' * 200}-{SENSITIVE[kind]}")
            records: List[Dict[str, Any]] = [
                {"id": f"{cluster}/c1/nodePools/{name}", aro_clusters.NODE_POOL_FIELD: facts}
                for name in names
            ]
            records.append(
                {
                    "id": f"{cluster}/c1",
                    "type": aro_clusters.ARO_HCP_CLUSTER_TYPE,
                    PLATFORM_FIELD: {},
                }
            )
            aro_clusters.with_node_pools(records)
            cut[kind] = str(records[-1][PLATFORM_FIELD]["aro_worker_profiles"])
        self.assert_cut_between_words(cut, MAX_FIELD_TEXT)
        for text in cut.values():
            self.assertTrue(text.endswith(" ... and 1 more"), text[-30:])
