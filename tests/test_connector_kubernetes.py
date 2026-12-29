"""The Kubernetes connector (ADR 0036): the secret that lists its clusters and what
of it is refused, the token and certificate authority every request carries,
whole-or-fail listings read to their last page, what Kubernetes itself runs left
out, and the cluster, namespace and resource tree with its links, owners,
dog-tags and placement."""

import base64
import datetime
import json
import os
import unittest
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import MagicMock, patch

import requests
from _testsupport import ConfigSandbox, FakeFlags, FakeResponse
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from ardoq_sync.config import Config
from ardoq_sync.connectors import kubernetes
from ardoq_sync.connectors.kubernetes import KubernetesConnector, cluster_facts
from ardoq_sync.connectors.kubernetes_clusters import Cluster, parse_clusters
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.hosting_exposure.rules import (
    ADDRESS_HOST_NAME,
    ADDRESS_INTERNAL,
    ADDRESS_LIMITED,
    ADDRESS_NOT_STATED,
    ADDRESS_PUBLIC,
    SERVICE_ADDRESS_FIELD,
)
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.exceptions import APIError, ConfigurationError
from ardoq_sync.utils.flag_keys import (
    FF_CONNECTOR_KUBERNETES,
    FF_FEATURE_KUBERNETES_CLOUD_LINKS,
    FF_FEATURE_KUBERNETES_OPENSHIFT,
    FF_FEATURE_OPENSHIFT_CLUSTER_MANAGER,
    FF_FEATURE_SITE_ROTATION_ATTESTATION,
)

SERVER = "https://shop-a1b2c3.hcp.eastus.azmk8s.io"
OTHER_SERVER = "https://k8s.example.com:6443"
TOKEN = "token-value.for-tests"
ROOT = "kubernetes-shop"
LOGGER = "ardoq_sync.connectors.kubernetes.KubernetesConnector"

VERSION = "/version"
NODES = "/api/v1/nodes"
NAMESPACES = "/api/v1/namespaces"
DEPLOYMENTS = "/apis/apps/v1/deployments"
STATEFUL_SETS = "/apis/apps/v1/statefulsets"
DAEMON_SETS = "/apis/apps/v1/daemonsets"
CRON_JOBS = "/apis/batch/v1/cronjobs"
SERVICES = "/api/v1/services"
INGRESSES = "/apis/networking.k8s.io/v1/ingresses"
EVERY_PATH = [
    VERSION,
    NODES,
    NAMESPACES,
    DEPLOYMENTS,
    STATEFUL_SETS,
    DAEMON_SETS,
    CRON_JOBS,
    SERVICES,
    INGRESSES,
]


def _authority() -> str:
    """A certificate authority's certificate, made for the test: it is public by
    its nature and signs nothing."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test cluster authority")])
    start = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=3650))
        .sign(key, hashes.SHA256())
    )
    return certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")


CA = _authority()


def entry(**changes: Any) -> Dict[str, Any]:
    held: Dict[str, Any] = {"name": "shop", "server": SERVER, "token": TOKEN, "caCertificate": CA}
    held.update(changes)
    return {key: value for key, value in held.items() if value is not ...}


def listed(*entries: Dict[str, Any]) -> str:
    return json.dumps(list(entries or (entry(),)))


def meta(name: str, namespace: Optional[str] = None, **more: Any) -> Dict[str, Any]:
    held: Dict[str, Any] = {"name": name, **more}
    if namespace is not None:
        held["namespace"] = namespace
    return held


def items(*rows: Dict[str, Any], next_page: str = "") -> Dict[str, Any]:
    return {"items": list(rows), "metadata": {"continue": next_page} if next_page else {}}


def namespace(name: str, **more: Any) -> Dict[str, Any]:
    return {"metadata": meta(name, **more)}


def deployment(
    name: str,
    in_namespace: str = "shop",
    pod_labels: Optional[Dict[str, str]] = None,
    replicas: int = 2,
    ready: Optional[int] = 2,
    images: Tuple[str, ...] = ("nginx:1.27",),
    **more: Any,
) -> Dict[str, Any]:
    return {
        "metadata": meta(name, in_namespace, **more),
        "spec": {
            "replicas": replicas,
            "template": {
                "metadata": {"labels": pod_labels or {"app": name}},
                "spec": {
                    "serviceAccountName": "runner",
                    "containers": [
                        {"name": f"c{i}", "image": image} for i, image in enumerate(images)
                    ],
                },
            },
        },
        "status": {} if ready is None else {"readyReplicas": ready},
    }


def service(
    name: str, selector: Optional[Dict[str, str]] = None, in_namespace: str = "shop", **more: Any
) -> Dict[str, Any]:
    return {
        "metadata": meta(name, in_namespace, **more),
        "spec": {
            "type": "LoadBalancer",
            "selector": selector or {},
            "ports": [{"port": 443, "protocol": "TCP"}, {"port": 80}],
        },
    }


def alias(
    name: str, in_namespace: str = "default", host: str = "kubernetes.default.svc.cluster.local"
) -> Dict[str, Any]:
    """A service that is another name of a host, as OpenShift 4.20 keeps one
    of its API server in every cluster."""
    return {
        "metadata": meta(name, in_namespace),
        "spec": {"type": "ExternalName", "externalName": host, "sessionAffinity": "None"},
    }


def ingress(name: str, *services: str, in_namespace: str = "shop") -> Dict[str, Any]:
    paths = [{"path": "/", "backend": {"service": {"name": target}}} for target in services[1:]]
    return {
        "metadata": meta(name, in_namespace),
        "spec": {
            "ingressClassName": "nginx",
            "defaultBackend": {"service": {"name": services[0]}} if services else {},
            "rules": [{"host": "shop.example.com", "http": {"paths": paths}}],
        },
    }


class FakeCluster:
    """A session that answers each address from a queue of pages, an empty listing
    where none is queued, and records every call."""

    def __init__(self) -> None:
        self.pages: Dict[str, List[Any]] = {}
        self.calls: List[Tuple[str, Dict[str, Any]]] = []
        self.session = MagicMock(spec=requests.Session)
        self.session.get.side_effect = self._get
        self.serve(VERSION, {"gitVersion": "v1.33.2"})

    def serve(self, path: str, *pages: Any, server: str = SERVER) -> None:
        self.pages[f"{server}{path}"] = list(pages)

    def _get(self, url: str, **kwargs: Any) -> FakeResponse:
        self.calls.append((url, kwargs))
        queue = self.pages.get(url, [])
        answer = (queue.pop(0) if len(queue) > 1 else queue[0]) if queue else items()
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, FakeResponse):
            return answer
        return FakeResponse(200, answer)

    def paths(self, server: str = SERVER) -> List[str]:
        return [url.removeprefix(server) for url, _ in self.calls if url.startswith(server)]

    def params(self, path: str) -> List[Dict[str, Any]]:
        return [kwargs["params"] for url, kwargs in self.calls if url == f"{SERVER}{path}"]


def connector(
    fake: FakeCluster, *entries: Dict[str, Any], flags: Any = None
) -> KubernetesConnector:
    return KubernetesConnector(fake.session, parse_clusters(listed(*entries)), flags=flags)


def by_id(nodes: List[ResourceNode]) -> Dict[str, ResourceNode]:
    return {node.id: node for node in nodes}


class TestClusters(unittest.TestCase):
    def test_a_cluster_is_read_with_its_server_token_and_authority(self) -> None:
        (cluster,) = parse_clusters(listed(entry(server=f"{SERVER}/")))
        self.assertEqual((cluster.name, cluster.server, cluster.token), ("shop", SERVER, TOKEN))
        self.assertEqual(cluster.ca_certificate, CA.strip() + "\n")
        self.assertEqual(cluster.exclude_namespaces, frozenset())

    def test_the_authority_may_be_the_base64_a_kubeconfig_holds(self) -> None:
        encoded = base64.b64encode(CA.encode("ascii")).decode("ascii")
        (cluster,) = parse_clusters(listed(entry(caCertificate=encoded)))
        self.assertEqual(cluster.ca_certificate, CA.strip() + "\n")

    def test_a_cluster_may_name_no_authority_and_exclude_namespaces(self) -> None:
        (cluster,) = parse_clusters(
            listed(entry(caCertificate=..., excludeNamespaces=["gatekeeper-system"]))
        )
        self.assertIsNone(cluster.ca_certificate)
        self.assertEqual(cluster.exclude_namespaces, frozenset({"gatekeeper-system"}))

    def test_clusters_come_in_name_order_and_a_server_may_have_a_port_and_a_path(self) -> None:
        clusters = parse_clusters(
            listed(
                entry(name="zeta"), entry(name="alpha", server=f"{OTHER_SERVER}/k8s/clusters/c1")
            )
        )
        self.assertEqual([cluster.name for cluster in clusters], ["alpha", "zeta"])
        self.assertEqual(clusters[0].server, f"{OTHER_SERVER}/k8s/clusters/c1")

    def test_two_clusters_with_one_server_address_are_refused_by_name(self) -> None:
        # One API server under two names is one cluster pushed twice, and two
        # clusters that both say they are the cluster one record names.
        for first, second in (
            (SERVER, SERVER),
            (SERVER, f"{SERVER}/"),
            (SERVER, f"{SERVER}:443"),
            (f"{OTHER_SERVER}/k8s/clusters/c1", f"{OTHER_SERVER}/k8s/clusters/c1/"),
        ):
            with self.assertRaises(ConfigurationError) as raised:
                parse_clusters(
                    listed(
                        entry(name="zeta", server=first),
                        entry(name="other", server="https://third.example.com"),
                        entry(name="alpha", server=second),
                    ),
                    one_per_address=True,
                )
            said = str(raised.exception)
            self.assertIn("alpha", said)
            self.assertIn("zeta", said)
            self.assertNotIn("other", said)
            self.assertNotIn(TOKEN, said)
        # Another port, or another path of a proxy, is another cluster.
        for first, second in (
            (SERVER, f"{SERVER}:6443"),
            (f"{OTHER_SERVER}/k8s/clusters/c1", f"{OTHER_SERVER}/k8s/clusters/c2"),
        ):
            found = parse_clusters(
                listed(entry(name="zeta", server=first), entry(name="alpha", server=second)),
                one_per_address=True,
            )
            self.assertEqual(len(found), 2)

    def test_unless_asked_two_entries_of_one_address_parse_as_they_always_did(self) -> None:
        # A list that ran before OpenShift was read is not refused for it: both
        # entries are kept, as written, in name order, and nothing is logged.
        raw = listed(entry(name="zeta", server=SERVER), entry(name="alpha", server=f"{SERVER}/"))
        with self.assertNoLogs(level="DEBUG"):
            found = parse_clusters(raw)
        alone = [
            parse_clusters(listed(entry(name=name, server=server)))[0]
            for name, server in (("alpha", f"{SERVER}/"), ("zeta", SERVER))
        ]
        self.assertEqual(list(found), alone)
        self.assertEqual([cluster.name for cluster in found], ["alpha", "zeta"])

    def test_the_source_refuses_one_address_twice_only_with_openshift_read(self) -> None:
        raw = listed(entry(name="zeta", server=SERVER), entry(name="alpha", server=SERVER))
        settings = EngineSettings(kubernetes_clusters=raw, kubernetes_ardoq_workspace_id="ws-k8s")
        on = {FF_CONNECTOR_KUBERNETES: True}
        for flags in (
            FakeFlags(**on),
            FakeFlags(**on, **{FF_FEATURE_KUBERNETES_CLOUD_LINKS: True}),
            FakeFlags(**on, **{FF_FEATURE_OPENSHIFT_CLUSTER_MANAGER: True}),
        ):
            with self.assertNoLogs(level="WARNING"):
                built = KubernetesConnector.create(flags, session=MagicMock(), settings=settings)
            self.assertIsNotNone(built)
        with self.assertRaises(ConfigurationError):
            KubernetesConnector.create(
                FakeFlags(**on, **{FF_FEATURE_KUBERNETES_OPENSHIFT: True}),
                session=MagicMock(),
                settings=settings,
            )

    def test_neither_the_token_nor_the_authority_is_in_a_clusters_text(self) -> None:
        (cluster,) = parse_clusters(listed())
        self.assertNotIn(TOKEN, repr(cluster))
        self.assertNotIn("BEGIN CERTIFICATE", repr(cluster))

    def test_what_is_not_a_list_of_clusters_is_refused(self) -> None:
        many = [entry(name=f"c{i}") for i in range(51)]
        for raw in ("{not json", "{}", "[]", '"text"', json.dumps(many), "[1]"):
            with self.subTest(raw=raw[:12]), self.assertRaises(ConfigurationError):
                parse_clusters(raw)

    def test_a_malformed_cluster_is_refused(self) -> None:
        refused = (
            entry(name=...),
            entry(server=""),
            entry(token=None),
            entry(name="Shop"),
            entry(name="shop_1"),
            entry(token="two words"),
            entry(token="line\nbreak"),
            entry(token="x" * 8193),
            entry(server="http://k8s.example.com"),
            entry(server="https://10.0.0.1:6443"),
            entry(server="https://localhost:6443"),
            entry(server=f"{SERVER}?x=1"),
            entry(caCertificate="not a certificate"),
            entry(caCertificate=base64.b64encode(b"not a certificate").decode("ascii")),
            entry(caCertificate="-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"),
            entry(caCertificate=7),
            entry(excludeNamespaces="kube-system"),
            entry(excludeNamespaces=["Not_A_Namespace"]),
            entry(excludeNamespaces=["a"] * 101),
            entry(kubeconfig="extra"),
        )
        for held in refused:
            with self.subTest(held=sorted(held)), self.assertRaises(ConfigurationError):
                parse_clusters(listed(held))

    def test_a_name_used_twice_is_refused(self) -> None:
        with self.assertRaisesRegex(ConfigurationError, "twice"):
            parse_clusters(listed(entry(), entry(server=OTHER_SERVER)))

    def test_no_refusal_repeats_what_the_setting_held(self) -> None:
        secret = "Secret.Token-In-The-Wrong-Place"
        refused = (
            f'[{{"name": "{secret}", "server": "{SERVER}", "token": "t"}}]',
            f'[{{"name": "shop", "server": "{SERVER}", "token": "{secret} x"}}]',
            f'[{{"name": "shop", "token": "{secret}"',
            json.dumps([entry(caCertificate=secret)]),
            json.dumps([{secret: 1, **entry()}]),
        )
        for raw in refused:
            with self.subTest(raw=raw[:24]), self.assertRaises(ConfigurationError) as caught:
                parse_clusters(raw)
            self.assertNotIn(secret, str(caught.exception))


class TestCreate(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        Config.KUBERNETES_CLUSTERS = listed()
        Config.KUBERNETES_ARDOQ_WORKSPACE_ID = "ws-kubernetes"
        self.enabled = FakeFlags(**{FF_CONNECTOR_KUBERNETES: True})

    def test_off_unless_the_flag_is_on(self) -> None:
        self.assertIsNone(KubernetesConnector.create(FakeFlags(), session=MagicMock()))

    def test_off_without_its_own_workspace(self) -> None:
        Config.KUBERNETES_ARDOQ_WORKSPACE_ID = None
        Config.ARDOQ_WORKSPACE_ID = "ws-default"
        self.assertIsNone(KubernetesConnector.create(self.enabled, session=MagicMock()))

    def test_off_with_a_warning_without_clusters(self) -> None:
        Config.KUBERNETES_CLUSTERS = None
        with self.assertLogs(LOGGER, "WARNING"):
            self.assertIsNone(KubernetesConnector.create(self.enabled, session=MagicMock()))

    def test_created_with_its_clusters_and_its_workspace(self) -> None:
        created = KubernetesConnector.create(self.enabled, session=MagicMock())
        assert isinstance(created, KubernetesConnector)
        self.addCleanup(created.close)
        self.assertEqual(created.source_name, "Kubernetes")
        self.assertEqual(created.get_ardoq_workspace_id(), "ws-kubernetes")
        self.assertEqual([cluster.name for cluster in created.clusters], ["shop"])

    def test_clusters_that_do_not_parse_stop_the_run(self) -> None:
        Config.KUBERNETES_CLUSTERS = "[]"
        with self.assertRaises(ConfigurationError):
            KubernetesConnector.create(self.enabled, session=MagicMock())

    def test_the_clusters_are_not_in_the_settings_text(self) -> None:
        self.assertNotIn(TOKEN, repr(Config.current()))

    def test_a_session_of_its_own_is_built_when_none_is_given(self) -> None:
        own = MagicMock(spec=requests.Session)
        with patch.object(kubernetes, "create_session_with_retries", return_value=own):
            created = KubernetesConnector.create(self.enabled)
        assert isinstance(created, KubernetesConnector)
        created.close()
        own.close.assert_called()


class TestReads(unittest.TestCase):
    def setUp(self) -> None:
        self.fake = FakeCluster()
        self.reader = connector(self.fake)
        self.addCleanup(self.reader.close)

    def test_every_listing_is_read_with_the_token_and_follows_no_redirect(self) -> None:
        self.reader.fetch_resource_tree()
        self.assertEqual(self.fake.paths(), EVERY_PATH)
        for url, kwargs in self.fake.calls:
            with self.subTest(url=url):
                self.assertEqual(kwargs["headers"]["Authorization"], f"Bearer {TOKEN}")
                self.assertIs(kwargs["allow_redirects"], False)
                self.assertEqual(kwargs["timeout"], kubernetes.HTTP_TIMEOUT)
        self.assertEqual(self.fake.params(NODES), [{"limit": 500}])
        self.assertEqual(self.fake.params(VERSION), [{}])

    def test_the_server_is_verified_against_the_clusters_authority(self) -> None:
        self.reader.fetch_resource_tree()
        paths = {kwargs["verify"] for _, kwargs in self.fake.calls}
        self.assertEqual(len(paths), 1)
        (path,) = paths
        with open(path, encoding="ascii") as file:
            self.assertEqual(file.read(), CA.strip() + "\n")
        self.reader.close()
        self.assertFalse(os.path.exists(path))
        self.fake.session.close.assert_called()

    def test_a_cluster_without_an_authority_is_verified_against_the_public_ones(self) -> None:
        reader = connector(self.fake, entry(caCertificate=...))
        reader.fetch_resource_tree()
        self.assertEqual({kwargs["verify"] for _, kwargs in self.fake.calls}, {True})

    def test_an_authority_that_cannot_be_written_removes_those_already_written(self) -> None:
        written: List[str] = []
        real = kubernetes._write_ca

        def write(certificate: str) -> str:
            if written:
                raise OSError("disk full")
            written.append(real(certificate))
            return written[0]

        with patch.object(kubernetes, "_write_ca", side_effect=write), self.assertRaises(OSError):
            connector(self.fake, entry(name="one"), entry(name="two", server=OTHER_SERVER))
        self.assertFalse(os.path.exists(written[0]))

    def test_a_listing_is_followed_to_its_last_page(self) -> None:
        self.fake.serve(
            NAMESPACES,
            items(namespace("shop"), next_page="page-2"),
            items(next_page="page-3"),
            items(namespace("bank"), namespace("shop")),
        )
        nodes = by_id(self.reader.fetch_resource_tree())
        self.assertEqual(
            self.fake.params(NAMESPACES),
            [
                {"limit": 500},
                {"limit": 500, "continue": "page-2"},
                {"limit": 500, "continue": "page-3"},
            ],
        )
        self.assertEqual(list(nodes), [ROOT, f"{ROOT}-ns-bank", f"{ROOT}-ns-shop"])

    def test_an_empty_listing_may_hold_null_or_no_items(self) -> None:
        self.fake.serve(DEPLOYMENTS, {"items": None})
        self.fake.serve(SERVICES, {"kind": "ServiceList"})
        self.assertEqual(len(self.reader.fetch_resource_tree()), 1)

    def test_a_listing_that_never_ends_fails_the_source(self) -> None:
        self.fake.serve(NODES, items(next_page="again"))
        with patch.object(kubernetes, "MAX_PAGES", 3), self.assertRaisesRegex(APIError, "pages"):
            self.reader.fetch_resource_tree()
        self.assertEqual(len(self.fake.params(NODES)), 3)

    def _fails(self, path: str, answer: Any, logged: bool) -> None:
        fake = FakeCluster()
        fake.serve(path, answer)
        reader = connector(fake)
        self.addCleanup(reader.close)
        with self.assertRaises(APIError) as caught:
            if logged:
                with self.assertLogs(LOGGER, "ERROR"):
                    reader.fetch_resource_tree()
            else:
                reader.fetch_resource_tree()
        self.assertNotIn(TOKEN, str(caught.exception))

    def test_a_failed_answer_fails_the_source_and_is_logged(self) -> None:
        answers: Tuple[Any, ...] = (
            FakeResponse(401, {"kind": "Status"}),
            FakeResponse(403, {"kind": "Status"}),
            FakeResponse(410, {"kind": "Status"}),
            FakeResponse(302, {}),
            requests.ConnectionError("refused"),
            FakeResponse(200, ValueError("no JSON")),
        )
        for path in (VERSION, DEPLOYMENTS):
            for answer in answers:
                with self.subTest(path=path, answer=repr(answer)[:40]):
                    self._fails(path, answer, logged=True)

    def test_a_malformed_answer_fails_the_source(self) -> None:
        self._fails(VERSION, FakeResponse(200, ["a", "list"]), logged=False)
        answers: Tuple[Any, ...] = (
            FakeResponse(200, ["a", "list"]),
            {"items": "text"},
            {"items": ["text"]},
            items({"metadata": {}}),
        )
        for answer in answers:
            with self.subTest(answer=repr(answer)[:40]):
                self._fails(DEPLOYMENTS, answer, logged=False)

    def test_one_cluster_that_cannot_be_read_fails_the_source(self) -> None:
        self.fake.serve(VERSION, {"gitVersion": "v1.33.2"}, server=OTHER_SERVER)
        self.fake.serve(NAMESPACES, FakeResponse(503, {}), server=OTHER_SERVER)
        reader = connector(self.fake, entry(), entry(name="bank", server=OTHER_SERVER))
        with self.assertLogs(LOGGER, "ERROR"), self.assertRaisesRegex(APIError, "bank"):
            reader.fetch_resource_tree()

    def test_the_flat_catalog_is_unused(self) -> None:
        self.assertEqual(self.reader.fetch_data(), [])
        self.assertEqual(self.fake.calls, [])


class TestClusterFacts(unittest.TestCase):
    def test_a_version_or_a_node_label_marks_the_distribution(self) -> None:
        aks = {"metadata": {"labels": {"kubernetes.azure.com/cluster": "MC_rg_shop_eastus"}}}
        oke = {"metadata": {"labels": {"oci.oraclecloud.com/fault-domain": "FAULT-DOMAIN-1"}}}
        # The one label of Oracle's a live node carried.
        live = {"metadata": {"labels": {"oci.oraclecloud.com/node.info.managed": "true"}}}
        plain = {"metadata": {"labels": {"kubernetes.io/os": "linux"}}}
        cases: Tuple[Tuple[str, List[Dict[str, Any]], str], ...] = (
            ("v1.33.2", [plain], "Kubernetes"),
            ("v1.33.2", [], "Kubernetes"),
            ("v1.33.2", [plain, aks], "AKS"),
            ("v1.33.2", [oke], "OKE"),
            ("v1.37.1", [live], "OKE"),
            ("v1.33.1-eks-1c2a3b4", [plain], "EKS"),
            ("v1.33.1-gke.1584000", [plain], "GKE"),
            ("v1.33.1+k3s1", [plain], "K3s"),
            ("v1.33.1+rke2r1", [plain], "RKE2"),
            ("v1.33.1-eks-1c2a3b4", [aks], "EKS"),
        )
        for version, nodes, expected in cases:
            with self.subTest(version=version, expected=expected):
                facts = cluster_facts({"gitVersion": version}, nodes)
                self.assertEqual(facts["distribution"], expected)
                self.assertEqual(facts["kubernetes_version"], version)

    def test_the_provider_and_the_region_are_those_every_node_agrees_on(self) -> None:
        def node(provider: str, region: str) -> Dict[str, Any]:
            return {
                "metadata": {"labels": {"topology.kubernetes.io/region": region}},
                "spec": {"providerID": provider},
            }

        agreed = cluster_facts({}, [node("azure:///subscriptions/s/vm/0", "eastus")] * 2)
        self.assertEqual(
            agreed, {"distribution": "Kubernetes", "node_provider": "azure", "region": "eastus"}
        )
        split = cluster_facts(
            {}, [node("aws:///us-east-1a/i-0a", "us-east-1"), node("gce://p/z/n", "us-central1")]
        )
        self.assertEqual(split, {"distribution": "Kubernetes"})
        unmarked = cluster_facts({"gitVersion": 7}, [{"spec": {"providerID": "no scheme"}}, {}])
        self.assertEqual(unmarked, {"distribution": "Kubernetes"})


class TestTree(unittest.TestCase):
    def setUp(self) -> None:
        self.fake = FakeCluster()
        self.fake.serve(
            NODES,
            items(
                {
                    "metadata": {
                        "labels": {
                            "kubernetes.azure.com/cluster": "MC_rg_shop_eastus",
                            "topology.kubernetes.io/region": "eastus",
                        }
                    },
                    "spec": {"providerID": "azure:///subscriptions/s/vm/0"},
                }
            ),
        )
        self.fake.serve(
            NAMESPACES,
            items(
                namespace(
                    "shop",
                    labels={"dog-tag": "APM10001"},
                    annotations={"owner": "shop-team@example.com"},
                ),
                namespace("bank"),
                namespace("kube-system"),
                namespace("kube-public"),
                namespace("kube-node-lease"),
                namespace("default"),
            ),
        )

    def read(self, *entries: Dict[str, Any], flags: Any = None) -> Dict[str, ResourceNode]:
        reader = connector(self.fake, *entries, flags=flags)
        self.addCleanup(reader.close)
        return by_id(reader.fetch_resource_tree())

    def test_the_cluster_carries_what_it_reports_and_its_nodes_agree_on(self) -> None:
        root = self.read()[ROOT]
        self.assertEqual((root.name, root.depth, root.parent_id), ("shop", 0, None))
        self.assertEqual(root.resource_type, "KubernetesCluster")
        self.assertEqual(root.source, "Kubernetes")
        self.assertEqual(
            root.extra_fields,
            {
                "server": SERVER,
                "kubernetes_version": "v1.33.2",
                "distribution": "AKS",
                "node_provider": "azure",
                "region": "eastus",
            },
        )

    def test_with_its_flag_on_the_cluster_also_says_what_its_nodes_run_on(self) -> None:
        self.fake.serve(
            NODES,
            items(
                {
                    "metadata": {
                        "labels": {
                            "eks.amazonaws.com/nodegroup": "pool-a",
                            "node.kubernetes.io/instance-type": "t3.small",
                        }
                    },
                    "spec": {"providerID": "aws:///us-east-2a/i-0abc123def4567890"},
                    "status": {
                        "nodeInfo": {
                            "kubeletVersion": "v1.33.2-eks-1",
                            "osImage": "Amazon Linux 2023",
                            "architecture": "amd64",
                        }
                    },
                }
            ),
        )
        on = FakeFlags(**{FF_FEATURE_KUBERNETES_CLOUD_LINKS: True})
        root = self.read(flags=on)[ROOT].extra_fields
        # Everything the cluster says of itself is under its one field, and the
        # version and flavour it always read are repeated there (ADR 0052).
        fields = root["kubernetes_cluster"]
        self.assertEqual(fields["kubernetes_version"], root["kubernetes_version"])
        self.assertEqual(fields["distribution"], root["distribution"])
        self.assertNotIn("node_pools", root)
        self.assertNotIn("cloud_provider", root)
        self.assertEqual(fields["cloud_node_counts"], [1])
        self.assertEqual(fields["cloud_nodes_total"], 1)
        self.assertEqual(fields["node_pools"], "pool-a")
        self.assertEqual(fields["kubelet_versions"], "v1.33.2-eks-1")
        self.assertEqual(fields["node_os_images"], "Amazon Linux 2023")
        self.assertEqual(fields["node_architectures"], "amd64")
        self.assertEqual(fields["node_instance_types"], "t3.small")
        self.assertEqual(fields["cloud_provider"], "aws")
        self.assertEqual(fields["cloud_node_ids"], ["i-0abc123def4567890"])
        self.assertEqual(self.fake.paths().count(NODES), 1)
        for flags in (None, FakeFlags()):
            self.assertNotIn("kubernetes_cluster", self.read(flags=flags)[ROOT].extra_fields)

    def test_namespaces_are_under_the_cluster_and_the_systems_own_are_left_out(self) -> None:
        nodes = self.read()
        self.assertEqual(
            list(nodes), [ROOT, f"{ROOT}-ns-bank", f"{ROOT}-ns-default", f"{ROOT}-ns-shop"]
        )
        shop = nodes[f"{ROOT}-ns-shop"]
        self.assertEqual((shop.name, shop.depth, shop.parent_id), ("shop/shop", 1, ROOT))
        self.assertEqual(shop.resource_type, "KubernetesNamespace")
        self.assertEqual(shop.extra_fields["dog_tag_apm"], "APM10001")
        self.assertEqual(shop.extra_fields["owner_email"], "shop-team@example.com")
        self.assertEqual(shop.extra_fields["tags"], {"dog-tag": "APM10001"})
        self.assertEqual(nodes[f"{ROOT}-ns-bank"].extra_fields, {})

    def test_a_namespace_the_cluster_excludes_is_left_out_with_what_it_holds(self) -> None:
        self.fake.serve(DEPLOYMENTS, items(deployment("ledger", "bank"), deployment("web")))
        nodes = self.read(entry(excludeNamespaces=["bank", "default"]))
        self.assertEqual(list(nodes), [ROOT, f"{ROOT}-ns-shop", f"{ROOT}-deployment-shop/web"])

    def test_a_workload_carries_its_replicas_images_and_application_labels(self) -> None:
        labels = {
            "app.kubernetes.io/name": "web",
            "app.kubernetes.io/part-of": "shop",
            "app.kubernetes.io/component": "frontend",
            "app.kubernetes.io/version": "1.4.2",
            "app.kubernetes.io/managed-by": "Helm",
        }
        row = deployment("web", images=("nginx:1.27", "envoy:1.31", "nginx:1.27"), labels=labels)
        row["spec"]["template"]["spec"]["initContainers"] = [{"image": "busybox:1.36"}]
        self.fake.serve(DEPLOYMENTS, items(row))
        web = self.read()[f"{ROOT}-deployment-shop/web"]
        self.assertEqual(web.name, "shop/shop/web (Deployment)")
        self.assertEqual((web.depth, web.parent_id), (2, f"{ROOT}-ns-shop"))
        self.assertEqual(web.resource_type, "KubernetesDeployment")
        self.assertEqual(
            web.extra_fields,
            {
                "namespace": "shop",
                "replicas": 2,
                "images": ["busybox:1.36", "envoy:1.31", "nginx:1.27"],
                "service_account": "runner",
                "tags": labels,
                "app_name": "web",
                "app_part_of": "shop",
                "app_component": "frontend",
                "app_version": "1.4.2",
                "managed_by": "Helm",
                "owner_email": "shop-team@example.com",
                "dog_tag_apm": "APM10001",
                "dog_tag_apm_all": ["APM10001"],
                "dog_tag_raw": "APM10001",
            },
        )

    def test_each_kind_of_workload_has_its_type(self) -> None:
        cron = {
            "metadata": meta("report", "shop"),
            "spec": {
                "schedule": "0 6 * * *",
                "suspend": True,
                "jobTemplate": {
                    "spec": {"template": {"spec": {"containers": [{"image": "report:2"}]}}}
                },
            },
        }
        self.fake.serve(STATEFUL_SETS, items(deployment("db")))
        self.fake.serve(DAEMON_SETS, items(deployment("agent")))
        self.fake.serve(CRON_JOBS, items(cron))
        nodes = self.read()
        self.assertEqual(
            nodes[f"{ROOT}-statefulset-shop/db"].resource_type, "KubernetesStatefulSet"
        )
        self.assertEqual(nodes[f"{ROOT}-statefulset-shop/db"].name, "shop/shop/db (StatefulSet)")
        self.assertEqual(nodes[f"{ROOT}-daemonset-shop/agent"].resource_type, "KubernetesDaemonSet")
        report = nodes[f"{ROOT}-cronjob-shop/report"]
        self.assertEqual(report.resource_type, "KubernetesCronJob")
        self.assertEqual(report.extra_fields["schedule"], "0 6 * * *")
        self.assertIs(report.extra_fields["suspended"], True)
        self.assertEqual(report.extra_fields["images"], ["report:2"])
        self.assertNotIn("replicas", report.extra_fields)

    def test_a_service_is_connected_to_the_workloads_its_selector_picks(self) -> None:
        self.fake.serve(
            DEPLOYMENTS,
            items(
                deployment("web", pod_labels={"app": "web", "tier": "front"}),
                deployment("api", pod_labels={"app": "api"}),
                deployment("web", "bank", pod_labels={"app": "web", "tier": "front"}),
            ),
        )
        self.fake.serve(STATEFUL_SETS, items(deployment("cache", pod_labels={"app": "web"})))
        self.fake.serve(
            SERVICES,
            items(
                service("web", {"app": "web"}),
                service("front", {"app": "web", "tier": "front"}),
                service("external"),
                service("kubernetes", in_namespace="default"),
                alias("openshift"),
            ),
        )
        nodes = self.read()
        web = nodes[f"{ROOT}-service-shop/web"]
        self.assertEqual(web.name, "shop/shop/web (Service)")
        self.assertEqual(web.resource_type, "KubernetesService")
        self.assertEqual(
            web.connections, [f"{ROOT}-deployment-shop/web", f"{ROOT}-statefulset-shop/cache"]
        )
        self.assertEqual(web.extra_fields["service_type"], "LoadBalancer")
        self.assertEqual(web.extra_fields["ports"], ["443/TCP", "80/TCP"])
        self.assertEqual(
            nodes[f"{ROOT}-service-shop/front"].connections, [f"{ROOT}-deployment-shop/web"]
        )
        self.assertEqual(nodes[f"{ROOT}-service-shop/external"].connections, [])
        self.assertNotIn(f"{ROOT}-service-default/kubernetes", nodes)
        self.assertNotIn(f"{ROOT}-service-default/openshift", nodes)

    def test_only_openshift_s_own_alias_of_the_api_server_is_left_out(self) -> None:
        for team in (
            service("openshift", in_namespace="default"),
            alias("openshift", host="openshift.example.com"),
            alias("other"),
        ):
            self.fake.serve(SERVICES, items(team))
            name = team["metadata"]["name"]
            self.assertIn(f"{ROOT}-service-default/{name}", self.read())
        self.fake.serve(SERVICES, items(alias("openshift", "shop")))
        self.assertIn(f"{ROOT}-service-shop/openshift", self.read())

    def test_the_services_a_hosted_control_plane_keeps_are_left_out(self) -> None:
        managed = {"hypershift.openshift.io/managed": "true"}
        self.fake.serve(
            SERVICES,
            items(
                service("openshift-apiserver", in_namespace="default", labels=managed),
                service("packageserver", in_namespace="default"),
                service("web", labels=managed),
            ),
        )
        services = [name for name in self.read() if name.startswith(f"{ROOT}-service-")]
        self.assertEqual(
            sorted(services), [f"{ROOT}-service-default/packageserver", f"{ROOT}-service-shop/web"]
        )

    def test_a_load_balancer_service_says_whether_its_address_is_public(self) -> None:
        public, private, documented = "20.30.40.5", "10.0.0.7", "192.0.2.1"
        cases: List[Tuple[object, object, str]] = [
            (None, None, ADDRESS_NOT_STATED),
            ({"loadBalancer": {}}, None, ADDRESS_NOT_STATED),
            ([{"ip": public, "ipMode": "VIP"}], None, ADDRESS_PUBLIC),
            ([{"ip": "2a01:111::1"}], None, ADDRESS_PUBLIC),
            ([{"ip": private}, {"ip": public}], None, ADDRESS_PUBLIC),
            ([{"ip": private}, {"ip": "fd00::1"}, {"ip": "100.64.0.1"}], None, ADDRESS_INTERNAL),
            ([{"ip": documented}, {"ip": f"::ffff:{private}"}], None, ADDRESS_INTERNAL),
            ([{"ip": f"::ffff:{public}"}], None, ADDRESS_PUBLIC),
            # A host name does not say what it leads to, and an address beside
            # it does not say it of the host.
            ([{"hostname": "internal-a-1.elb.amazonaws.com"}], None, ADDRESS_HOST_NAME),
            ([{"ip": private}, {"hostname": "a-1.elb.amazonaws.com"}], None, ADDRESS_HOST_NAME),
            ([{"ip": "gone"}], None, ADDRESS_NOT_STATED),
            ([{"ip": private}, {"ip": "gone"}], None, ADDRESS_NOT_STATED),
            ([{"ip": public}], [], ADDRESS_PUBLIC),
            ([{"ip": public}], ["198.51.100.0/24"], ADDRESS_LIMITED),
            ([{"ip": public}], ["198.51.100.0/24", "0.0.0.0/0"], ADDRESS_PUBLIC),
            ([{"ip": private}], ["198.51.100.0/24"], ADDRESS_INTERNAL),
        ]
        for number, (stated, accepted, expected) in enumerate(cases):
            with self.subTest(number=number, stated=stated, accepted=accepted):
                item = service("web")
                item["status"] = (
                    {"loadBalancer": {"ingress": stated}} if isinstance(stated, list) else stated
                )
                item["spec"]["loadBalancerSourceRanges"] = accepted
                self.fake.serve(SERVICES, items(item))
                fields = self.read()[f"{ROOT}-service-shop/web"].extra_fields
                self.assertEqual(fields[SERVICE_ADDRESS_FIELD], expected)
                # Neither the address nor the host name is on the record.
                for kept in (public, private, documented, "amazonaws"):
                    self.assertNotIn(kept, repr(fields))

    def test_a_service_inside_the_cluster_says_nothing_of_an_address(self) -> None:
        item = service("web")
        item["spec"]["type"] = "ClusterIP"
        self.fake.serve(SERVICES, items(item))
        fields = self.read()[f"{ROOT}-service-shop/web"].extra_fields
        self.assertNotIn(SERVICE_ADDRESS_FIELD, fields)

    def test_an_ingress_is_connected_to_the_services_it_routes_to(self) -> None:
        self.fake.serve(
            SERVICES, items(service("web"), service("api"), service("web", None, "bank"))
        )
        self.fake.serve(INGRESSES, items(ingress("edge", "web", "api", "gone", "web")))
        edge = self.read()[f"{ROOT}-ingress-shop/edge"]
        self.assertEqual(edge.name, "shop/shop/edge (Ingress)")
        self.assertEqual(edge.resource_type, "KubernetesIngress")
        self.assertEqual(edge.connections, [f"{ROOT}-service-shop/api", f"{ROOT}-service-shop/web"])
        self.assertEqual(edge.extra_fields["ingress_class"], "nginx")
        self.assertEqual(edge.extra_fields["hosts"], ["shop.example.com"])

    def test_a_resource_keeps_its_own_dog_tag_and_owner_over_its_namespaces(self) -> None:
        self.fake.serve(
            DEPLOYMENTS,
            items(
                deployment(
                    "web",
                    labels={"dog-tag": "APM20002", "owner": "web-team"},
                    annotations={"Owner-Email": "web-team@example.com"},
                ),
                deployment("api", labels={"owner": "api-team"}),
                deployment("ledger", "bank", annotations={"dog-tag": "TRMP30003"}),
                deployment("orphan", "default"),
            ),
        )
        nodes = self.read()
        web = nodes[f"{ROOT}-deployment-shop/web"].extra_fields
        self.assertEqual(
            (web["dog_tag_apm"], web["owner_email"]), ("APM20002", "web-team@example.com")
        )
        api = nodes[f"{ROOT}-deployment-shop/api"].extra_fields
        self.assertEqual((api["dog_tag_apm"], api["owner_name"]), ("APM10001", "api-team"))
        self.assertNotIn("owner_email", api)
        ledger = nodes[f"{ROOT}-deployment-bank/ledger"].extra_fields
        self.assertEqual(ledger["dog_tag_trmp"], "TRMP30003")
        orphan = nodes[f"{ROOT}-deployment-default/orphan"].extra_fields
        self.assertFalse({"dog_tag_apm", "owner_email", "owner_name"} & set(orphan))

    def test_a_resource_in_a_namespace_that_was_not_listed_is_left_out(self) -> None:
        self.fake.serve(DEPLOYMENTS, items(deployment("new", "just-created"), deployment("web")))
        self.assertEqual(
            [node_id for node_id in self.read() if "deployment" in node_id],
            [f"{ROOT}-deployment-shop/web"],
        )

    def test_resources_come_once_and_in_a_stable_order(self) -> None:
        self.fake.serve(
            DEPLOYMENTS,
            items(deployment("web"), deployment("api"), next_page="more"),
            items(deployment("web", replicas=9), deployment("api", "bank")),
        )
        nodes = self.read()
        self.assertEqual(
            list(nodes)[4:],
            [
                f"{ROOT}-deployment-bank/api",
                f"{ROOT}-deployment-shop/api",
                f"{ROOT}-deployment-shop/web",
            ],
        )
        self.assertEqual(nodes[f"{ROOT}-deployment-shop/web"].extra_fields["replicas"], 2)

    def test_every_cluster_is_read_into_one_tree(self) -> None:
        self.fake.serve(VERSION, {"gitVersion": "v1.32.5-gke.1000"}, server=OTHER_SERVER)
        self.fake.serve(NAMESPACES, items(namespace("shop")), server=OTHER_SERVER)
        self.fake.serve(DEPLOYMENTS, items(deployment("web")), server=OTHER_SERVER)
        nodes = self.read(entry(), entry(name="bank", server=OTHER_SERVER, caCertificate=...))
        self.assertEqual(nodes["kubernetes-bank"].extra_fields["distribution"], "GKE")
        self.assertEqual(
            nodes["kubernetes-bank-deployment-shop/web"].name, "bank/shop/web (Deployment)"
        )
        self.assertEqual(len({node.name for node in nodes.values()}), len(nodes))
        self.assertEqual(self.fake.paths(OTHER_SERVER), EVERY_PATH)

    def test_no_state_is_read_unless_placement_is_on(self) -> None:
        self.fake.serve(DEPLOYMENTS, items(deployment("web")))
        fields = self.read()[f"{ROOT}-deployment-shop/web"].extra_fields
        self.assertFalse({"active_state", "hosting_site", "hosting_unit"} & set(fields))

    def test_with_placement_a_workload_says_whether_it_serves_and_where(self) -> None:
        cron = {"metadata": meta("report", "shop"), "spec": {"suspend": False}}
        paused = {"metadata": meta("paused", "shop"), "spec": {"suspend": True}}
        agent = deployment("agent")
        agent["status"] = {"numberReady": 3}
        idle = deployment("idle")
        idle["status"] = {"numberReady": 0}
        self.fake.serve(
            DEPLOYMENTS,
            items(
                deployment("web"),
                deployment("off", replicas=0, ready=None),
                deployment("starting", ready=None),
            ),
        )
        self.fake.serve(DAEMON_SETS, items(agent, idle))
        self.fake.serve(CRON_JOBS, items(cron, paused))
        self.fake.serve(SERVICES, items(service("web")))
        nodes = self.read(flags=FakeFlags(**{FF_FEATURE_SITE_ROTATION_ATTESTATION: True}))
        states = {
            node_id.removeprefix(f"{ROOT}-"): node.extra_fields["active_state"]
            for node_id, node in nodes.items()
            if "active_state" in node.extra_fields
        }
        self.assertEqual(
            states,
            {
                "deployment-shop/web": "ACTIVE",
                "deployment-shop/off": "STOPPED",
                "deployment-shop/starting": "UNKNOWN",
                "daemonset-shop/agent": "ACTIVE",
                "daemonset-shop/idle": "UNKNOWN",
                "cronjob-shop/report": "ACTIVE",
                "cronjob-shop/paused": "STOPPED",
            },
        )
        self.assertNotIn("active_state", nodes[f"{ROOT}-service-shop/web"].extra_fields)
        for node_id in (f"{ROOT}-deployment-shop/web", f"{ROOT}-service-shop/web"):
            placed = nodes[node_id].extra_fields
            self.assertEqual((placed["hosting_site"], placed["hosting_unit"]), ("eastus", "shop"))
        self.assertNotIn("hosting_site", nodes[ROOT].extra_fields)


class TestClusterValue(unittest.TestCase):
    def test_a_cluster_built_by_hand_keeps_its_defaults(self) -> None:
        cluster = Cluster(name="shop", server=SERVER, token=TOKEN)
        self.assertIsNone(cluster.ca_certificate)
        self.assertEqual(cluster.exclude_namespaces, frozenset())


if __name__ == "__main__":
    unittest.main()
