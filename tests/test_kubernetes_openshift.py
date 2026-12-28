"""What the Kubernetes connector reads of an OpenShift cluster (ADR 0063): how a
cluster is told to be one, the cluster's own fields, its routes read as a table
so that no key is ever sent, its installed operators, and what is said where a
group is not served or a read is refused. Every answer here has the shape Red
Hat's API reference and the Kubernetes API concepts document; none was read
from a live cluster."""

import unittest
import unittest.mock
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import yaml
from _fake_ardoq import BASE_URL, FakeArdoq, fake_session
from _testsupport import ConfigSandbox, FakeFlags, FakeResponse
from test_connector_kubernetes import (
    NAMESPACES,
    NODES,
    OTHER_SERVER,
    ROOT,
    SERVER,
    SERVICES,
    TOKEN,
    FakeCluster,
    by_id,
    connector,
    entry,
    items,
    namespace,
    service,
)

from ardoq_sync.config import Config
from ardoq_sync.connectors import kubernetes_openshift as openshift
from ardoq_sync.connectors.kubernetes import ACCEPT_TABLE
from ardoq_sync.kubernetes_attributes import CLUSTER_FIELD
from ardoq_sync.models import ResourceNode
from ardoq_sync.openshift_attributes import (
    CLUSTER_LEAVES,
    NONE,
    NOT_REPORTED,
    OPERATOR_TYPE,
    PLATFORM_FIELD,
    ROUTE_TYPE,
)
from ardoq_sync.sync.aligner import ModelAligner
from ardoq_sync.sync.client import ArdoqClient
from ardoq_sync.sync.unread_kinds import kinds_of, not_read_line
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.flag_keys import (
    FF_FEATURE_KUBERNETES_CLOUD_LINKS,
    FF_FEATURE_KUBERNETES_OPENSHIFT,
)

ON = {FF_FEATURE_KUBERNETES_OPENSHIFT: True}
LOGGER = "ardoq_sync.connectors.kubernetes.KubernetesConnector"
EVERY_GROUP = (
    "apps",
    openshift.CONFIG_GROUP,
    openshift.ROUTE_GROUP,
    openshift.OLM_GROUP,
    openshift.MACHINE_GROUP,
    openshift.MACHINE_CONFIG_GROUP,
)
PRIVATE_KEY = "route-private-key-stand-in"  # noqa: S105


def groups(*names: str) -> Dict[str, Any]:
    """An APIGroupList, as ``GET /apis`` answers."""
    return {
        "kind": "APIGroupList",
        "apiVersion": "v1",
        "groups": [
            {
                "name": name,
                "versions": [{"groupVersion": f"{name}/v1", "version": "v1"}],
                "preferredVersion": {"groupVersion": f"{name}/v1", "version": "v1"},
            }
            for name in names
        ],
    }


def condition(kind: str, status: str) -> Dict[str, str]:
    return {"type": kind, "status": status, "lastTransitionTime": "2026-11-02T08:40:00Z"}


def cluster_version(
    updates: Optional[List[str]] = None, retrieved: str = "True", **spec: Any
) -> Dict[str, Any]:
    held = [
        {"version": version, "image": f"quay.io/openshift-release-dev/ocp-release@sha256:{version}"}
        for version in (updates or [])
    ]
    return {
        "apiVersion": "config.openshift.io/v1",
        "kind": "ClusterVersion",
        "metadata": {"name": "version"},
        "spec": {
            "channel": "stable-4.17",
            "clusterID": "5c4b2f0e-1d3a-4b6c-8e7f-9a0b1c2d3e4f",
            **spec,
        },
        "status": {
            "desired": {
                "version": "4.17.9",
                "image": "quay.io/openshift-release-dev/ocp-release@sha256:aa",
                "url": "https://access.redhat.com/errata/RHSA-2026:0001",
                "channels": ["stable-4.17"],
            },
            "availableUpdates": held if updates is not None else None,
            "history": [
                {
                    "state": "Completed",
                    "startedTime": "2026-11-02T08:15:00Z",
                    "completionTime": "2026-11-02T09:02:00Z",
                    "version": "4.17.9",
                    "image": "quay.io/openshift-release-dev/ocp-release@sha256:aa",
                    "verified": True,
                },
                {
                    "state": "Partial",
                    "startedTime": "2026-09-14T07:00:00Z",
                    "completionTime": "2026-11-02T08:15:00Z",
                    "version": "4.17.4",
                    "image": "quay.io/openshift-release-dev/ocp-release@sha256:bb",
                    "verified": True,
                },
            ],
            "conditions": [
                condition("Available", "True"),
                condition("RetrievedUpdates", retrieved),
            ],
            "observedGeneration": 4,
            "versionHash": "kYbBjFzEaJY=",
        },
    }


def infrastructure(
    platform: str = "Azure", control_plane: str = "HighlyAvailable"
) -> Dict[str, Any]:
    return {
        "apiVersion": "config.openshift.io/v1",
        "kind": "Infrastructure",
        "metadata": {"name": "cluster"},
        "spec": {"platformSpec": {"type": platform}},
        "status": {
            "apiServerURL": "https://api.shop.example.com:6443",
            "apiServerInternalURI": "https://api-int.shop.example.com:6443",
            "controlPlaneTopology": control_plane,
            "infrastructureTopology": "HighlyAvailable",
            "infrastructureName": "shop-x7k2p",
            "platform": platform,
            "platformStatus": {"type": platform},
        },
    }


def cluster_operator(name: str, available: str = "True", degraded: str = "False") -> Dict[str, Any]:
    return {
        "apiVersion": "config.openshift.io/v1",
        "kind": "ClusterOperator",
        "metadata": {"name": name},
        "spec": {},
        "status": {
            "conditions": [
                condition("Available", available),
                condition("Progressing", "False"),
                condition("Degraded", degraded),
            ],
            "versions": [{"name": "operator", "version": "4.17.9"}],
        },
    }


def machine_set(
    name: str, replicas: Optional[int], ready: Optional[int], **value: str
) -> Dict[str, Any]:
    spec: Dict[str, Any] = {"template": {"spec": {"providerSpec": {"value": value}}}}
    if replicas is not None:
        spec["replicas"] = replicas
    status: Dict[str, Any] = {"replicas": replicas or 0}
    if ready is not None:
        status["readyReplicas"] = ready
    return {
        "metadata": {"name": name, "namespace": "openshift-machine-api"},
        "spec": spec,
        "status": status,
    }


def pool(name: str, machines: int, ready: int, updated: int, degraded: int = 0) -> Dict[str, Any]:
    return {
        "metadata": {"name": name},
        "spec": {"paused": False},
        "status": {
            "machineCount": machines,
            "readyMachineCount": ready,
            "updatedMachineCount": updated,
            "degradedMachineCount": degraded,
            "unavailableMachineCount": machines - ready,
        },
    }


def image_config() -> Dict[str, Any]:
    return {
        "metadata": {"name": "cluster"},
        "spec": {
            "registrySources": {
                "allowedRegistries": ["quay.io", "registry.redhat.io"],
                "insecureRegistries": ["registry.test.example.com"],
            },
            "externalRegistryHostnames": ["registry.shop.example.com"],
        },
        "status": {
            "internalRegistryHostname": "image-registry.openshift-image-registry.svc:5000",
            "externalRegistryHostnames": [
                "default-route-openshift-image-registry.apps.example.com"
            ],
        },
    }


def table(columns: Tuple[str, ...], *rows: Dict[str, Any], next_page: str = "") -> Dict[str, Any]:
    """A meta.k8s.io/v1 Table, as a listing asked for with the table media type
    answers."""
    return {
        "kind": "Table",
        "apiVersion": "meta.k8s.io/v1",
        "metadata": {"continue": next_page} if next_page else {},
        "columnDefinitions": [
            {"name": name, "type": "string", "format": "", "description": name, "priority": 0}
            for name in columns
        ],
        "rows": list(rows),
    }


ROUTE_COLUMNS = ("Name", "Host/Port", "Path", "Services", "Port", "Termination", "Wildcard")
CSV_COLUMNS = ("Name", "Display", "Version", "Release", "Replaces", "Phase")


def row(name: str, in_namespace: str, *cells: str, **metadata: Any) -> Dict[str, Any]:
    return {
        "cells": [name, *cells],
        "object": {
            "kind": "PartialObjectMetadata",
            "apiVersion": "meta.k8s.io/v1",
            "metadata": {"name": name, "namespace": in_namespace, **metadata},
        },
    }


# Routes are asked for a namespace at a time; ``shop`` is the one the fake keeps.
SHOP_ROUTES = openshift.NAMESPACED_ROUTES.format(namespace="shop")
ROUTES_OF_ANY = openshift.NAMESPACED_ROUTES.partition("{")[0]


def route(
    name: str,
    host: str = "shop.apps.example.com",
    services: str = "web",
    termination: str = "edge/Redirect",
    path: str = "",
) -> Dict[str, Any]:
    """A row of the route printer asked for with no object: its cells alone."""
    return {"cells": [name, host, path, services, "8080", termination, "None"]}


def subscription(
    name: str, package: str, installed: str, in_namespace: str = "openshift-operators"
) -> Dict[str, Any]:
    return {
        "apiVersion": "operators.coreos.com/v1alpha1",
        "kind": "Subscription",
        "metadata": {"name": name, "namespace": in_namespace},
        "spec": {
            "name": package,
            "channel": "stable",
            "source": "redhat-operators",
            "sourceNamespace": "openshift-marketplace",
            "installPlanApproval": "Automatic",
        },
        "status": {"installedCSV": installed, "currentCSV": installed, "state": "AtLatestKnown"},
    }


def csv(
    name: str,
    display: str,
    version: str,
    in_namespace: str = "openshift-operators",
    **metadata: Any,
) -> Dict[str, Any]:
    return row(name, in_namespace, display, version, "", "", "Succeeded", **metadata)


def fields(node: ResourceNode) -> Dict[str, Any]:
    held: Dict[str, Any] = node.extra_fields[PLATFORM_FIELD]
    return held


class OpenShiftCluster(FakeCluster):
    """A cluster that serves OpenShift's groups, each listing with one object of
    the documented shape."""

    def __init__(self, *served: str) -> None:
        super().__init__()
        self.serve(openshift.API_GROUPS, groups(*(served or EVERY_GROUP)))
        self.serve(openshift.CLUSTER_VERSIONS, items(cluster_version(["4.17.10", "4.17.12"])))
        self.serve(openshift.INFRASTRUCTURES, items(infrastructure()))
        self.serve(
            openshift.CLUSTER_OPERATORS,
            items(cluster_operator("authentication"), cluster_operator("image-registry")),
        )
        self.serve(openshift.IMAGE_CONFIGS, items(image_config()))
        self.serve(
            openshift.MACHINE_SETS,
            items(
                machine_set("shop-x7k2p-worker-eastus1", 3, 3, vmSize="Standard_D4s_v3"),
                machine_set("shop-x7k2p-worker-eastus2", 2, 1, vmSize="Standard_D4s_v3"),
            ),
        )
        self.serve(
            openshift.MACHINE_CONFIG_POOLS, items(pool("master", 3, 3, 3), pool("worker", 5, 4, 5))
        )
        self.serve(SHOP_ROUTES, table(ROUTE_COLUMNS))
        self.serve(openshift.CLUSTER_SERVICE_VERSIONS, table(CSV_COLUMNS))
        self.serve(NAMESPACES, items(namespace("shop"), namespace("openshift-ingress")))

    def _get(self, url: str, **kwargs: Any) -> FakeResponse:
        """Answers only a request made the way its resource must be asked for:
        routes and cluster service versions as a table, a route with no object
        in a row, and everything else as itself. A wrong header fails the test
        that sent it, where a lenient stand-in would hide it."""
        path = url.removeprefix(SERVER)
        asked = (kwargs["headers"].get("Accept"), kwargs.get("params", {}).get("includeObject"))
        if path.startswith(ROUTES_OF_ANY) or path == openshift.ROUTES:
            wanted: Tuple[Optional[str], Optional[str]] = (ACCEPT_TABLE, openshift.INCLUDE_NONE)
        elif path == openshift.CLUSTER_SERVICE_VERSIONS:
            wanted = (ACCEPT_TABLE, openshift.INCLUDE_METADATA)
        else:
            wanted = ("application/json", None)
        if url.startswith(SERVER) and asked != wanted:
            raise AssertionError(f"{path} was asked for as {asked}, not as {wanted}")
        return super()._get(url, **kwargs)

    def headers(self, path: str) -> List[Dict[str, str]]:
        return [kwargs["headers"] for url, kwargs in self.calls if url == f"{SERVER}{path}"]


class PlatformCase(unittest.TestCase):
    def setUp(self) -> None:
        self.fake = OpenShiftCluster()

    def read(self, flags: Optional[Dict[str, bool]] = None) -> Dict[str, ResourceNode]:
        self.reader = connector(self.fake, flags=FakeFlags(**(ON if flags is None else flags)))
        self.addCleanup(self.reader.close)
        return by_id(self.reader.fetch_resource_tree())

    def cluster(self) -> Dict[str, Any]:
        return fields(self.read()[ROOT])


class TestDetection(PlatformCase):
    def test_with_the_flag_off_nothing_more_is_asked_or_said(self) -> None:
        nodes = self.read({})
        self.assertNotIn(openshift.API_GROUPS, self.fake.paths())
        self.assertNotIn(PLATFORM_FIELD, nodes[ROOT].extra_fields)
        self.assertEqual(nodes[ROOT].extra_fields["distribution"], "Kubernetes")
        # The platform's own namespaces are left out only for a cluster known to be one.
        self.assertIn(f"{ROOT}-ns-openshift-ingress", nodes)

    def test_a_cluster_that_names_no_openshift_group_is_asked_nothing_more(self) -> None:
        self.fake.serve(openshift.API_GROUPS, groups("apps", "batch"))
        nodes = self.read()
        asked = [path for path in self.fake.paths() if "openshift.io" in path or "coreos" in path]
        self.assertEqual(asked, [])
        self.assertNotIn(PLATFORM_FIELD, nodes[ROOT].extra_fields)
        self.assertEqual(nodes[ROOT].extra_fields["distribution"], "Kubernetes")

    def test_a_group_listing_that_is_not_answered_fails_the_source(self) -> None:
        # To guess would take an OpenShift cluster for a plain one, remove its
        # routes and operators and push the platform's own namespaces.
        for held in (
            FakeResponse(403, {"kind": "Status"}),
            FakeResponse(404, {"kind": "Status"}),
            FakeResponse(503, {}),
            {"kind": "Status"},
            {"kind": "APIGroupList", "groups": "none"},
        ):
            self.fake.serve(openshift.API_GROUPS, held)
            with self.assertRaises(APIError):
                self.read()

    def test_with_the_flag_off_a_refused_group_listing_is_never_asked_for(self) -> None:
        self.fake.serve(openshift.API_GROUPS, FakeResponse(403, {"kind": "Status"}))
        nodes = self.read({})
        self.assertNotIn(PLATFORM_FIELD, nodes[ROOT].extra_fields)
        self.assertNotIn(openshift.API_GROUPS, self.fake.paths())

    def test_the_stand_in_refuses_a_request_made_the_wrong_way(self) -> None:
        plain = {"headers": {"Accept": "application/json"}, "params": {}}
        with self.assertRaises(AssertionError):
            self.fake.session.get(f"{SERVER}{SHOP_ROUTES}", **plain)
        with self.assertRaises(AssertionError):
            self.fake.session.get(f"{SERVER}{openshift.CLUSTER_SERVICE_VERSIONS}", **plain)
        whole = {"headers": {"Accept": ACCEPT_TABLE}, "params": {"includeObject": "Object"}}
        with self.assertRaises(AssertionError):
            self.fake.session.get(f"{SERVER}{SHOP_ROUTES}", **whole)
        with self.assertRaises(AssertionError):
            self.fake.session.get(f"{SERVER}{openshift.SUBSCRIPTIONS}", **whole)

    def test_an_openshift_cluster_says_so(self) -> None:
        root = self.read({**ON, FF_FEATURE_KUBERNETES_CLOUD_LINKS: True})[ROOT]
        self.assertEqual(root.extra_fields["distribution"], "OpenShift")
        self.assertEqual(root.extra_fields[CLUSTER_FIELD]["distribution"], "OpenShift")
        self.assertEqual(set(fields(root)), set(CLUSTER_LEAVES))


class TestClusterFields(PlatformCase):
    def test_the_version_its_channel_and_the_newest_update(self) -> None:
        found = self.cluster()
        self.assertEqual(
            [found[key] for key in ("version", "channel", "update_available", "latest_update")],
            ["4.17.9", "stable-4.17", "Yes", "4.17.12"],
        )
        self.assertEqual(found["cluster_id"], "5c4b2f0e-1d3a-4b6c-8e7f-9a0b1c2d3e4f")
        self.assertEqual(
            found["update_history"], "4.17.9 Completed 2026-11-02; 4.17.4 Partial 2026-09-14"
        )

    def test_no_update_is_said_only_when_the_update_service_answered(self) -> None:
        # Unanswered, neither whether there is an update nor which is newest is
        # known: the latest update says so, and not that there is none.
        cases: Tuple[Tuple[Optional[List[str]], str, str, str], ...] = (
            ([], "True", "No", NONE),
            (None, "True", "No", NONE),
            ([], "False", "Unknown", "Unknown"),
            (None, "Unknown", "Unknown", "Unknown"),
        )
        for updates, retrieved, expected, latest in cases:
            answered = openshift.version_fields([cluster_version(updates, retrieved)])
            self.assertEqual(
                (answered["update_available"], answered["latest_update"]), (expected, latest)
            )

    def test_updates_are_ordered_by_their_numbers_and_a_release_over_its_candidate(self) -> None:
        answered = openshift.version_fields(
            [cluster_version(["4.17.9", "4.17.10", "4.18.0-rc.2", "4.18.0"])]
        )
        self.assertEqual(answered["latest_update"], "4.18.0")

    def test_the_history_is_bounded_and_a_cluster_with_no_channel_says_so(self) -> None:
        version = cluster_version([], channel="")
        version["status"]["history"] = [
            {
                "state": "Completed",
                "startedTime": f"2026-0{month}-01T00:00:00Z",
                "version": f"4.{month}",
            }
            for month in range(1, 9)
        ]
        answered = openshift.version_fields([version])
        self.assertEqual(answered["update_history"].count(";"), openshift.MAX_HISTORY - 1)
        self.assertEqual(answered["channel"], "Not set")

    def test_the_platform_and_the_topologies(self) -> None:
        found = self.cluster()
        self.assertEqual(
            [
                found[key]
                for key in (
                    "infrastructure_platform",
                    "infrastructure_name",
                    "control_plane_topology",
                    "infrastructure_topology",
                )
            ],
            ["Azure", "shop-x7k2p", "HighlyAvailable", "HighlyAvailable"],
        )
        # A cluster older than the platform status still names its platform.
        old = infrastructure("VSphere")
        del old["status"]["platformStatus"]
        self.assertEqual(
            openshift.infrastructure_fields([old])["infrastructure_platform"], "VSphere"
        )

    def test_operators_that_are_degraded_or_not_available_are_named(self) -> None:
        healthy = self.cluster()
        self.assertEqual(
            [healthy[key] for key in ("operator_health", "operators_total", "operators_degraded")],
            ["Healthy", 2, NONE],
        )
        self.assertEqual(healthy["image_registry_state"], "Available")
        self.fake.serve(
            openshift.CLUSTER_OPERATORS,
            items(
                cluster_operator("network", degraded="True"),
                cluster_operator("console", available="False"),
                cluster_operator("image-registry", available="False", degraded="True"),
                cluster_operator("dns", available="Unknown", degraded="Unknown"),
            ),
        )
        found = self.cluster()
        self.assertEqual(found["operator_health"], "Degraded")
        self.assertEqual(found["operators_degraded"], "image-registry, network")
        self.assertEqual(found["operators_unavailable"], "console, image-registry")
        self.assertEqual(found["image_registry_state"], "Unavailable")

    def test_a_cluster_without_the_registry_operator_says_it_is_not_installed(self) -> None:
        self.fake.serve(openshift.CLUSTER_OPERATORS, items(cluster_operator("dns")))
        self.assertEqual(self.cluster()["image_registry_state"], "Not installed")

    def test_machine_sets_say_what_is_ready_wanted_and_how_large(self) -> None:
        found = self.cluster()
        self.assertEqual(
            found["machine_sets"],
            "shop-x7k2p-worker-eastus1: 3/3 Standard_D4s_v3, "
            "shop-x7k2p-worker-eastus2: 1/2 Standard_D4s_v3",
        )
        self.assertEqual((found["machines_desired"], found["machines_ready"]), (5, 4))
        # Each provider names the size its own way; a set that names no count wants one.
        answered = openshift.machine_set_fields(
            [
                machine_set("aws", None, None, instanceType="m6i.xlarge"),
                machine_set("gcp", 0, None, machineType="n2-standard-4"),
                machine_set("vsphere", 2, 2),
            ],
            False,
        )
        self.assertEqual(
            answered["machine_sets"], "aws: 0/1 m6i.xlarge, gcp: 0/0 n2-standard-4, vsphere: 2/2"
        )
        self.assertEqual(answered["machines_desired"], 3)

    def test_machine_config_pools_say_what_is_updated_and_degraded(self) -> None:
        found = self.cluster()
        self.assertEqual(
            found["machine_config_pools"],
            "master: 3 machines, 3 ready, 3 updated, 0 degraded, "
            "worker: 5 machines, 4 ready, 5 updated, 0 degraded",
        )
        self.assertEqual(found["machine_config_pools_degraded"], NONE)
        answered = openshift.machine_config_pool_fields([pool("worker", 5, 4, 3, 1)], False)
        self.assertEqual(answered["machine_config_pools_degraded"], "worker")

    def test_the_registries_images_may_come_from(self) -> None:
        found = self.cluster()
        self.assertEqual(found["registries_allowed"], "quay.io, registry.redhat.io")
        self.assertEqual(found["registries_blocked"], NONE)
        self.assertEqual(found["registries_insecure"], "registry.test.example.com")
        self.assertEqual(
            found["registry_internal_hostname"], "image-registry.openshift-image-registry.svc:5000"
        )
        self.assertEqual(
            found["registry_external_hostnames"],
            "default-route-openshift-image-registry.apps.example.com, registry.shop.example.com",
        )

    def test_the_registry_operators_own_configuration_is_never_asked_for(self) -> None:
        self.read()
        self.assertEqual([path for path in self.fake.paths() if "imageregistry" in path], [])
        self.assertEqual([path for path in self.fake.paths() if "secrets" in path], [])

    def test_the_managed_service_is_not_the_clusters_to_say(self) -> None:
        self.assertEqual(self.cluster()["managed_service"], "Not confirmed")

    def test_what_a_cluster_reports_is_kept_printable_and_no_formula(self) -> None:
        version = cluster_version([], channel="=HYPERLINK(1)\x00")
        self.assertEqual(openshift.version_fields([version])["channel"], "'=HYPERLINK(1)")
        answered = openshift.operator_fields(
            [cluster_operator(f"operator-{number:04d}", degraded="True") for number in range(400)]
        )
        self.assertLessEqual(len(answered["operators_degraded"]), 2000)
        self.assertEqual(answered["operators_total"], 400)


class TestNotReported(PlatformCase):
    def test_a_group_the_cluster_does_not_serve_is_not_asked_for(self) -> None:
        self.fake.serve(openshift.API_GROUPS, groups(openshift.CONFIG_GROUP))
        nodes = self.read()
        found = fields(nodes[ROOT])
        self.assertEqual(found["machine_sets"], NOT_REPORTED)
        self.assertEqual(found["machine_config_pools"], NOT_REPORTED)
        self.assertNotIn("machines_desired", found)
        for path in (
            openshift.MACHINE_SETS,
            openshift.MACHINE_CONFIG_POOLS,
            openshift.SUBSCRIPTIONS,
            openshift.CLUSTER_SERVICE_VERSIONS,
        ):
            self.assertNotIn(path, self.fake.paths())
        self.assertEqual([p for p in self.fake.paths() if p.startswith(ROUTES_OF_ANY)], [])
        # Nothing of a group that is not there can be in Ardoq and unread.
        self.assertEqual(self.reader.read_report().unread_resource_types, frozenset())

    def test_a_hosted_control_plane_has_no_machine_sets_and_says_why(self) -> None:
        self.fake.serve(openshift.API_GROUPS, groups(openshift.CONFIG_GROUP, openshift.ROUTE_GROUP))
        self.fake.serve(openshift.INFRASTRUCTURES, items(infrastructure("AWS", "External")))
        found = self.cluster()
        self.assertEqual(found["control_plane_topology"], "External")
        self.assertEqual(found["machine_sets"], "Hosted control plane")
        self.assertEqual(found["machine_config_pools"], "Hosted control plane")
        self.assertEqual(found["machine_config_pools_degraded"], "Hosted control plane")

    def test_a_hosted_control_plane_is_not_asked_for_the_pools_it_does_not_serve(self) -> None:
        # It names their API group and answers the listing 404, as Red Hat
        # OpenShift Service on AWS 4.22 did.
        self.fake.serve(openshift.INFRASTRUCTURES, items(infrastructure("AWS", "External")))
        self.fake.serve(openshift.MACHINE_CONFIG_POOLS, FakeResponse(404, {}))
        with self.assertNoLogs(LOGGER, level="WARNING"):
            found = self.cluster()
        self.assertNotIn(openshift.MACHINE_CONFIG_POOLS, self.fake.paths())
        self.assertEqual(found["machine_config_pools"], "Hosted control plane")

    def test_a_read_the_reader_is_refused_says_not_reported_and_is_logged(self) -> None:
        for path, leaves in (
            (openshift.CLUSTER_VERSIONS, ("version", "channel", "update_available", "cluster_id")),
            (openshift.INFRASTRUCTURES, ("infrastructure_platform", "control_plane_topology")),
            (openshift.CLUSTER_OPERATORS, ("operator_health", "image_registry_state")),
            (openshift.IMAGE_CONFIGS, ("registries_allowed", "registry_internal_hostname")),
            (openshift.MACHINE_SETS, ("machine_sets",)),
            (openshift.MACHINE_CONFIG_POOLS, ("machine_config_pools",)),
        ):
            with self.subTest(path=path):
                self.fake = OpenShiftCluster()
                self.fake.serve(path, FakeResponse(403, {"kind": "Status", "code": 403}))
                with self.assertLogs(LOGGER, level="WARNING") as logged:
                    found = self.cluster()
                for leaf in leaves:
                    self.assertEqual(found[leaf], NOT_REPORTED, leaf)
                self.assertIn("answered status 403", "\n".join(logged.output))
                # The rest of the cluster is read as before.
                self.assertEqual(found["managed_service"], "Not confirmed")

    def test_each_reading_names_only_the_kinds_it_could_not_read(self) -> None:
        # One connector reads twice: what the first could not read is not
        # carried into the second, which read it whole.
        self.reader = connector(self.fake, flags=FakeFlags(**ON))
        self.addCleanup(self.reader.close)
        self.fake.serve(SHOP_ROUTES, FakeResponse(403, {"kind": "Status"}))
        self.fake.serve(openshift.SUBSCRIPTIONS, FakeResponse(403, {"kind": "Status"}))
        with self.assertLogs(LOGGER, level="WARNING"):
            self.reader.fetch_resource_tree()
        self.assertEqual(
            self.reader.read_report().unread_resource_types, frozenset({ROUTE_TYPE, OPERATOR_TYPE})
        )
        # The cluster's own listings were refused: no other reading is named.
        self.assertEqual(self.reader.read_report().unread_causes, {})
        self.fake.serve(SHOP_ROUTES, table(ROUTE_COLUMNS, route("web")))
        self.fake.serve(openshift.SUBSCRIPTIONS, items(subscription("gitops", "p", "")))
        self.reader.fetch_resource_tree()
        self.assertEqual(self.reader.read_report().unread_resource_types, frozenset())

    def test_a_listing_that_is_not_there_says_not_reported(self) -> None:
        self.fake.serve(openshift.CLUSTER_OPERATORS, FakeResponse(404, {"kind": "Status"}))
        with self.assertLogs(LOGGER, level="WARNING"):
            self.assertEqual(self.cluster()["operator_health"], NOT_REPORTED)

    def test_a_listing_that_holds_no_object_of_the_name_says_not_reported(self) -> None:
        self.fake.serve(openshift.CLUSTER_VERSIONS, items())
        self.assertEqual(self.cluster()["version"], NOT_REPORTED)
        two = [cluster_version([]), cluster_version([])]
        two[0]["metadata"]["name"], two[1]["metadata"]["name"] = "a", "b"
        self.assertEqual(openshift.version_fields(two)["version"], NOT_REPORTED)

    def test_any_other_failure_of_an_openshift_read_fails_the_source(self) -> None:
        for answer in (FakeResponse(500, {}), FakeResponse(401, {}), FakeResponse(200, [])):
            with self.subTest(status=answer.status_code):
                self.fake = OpenShiftCluster()
                self.fake.serve(openshift.CLUSTER_OPERATORS, answer)
                with self.assertRaises(APIError), self.assertLogs(LOGGER, level="ERROR"):
                    self.read()

    def test_a_refused_read_of_kubernetes_itself_still_fails_the_source(self) -> None:
        self.fake.serve(NODES, FakeResponse(403, {}))
        with self.assertRaises(APIError), self.assertLogs(LOGGER, level="ERROR"):
            self.read()


class TestNamespaces(PlatformCase):
    def test_the_platforms_own_projects_are_left_out(self) -> None:
        self.fake.serve(
            NAMESPACES,
            items(
                namespace("shop"),
                namespace("openshift"),
                namespace("openshift-ingress"),
                namespace("openshift-operators"),
                namespace("openshifted"),
                # What Red Hat keeps on a cluster it manages, and the hub of
                # an estate's own fleet, which is the estate's.
                namespace("dedicated-admin"),
                namespace("open-cluster-management-agent"),
                namespace("open-cluster-management-agent-addon"),
                namespace(
                    "open-cluster-management-2abc",
                    labels={"open-cluster-management.io/created-by-klusterlet": "klusterlet-2abc"},
                ),
                namespace("open-cluster-management"),
            ),
        )
        nodes = self.read()
        kept = sorted(
            node.name for node in nodes.values() if node.resource_type == "KubernetesNamespace"
        )
        self.assertEqual(kept, ["shop/open-cluster-management", "shop/openshifted", "shop/shop"])

    def test_a_project_adds_its_display_name_and_who_asked_for_it(self) -> None:
        self.fake.serve(
            NAMESPACES,
            items(
                namespace(
                    "shop",
                    annotations={
                        "openshift.io/display-name": "Web Shop",
                        "openshift.io/requester": "kube:admin",
                        "openshift.io/sa.scc.uid-range": "1000880000/10000",
                    },
                ),
                namespace("bank"),
            ),
        )
        nodes = self.read()
        self.assertEqual(
            fields(nodes[f"{ROOT}-ns-shop"]),
            {"project_display_name": "Web Shop", "project_requester": "kube:admin"},
        )
        self.assertNotIn(PLATFORM_FIELD, nodes[f"{ROOT}-ns-bank"].extra_fields)


class TestRoutes(PlatformCase):
    def setUp(self) -> None:
        super().setUp()
        self.fake.serve(SERVICES, items(service("web"), service("api")))

    def routes(self, *rows: Dict[str, Any]) -> Dict[str, ResourceNode]:
        self.fake.serve(SHOP_ROUTES, table(ROUTE_COLUMNS, *rows))
        return self.read()

    def test_routes_are_asked_for_as_a_table_with_no_object_in_its_rows(self) -> None:
        self.routes(route("web"))
        self.assertEqual(self.fake.headers(SHOP_ROUTES)[0]["Accept"], ACCEPT_TABLE)
        self.assertEqual(self.fake.params(SHOP_ROUTES), [{"limit": 500, "includeObject": "None"}])
        self.assertNotIn("application/json,", ACCEPT_TABLE)
        # Never the routes of every namespace, whose rows could not say which
        # namespace each is in without their metadata.
        self.assertNotIn(openshift.ROUTES, self.fake.paths())

    def test_routes_are_asked_for_only_in_the_namespaces_kept(self) -> None:
        self.routes(route("web"))
        asked = [path for path in self.fake.paths() if path.startswith(ROUTES_OF_ANY)]
        self.assertEqual(asked, [SHOP_ROUTES])

    def test_more_namespaces_than_the_bound_leave_routes_unread(self) -> None:
        calls: List[str] = []

        def table_of(path: str, what: str, selector: str, include: str) -> openshift.Table:
            calls.append(path)
            return ROUTE_COLUMNS, []

        reader = openshift.PlatformReader(
            lambda path, what: None, lambda path, what: None, table_of
        )
        names = [f"ns-{number}" for number in range(openshift.MAX_ROUTE_NAMESPACES + 1)]
        self.assertIsNone(openshift.read_routes(reader, names))
        self.assertEqual(calls, [])
        self.assertEqual(openshift.read_routes(reader, [*names[:2], "Not_A_Label", "../x"]), [])
        self.assertEqual(
            calls, [openshift.NAMESPACED_ROUTES.format(namespace=name) for name in names[:2]]
        )

    def test_a_route_carries_its_host_its_termination_and_its_services(self) -> None:
        nodes = self.routes(route("web"))
        node = nodes[f"{ROOT}-route-shop/web"]
        self.assertEqual(
            (node.name, node.depth, node.resource_type), ("shop/shop/web (Route)", 2, ROUTE_TYPE)
        )
        self.assertEqual(node.parent_id, f"{ROOT}-ns-shop")
        self.assertEqual(
            fields(node),
            {
                "route_host": "shop.apps.example.com",
                "route_tls_termination": "edge",
                "route_insecure_traffic": "Redirect",
                "route_services": "web",
                "route_admission": "Admitted",
            },
        )
        self.assertEqual(node.connections, [f"{ROOT}-service-shop/web"])

    def test_a_route_without_tls_says_none(self) -> None:
        for cell, expected in (
            ("", (NONE, NONE)),
            ("default/Allow", (NONE, "Allow")),
            ("passthrough", ("passthrough", NONE)),
            ("reencrypt/None", ("reencrypt", "None")),
            ("mutual/Redirect", (NOT_REPORTED, "Redirect")),
            ("edge/Sometimes", ("edge", NOT_REPORTED)),
        ):
            found = fields(self.routes(route("web", termination=cell))[f"{ROOT}-route-shop/web"])
            self.assertEqual(
                (found["route_tls_termination"], found["route_insecure_traffic"]), expected, cell
            )

    def test_the_host_cell_says_whether_the_routers_admitted_the_route(self) -> None:
        for cell, host, admission in (
            ("shop.apps.example.com ... 1 more", "shop.apps.example.com", "Admitted"),
            ("shop.apps.example.com ... 1 rejected", "shop.apps.example.com", "Partly rejected"),
            ("Pending", None, "Pending"),
            ("HostAlreadyClaimed", None, "HostAlreadyClaimed"),
            ("=cmd()", None, "'=cmd()"),
            ("", None, NOT_REPORTED),
        ):
            found = fields(self.routes(route("web", host=cell))[f"{ROOT}-route-shop/web"])
            self.assertEqual((found.get("route_host"), found["route_admission"]), (host, admission))

    def test_a_route_is_connected_to_each_service_it_targets_that_exists(self) -> None:
        nodes = self.routes(route("split", services="web(90%),api(10%),gone(0%)", path="/v1"))
        node = nodes[f"{ROOT}-route-shop/split"]
        self.assertEqual(fields(node)["route_services"], "api, gone, web")
        self.assertEqual(fields(node)["route_path"], "/v1")
        self.assertEqual(node.connections, [f"{ROOT}-service-shop/api", f"{ROOT}-service-shop/web"])

    def test_a_row_that_names_no_route_is_left_out(self) -> None:
        nodes = self.routes(
            route(""),
            route("Not A Name"),
            route("../../secrets"),
            {"cells": []},
            {"cells": [7, "h.example.com", "", "web", "8080", "edge", "None"]},
            {"object": {"metadata": {"name": "ghost", "namespace": "shop"}}},
        )
        self.assertEqual([node for node in nodes.values() if node.resource_type == ROUTE_TYPE], [])

    def test_routes_are_read_to_the_last_page(self) -> None:
        self.fake.serve(
            SHOP_ROUTES,
            table(ROUTE_COLUMNS, route("one"), next_page="next"),
            table(ROUTE_COLUMNS, route("two")),
        )
        nodes = self.read()
        self.assertIn(f"{ROOT}-route-shop/one", nodes)
        self.assertIn(f"{ROOT}-route-shop/two", nodes)
        self.assertEqual(self.fake.params(SHOP_ROUTES)[1]["continue"], "next")

    def test_an_answer_that_is_not_a_table_is_never_read(self) -> None:
        # A server that sent the routes whole would send each one's private key.
        whole = {
            "kind": "RouteList",
            "items": [
                {
                    "metadata": {"name": "web", "namespace": "shop"},
                    "spec": {"host": "shop.apps.example.com", "tls": {"key": PRIVATE_KEY}},
                }
            ],
            "rows": [route("web")],
        }
        self.fake.serve(SHOP_ROUTES, whole)
        with self.assertLogs(LOGGER, level="WARNING") as logged:
            nodes = self.read()
        self.assertEqual([node for node in nodes.values() if node.resource_type == ROUTE_TYPE], [])
        self.assertIn("route listing of shop is not a table", "\n".join(logged.output))
        self.assertEqual(self.reader.read_report().unread_resource_types, frozenset({ROUTE_TYPE}))
        self.assertNotIn(PRIVATE_KEY, repr([node.extra_fields for node in nodes.values()]))
        self.assertNotIn(PRIVATE_KEY, "\n".join(logged.output))

    def test_nothing_of_a_row_but_its_cells_is_read(self) -> None:
        # A server that sent each row's object would send, for a route applied
        # from a file, the whole of it in an annotation: its key included.
        leaky = route("web")
        leaky["object"] = {
            "metadata": {
                "name": "other",
                "namespace": "elsewhere",
                "labels": {"dog-tag": "APM10001"},
                "annotations": {"kubectl.kubernetes.io/last-applied-configuration": PRIVATE_KEY},
            },
            "spec": {"tls": {"key": PRIVATE_KEY}},
        }
        nodes = self.routes(leaky)
        node = nodes[f"{ROOT}-route-shop/web"]
        self.assertNotIn(PRIVATE_KEY, repr([held.extra_fields for held in nodes.values()]))
        self.assertNotIn("tags", node.extra_fields)
        self.assertNotIn(f"{ROOT}-route-elsewhere/other", nodes)

    def test_a_table_without_the_printers_columns_is_not_read(self) -> None:
        self.fake.serve(SHOP_ROUTES, table(("Name", "Created At"), {"cells": ["web", "x"]}))
        nodes = self.read()
        self.assertEqual([node for node in nodes.values() if node.resource_type == ROUTE_TYPE], [])
        self.assertEqual(self.reader.read_report().unread_resource_types, frozenset({ROUTE_TYPE}))

    def test_routes_that_could_not_be_listed_are_kept_in_ardoq(self) -> None:
        for status in (403, 404, 406):
            with self.subTest(status=status):
                self.fake.serve(SHOP_ROUTES, FakeResponse(status, {"kind": "Status"}))
                with self.assertLogs("ardoq_sync", level="WARNING") as logged:
                    self.read()
                # Said once, by the read that was refused.
                self.assertEqual(len(logged.output), 1)
                self.assertEqual(
                    self.reader.read_report().unread_resource_types, frozenset({ROUTE_TYPE})
                )
        # Once they are listed again nothing is unread.
        self.routes(route("web"))
        self.assertEqual(self.reader.read_report().unread_resource_types, frozenset())

    def test_more_namespaces_than_the_bound_are_said_once(self) -> None:
        names = [f"ns{number}" for number in range(3)]
        with (
            unittest.mock.patch.object(openshift, "MAX_ROUTE_NAMESPACES", 2),
            self.assertLogs("ardoq_sync.connectors.kubernetes_openshift", "WARNING") as logged,
        ):
            self.assertIsNone(openshift.read_routes(unittest.mock.MagicMock(), names))
        self.assertEqual(len(logged.output), 1)


class TestOperators(PlatformCase):
    def operators(self) -> Dict[str, ResourceNode]:
        return {
            node.id: node for node in self.read().values() if node.resource_type == OPERATOR_TYPE
        }

    def test_a_subscription_is_an_operator_with_the_version_it_installed(self) -> None:
        self.fake.serve(
            openshift.SUBSCRIPTIONS,
            items(subscription("gitops", "openshift-gitops-operator", "gitops.v1.14.2")),
        )
        self.fake.serve(
            openshift.CLUSTER_SERVICE_VERSIONS,
            table(
                CSV_COLUMNS,
                csv("gitops.v1.14.2", "Red Hat OpenShift GitOps", "1.14.2"),
                csv("gitops.v1.14.2", "A copy", "0.0.1", "shop", labels={"olm.copiedFrom": "x"}),
            ),
        )
        found = self.operators()
        node = found[f"{ROOT}-operator-openshift-operators/gitops"]
        self.assertEqual((node.depth, node.parent_id), (1, ROOT))
        self.assertEqual(node.name, "shop/openshift-operators/gitops (Operator)")
        self.assertEqual(node.extra_fields["namespace"], "openshift-operators")
        self.assertEqual(
            fields(node),
            {
                "operator_package": "openshift-gitops-operator",
                "operator_channel": "stable",
                "operator_source": "redhat-operators",
                "operator_approval": "Automatic",
                "operator_installed_csv": "gitops.v1.14.2",
                "operator_state": "AtLatestKnown",
                "operator_display_name": "Red Hat OpenShift GitOps",
                "operator_version": "1.14.2",
                "operator_phase": "Succeeded",
            },
        )
        self.assertEqual(len(found), 1)

    def test_versions_are_asked_for_as_a_table_without_their_copies(self) -> None:
        self.read()
        path = openshift.CLUSTER_SERVICE_VERSIONS
        self.assertEqual(self.fake.headers(path)[0]["Accept"], ACCEPT_TABLE)
        self.assertEqual(
            self.fake.params(path),
            [{"limit": 500, "includeObject": "Metadata", "labelSelector": "!olm.copiedFrom"}],
        )

    def test_an_operator_whose_version_was_not_read_says_not_reported(self) -> None:
        self.fake.serve(
            openshift.SUBSCRIPTIONS, items(subscription("gitops", "gitops-operator", ""))
        )
        for unread in (FakeResponse(403, {}), FakeResponse(406, {}), {"kind": "List"}):
            self.fake.serve(openshift.CLUSTER_SERVICE_VERSIONS, unread)
            with self.assertLogs(LOGGER, level="WARNING"):
                found = fields(self.operators()[f"{ROOT}-operator-openshift-operators/gitops"])
            self.assertEqual(found["operator_version"], NOT_REPORTED)
            self.assertEqual(found["operator_installed_csv"], NONE)
            # An operator installed without a subscription is known from the
            # versions alone: those Ardoq holds are kept.
            self.assertEqual(
                self.reader.read_report().unread_resource_types, frozenset({OPERATOR_TYPE})
            )

    def test_a_version_no_subscription_names_is_an_operator_too(self) -> None:
        self.fake.serve(
            openshift.CLUSTER_SERVICE_VERSIONS,
            table(CSV_COLUMNS, csv("manual.v2.0.0", "By Hand", "2.0.0", "tools")),
        )
        node = self.operators()[f"{ROOT}-operator-tools/manual"]
        found = fields(node)
        self.assertEqual(found["operator_package"], NOT_REPORTED)
        self.assertEqual(found["operator_version"], "2.0.0")
        self.assertEqual(found["operator_installed_csv"], "manual.v2.0.0")
        self.assertNotIn("operator_channel", found)
        # Its upgrade is the same operator, and so the same component.
        self.fake.serve(
            openshift.CLUSTER_SERVICE_VERSIONS,
            table(CSV_COLUMNS, csv("manual.v2.1.0", "By Hand", "2.1.0", "tools")),
        )
        upgraded = self.operators()[f"{ROOT}-operator-tools/manual"]
        self.assertEqual((upgraded.id, upgraded.name), (node.id, node.name))
        self.assertEqual(fields(upgraded)["operator_version"], "2.1.0")

    def test_the_lifecycle_manager_s_own_server_is_no_installed_operator(self) -> None:
        # Every cluster holds it, with no subscription and no real version, in
        # a table of the columns OpenShift 4.20 answered on 2026-12-27.
        columns = ("Name", "Display", "Version", "Replaces", "Phase")
        olm = "openshift-operator-lifecycle-manager"
        own = ("Package Server", "0.0.1-snapshot", "", "Succeeded")
        self.fake.serve(
            openshift.CLUSTER_SERVICE_VERSIONS,
            table(
                columns,
                row("packageserver", olm, *own),
                row("packageserver", "tools", *own),
                row("manual.v2.0.0", olm, "By Hand", "2.0.0", "", "Succeeded"),
            ),
        )
        self.assertEqual(
            sorted(self.operators()),
            [f"{ROOT}-operator-{olm}/manual", f"{ROOT}-operator-tools/packageserver"],
        )
        self.assertEqual(fields(self.read()[ROOT])["installed_operators"], "2")

    def test_a_version_s_name_loses_only_the_version_it_ends_in(self) -> None:
        for name, version, known_as in (
            ("etcdoperator.v0.9.4", "0.9.4", "etcdoperator"),
            ("gitops.1.14.2", "1.14.2", "gitops"),
            ("tool-v3.0.0", "3.0.0", "tool"),
            ("odd-name", "1.0.0", "odd-name"),
            ("v1.0.0", "1.0.0", "v1.0.0"),
            ("plain.v1", "", "plain.v1"),
        ):
            self.fake.serve(
                openshift.CLUSTER_SERVICE_VERSIONS,
                table(CSV_COLUMNS, csv(name, "x", version, "tools")),
            )
            self.assertEqual(list(self.operators()), [f"{ROOT}-operator-tools/{known_as}"])

    def test_subscriptions_that_could_not_be_listed_are_kept_in_ardoq(self) -> None:
        self.fake.serve(openshift.SUBSCRIPTIONS, FakeResponse(403, {}))
        self.fake.serve(
            openshift.CLUSTER_SERVICE_VERSIONS,
            table(CSV_COLUMNS, csv("manual.v2.0.0", "By Hand", "2.0.0", "tools")),
        )
        # The versions that were read are operators still; what a run that
        # read the subscriptions pushed is kept beside them.
        with self.assertLogs(LOGGER, level="WARNING"):
            self.assertEqual(list(self.operators()), [f"{ROOT}-operator-tools/manual"])
        self.assertEqual(
            self.reader.read_report().unread_resource_types, frozenset({OPERATOR_TYPE})
        )

    def test_a_subscription_without_a_name_is_no_operator_and_the_list_is_bounded(self) -> None:
        nameless = subscription("", "x", "")
        many = [
            subscription(f"s{number:04d}", "p", "") for number in range(openshift.MAX_OPERATORS + 5)
        ]
        kept, total = openshift.operator_rows([nameless, *many], None)
        self.assertEqual((len(kept), total), (openshift.MAX_OPERATORS, openshift.MAX_OPERATORS + 5))

    def test_a_cluster_says_how_many_operators_it_has_and_that_some_were_left_out(self) -> None:
        self.fake.serve(openshift.SUBSCRIPTIONS, items(subscription("gitops", "p", "")))
        self.assertEqual(self.cluster()["installed_operators"], "1")
        many = [
            subscription(f"s{number:04d}", "p", "") for number in range(openshift.MAX_OPERATORS + 5)
        ]
        self.fake.serve(openshift.SUBSCRIPTIONS, items(*many))
        with self.assertLogs("ardoq_sync.connectors.kubernetes_openshift", "WARNING") as logged:
            said = self.cluster()["installed_operators"]
        self.assertEqual(
            said, f"{openshift.MAX_OPERATORS} of {openshift.MAX_OPERATORS + 5} (truncated)"
        )
        self.assertEqual(len(logged.output), 1)
        self.fake.serve(openshift.SUBSCRIPTIONS, FakeResponse(403, {}))
        with self.assertLogs(LOGGER, level="WARNING"):
            self.assertEqual(self.cluster()["installed_operators"], NOT_REPORTED)

    def test_an_operator_of_an_excluded_namespace_is_left_out(self) -> None:
        self.fake.serve(
            openshift.SUBSCRIPTIONS,
            items(
                subscription("gitops", "p", "gitops.v1.0.0"),
                subscription("hidden", "p", "hidden.v1.0.0", "private"),
            ),
        )
        self.fake.serve(
            openshift.CLUSTER_SERVICE_VERSIONS,
            table(
                CSV_COLUMNS,
                csv("byhand.v1.0.0", "By Hand", "1.0.0", "private"),
                csv("hidden.v1.0.0", "Hidden", "1.0.0", "private"),
            ),
        )
        reader = connector(self.fake, entry(excludeNamespaces=["private"]), flags=FakeFlags(**ON))
        self.addCleanup(reader.close)
        nodes = by_id(reader.fetch_resource_tree())
        found = sorted(node.id for node in nodes.values() if node.resource_type == OPERATOR_TYPE)
        self.assertEqual(found, [f"{ROOT}-operator-openshift-operators/gitops"])
        self.assertEqual(fields(nodes[ROOT])["installed_operators"], "1")

    def test_nothing_of_a_subscription_s_configuration_is_kept_or_logged(self) -> None:
        held = subscription("gitops", "p", "")
        held["spec"]["config"] = {
            "env": [{"name": "TOKEN", "value": PRIVATE_KEY}],
            "envFrom": [{"secretRef": {"name": PRIVATE_KEY}}],
        }
        self.fake.serve(openshift.SUBSCRIPTIONS, items(held))
        with self.assertNoLogs("ardoq_sync", level="WARNING"):
            nodes = self.read()
        self.assertNotIn(
            PRIVATE_KEY, repr([(node.name, node.extra_fields) for node in nodes.values()])
        )


class TestGroups(unittest.TestCase):
    def test_only_named_groups_are_served(self) -> None:
        self.assertEqual(openshift.served_groups(groups("a", "b")), frozenset({"a", "b"}))
        for malformed in (
            None,
            {},
            {"groups": "config.openshift.io"},
            {"groups": [{"name": 1}, 2]},
        ):
            self.assertEqual(openshift.served_groups(malformed), frozenset())

    def test_a_platform_namespace_is_openshifts_own(self) -> None:
        for name, expected in (
            ("openshift", True),
            ("openshift-monitoring", True),
            ("openshifted", False),
            ("my-openshift-app", False),
            ("dedicated-admin", True),
            ("dedicated-admins", False),
        ):
            self.assertEqual(openshift.is_platform_namespace(name, {}), expected, name)


class TestReaderManifest(unittest.TestCase):
    """The published ClusterRole grants what the connector reads and no more."""

    MANIFEST = (
        Path(__file__).resolve().parents[1]
        / "examples"
        / "sample-estate"
        / "kubernetes"
        / "reader-openshift.yaml"
    )
    READ = (
        openshift.CLUSTER_VERSIONS,
        openshift.INFRASTRUCTURES,
        openshift.CLUSTER_OPERATORS,
        openshift.IMAGE_CONFIGS,
        openshift.ROUTES,
        openshift.SUBSCRIPTIONS,
        openshift.CLUSTER_SERVICE_VERSIONS,
        openshift.MACHINE_SETS,
        openshift.MACHINE_CONFIG_POOLS,
    )

    def items(self) -> List[Dict[str, Any]]:
        document: Dict[str, Any] = yaml.safe_load(self.MANIFEST.read_text(encoding="utf-8"))
        found: List[Dict[str, Any]] = document["items"]
        return found

    def test_the_role_grants_list_of_exactly_what_is_read(self) -> None:
        (role,) = [item for item in self.items() if item["kind"] == "ClusterRole"]
        granted: Set[Tuple[str, str]] = set()
        for rule in role["rules"]:
            self.assertEqual(rule["verbs"], ["list"])
            self.assertEqual(set(rule), {"apiGroups", "resources", "verbs"})
            for group in rule["apiGroups"]:
                for resource in rule["resources"]:
                    granted.add((group, resource))
        read: Set[Tuple[str, str]] = set()
        for path in self.READ:
            _, group, _, resource = path.strip("/").split("/")
            read.add((group, resource))
        self.assertEqual(granted, read)
        self.assertNotIn("secrets", {resource for _, resource in granted})
        self.assertNotIn("*", {part for pair in granted for part in pair})

    def test_the_manifest_declares_only_the_role_and_its_binding(self) -> None:
        items = self.items()
        self.assertEqual([item["kind"] for item in items], ["ClusterRole", "ClusterRoleBinding"])
        binding = items[1]
        self.assertEqual(binding["roleRef"]["name"], items[0]["metadata"]["name"])
        self.assertEqual(
            binding["subjects"],
            [
                {
                    "kind": "ServiceAccount",
                    "name": "ardoq-sync-reader",
                    "namespace": "ardoq-sync-reader",
                }
            ],
        )


class TestNamesPeopleGave(unittest.TestCase):
    """A name an operator or a project is shown by is cut between two words
    (ADR 0067); the name it is keyed by is cut where the bound falls."""

    def test_an_operator_s_display_name_ends_on_a_word(self) -> None:
        shown = "Operator " * 28 + "of the platform team"
        listed = [csv("gitops.v1.14.2", shown, "1.14.2", "openshift-operators")]
        (found,), _ = openshift.operator_rows(None, (CSV_COLUMNS, listed))
        self.assertEqual(found["fields"]["operator_display_name"], "Operator " * 28 + "of")
        self.assertLess(len(shown[:256]), len(shown))
        self.assertTrue(shown[:256].endswith("of t"))

    def test_a_project_s_display_name_ends_on_a_word(self) -> None:
        shown = "Project " * 32 + "of the platform team"
        annotations = {openshift.DISPLAY_NAME_ANNOTATION: shown}
        found = openshift.project_fields({"annotations": annotations})
        self.assertEqual(found["project_display_name"], ("Project " * 32).strip())


class TestOperatorsWithoutSubscriptions(PlatformCase):
    """A reader that is not granted subscriptions knows the operators from
    their cluster service versions alone."""

    def test_with_subscriptions_refused_the_versions_are_the_operators(self) -> None:
        self.fake.serve(
            openshift.CLUSTER_SERVICE_VERSIONS,
            table(
                CSV_COLUMNS,
                csv("gitops.v1.14.2", "Red Hat OpenShift GitOps", "1.14.2", "openshift-operators"),
                csv("manual.v2.0.0", "By Hand", "2.0.0", "tools"),
            ),
        )
        for refused in (FakeResponse(403, {}), FakeResponse(404, {})):
            self.fake.serve(openshift.SUBSCRIPTIONS, refused)
            with self.assertLogs(LOGGER, level="WARNING") as logged:
                nodes = self.read()
            self.assertEqual(len(logged.output), 1)
            found = {
                node.id: fields(node)
                for node in nodes.values()
                if node.resource_type == OPERATOR_TYPE
            }
            # Keyed as an operator without a subscription always is.
            self.assertEqual(
                sorted(found),
                [
                    f"{ROOT}-operator-openshift-operators/gitops",
                    f"{ROOT}-operator-tools/manual",
                ],
            )
            said = found[f"{ROOT}-operator-openshift-operators/gitops"]
            self.assertEqual(said["operator_version"], "1.14.2")
            self.assertEqual(said["operator_display_name"], "Red Hat OpenShift GitOps")
            self.assertEqual(said["operator_installed_csv"], "gitops.v1.14.2")
            for leaf in (
                "operator_package",
                "operator_channel",
                "operator_source",
                "operator_approval",
                "operator_state",
            ):
                self.assertEqual(said[leaf], NOT_REPORTED, leaf)
            # Those Ardoq holds from a run that read the subscriptions are kept,
            # and the count of a list that may be short is not given.
            self.assertEqual(
                self.reader.read_report().unread_resource_types, frozenset({OPERATOR_TYPE})
            )
            self.assertEqual(fields(nodes[ROOT])["installed_operators"], NOT_REPORTED)

    def test_with_subscriptions_read_a_version_alone_says_nothing_of_a_channel(self) -> None:
        self.fake.serve(
            openshift.CLUSTER_SERVICE_VERSIONS,
            table(CSV_COLUMNS, csv("manual.v2.0.0", "By Hand", "2.0.0", "tools")),
        )
        (node,) = [n for n in self.read().values() if n.resource_type == OPERATOR_TYPE]
        self.assertNotIn("operator_channel", fields(node))
        self.assertEqual(self.reader.read_report().unread_resource_types, frozenset())

    def test_the_example_role_lists_subscriptions_and_keeps_credentials_out_of_them(
        self,
    ) -> None:
        # The role grants the listing; what it says of spec.config is how to
        # keep a credential out of what is sent, not to leave the rule out.
        said = TestReaderManifest.MANIFEST.read_text(encoding="utf-8")
        self.assertNotIn('leave "subscriptions" out', said)
        self.assertIn("spec.config.envFrom", said)
        self.assertIn("valueFrom.secretKeyRef", said)
        self.assertIn("cluster service\n# versions alone", said)
        # The listing itself is granted: TestReaderManifest holds the rules.
        self.assertIn('resources: ["subscriptions", "clusterserviceversions"]', said)


class TestTruncation(PlatformCase):
    """A list cut short says so: one that stops without a word reads as whole."""

    def test_a_list_of_hosts_too_long_for_its_field_says_how_many_it_holds(self) -> None:
        hosts = [f"registry-{number:04d}.internal.example.com" for number in range(200)]
        held = image_config()
        held["spec"]["registrySources"] = {
            "allowedRegistries": hosts,
            "blockedRegistries": hosts[:3],
        }
        self.fake.serve(openshift.IMAGE_CONFIGS, items(held))
        found = self.cluster()
        allowed = found["registries_allowed"]
        self.assertLessEqual(len(allowed), 2000)
        kept = allowed.count("registry-")
        self.assertLess(kept, len(hosts))
        self.assertTrue(allowed.endswith(f"({openshift.TRUNCATED}: {kept} of {len(hosts)})"))
        # Every host kept is whole.
        self.assertIn(f"{hosts[kept - 1]} (", allowed)
        self.assertEqual(found["registries_blocked"], ", ".join(hosts[:3]))

    def test_a_route_to_more_services_than_are_kept_says_so(self) -> None:
        names = [f"svc-{letter}" for letter in "abcdefg"]
        self.fake.serve(SHOP_ROUTES, table(ROUTE_COLUMNS, route("web", services=",".join(names))))
        (node,) = [n for n in self.read().values() if n.resource_type == ROUTE_TYPE]
        kept = names[: openshift.MAX_ROUTE_SERVICES]
        self.assertEqual(
            fields(node)["route_services"],
            f"{', '.join(kept)} ({openshift.TRUNCATED}: {len(kept)} of {len(names)})",
        )
        within = route("web", services=",".join(kept))
        self.fake.serve(SHOP_ROUTES, table(ROUTE_COLUMNS, within))
        (node,) = [n for n in self.read().values() if n.resource_type == ROUTE_TYPE]
        self.assertEqual(fields(node)["route_services"], ", ".join(kept))


class TestGroupListingError(PlatformCase):
    def test_the_error_names_the_cluster_and_nothing_it_was_not_given(self) -> None:
        self.fake.serve(openshift.API_GROUPS, {"kind": "Status"})
        with self.assertRaises(APIError) as raised:
            self.read()
        self.assertIn("shop", str(raised.exception))
        self.assertNotIn(TOKEN, str(raised.exception))
        reader = openshift.PlatformReader(
            lambda path, what: {"kind": "Status"},
            lambda path, what: None,
            lambda path, what, selector, include: None,
        )
        with self.assertRaises(APIError) as raised:
            openshift.read_platform(reader, frozenset(), "pay\r\nforged line\x1b[31m" + "x" * 300)
        said = str(raised.exception)
        self.assertNotIn("\n", said)
        self.assertNotIn("\x1b", said)
        self.assertLess(len(said), 200)


class AlignedCase(ConfigSandbox):
    """Each run read by the source and pushed by the aligner into a stand-in
    for Ardoq."""

    def setUp(self) -> None:
        super().setUp()
        Config.TYPE_REGISTRY = {}
        Config.ATTRIBUTE_REGISTRY = {}
        Config.ATTRIBUTE_REGISTRY_DEFAULTS = frozenset()
        Config.ARDOQ_COMPONENT_TYPE_ID = "ct-general"
        Config.ARDOQ_FALLBACK_COMPONENT_TYPE_ID = "ct-general"
        Config.ARDOQ_REFERENCE_TYPE_CONTAINS = "Contains"
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        self.ardoq = FakeArdoq()
        self.workspace = self.ardoq.create_workspace("Kubernetes")
        self.client = ArdoqClient(
            base_url_override=BASE_URL,
            token_override="t",  # noqa: S106 - a stand-in
            session=fake_session(self.ardoq),
        )
        self.marks: Optional[Dict[str, str]] = {}
        self.day = datetime(2026, 12, 1, 8, tzinfo=timezone.utc)

    def held(self) -> Dict[str, str]:
        return {
            str(component["name"]): str(component["_id"])
            for component in self.ardoq.components_in(self.workspace)
        }


class TestRoutesUnreadInOneOfTwoClusters(AlignedCase):
    """Two clusters. The routes of one are refused while the other's are read:
    the type is named unread for the whole source, so no route of either
    cluster is marked or deleted until both list their routes again."""

    def run_once(self, shop: Any, bank: Any, days: int) -> None:
        """One run: ``shop`` and ``bank`` are what each cluster answers for the
        routes of its namespace ``shop``."""
        fake = OpenShiftCluster()
        fake.serve(SERVICES, items(service("web"), service("api")))
        for url, pages in list(fake.pages.items()):
            fake.pages[url.replace(SERVER, OTHER_SERVER, 1)] = list(pages)
        fake.serve(SHOP_ROUTES, shop)
        fake.serve(SHOP_ROUTES, bank, server=OTHER_SERVER)
        reader = connector(
            fake, entry(), entry(name="bank", server=OTHER_SERVER), flags=FakeFlags(**ON)
        )
        self.addCleanup(reader.close)
        nodes = reader.fetch_resource_tree()
        unread = kinds_of(reader.read_report().unread_resource_types)
        self.day += timedelta(days=days)
        self.marks = ModelAligner(self.client).align_workspace(
            self.workspace,
            nodes,
            "Kubernetes",
            self.marks,
            self.day,
            (),
            (),
            unread,
            {kind: not_read_line("") for kind in unread},
        )

    def test_the_cluster_read_keeps_its_own_and_the_refused_cluster_s_routes_are_spared(
        self,
    ) -> None:
        both = table(ROUTE_COLUMNS, route("web"), route("old", services="api"))
        self.run_once(both, table(ROUTE_COLUMNS, route("web")), days=0)
        first = self.held()
        shop_old, bank_web = "shop/shop/old (Route)", "bank/shop/web (Route)"
        self.assertIn(shop_old, first)
        self.assertIn(bank_web, first)
        refused = FakeResponse(403, {"kind": "Status"})
        # The route ``old`` is gone from the cluster read whole; ``bank`` may
        # not list its routes. Past the grace period, nothing of either goes.
        for _ in range(3):
            with self.assertLogs("ardoq_sync", level="WARNING"):
                self.run_once(table(ROUTE_COLUMNS, route("web")), refused, days=8)
            self.assertEqual(self.held(), first)
            self.assertNotIn(bank_web, self.marks or {})
            self.assertNotIn(shop_old, self.marks or {})
        spared = self.ardoq.component_named(self.workspace, bank_web)
        assert spared is not None
        self.assertIn(not_read_line(""), str(spared.get("description")))
        # Both list their routes again: the route gone from ``shop`` is marked
        # and goes after the grace period; ``bank``'s route stays.
        self.run_once(table(ROUTE_COLUMNS, route("web")), table(ROUTE_COLUMNS, route("web")), 1)
        self.assertIn(shop_old, self.marks or {})
        self.run_once(table(ROUTE_COLUMNS, route("web")), table(ROUTE_COLUMNS, route("web")), 8)
        after = self.held()
        self.assertNotIn(shop_old, after)
        self.assertEqual(after, {name: id_ for name, id_ in first.items() if name != shop_old})


class TestOperatorsBeyondTheBound(AlignedCase):
    """A cluster with more operators than the bound: those left out were read
    and not pushed, so they are no more gone than a refused listing's."""

    def run_with(self, subscriptions: List[Dict[str, Any]], days: int) -> None:
        fake = OpenShiftCluster()
        fake.serve(openshift.SUBSCRIPTIONS, items(*subscriptions))
        reader = connector(fake, flags=FakeFlags(**ON))
        self.addCleanup(reader.close)
        nodes = reader.fetch_resource_tree()
        self.unread = kinds_of(reader.read_report().unread_resource_types)
        self.day += timedelta(days=days)
        self.marks = ModelAligner(self.client).align_workspace(
            self.workspace,
            nodes,
            "Kubernetes",
            self.marks,
            self.day,
            (),
            (),
            self.unread,
            {kind: not_read_line("") for kind in self.unread},
        )

    def test_an_operator_cut_by_a_new_one_ahead_of_it_is_kept(self) -> None:
        bound = [
            subscription(f"s{number:04d}", "p", "", in_namespace="ops")
            for number in range(openshift.MAX_OPERATORS)
        ]
        self.run_with(bound, days=0)
        self.assertEqual(self.unread, frozenset())
        last = "shop/ops/s0499 (Operator)"
        first = self.held()
        self.assertIn(last, first)
        ahead = subscription("first", "p", "", in_namespace="a-new")
        for days in (1, 8, 8):
            with self.assertLogs("ardoq_sync.connectors.kubernetes_openshift", "WARNING"):
                self.run_with([ahead, *bound], days)
            self.assertIn(OPERATOR_TYPE, self.unread)
            held = self.held()
            self.assertEqual(held[last], first[last])
            self.assertNotIn(last, self.marks or {})
            self.assertIn("shop/a-new/first (Operator)", held)


class TestAncestorsOfSparedComponents(AlignedCase):
    """A namespace or a cluster that is gone while a component beneath it is
    spared, its kind unread in another cluster of the source: Ardoq keeps the
    parent of a component it keeps, so the aligner spares the parent too, says
    it deleted only what Ardoq no longer holds, keeps the day of any mark the
    parent had, and judges it once nothing under it is spared."""

    OTHERS = [f"https://c{n}.example.com:6443" for n in range(10)]

    def align(self, nodes: List[ResourceNode], unread: frozenset[str], days: int) -> List[str]:
        """Pushes one run and returns the names the aligner says it deleted,
        having checked that they are exactly the ones Ardoq no longer holds."""
        before = self.held()
        self.day += timedelta(days=days)
        aligner = ModelAligner(self.client)
        with self.assertLogs("ardoq_sync", level="INFO"):
            self.marks = aligner.align_workspace(
                self.workspace,
                nodes,
                "Kubernetes",
                self.marks,
                self.day,
                (),
                (),
                unread,
                {kind: not_read_line("") for kind in unread},
            )
        said = sorted(name for names in aligner.last_deleted.values() for name in names)
        self.assertEqual(said, sorted(set(before) - set(self.held())))
        return said

    def everywhere(self, fake: OpenShiftCluster, *servers: str) -> None:
        for url, pages in list(fake.pages.items()):
            if url.startswith(SERVER):
                for other in servers:
                    fake.pages[url.replace(SERVER, other, 1)] = list(pages)

    def routes(self, shop_holds_namespace: bool, bank_refused: bool, days: int) -> List[str]:
        """One run of twelve clusters, whose namespace ``shop`` holds a route
        to a service; ``bank``'s role may leave routes out."""
        fake = OpenShiftCluster()
        fake.serve(SERVICES, items(service("web")))
        fake.serve(SHOP_ROUTES, table(ROUTE_COLUMNS, route("web")))
        self.everywhere(fake, OTHER_SERVER, *self.OTHERS)
        if bank_refused:
            fake.serve(SHOP_ROUTES, FakeResponse(403, {"kind": "Status"}), server=OTHER_SERVER)
        if not shop_holds_namespace:
            fake.serve(NAMESPACES, items(namespace("openshift-ingress")))
        reader = connector(
            fake,
            entry(),
            entry(name="bank", server=OTHER_SERVER),
            *(entry(name=f"c{n}", server=server) for n, server in enumerate(self.OTHERS)),
            flags=FakeFlags(**ON),
        )
        self.addCleanup(reader.close)
        nodes = reader.fetch_resource_tree()
        unread = kinds_of(reader.read_report().unread_resource_types)
        self.assertEqual(unread, frozenset({ROUTE_TYPE}) if bank_refused else frozenset())
        return self.align(nodes, unread, days)

    def operators(self, with_shop: bool, bank_refused: bool, days: int) -> List[str]:
        """One run of twelve clusters, each with an operator and a namespace
        ``shop``; ``bank``'s subscriptions may be refused."""
        fake = OpenShiftCluster()
        fake.serve(
            openshift.SUBSCRIPTIONS,
            items(subscription("op-a", "pkg-a", "", in_namespace="ops")),
        )
        self.everywhere(fake, OTHER_SERVER, *self.OTHERS)
        if bank_refused:
            fake.serve(
                openshift.SUBSCRIPTIONS,
                FakeResponse(403, {"kind": "Status"}),
                server=OTHER_SERVER,
            )
        clusters = [
            *([entry()] if with_shop else []),
            entry(name="bank", server=OTHER_SERVER),
            *(entry(name=f"c{n}", server=server) for n, server in enumerate(self.OTHERS)),
        ]
        reader = connector(fake, *clusters, flags=FakeFlags(**ON))
        self.addCleanup(reader.close)
        nodes = reader.fetch_resource_tree()
        unread = kinds_of(reader.read_report().unread_resource_types)
        self.assertEqual(unread, frozenset({OPERATOR_TYPE}) if bank_refused else frozenset())
        return self.align(nodes, unread, days)

    def test_a_namespace_that_holds_a_spared_route_is_kept_unmarked(self) -> None:
        self.routes(True, True, 0)
        self.assertIn("shop/shop/web (Route)", self.held())
        # Gone while routes are unread: the route is spared, and so is the
        # namespace that holds it; the service alone is marked and goes.
        self.assertEqual(self.routes(False, True, 1), [])
        self.assertEqual(sorted(self.marks or {}), ["shop/shop/web (Service)"])
        self.assertEqual(self.routes(False, True, 7), ["shop/shop/web (Service)"])
        for days in (1, 7, 7):
            self.assertEqual(self.routes(False, True, days), [])
            self.assertIn("shop/shop", self.held())
            self.assertEqual(self.marks, {})

    def test_a_marked_namespace_that_holds_a_spared_route_keeps_its_day(self) -> None:
        self.routes(True, False, 0)
        # Gone while every route is read: the namespace, its route and its
        # service are marked.
        self.assertEqual(self.routes(False, False, 1), [])
        first = dict(self.marks or {})
        self.assertIn("shop/shop", first)
        # Routes are unread from then on: the route and the namespace that
        # holds it are kept, their marks keeping their day; the service goes.
        self.assertEqual(self.routes(False, True, 7), ["shop/shop/web (Service)"])
        for days in (1, 7, 7):
            self.assertEqual(self.routes(False, True, days), [])
            self.assertIn("shop/shop/web (Route)", self.held())
            self.assertEqual((self.marks or {}).get("shop/shop"), first["shop/shop"])
        # Routes are read again: nothing under the namespace is spared, and both
        # are long past their grace.
        self.assertEqual(self.routes(False, False, 1), ["shop/shop", "shop/shop/web (Route)"])

    def test_a_marked_cluster_that_holds_a_spared_operator_keeps_its_day(self) -> None:
        operator = "shop/ops/op-a (Operator)"
        self.operators(True, False, 0)
        self.assertIn(operator, self.held())
        # Taken off the list while every operator is read: all three marked.
        self.assertEqual(self.operators(False, False, 1), [])
        first = dict(self.marks or {})
        self.assertEqual(sorted(first), ["shop", operator, "shop/shop"])
        # Operators are unread from then on: the operator and the cluster that
        # holds it are kept with their marks' day; the namespace goes.
        self.assertEqual(self.operators(False, True, 7), ["shop/shop"])
        for days in (1, 7, 1):
            self.assertEqual(self.operators(False, True, days), [])
            self.assertIn("shop", self.held())
            self.assertIn(operator, self.held())
            self.assertEqual((self.marks or {}).get("shop"), first["shop"])
        self.assertEqual(self.operators(False, False, 1), ["shop", operator])


if __name__ == "__main__":
    unittest.main()
