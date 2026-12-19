"""The applications running in Kubernetes clusters, through the Kubernetes API
(ADR 0036).

Every flavour of Kubernetes serves the same API: a cluster built by hand, AKS,
EKS, GKE, OKE and the rest. The connector reads it with the bearer token of a
read-only service account, so one connector covers them all and needs no cloud's
own sign-in. It reads what shows which applications a cluster runs and how they
are reached: namespaces, Deployments, StatefulSets, DaemonSets, CronJobs, Services
and Ingresses. Every listing is read to its last page.

A read is whole or the source fails for the run (ADR 0016): a request that fails,
answers anything but 200, returns a body that is not the expected JSON, or needs
more pages than its bound raises ``APIError``, and so does one cluster of several
that cannot be read.

The tree is the cluster, then its namespaces, then what each holds. What
Kubernetes itself runs is left out: the ``kube-system``, ``kube-public`` and
``kube-node-lease`` namespaces, the ``kubernetes`` Service, and any namespace a
cluster's entry excludes. Pods, ReplicaSets and Jobs come and go by the minute
and are not read, nor is how many nodes a cluster has at the moment. A Service
is connected to the workloads its selector picks and an Ingress to the Services
it routes to. A resource without a dog-tag or an owner of its own takes its
namespace's.

With ``feature.kubernetes_cloud_links.enabled`` on, the cluster also says what
the node listing already read holds of the machines it runs on: its node pools,
kubelet versions, operating systems, architectures, instance types and the
cloud instances its nodes are (ADR 0052). No further request is made.
"""

import contextlib
import logging
import os
import re
import tempfile
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple, Union

import requests

from ardoq_sync.config import Config
from ardoq_sync.connectors import active_placement
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.kubernetes_clusters import SETTING, Cluster, parse_clusters
from ardoq_sync.connectors.kubernetes_nodes import cluster_fields
from ardoq_sync.csdm import ACTIVE, STOPPED, UNKNOWN
from ardoq_sync.default_registries import ACTIVE_STATE
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.dog_tag import DogTag, read_dog_tag, stamp_tag
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.feature_flags import (
    FF_CONNECTOR_KUBERNETES,
    FF_FEATURE_KUBERNETES_CLOUD_LINKS,
)
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.security import create_session_with_retries, sanitize_for_log

SOURCE_NAME = "Kubernetes"
HTTP_TIMEOUT = 60
PAGE_SIZE = 500
# Bound every listing, and guard against a server that never says it is done.
MAX_PAGES = 1000
MAX_TAGS = 100
MAX_IMAGES = 50
MAX_LINKS = 200

DEPTH_CLUSTER = 0
DEPTH_NAMESPACE = 1
DEPTH_RESOURCE = 2

CLUSTER_TYPE = "KubernetesCluster"
NAMESPACE_TYPE = "KubernetesNamespace"
DEPLOYMENT_TYPE = "KubernetesDeployment"
STATEFUL_SET_TYPE = "KubernetesStatefulSet"
DAEMON_SET_TYPE = "KubernetesDaemonSet"
CRON_JOB_TYPE = "KubernetesCronJob"
SERVICE_TYPE = "KubernetesService"
INGRESS_TYPE = "KubernetesIngress"

# What Kubernetes runs for itself in every cluster, not what a team deployed.
SYSTEM_NAMESPACES = frozenset({"kube-system", "kube-public", "kube-node-lease"})
API_SERVER_SERVICE = ("default", "kubernetes")

DISTRIBUTION_KUBERNETES = "Kubernetes"
# A managed service or a distribution marks the version it reports.
_VERSION_MARKS: Tuple[Tuple[str, str], ...] = (
    ("-eks-", "EKS"),
    ("-gke.", "GKE"),
    ("+k3s", "K3s"),
    ("+rke2", "RKE2"),
)
# Those that report a plain version label every node they manage.
_NODE_LABEL_MARKS: Tuple[Tuple[str, str], ...] = (
    ("kubernetes.azure.com/cluster", "AKS"),
    ("oci.oraclecloud.com/fault-domain", "OKE"),
)
REGION_LABEL = "topology.kubernetes.io/region"
_PROVIDER = re.compile(r"^([a-z0-9-]{1,32})://")

# The labels Kubernetes recommends every application's resources carry.
_APP_LABELS: Tuple[Tuple[str, str], ...] = (
    ("app.kubernetes.io/name", "app_name"),
    ("app.kubernetes.io/part-of", "app_part_of"),
    ("app.kubernetes.io/component", "app_component"),
    ("app.kubernetes.io/version", "app_version"),
    ("app.kubernetes.io/managed-by", "managed_by"),
)
# A label's value cannot hold an address, so an owner is read from annotations
# first.
_OWNER_KEYS = frozenset({"owner", "owner-email", "owner_email"})

Row = Dict[str, Any]


def _text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _object(container: object, key: str) -> Row:
    held: object = container.get(key) if is_json_object(container) else None
    return held if is_json_object(held) else {}


def _rows(container: object, key: str) -> List[Row]:
    held: object = container.get(key) if is_json_object(container) else None
    return [row for row in held if is_json_object(row)] if is_json_array(held) else []


def _number(value: object) -> Optional[int]:
    return value if type(value) is int else None


def _text_map(value: object) -> Dict[str, str]:
    """A label or annotation map as text to text, in key order and bounded."""
    if not is_json_object(value):
        return {}
    pairs = {
        key.strip(): text.strip()
        for key, text in value.items()
        if key.strip() and isinstance(text, str)
    }
    return dict(sorted(pairs.items())[:MAX_TAGS])


def _owner(annotations: Mapping[str, str], labels: Mapping[str, str]) -> str:
    for held in (annotations, labels):
        for key in sorted(held):
            if key.lower() in _OWNER_KEYS and held[key]:
                return held[key]
    return ""


def cluster_facts(version: Mapping[str, Any], nodes: Sequence[Mapping[str, Any]]) -> Row:
    """The version a cluster reports, the distribution that version or its nodes'
    labels mark, and the provider and region its nodes agree on."""
    reported = _text(version.get("gitVersion"))
    label_keys = {
        key for node in nodes for key in _text_map(_object(node, "metadata").get("labels"))
    }
    distribution = next(
        (name for mark, name in _VERSION_MARKS if mark in reported),
        next(
            (name for label, name in _NODE_LABEL_MARKS if label in label_keys),
            DISTRIBUTION_KUBERNETES,
        ),
    )
    providers: set[str] = set()
    regions: set[str] = set()
    for node in nodes:
        match = _PROVIDER.match(_text(_object(node, "spec").get("providerID")))
        if match:
            providers.add(match.group(1))
        region = _text_map(_object(node, "metadata").get("labels")).get(REGION_LABEL, "")
        if region:
            regions.add(region)
    facts: Row = {"kubernetes_version": reported, "distribution": distribution}
    if len(providers) == 1:
        facts["node_provider"] = providers.pop()
    if len(regions) == 1:
        facts["region"] = regions.pop()
    return {key: value for key, value in facts.items() if value}


def _pod_template(row: Mapping[str, Any], resource_type: str) -> Row:
    spec = _object(row, "spec")
    if resource_type == CRON_JOB_TYPE:
        spec = _object(_object(spec, "jobTemplate"), "spec")
    return _object(spec, "template")


def _workload_fields(row: Mapping[str, Any], resource_type: str) -> Row:
    spec = _object(row, "spec")
    pod = _object(_pod_template(row, resource_type), "spec")
    containers = (*_rows(pod, "initContainers"), *_rows(pod, "containers"))
    images = sorted({_text(item.get("image")) for item in containers} - {""})[:MAX_IMAGES]
    fields: Row = {
        "replicas": _number(spec.get("replicas")),
        "images": images or None,
        "service_account": _text(pod.get("serviceAccountName")),
    }
    if resource_type == CRON_JOB_TYPE:
        fields["schedule"] = _text(spec.get("schedule"))
        fields["suspended"] = spec.get("suspend") is True
    return fields


def _workload_state(row: Mapping[str, Any], resource_type: str) -> str:
    """Whether a workload is serving: stopped when it is scaled to nothing or
    suspended, active when a replica is ready, and otherwise not known."""
    spec, status = _object(row, "spec"), _object(row, "status")
    if resource_type == CRON_JOB_TYPE:
        return STOPPED if spec.get("suspend") is True else ACTIVE
    if resource_type == DAEMON_SET_TYPE:
        ready = _number(status.get("numberReady"))
        return ACTIVE if ready else UNKNOWN
    if _number(spec.get("replicas")) == 0:
        return STOPPED
    return ACTIVE if _number(status.get("readyReplicas")) else UNKNOWN


def _service_fields(row: Mapping[str, Any], _resource_type: str) -> Row:
    spec = _object(row, "spec")
    ports = sorted(
        {
            f"{port}/{_text(item.get('protocol')) or 'TCP'}"
            for item in _rows(spec, "ports")
            if (port := _number(item.get("port"))) is not None
        }
    )
    return {"service_type": _text(spec.get("type")) or "ClusterIP", "ports": ports or None}


def _ingress_backends(row: Mapping[str, Any]) -> List[str]:
    spec = _object(row, "spec")
    backends = [_object(spec, "defaultBackend")]
    for rule in _rows(spec, "rules"):
        backends.extend(_object(path, "backend") for path in _rows(_object(rule, "http"), "paths"))
    names = {_text(_object(backend, "service").get("name")) for backend in backends}
    return sorted(names - {""})


def _ingress_fields(row: Mapping[str, Any], _resource_type: str) -> Row:
    spec = _object(row, "spec")
    hosts = sorted({_text(rule.get("host")) for rule in _rows(spec, "rules")} - {""})
    return {"ingress_class": _text(spec.get("ingressClassName")), "hosts": hosts or None}


@dataclass(frozen=True)
class Kind:
    """One kind of resource: where it is listed, the type and word its nodes carry
    and the fields read from each."""

    slug: str
    word: str
    resource_type: str
    path: str
    fields: Callable[[Mapping[str, Any], str], Row]
    workload: bool = False


KINDS: Tuple[Kind, ...] = (
    Kind(
        "deployment",
        "Deployment",
        DEPLOYMENT_TYPE,
        "/apis/apps/v1/deployments",
        _workload_fields,
        True,
    ),
    Kind(
        "statefulset",
        "StatefulSet",
        STATEFUL_SET_TYPE,
        "/apis/apps/v1/statefulsets",
        _workload_fields,
        True,
    ),
    Kind(
        "daemonset",
        "DaemonSet",
        DAEMON_SET_TYPE,
        "/apis/apps/v1/daemonsets",
        _workload_fields,
        True,
    ),
    Kind("cronjob", "CronJob", CRON_JOB_TYPE, "/apis/batch/v1/cronjobs", _workload_fields, True),
    Kind("service", "Service", SERVICE_TYPE, "/api/v1/services", _service_fields),
    Kind(
        "ingress", "Ingress", INGRESS_TYPE, "/apis/networking.k8s.io/v1/ingresses", _ingress_fields
    ),
)
_SERVICE_SLUG = "service"
_INGRESS_SLUG = "ingress"


@dataclass(frozen=True)
class _Inherited:
    """What a namespace hands to a resource that carries none of its own."""

    tag: DogTag
    owner: str


class KubernetesConnector(SourceConnector):
    """Connector for the applications of one or more Kubernetes clusters."""

    def __init__(
        self,
        session: requests.Session,
        clusters: Sequence[Cluster],
        flags: Any = None,
        settings: Optional[EngineSettings] = None,
    ) -> None:
        super().__init__(source_name=SOURCE_NAME, flags=flags, session=session, settings=settings)
        self.clusters = tuple(clusters)
        # requests takes a certificate authority as a file; the certificate is
        # public, and the file is removed when the connector closes.
        self._ca_files: Dict[str, str] = {}
        try:
            for cluster in self.clusters:
                if cluster.ca_certificate:
                    self._ca_files[cluster.name] = _write_ca(cluster.ca_certificate)
        except OSError:
            self._remove_ca_files()
            raise

    @classmethod
    def create(
        cls, flags: Any, session: Optional[Any] = None, settings: Optional[EngineSettings] = None
    ) -> Optional["SourceConnector"]:
        active = settings or Config.current()
        if not flags.is_enabled(FF_CONNECTOR_KUBERNETES, default=False):
            return None
        if not active.kubernetes_ardoq_workspace_id:
            return None
        if not active.kubernetes_clusters:
            logging.getLogger(f"{__name__}.KubernetesConnector").warning(
                "%s is not configured - skipping.", SETTING
            )
            return None
        clusters = parse_clusters(active.kubernetes_clusters)
        http_session = session or create_session_with_retries()
        return cls(http_session, clusters, flags=flags, settings=settings)

    def get_ardoq_workspace_id(self) -> str:
        # Never empty: create() builds no connector without it.
        return self.settings.kubernetes_ardoq_workspace_id or ""

    def _remove_ca_files(self) -> None:
        for path in self._ca_files.values():
            with contextlib.suppress(OSError):
                os.unlink(path)
        self._ca_files.clear()

    def close(self) -> None:
        try:
            self._remove_ca_files()
        finally:
            super().close()

    # --- Reading -----------------------------------------------------------

    def _get(self, cluster: Cluster, path: str, params: Mapping[str, Any], what: str) -> Row:
        """The JSON object of a 200 answer; anything else fails the source."""
        verify: Union[bool, str] = self._ca_files.get(cluster.name, True)
        try:
            response = self.session.get(
                f"{cluster.server}{path}",
                params=dict(params),
                headers={"Authorization": f"Bearer {cluster.token}", "Accept": "application/json"},
                timeout=HTTP_TIMEOUT,
                allow_redirects=False,
                verify=verify,
            )
        except requests.RequestException as e:
            self._log.error(
                "Kubernetes %s of %s failed: %s", what, cluster.name, sanitize_for_log(e)
            )
            raise APIError(
                f"Kubernetes {what} of {cluster.name} failed: {sanitize_for_log(e)}"
            ) from e
        if response.status_code != 200:
            self._log.error(
                "Kubernetes %s of %s answered status %s.", what, cluster.name, response.status_code
            )
            raise APIError(
                f"Kubernetes {what} of {cluster.name} failed: status {response.status_code}."
            )
        try:
            payload: object = response.json()
        except ValueError as e:
            self._log.error(
                "Kubernetes %s of %s is not JSON: %s", what, cluster.name, sanitize_for_log(e)
            )
            raise APIError(f"Kubernetes returned a malformed {what} for {cluster.name}.") from e
        if not is_json_object(payload):
            raise APIError(f"Kubernetes returned a malformed {what} for {cluster.name}.")
        return payload

    def _list(self, cluster: Cluster, path: str, what: str) -> List[Row]:
        """Every item of a listing, following ``metadata.continue`` to the last
        page. An API server older than 1.31 may answer an empty listing with a
        null ``items``."""
        rows: List[Row] = []
        query: Dict[str, Any] = {"limit": PAGE_SIZE}
        for _ in range(MAX_PAGES):
            payload = self._get(cluster, path, query, what)
            page: object = payload.get("items")
            if page is None:
                page = []
            if not is_json_array(page) or not all(is_json_object(row) for row in page):
                raise APIError(f"Kubernetes returned a malformed {what} for {cluster.name}.")
            rows.extend(row for row in page if is_json_object(row))
            token = _text(_object(payload, "metadata").get("continue"))
            if not token:
                return rows
            query = {"limit": PAGE_SIZE, "continue": token}
        raise APIError(f"Kubernetes {what} of {cluster.name} needs more than {MAX_PAGES} pages.")

    def fetch_data(self) -> List[Dict[str, Any]]:
        """Kubernetes is synced as a model tree; the flat catalog path is unused."""
        return []

    # --- The tree ----------------------------------------------------------

    def _node(
        self,
        node_id: str,
        name: str,
        depth: int,
        resource_type: str,
        parent_id: Optional[str],
        extra: Row,
        connections: Sequence[str] = (),
    ) -> ResourceNode:
        return ResourceNode(
            id=node_id,
            name=name,
            depth=depth,
            source=self.source_name,
            parent_id=parent_id,
            resource_type=resource_type,
            extra_fields={k: v for k, v in extra.items() if v not in ("", None)},
            connections=list(connections),
        )

    def _stamp(self, extra: Row, metadata: Mapping[str, Any], inherited: _Inherited) -> _Inherited:
        """Adds the labels, the application labels, the owner and the dog-tag, each
        of the last two the namespace's where the resource has none; returns what
        the resource itself would hand on."""
        labels = _text_map(metadata.get("labels"))
        annotations = _text_map(metadata.get("annotations"))
        if labels:
            extra["tags"] = labels
        for label, field_name in _APP_LABELS:
            extra[field_name] = labels.get(label, "")
        owner = _owner(annotations, labels) or inherited.owner
        if "@" in owner:
            extra["owner_email"] = owner
        elif owner:
            extra["owner_name"] = owner
        own = read_dog_tag(labels, annotations)
        tag = own if own.present else inherited.tag
        stamp_tag(extra, tag)
        return _Inherited(tag, owner)

    def _named(self, row: Mapping[str, Any], what: str, cluster: Cluster) -> Tuple[str, str]:
        metadata = _object(row, "metadata")
        namespace, name = _text(metadata.get("namespace")), _text(metadata.get("name"))
        if not name:
            raise APIError(f"Kubernetes returned one of {cluster.name}'s {what} without a name.")
        return namespace, name

    def _namespaces(self, cluster: Cluster) -> Dict[str, Row]:
        skipped = SYSTEM_NAMESPACES | cluster.exclude_namespaces
        kept: Dict[str, Row] = {}
        for row in self._list(cluster, "/api/v1/namespaces", "namespace listing"):
            _, name = self._named(row, "namespaces", cluster)
            if name not in skipped:
                kept.setdefault(name, row)
        return dict(sorted(kept.items()))

    def _resources(
        self, cluster: Cluster, namespaces: Mapping[str, Row]
    ) -> Dict[str, Dict[Tuple[str, str], Row]]:
        """For each kind, its resources in the kept namespaces by namespace and name."""
        found: Dict[str, Dict[Tuple[str, str], Row]] = {}
        for kind in KINDS:
            what = f"{kind.word} listing"
            held: Dict[Tuple[str, str], Row] = {}
            for row in self._list(cluster, kind.path, what):
                key = self._named(row, f"{kind.word}s", cluster)
                if key[0] in namespaces and key != API_SERVER_SERVICE:
                    held.setdefault(key, row)
            found[kind.slug] = dict(sorted(held.items()))
        return found

    def _cluster_nodes(self, cluster: Cluster) -> List[ResourceNode]:
        placement = self.placement_on()
        version = self._get(cluster, "/version", {}, "version")
        machines = self._list(cluster, "/api/v1/nodes", "node listing")
        facts = cluster_facts(version, machines)
        if self._flags is not None and self._flags.is_enabled(
            FF_FEATURE_KUBERNETES_CLOUD_LINKS, default=False
        ):
            # From the listing just read: the machines the cluster runs on (ADR 0052).
            facts.update(cluster_fields(facts, machines))
        root = f"kubernetes-{cluster.name}"
        site = (
            active_placement.site_and_unit(facts.get("region"), cluster.name) if placement else {}
        )
        nodes = [
            self._node(
                root,
                cluster.name,
                DEPTH_CLUSTER,
                CLUSTER_TYPE,
                None,
                {"server": cluster.server, **facts},
            )
        ]
        namespaces = self._namespaces(cluster)
        inherited: Dict[str, _Inherited] = {}
        for name, row in namespaces.items():
            extra: Row = {}
            inherited[name] = self._stamp(extra, _object(row, "metadata"), _Inherited(DogTag(), ""))
            nodes.append(
                self._node(
                    f"{root}-ns-{name}",
                    f"{cluster.name}/{name}",
                    DEPTH_NAMESPACE,
                    NAMESPACE_TYPE,
                    root,
                    extra,
                )
            )
        resources = self._resources(cluster, namespaces)

        def node_id(slug: str, namespace: str, name: str) -> str:
            return f"{root}-{slug}-{namespace}/{name}"

        for kind in KINDS:
            for (namespace, name), row in resources[kind.slug].items():
                extra = {"namespace": namespace, **kind.fields(row, kind.resource_type)}
                self._stamp(extra, _object(row, "metadata"), inherited[namespace])
                if placement:
                    extra.update(site)
                    if kind.workload:
                        extra[ACTIVE_STATE] = _workload_state(row, kind.resource_type)
                nodes.append(
                    self._node(
                        node_id(kind.slug, namespace, name),
                        f"{cluster.name}/{namespace}/{name} ({kind.word})",
                        DEPTH_RESOURCE,
                        kind.resource_type,
                        f"{root}-ns-{namespace}",
                        extra,
                        self._links(kind, namespace, row, resources, node_id),
                    )
                )
        self._log.info("Kubernetes: read %d nodes from %s.", len(nodes), cluster.name)
        return nodes

    def _links(
        self,
        kind: Kind,
        namespace: str,
        row: Mapping[str, Any],
        resources: Mapping[str, Mapping[Tuple[str, str], Row]],
        node_id: Callable[[str, str, str], str],
    ) -> List[str]:
        """The workloads a Service's selector picks, or the Services an Ingress
        routes to, in its own namespace."""
        links: List[str] = []
        if kind.slug == _INGRESS_SLUG:
            links = [
                node_id(_SERVICE_SLUG, namespace, name)
                for name in _ingress_backends(row)
                if (namespace, name) in resources[_SERVICE_SLUG]
            ]
        elif kind.slug == _SERVICE_SLUG:
            selector = _text_map(_object(row, "spec").get("selector"))
            for target in KINDS:
                if not selector or not target.workload:
                    continue
                for (held_in, name), workload in resources[target.slug].items():
                    template = _pod_template(workload, target.resource_type)
                    labels = _text_map(_object(template, "metadata").get("labels"))
                    if held_in == namespace and selector.items() <= labels.items():
                        links.append(node_id(target.slug, namespace, name))
        return sorted(links)[:MAX_LINKS]

    def fetch_resource_tree(self) -> List[ResourceNode]:
        nodes: List[ResourceNode] = []
        for cluster in self.clusters:
            nodes.extend(self._cluster_nodes(cluster))
        return nodes


def _write_ca(certificate: str) -> str:
    handle, path = tempfile.mkstemp(prefix="kubernetes-ca-", suffix=".pem")
    with os.fdopen(handle, "w", encoding="ascii") as file:
        file.write(certificate)
    return path
