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

With ``feature.kubernetes_openshift.enabled`` on, a cluster whose API group
listing names OpenShift's also says what OpenShift adds (ADR 0063): its version
and updates, its operators, machine sets and pools, its routes and installed
operators. Those reads are the only ones that may be missing: a group the
cluster does not serve, or a read the service account is refused, leaves its
fields saying ``Not reported``.

With ``feature.openshift_cluster_manager.enabled`` also on, the source reads
Red Hat's cluster manager for the organisation's Red Hat OpenShift Service on
AWS clusters (``openshift_cluster_manager``). A cluster it lists that was read
here takes the record's fields and says the service; one that was not read
here stands as a cluster of its own. A service account that is not configured
or is refused leaves the clusters saying ``Not reported`` and keeps what Ardoq
holds of the clusters that stand alone.

With ``feature.datadog_observed_connections.enabled`` on and a Datadog
organisation named, each workload also says what the traces of its service show
it called (``datadog_connections``, ADR 0089). Datadog is asked once every
cluster was read; what it does not answer fails nothing here.
"""

import contextlib
import ipaddress
import logging
import os
import re
import tempfile
from dataclasses import dataclass
from typing import (
    Any,
    Callable,
    Dict,
    FrozenSet,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
    Union,
)

import requests

from ardoq_sync.config import Config
from ardoq_sync.connectors import active_placement
from ardoq_sync.connectors import kubernetes_openshift as openshift
from ardoq_sync.connectors import openshift_cluster_manager as cluster_manager
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.datadog_connections import (
    DatadogConnectionReader,
    Workload,
    statement_of,
)
from ardoq_sync.connectors.datadog_organisations import SETTING as DATADOG_SETTING
from ardoq_sync.connectors.datadog_organisations import Organisation, parse_organisations
from ardoq_sync.connectors.estate_reads import PlacementReads
from ardoq_sync.connectors.kubernetes_clusters import SETTING, Cluster, parse_clusters
from ardoq_sync.connectors.kubernetes_nodes import cloud_instance, cluster_fields
from ardoq_sync.csdm import ACTIVE, STOPPED, UNKNOWN
from ardoq_sync.default_registries import ACTIVE_STATE
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.feature_manifest import in_effect
from ardoq_sync.hosting_exposure.rules import (
    ADDRESS_HOST_NAME,
    ADDRESS_INTERNAL,
    ADDRESS_LIMITED,
    ADDRESS_NOT_STATED,
    ADDRESS_PUBLIC,
    SERVICE_ADDRESS_FIELD,
)
from ardoq_sync.models import ResourceNode
from ardoq_sync.openshift_attributes import (
    CLUSTER_MANAGER_RECORD_LEAF,
    MANAGED_CLUSTER_TYPE,
    NOT_REPORTED,
    OPERATOR_TYPE,
    PLATFORM_FIELD,
    RECORD_UNREAD_FIELD,
    ROSA_SERVICE,
    ROUTE_TYPE,
)
from ardoq_sync.utils.dog_tag import DogTag, read_dog_tag, stamp_tag
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.flag_keys import (
    FF_CONNECTOR_KUBERNETES,
    FF_FEATURE_DATADOG_OBSERVED_CONNECTIONS,
    FF_FEATURE_KUBERNETES_CLOUD_LINKS,
    FF_FEATURE_KUBERNETES_OPENSHIFT,
    FF_FEATURE_OPENSHIFT_CLUSTER_MANAGER,
)
from ardoq_sync.utils.identity_names import MAY_BE_TYPE_FIELD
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
# The type of a service that a load balancer outside the cluster stands before,
# and the ranges by which it says that it accepts any source.
LOAD_BALANCER = "LoadBalancer"
ANY_SOURCE = frozenset({"0.0.0.0/0", "::/0"})
ACCEPT_JSON = "application/json"
# The listing as the table the server prints, with each row's metadata and
# nothing else of the object (Kubernetes API concepts, "Receiving resources as
# Tables"). A server that cannot print it answers 406.
ACCEPT_TABLE = "application/json;as=Table;g=meta.k8s.io;v=v1"
TABLE_KIND = "Table"
# The answers that say a read is not there to make or not this reader's to
# make: forbidden, not found, and not printable as a table.
NOT_SERVED = frozenset({403, 404, 406})

DEPTH_CLUSTER = 0
DEPTH_NAMESPACE = 1
DEPTH_RESOURCE = 2

CLUSTER_TYPE = "KubernetesCluster"
# What marks a cluster known from Red Hat's cluster manager alone (ADR 0063).
MANAGED_ID_PREFIX = "kubernetes-rosa:"
MANAGED_NAME_SUFFIX = " (ROSA)"
# Why a cluster's kind is left unread by Red Hat's cluster manager, as the run's
# summary and the line on a cluster's component say it.
MANAGER_NOT_READ = "Red Hat's cluster manager was not read"
RECORD_UNTOLD = (
    "no reading of Red Hat's cluster manager could tell whether a cluster it lists is one read here"
)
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
# The alias OpenShift keeps beside it in every cluster: a name of its own that
# leads to the same service.
API_SERVER_ALIAS = ("default", "openshift")
API_SERVER_HOST = "kubernetes.default.svc.cluster.local"
# On what a hosted control plane keeps in the cluster it serves; those in the
# namespace ``default`` lead to parts of its API server.
HOSTED_CONTROL_PLANE_LABEL = "hypershift.openshift.io/managed"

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
    # As read live; the fault domain is what the documentation names.
    ("oci.oraclecloud.com/node.info.managed", "OKE"),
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
        provider_id = _text(_object(node, "spec").get("providerID"))
        match = _PROVIDER.match(provider_id)
        # Oracle Cloud writes the instance's own ID, with no scheme before it.
        named = match.group(1) if match else next(iter(cloud_instance(provider_id) or ()), "")
        if named:
            providers.add(named)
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
    kind = _text(spec.get("type")) or "ClusterIP"
    fields: Row = {"service_type": kind, "ports": ports or None}
    if kind == LOAD_BALANCER:
        fields[SERVICE_ADDRESS_FIELD] = _service_address(row)
    return fields


def _service_address(row: Mapping[str, Any]) -> str:
    """What the status of a load balancer service states of its address: whether
    the internet can route to it. Neither an address nor a host name is kept."""
    stated = _rows(_object(_object(row, "status"), "loadBalancer"), "ingress")
    if not stated:
        return ADDRESS_NOT_STATED
    routed = [_routed_from_the_internet(item.get("ip")) for item in stated]
    if True in routed:
        accepted = _object(row, "spec").get("loadBalancerSourceRanges")
        named = {_text(item) for item in accepted} if is_json_array(accepted) else set[str]()
        return ADDRESS_LIMITED if named and not named & ANY_SOURCE else ADDRESS_PUBLIC
    if any(_text(item.get("hostname")) for item in stated):
        return ADDRESS_HOST_NAME
    return ADDRESS_INTERNAL if None not in routed else ADDRESS_NOT_STATED


def _routed_from_the_internet(value: object) -> Optional[bool]:
    """Whether an address is one the internet routes to, by the registries of
    addresses set apart; None where ``value`` is no address."""
    try:
        address = ipaddress.ip_address(_text(value))
    except ValueError:
        return None
    # Not every release of Python looks at the IPv4 address inside an IPv6 one.
    mapped = address.ipv4_mapped if isinstance(address, ipaddress.IPv6Address) else None
    return (mapped or address).is_global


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


def _route_fields(row: Mapping[str, Any], _resource_type: str) -> Row:
    return {PLATFORM_FIELD: dict(_object(row, "fields"))}


# An OpenShift route, read only from a cluster that is one (ADR 0063).
ROUTE_KIND = Kind("route", "Route", ROUTE_TYPE, openshift.ROUTES, _route_fields)


class _NotServed(APIError):
    """An optional read the cluster does not serve or the reader may not make."""


@dataclass(frozen=True)
class _Inherited:
    """What a namespace hands to a resource that carries none of its own."""

    tag: DogTag
    owner: str


def _is_the_api_server(key: Tuple[str, str], row: Row) -> bool:
    """Whether a resource is the service of the cluster's own API server,
    OpenShift's alias of it, or one a hosted control plane keeps beside them.
    Another service of the alias's name is a team's."""
    if key == API_SERVER_SERVICE:
        return True
    labels = _object(_object(row, "metadata"), "labels")
    if key[0] == API_SERVER_SERVICE[0] and labels.get(HOSTED_CONTROL_PLANE_LABEL) == "true":
        return True
    spec: object = row.get("spec")
    host: object = spec.get("externalName") if is_json_object(spec) else None
    return key == API_SERVER_ALIAS and host == API_SERVER_HOST


class KubernetesConnector(PlacementReads):
    """Connector for the applications of one or more Kubernetes clusters."""

    def __init__(
        self,
        session: requests.Session,
        clusters: Sequence[Cluster],
        flags: Any = None,
        settings: Optional[EngineSettings] = None,
        manager: Optional[cluster_manager.ClusterManager] = None,
        calls: Optional[DatadogConnectionReader] = None,
    ) -> None:
        super().__init__(source_name=SOURCE_NAME, flags=flags, session=session, settings=settings)
        self.clusters = tuple(clusters)
        # Red Hat's cluster manager, where its service account is configured.
        self._manager = manager
        # Datadog, where it is asked what the workloads call (ADR 0089), and what
        # each workload of this read states of itself.
        self._calls = calls
        self._stated: Dict[str, Workload] = {}
        # requests takes a certificate authority as a file; the certificate is
        # public, and the file is removed when the connector closes.
        self._ca_files: Dict[str, str] = {}
        # The resource types a cluster of this read could not list (ADR 0063).
        self._unread: FrozenSet[str] = frozenset()
        # Of those, the ones Red Hat's cluster manager leaves unread, and why.
        self._causes: Dict[str, str] = {}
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
        # Only with OpenShift read is one address one cluster: a list that ran
        # before the flag is not refused for it (ADR 0063).
        strict = bool(flags.is_enabled(FF_FEATURE_KUBERNETES_OPENSHIFT, default=False))
        clusters = (
            parse_clusters(active.kubernetes_clusters, one_per_address=strict)
            if active.kubernetes_clusters
            else ()
        )
        # Made once the list is known to parse: a list refused would leave the
        # reader's session open with nothing to close it.
        organisations = _datadog_organisations(flags, active, clusters)
        manager = cluster_manager.ClusterManager.create(active) if _manager_wanted(flags) else None
        if not clusters and manager is None:
            # With the cluster manager read, the source may read no cluster itself.
            logging.getLogger(f"{__name__}.KubernetesConnector").warning(
                "%s is not configured - skipping.", SETTING
            )
            return None
        calls: Optional[DatadogConnectionReader] = None
        try:
            if organisations:
                calls = DatadogConnectionReader.create(
                    organisations, active.cloud_connections_window_hours
                )
            http_session = session or create_session_with_retries()
            return cls(
                http_session,
                clusters,
                flags=flags,
                settings=settings,
                manager=manager,
                calls=calls,
            )
        except BaseException:
            for opened in (manager, calls):
                if opened is not None:
                    opened.close()
            raise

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
            if self._calls is not None:
                self._calls.close()
            if self._manager is not None:
                self._manager.close()
        finally:
            super().close()

    # --- Reading -----------------------------------------------------------

    def _get(
        self,
        cluster: Cluster,
        path: str,
        params: Mapping[str, Any],
        what: str,
        accept: str = ACCEPT_JSON,
        optional: bool = False,
    ) -> Row:
        """The JSON object of a 200 answer; anything else fails the source, but
        for an ``optional`` read the cluster does not serve or refuses."""
        verify: Union[bool, str] = self._ca_files.get(cluster.name, True)
        try:
            response = self.session.get(
                f"{cluster.server}{path}",
                params=dict(params),
                headers={"Authorization": f"Bearer {cluster.token}", "Accept": accept},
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
        if optional and response.status_code in NOT_SERVED:
            self._log.warning(
                "Kubernetes %s of %s answered status %s; what it holds is not reported.",
                what,
                cluster.name,
                response.status_code,
            )
            raise _NotServed(f"Kubernetes {what} of {cluster.name} is not served.")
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

    def _paged(
        self,
        cluster: Cluster,
        path: str,
        what: str,
        key: str = "items",
        more: Optional[Mapping[str, str]] = None,
        accept: str = ACCEPT_JSON,
        optional: bool = False,
    ) -> Tuple[Row, List[Row]]:
        """The first page of a listing and every row under ``key``, following
        ``metadata.continue`` to the last page. An API server older than 1.31
        may answer an empty listing with a null ``items``."""
        rows: List[Row] = []
        first: Optional[Row] = None
        query: Dict[str, Any] = {"limit": PAGE_SIZE, **(more or {})}
        for _ in range(MAX_PAGES):
            payload = self._get(cluster, path, query, what, accept, optional)
            first = payload if first is None else first
            page: object = payload.get(key)
            if page is None:
                page = []
            if not is_json_array(page) or not all(is_json_object(row) for row in page):
                raise APIError(f"Kubernetes returned a malformed {what} for {cluster.name}.")
            rows.extend(row for row in page if is_json_object(row))
            token = _text(_object(payload, "metadata").get("continue"))
            if not token:
                return first, rows
            query = {"limit": PAGE_SIZE, **(more or {}), "continue": token}
        raise APIError(f"Kubernetes {what} of {cluster.name} needs more than {MAX_PAGES} pages.")

    def _list(self, cluster: Cluster, path: str, what: str) -> List[Row]:
        """Every item of a listing."""
        return self._paged(cluster, path, what)[1]

    def _table(
        self, cluster: Cluster, path: str, what: str, selector: str, include: str
    ) -> Optional[openshift.Table]:
        """A listing as the table the server prints: its column names and its
        rows, each with its cells and as much of its object as ``include``
        names. None for an answer that is not a table, so that no object the
        server sent whole is read."""
        more = {"includeObject": include, **({"labelSelector": selector} if selector else {})}
        first, rows = self._paged(cluster, path, what, "rows", more, ACCEPT_TABLE, optional=True)
        if first.get("kind") != TABLE_KIND:
            self._log.warning(
                "Kubernetes %s of %s is not a table; what it holds is not reported.",
                what,
                cluster.name,
            )
            return None
        columns = [_text(column.get("name")) for column in _rows(first, "columnDefinitions")]
        return columns, rows

    def _platform_reader(self, cluster: Cluster) -> Optional[openshift.PlatformReader]:
        """How the cluster is asked what it says as an OpenShift cluster (ADR
        0063); None unless that is asked for. Only these reads may be missing."""
        if self._flags is None or not self._flags.is_enabled(
            FF_FEATURE_KUBERNETES_OPENSHIFT, default=False
        ):
            return None

        def get(path: str, what: str) -> Optional[Row]:
            # Whether the cluster is OpenShift at all is no optional read: a
            # refusal fails the source and guesses nothing (ADR 0063).
            try:
                return self._get(cluster, path, {}, what, optional=path != openshift.API_GROUPS)
            except _NotServed:
                return None

        def listing(path: str, what: str) -> Optional[List[Row]]:
            try:
                return self._paged(cluster, path, what, optional=True)[1]
            except _NotServed:
                return None

        def table(path: str, what: str, selector: str, include: str) -> Optional[openshift.Table]:
            try:
                return self._table(cluster, path, what, selector, include)
            except _NotServed:
                return None

        return openshift.PlatformReader(get, listing, table)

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

    def _namespaces(self, cluster: Cluster, platform: bool = False) -> Dict[str, Row]:
        """The namespaces kept; on an OpenShift ``platform`` those it keeps its
        own components in are left out as Kubernetes's own are."""
        skipped = SYSTEM_NAMESPACES | cluster.exclude_namespaces
        kept: Dict[str, Row] = {}
        for row in self._list(cluster, "/api/v1/namespaces", "namespace listing"):
            _, name = self._named(row, "namespaces", cluster)
            labels = _object(_object(row, "metadata"), "labels")
            if name not in skipped and not (
                platform and openshift.is_platform_namespace(name, labels)
            ):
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
                if key[0] in namespaces and not _is_the_api_server(key, row):
                    held.setdefault(key, row)
            found[kind.slug] = dict(sorted(held.items()))
        return found

    def _cluster_nodes(self, cluster: Cluster) -> List[ResourceNode]:
        placement = self.placement_on()
        version = self._get(cluster, "/version", {}, "version")
        machines = self._list(cluster, "/api/v1/nodes", "node listing")
        facts = cluster_facts(version, machines)
        reader = self._platform_reader(cluster)
        platform = (
            openshift.read_platform(reader, cluster.exclude_namespaces, cluster.name)
            if reader is not None
            else None
        )
        if platform is not None:
            facts["distribution"] = openshift.DISTRIBUTION_OPENSHIFT
            facts[PLATFORM_FIELD] = platform.cluster
            self._unread |= platform.unread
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
        namespaces = self._namespaces(cluster, platform is not None)
        inherited: Dict[str, _Inherited] = {}
        for name, row in namespaces.items():
            project = openshift.project_fields(_object(row, "metadata")) if platform else {}
            extra: Row = {PLATFORM_FIELD: project} if project else {}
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
        kinds = KINDS
        if platform is not None and reader is not None:
            kinds = (*KINDS, ROUTE_KIND)
            listed = (
                openshift.read_routes(reader, list(namespaces)) if platform.serves_routes else []
            )
            if listed is None:
                # Served and not read: what Ardoq holds of them is kept. The
                # read that was refused has said so, once.
                self._unread |= {ROUTE_TYPE}
            routes: Dict[Tuple[str, str], Row] = {}
            for row in listed or ():
                metadata = _object(row, "metadata")
                routes.setdefault((metadata["namespace"], metadata["name"]), row)
            resources[ROUTE_KIND.slug] = dict(sorted(routes.items()))
            nodes.extend(
                self._node(
                    f"{root}-operator-{operator['namespace']}/{operator['name']}",
                    f"{cluster.name}/{operator['namespace']}/{operator['name']} (Operator)",
                    DEPTH_NAMESPACE,
                    OPERATOR_TYPE,
                    root,
                    {"namespace": operator["namespace"], PLATFORM_FIELD: operator["fields"]},
                )
                for operator in platform.operators
            )

        def node_id(slug: str, namespace: str, name: str) -> str:
            return f"{root}-{slug}-{namespace}/{name}"

        for kind in kinds:
            for (namespace, name), row in resources[kind.slug].items():
                extra = {"namespace": namespace, **kind.fields(row, kind.resource_type)}
                tag = self._stamp(extra, _object(row, "metadata"), inherited[namespace]).tag
                if kind.workload and self._calls is not None:
                    self._state_service(
                        node_id(kind.slug, namespace, name), cluster, row, kind, tag
                    )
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

    def _state_service(
        self, record_id: str, cluster: Cluster, row: Mapping[str, Any], kind: Kind, tag: DogTag
    ) -> None:
        """Keeps what a workload states of itself for Datadog (ADR 0089): its own
        labels, those of its pod template and two variables of its containers."""
        template = _pod_template(row, kind.resource_type)
        labels = [_object(held, "metadata").get("labels") for held in (row, template)]
        containers = _rows(_object(template, "spec"), "containers")
        self._stated[record_id] = Workload(
            record_id, cluster.name, tag.apm, statement_of(labels, containers)
        )

    def _links(
        self,
        kind: Kind,
        namespace: str,
        row: Mapping[str, Any],
        resources: Mapping[str, Mapping[Tuple[str, str], Row]],
        node_id: Callable[[str, str, str], str],
    ) -> List[str]:
        """The workloads a Service's selector picks, or the Services an Ingress
        or a route sends traffic to, in its own namespace."""
        links: List[str] = []
        if kind.slug == ROUTE_KIND.slug:
            held: object = row.get("services")
            links = [
                node_id(_SERVICE_SLUG, namespace, name)
                for name in (held if is_json_array(held) else ())
                if isinstance(name, str) and (namespace, name) in resources[_SERVICE_SLUG]
            ]
        elif kind.slug == _INGRESS_SLUG:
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

    def _managed_clusters(self, nodes: Sequence[ResourceNode]) -> List[ResourceNode]:
        """Says on each OpenShift cluster read here what Red Hat's cluster
        manager holds of it, and returns the clusters it lists that were not
        read here (ADR 0063)."""
        read: List[Tuple[str, Row]] = []
        own: List[Tuple[ResourceNode, Row]] = []
        for node in nodes:
            held: object = node.extra_fields.get(PLATFORM_FIELD)
            if node.resource_type == CLUSTER_TYPE and is_json_object(held):
                read.append((_text(node.extra_fields.get("server")), held))
                own.append((node, held))
        listed = self._manager.read() if self._manager is not None else None
        if listed is None:
            # Not read: nothing is known of any cluster, and those Ardoq holds
            # from the cluster manager alone are kept.
            for node, platform in own:
                platform[CLUSTER_MANAGER_RECORD_LEAF] = NOT_REPORTED
                self._untold(node)
            unread = {MANAGED_CLUSTER_TYPE}
            if self._manager is not None:
                # A cluster read with a record may have left the list: Red Hat
                # may still hold it, under the name it gives it, and its
                # component is kept until a reading says.
                unread.add(CLUSTER_TYPE)
            self._unread_because(unread, MANAGER_NOT_READ)
            return []
        standing_alone = cluster_manager.join(read, listed)
        for node, platform in own:
            record = platform.get(CLUSTER_MANAGER_RECORD_LEAF)
            if record == cluster_manager.RECORD_FOUND:
                # The key the same cluster carries when it stands alone, so that
                # Ardoq renames its component and makes no second one.
                node.description = cluster_manager.component_key(
                    node.description, _text(platform.get("rosa_cluster_manager_id"))
                )
            elif record == NOT_REPORTED:
                self._untold(node)
        undecided = sum(1 for alone in standing_alone if alone.undecided)
        if undecided:
            # Each may be a cluster read here that reports no ID this run, and
            # be held in Ardoq under that cluster's name: none is made or
            # removed, nor is a component one of them may have left behind.
            self._unread_because({MANAGED_CLUSTER_TYPE, CLUSTER_TYPE}, RECORD_UNTOLD)
            self._log.warning(
                "%d cluster(s) Red Hat's cluster manager lists may each be a cluster "
                "read here that reports no ID this run; none of them is made or removed "
                "this run, nor is a cluster that is gone.",
                undecided,
            )
        found: List[ResourceNode] = []
        for alone in standing_alone:
            if alone.undecided:
                continue
            node = self._node(
                # Neither can be a configured cluster's: its name holds lower-case
                # letters, digits and hyphens, and its ID follows from its name.
                f"{MANAGED_ID_PREFIX}{alone.manager_id}",
                f"{alone.name or alone.manager_id}{MANAGED_NAME_SUFFIX}",
                DEPTH_CLUSTER,
                MANAGED_CLUSTER_TYPE,
                None,
                {
                    "server": alone.server,
                    "region": alone.region,
                    "distribution": openshift.DISTRIBUTION_OPENSHIFT,
                    PLATFORM_FIELD: {
                        "cluster_id": alone.external_id or NOT_REPORTED,
                        "managed_service": ROSA_SERVICE,
                        CLUSTER_MANAGER_RECORD_LEAF: cluster_manager.RECORD_FOUND,
                        **alone.fields,
                    },
                },
            )
            if not alone.contested:
                # A record two clusters claim may be either of them: it is not
                # known to be the component one of them held, and takes none.
                node.description = cluster_manager.component_key("", alone.manager_id)
            found.append(node)
        return found

    def _unread_because(self, kinds: Set[str], cause: str) -> None:
        """Names ``kinds`` unread, because of what ``cause`` says was not read."""
        self._unread |= kinds
        self._causes.update(dict.fromkeys(kinds, cause))

    def _untold(self, node: ResourceNode) -> None:
        """Marks a cluster whose record no reading made this run can say: the
        fields its record fills keep what Ardoq holds, and where the reading was
        asked for, the cluster may be one Ardoq holds from the cluster manager
        alone, under the name Red Hat gives it, so it is not made a second
        component there, and its component keeps the key it carries."""
        node.extra_fields[RECORD_UNREAD_FIELD] = True
        if self._manager is not None:
            node.extra_fields[MAY_BE_TYPE_FIELD] = MANAGED_CLUSTER_TYPE

    def fetch_resource_tree(self) -> List[ResourceNode]:
        nodes: List[ResourceNode] = []
        self._unread = frozenset()
        self._causes = {}
        self._stated = {}
        for cluster in self.clusters:
            nodes.extend(self._cluster_nodes(cluster))
        if self._calls is not None:
            calls = self._calls.fields(list(self._stated.values()))
            for node in nodes:
                node.extra_fields.update(calls.get(node.id, {}))
        if _manager_wanted(self._flags):
            nodes.extend(self._managed_clusters(nodes))
        # What one cluster could not list is kept in Ardoq for every cluster:
        # the listing may hold what the workspace already shows.
        self._state(unread_resource_types=self._unread, unread_causes=dict(self._causes))
        return nodes


def _manager_wanted(flags: Any) -> bool:
    """Red Hat's cluster manager is read only where OpenShift is."""
    return flags is not None and in_effect(flags, FF_FEATURE_OPENSHIFT_CLUSTER_MANAGER)


def _datadog_organisations(
    flags: Any, settings: EngineSettings, clusters: Sequence[Cluster]
) -> Tuple[Organisation, ...]:
    """The Datadog organisations to ask, none with the reading off or without
    its setting. A setting that is refused stops the run (ADR 0089)."""
    if not flags.is_enabled(FF_FEATURE_DATADOG_OBSERVED_CONNECTIONS, default=False):
        return ()
    if not settings.datadog_organisations:
        logging.getLogger(__name__).warning(
            "The calls Datadog observed are asked for and %s is not configured: none is read.",
            DATADOG_SETTING,
        )
        return ()
    return parse_organisations(
        settings.datadog_organisations, [cluster.name for cluster in clusters]
    )


def _write_ca(certificate: str) -> str:
    handle, path = tempfile.mkstemp(prefix="kubernetes-ca-", suffix=".pem")
    with os.fdopen(handle, "w", encoding="ascii") as file:
        file.write(certificate)
    return path
