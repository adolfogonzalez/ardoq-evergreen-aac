"""What an OpenShift cluster says of itself beyond the Kubernetes API (ADR 0063).

OpenShift Container Platform, Azure Red Hat OpenShift and Red Hat OpenShift
Service on AWS serve the same API groups on top of Kubernetes, so the
Kubernetes connector reads them with the token it already holds. A cluster is
OpenShift when its API group listing names ``config.openshift.io``; no other
cluster is asked anything more.

Every shape here is the one Red Hat's API reference documents, and the one an
Azure Red Hat OpenShift 4.20 cluster answered with. What is read:

- the cluster's version, channel, available updates and the newest of its
  update history (``ClusterVersion``);
- its platform, infrastructure name and topologies (``Infrastructure``);
- which cluster operators are degraded or unavailable (``ClusterOperator``);
- its machine sets and machine config pools, where it has them: a cluster with
  a hosted control plane has neither, and says so;
- the registries images may come from (``Image`` of ``config.openshift.io``);
- its routes, and the operators Operator Lifecycle Manager installed.

Three objects are never asked for whole, because the object carries a secret
or is too large to be worth it. A route's ``spec.tls.key`` is a private key,
and a route someone applied from a file repeats the whole of itself, key
included, in an annotation of its metadata. So routes are read as the table the
server prints (name, host, path, services and termination), one namespace at a
time so that the namespace need not be read from the route, and without any
object in a row: neither the route nor its metadata reaches this process. A
cluster service version is hundreds of kilobytes and copied into every
namespace, so it is read as a table too, with each row's metadata and without
its copies. The image registry operator's own configuration holds
``spec.httpSecret`` and is not read at all: the registry's state is its
cluster operator's.

A subscription has no table that would do: the columns its definition prints
are its package, source and channel, without the version it installed, its
approval or its state, which are what tie it to a cluster service version. So
subscriptions are listed whole, and a subscription's ``spec.config`` may hold
environment variables someone wrote a credential into. Those cross the
network and are in this process's memory for the length of the read; nothing
of ``spec.config`` is read into a field, a log line or an error, and a custom
resource offers no field selector that would leave it out.

The listing of API groups must be answered, for it says whether the cluster
is OpenShift at all. Beyond it, a group the cluster does not serve, and a
read the reader is refused, leave
their fields saying ``Not reported``; the rest of the cluster is read as
before. A listing of routes or of subscriptions that its group serves and
that was not read is named, so that the components Ardoq holds for them are
kept and not taken for gone.

Everything a cluster reports is a claim: every text is kept printable, bounded
and never one a spreadsheet would run as a formula.
"""

import logging
import re
from dataclasses import dataclass
from typing import Any, Callable, Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple

from ardoq_sync.connectors.kubernetes_nodes import MAX_FIELD_TEXT, safe_text, safe_words
from ardoq_sync.openshift_attributes import (
    NONE,
    NOT_REPORTED,
    OPERATOR_TYPE,
)
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.numbers import ascii_int
from ardoq_sync.utils.security import sanitize_for_log
from ardoq_sync.utils.text import entries_within

Row = Dict[str, Any]
# The names of a table's columns, and its rows.
Table = Tuple[Sequence[str], Sequence[Mapping[str, Any]]]

DISTRIBUTION_OPENSHIFT = "OpenShift"

API_GROUPS = "/apis"
CONFIG_GROUP = "config.openshift.io"
ROUTE_GROUP = "route.openshift.io"
OLM_GROUP = "operators.coreos.com"
MACHINE_GROUP = "machine.openshift.io"
MACHINE_CONFIG_GROUP = "machineconfiguration.openshift.io"

CLUSTER_VERSIONS = "/apis/config.openshift.io/v1/clusterversions"
INFRASTRUCTURES = "/apis/config.openshift.io/v1/infrastructures"
CLUSTER_OPERATORS = "/apis/config.openshift.io/v1/clusteroperators"
IMAGE_CONFIGS = "/apis/config.openshift.io/v1/images"
ROUTES = "/apis/route.openshift.io/v1/routes"
# Routes are listed a namespace at a time (see the module's note on routes).
NAMESPACED_ROUTES = "/apis/route.openshift.io/v1/namespaces/{namespace}/routes"
# What of each row's object a table carries: nothing, or its metadata.
INCLUDE_NONE = "None"
INCLUDE_METADATA = "Metadata"
SUBSCRIPTIONS = "/apis/operators.coreos.com/v1alpha1/subscriptions"
CLUSTER_SERVICE_VERSIONS = "/apis/operators.coreos.com/v1alpha1/clusterserviceversions"
MACHINE_SETS = "/apis/machine.openshift.io/v1beta1/machinesets"
MACHINE_CONFIG_POOLS = "/apis/machineconfiguration.openshift.io/v1/machineconfigpools"

# The names the one object of each kind has.
VERSION_NAME = "version"
CLUSTER_NAME = "cluster"
REGISTRY_OPERATOR = "image-registry"

# Operator Lifecycle Manager copies a cluster service version into every
# namespace its operator watches and labels each copy with where it came from.
COPIED_LABEL = "olm.copiedFrom"
ORIGINALS_ONLY = "!" + COPIED_LABEL
# The server the lifecycle manager lists packages with is a cluster service
# version of its own on every cluster: a part of OpenShift, installed by nobody.
OLM_ITSELF = ("openshift-operator-lifecycle-manager", "packageserver")

# A project's own annotations on the namespace it is.
DISPLAY_NAME_ANNOTATION = "openshift.io/display-name"
REQUESTER_ANNOTATION = "openshift.io/requester"
# The projects OpenShift keeps its own components in.
PLATFORM_NAMESPACE = "openshift"
PLATFORM_NAMESPACE_PREFIX = "openshift-"
# What Red Hat keeps of its own on a cluster it manages, by the names of its
# documentation, and the label on the namespaces its fleet agent makes, one of
# which is named after the cluster.
MANAGED_NAMESPACES = frozenset(
    {"dedicated-admin", "open-cluster-management-agent", "open-cluster-management-agent-addon"}
)
FLEET_AGENT_LABEL = "open-cluster-management.io/created-by-klusterlet"

TOPOLOGY_EXTERNAL = "External"
YES = "Yes"
NO = "No"
UNKNOWN = "Unknown"
NOT_SET = "Not set"
HEALTHY = "Healthy"
DEGRADED = "Degraded"
AVAILABLE = "Available"
UNAVAILABLE = "Unavailable"
NOT_INSTALLED = "Not installed"
HOSTED = "Hosted control plane"
ADMITTED = "Admitted"
PARTLY_REJECTED = "Partly rejected"
MANAGED_NOT_CONFIRMED = "Not confirmed"

MAX_HISTORY = 5
MAX_ROUTE_SERVICES = 4
MAX_OPERATORS = 500
# A joined text leaves room in its field to say that it was cut short.
MAX_JOINED_TEXT = MAX_FIELD_TEXT - 40
TRUNCATED = "truncated"
# Routes are asked for in at most this many namespaces; beyond it they are
# reported unread, never in part.
MAX_ROUTE_NAMESPACES = 2000

TERMINATIONS = frozenset({"edge", "passthrough", "reencrypt"})
INSECURE_POLICIES = frozenset({"Allow", "Redirect", "None"})
# What the route printer writes where a route sets a policy for insecure
# traffic and no termination.
DEFAULT_TERMINATION = "default"
# Where each provider's machine specification names the size of a machine.
INSTANCE_TYPE_KEYS: Tuple[str, ...] = ("instanceType", "vmSize", "machineType")

_HOST = re.compile(
    r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)
_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_WEIGHT = re.compile(r"\([0-9]{1,3}%\)$")
_NUMBER = re.compile(r"[0-9]+")

_VERSION_LEAVES = (
    "version",
    "channel",
    "update_available",
    "latest_update",
    "update_history",
    "cluster_id",
)
_INFRASTRUCTURE_LEAVES = (
    "infrastructure_platform",
    "infrastructure_name",
    "control_plane_topology",
    "infrastructure_topology",
)
_OPERATOR_LEAVES = (
    "operator_health",
    "operators_degraded",
    "operators_unavailable",
    "image_registry_state",
)
_IMAGE_LEAVES = (
    "registry_internal_hostname",
    "registry_external_hostnames",
    "registries_allowed",
    "registries_blocked",
    "registries_insecure",
)


@dataclass(frozen=True)
class PlatformReader:
    """How one cluster is read: an object, a listing, and a listing as the
    table the server prints, for a label selector and with what of each row's
    object is wanted. Each answers None where the cluster does not serve the
    address or the reader may not read it."""

    get: Callable[[str, str], Optional[Row]]
    listing: Callable[[str, str], Optional[List[Row]]]
    table: Callable[[str, str, str, str], Optional[Table]]


@dataclass(frozen=True)
class Platform:
    """What an OpenShift cluster said: the cluster's own fields, its installed
    operators as rows the connector makes nodes of, whether it serves routes,
    and the resource types whose listing was refused."""

    cluster: Row
    operators: Tuple[Row, ...]
    unread: FrozenSet[str]
    serves_routes: bool = False


def _object(container: object, key: str) -> Row:
    held: object = container.get(key) if is_json_object(container) else None
    return held if is_json_object(held) else {}


def _rows(container: object, key: str) -> List[Row]:
    held: object = container.get(key) if is_json_object(container) else None
    return [row for row in held if is_json_object(row)] if is_json_array(held) else []


def _texts(container: object, key: str) -> List[str]:
    held: object = container.get(key) if is_json_object(container) else None
    found = [safe_text(item) for item in held] if is_json_array(held) else []
    return sorted({text for text in found if text})


def _count(value: object) -> int:
    return max(value, 0) if type(value) is int else 0


def _name(row: Mapping[str, Any]) -> str:
    return safe_text(_object(row, "metadata").get("name"))


def _joined(values: Sequence[str]) -> str:
    """The values as one text, in order, whole, and as many as fit a field.
    Where not all fit, the text says how many of them it holds: a list of
    registries or of degraded operators that stops short reads as complete."""
    kept: List[str] = []
    length = 0
    for value in values:
        length += len(value) + (2 if kept else 0)
        if length > MAX_JOINED_TEXT:
            break
        kept.append(value)
    text = ", ".join(kept)
    if len(kept) < len(values):
        return f"{text} ({TRUNCATED}: {len(kept)} of {len(values)})".lstrip()
    return text


def _all(leaves: Sequence[str], value: str) -> Row:
    return dict.fromkeys(leaves, value)


def _singleton(listed: Optional[Sequence[Mapping[str, Any]]], name: str) -> Optional[Row]:
    """The object called ``name``, or the only one listed; None when the listing
    was not read or holds neither."""
    if listed is None:
        return None
    named = [dict(row) for row in listed if _name(row) == name]
    if named:
        return named[0]
    return dict(listed[0]) if len(listed) == 1 else None


def _conditions(status: Mapping[str, Any]) -> Dict[str, str]:
    """Each condition's status by its type."""
    return {
        kind: safe_text(row.get("status"))
        for row in _rows(status, "conditions")
        if (kind := safe_text(row.get("type")))
    }


def served_groups(payload: Optional[Mapping[str, Any]]) -> FrozenSet[str]:
    """The API groups an ``APIGroupList`` names."""
    return frozenset(
        name for group in _rows(payload, "groups") if (name := safe_text(group.get("name")))
    )


def is_platform_namespace(name: str, labels: Mapping[str, object]) -> bool:
    """Whether a namespace is one OpenShift, or Red Hat where it manages the
    cluster, keeps its own components in."""
    return (
        name == PLATFORM_NAMESPACE
        or name.startswith(PLATFORM_NAMESPACE_PREFIX)
        or name in MANAGED_NAMESPACES
        or FLEET_AGENT_LABEL in labels
    )


def project_fields(metadata: Mapping[str, Any]) -> Row:
    """What a project adds to its namespace: the name it is shown by and who
    asked for it. Empty where the namespace carries neither."""
    annotations = _object(metadata, "annotations")
    found = {
        "project_display_name": safe_words(annotations.get(DISPLAY_NAME_ANNOTATION)),
        "project_requester": safe_text(annotations.get(REQUESTER_ANNOTATION)),
    }
    return {key: value for key, value in found.items() if value}


def _version_rank(version: str) -> Tuple[Tuple[int, ...], int, str]:
    """Orders versions by their numbers, a release above its candidates. A
    version one of whose numbers is longer than a number is read from has none,
    and is ordered below every version that has."""
    core, _, _ = version.partition("-")
    numbers = [ascii_int(part) for part in _NUMBER.findall(core)[:3]]
    known = tuple(number for number in numbers if number is not None)
    return known if len(known) == len(numbers) else (), 0 if "-" in version else 1, version


def version_fields(listed: Optional[Sequence[Mapping[str, Any]]]) -> Row:
    """The version the cluster runs, its channel, whether an update is
    recommended and the newest of them, and its latest updates, newest first."""
    found = _singleton(listed, VERSION_NAME)
    if found is None:
        return _all(_VERSION_LEAVES, NOT_REPORTED)
    spec, status = _object(found, "spec"), _object(found, "status")
    updates = sorted(
        {
            text
            for row in _rows(status, "availableUpdates")
            if (text := safe_text(row.get("version")))
        },
        key=_version_rank,
    )
    # An empty list means "none" only when the update service answered.
    retrieved = _conditions(status).get("RetrievedUpdates") == "True"
    history = [
        " ".join(
            part
            for part in (
                safe_text(row.get("version")),
                safe_text(row.get("state")),
                safe_text(row.get("startedTime"))[:10],
            )
            if part
        )
        for row in _rows(status, "history")[:MAX_HISTORY]
    ]
    return {
        "version": safe_text(_object(status, "desired").get("version")) or NOT_REPORTED,
        "channel": safe_text(spec.get("channel")) or NOT_SET,
        "update_available": YES if updates else NO if retrieved else UNKNOWN,
        # None only where the update service said so: unanswered, it is not known.
        "latest_update": updates[-1] if updates else NONE if retrieved else UNKNOWN,
        "update_history": _history_text([part for part in history if part]),
        "cluster_id": safe_text(spec.get("clusterID")) or NOT_REPORTED,
    }


def _history_text(updates: Sequence[str]) -> str:
    """The updates as one text, each whole: where not all fit, as many as do
    and how many of them that is (ADR 0067)."""
    kept = entries_within(updates, MAX_FIELD_TEXT, "; ")
    text = "; ".join(kept)
    if len(kept) < len(updates):
        return f"{text} ({TRUNCATED}: {len(kept)} of {len(updates)})"
    return text or NONE


def infrastructure_fields(listed: Optional[Sequence[Mapping[str, Any]]]) -> Row:
    """The platform the cluster runs on, the name its infrastructure carries and
    how its control plane and its other services are laid out."""
    found = _singleton(listed, CLUSTER_NAME)
    if found is None:
        return _all(_INFRASTRUCTURE_LEAVES, NOT_REPORTED)
    status = _object(found, "status")
    platform = safe_text(_object(status, "platformStatus").get("type")) or safe_text(
        status.get("platform")
    )
    return {
        "infrastructure_platform": platform or NOT_REPORTED,
        "infrastructure_name": safe_text(status.get("infrastructureName")) or NOT_REPORTED,
        "control_plane_topology": safe_text(status.get("controlPlaneTopology")) or NOT_REPORTED,
        "infrastructure_topology": safe_text(status.get("infrastructureTopology")) or NOT_REPORTED,
    }


def operator_fields(listed: Optional[Sequence[Mapping[str, Any]]]) -> Row:
    """How many cluster operators there are, which report ``Degraded`` and
    which report they are not ``Available``, and the image registry's own."""
    if listed is None:
        return _all(_OPERATOR_LEAVES, NOT_REPORTED)
    degraded: List[str] = []
    unavailable: List[str] = []
    registry = NOT_INSTALLED
    for row in listed:
        name = _name(row)
        conditions = _conditions(_object(row, "status"))
        is_degraded = conditions.get("Degraded") == "True"
        is_unavailable = conditions.get("Available") == "False"
        if name and is_degraded:
            degraded.append(name)
        if name and is_unavailable:
            unavailable.append(name)
        if name == REGISTRY_OPERATOR:
            registry = UNAVAILABLE if is_unavailable else DEGRADED if is_degraded else AVAILABLE
    return {
        "operator_health": DEGRADED if degraded or unavailable else HEALTHY,
        "operators_total": len(listed),
        "operators_degraded": _joined(sorted(set(degraded))) or NONE,
        "operators_unavailable": _joined(sorted(set(unavailable))) or NONE,
        "image_registry_state": registry,
    }


def _instance_type(machine_set: Mapping[str, Any]) -> str:
    template = _object(_object(machine_set, "spec"), "template")
    value = _object(_object(_object(template, "spec"), "providerSpec"), "value")
    return next((text for key in INSTANCE_TYPE_KEYS if (text := safe_text(value.get(key)))), "")


def machine_set_fields(listed: Optional[Sequence[Mapping[str, Any]]], hosted: bool) -> Row:
    """Each machine set with the machines it has ready, those it wants and their
    size, and the totals. A machine set that names no count wants one."""
    if listed is None:
        return {"machine_sets": HOSTED if hosted else NOT_REPORTED}
    parts: List[str] = []
    desired = ready = 0
    for row in sorted(listed, key=_name):
        spec = _object(row, "spec")
        wanted = _count(spec.get("replicas")) if "replicas" in spec else 1
        have = _count(_object(row, "status").get("readyReplicas"))
        desired += wanted
        ready += have
        size = _instance_type(row)
        parts.append(f"{_name(row)}: {have}/{wanted}" + (f" {size}" if size else ""))
    return {
        "machine_sets": _joined(parts) or NONE,
        "machines_desired": desired,
        "machines_ready": ready,
    }


def machine_config_pool_fields(listed: Optional[Sequence[Mapping[str, Any]]], hosted: bool) -> Row:
    """Each pool with how many of its machines are ready, updated and degraded,
    and the pools that hold a degraded machine."""
    if listed is None:
        text = HOSTED if hosted else NOT_REPORTED
        return {"machine_config_pools": text, "machine_config_pools_degraded": text}
    parts: List[str] = []
    bad: List[str] = []
    for row in sorted(listed, key=_name):
        status = _object(row, "status")
        degraded = _count(status.get("degradedMachineCount"))
        parts.append(
            f"{_name(row)}: {_count(status.get('machineCount'))} machines, "
            f"{_count(status.get('readyMachineCount'))} ready, "
            f"{_count(status.get('updatedMachineCount'))} updated, {degraded} degraded"
        )
        if degraded and _name(row):
            bad.append(_name(row))
    return {
        "machine_config_pools": _joined(parts) or NONE,
        "machine_config_pools_degraded": _joined(bad) or NONE,
    }


def image_fields(listed: Optional[Sequence[Mapping[str, Any]]]) -> Row:
    """The registry's own host names and the registries images may, may not and
    may insecurely come from."""
    found = _singleton(listed, CLUSTER_NAME)
    if found is None:
        return _all(_IMAGE_LEAVES, NOT_REPORTED)
    spec, status = _object(found, "spec"), _object(found, "status")
    sources = _object(spec, "registrySources")
    external = sorted(
        {*_texts(spec, "externalRegistryHostnames"), *_texts(status, "externalRegistryHostnames")}
    )
    return {
        "registry_internal_hostname": safe_text(status.get("internalRegistryHostname")) or NONE,
        "registry_external_hostnames": _joined(external) or NONE,
        "registries_allowed": _joined(_texts(sources, "allowedRegistries")) or NONE,
        "registries_blocked": _joined(_texts(sources, "blockedRegistries")) or NONE,
        "registries_insecure": _joined(_texts(sources, "insecureRegistries")) or NONE,
    }


def _cells(table: Table, wanted: Sequence[str]) -> Optional[List[Tuple[Row, Dict[str, str]]]]:
    """Each row's metadata with its cells by column name; None when the table
    lacks one of the ``wanted`` columns. Nothing of a row but its cells and its
    object's metadata is looked at."""
    columns, rows = table
    if any(name not in columns for name in wanted):
        return None
    found: List[Tuple[Row, Dict[str, str]]] = []
    for row in rows:
        held: object = row.get("cells")
        cells = held if is_json_array(held) else []
        by_name = {
            name: cell.strip()
            for name, cell in zip(columns, cells, strict=False)
            if name in wanted and isinstance(cell, str)
        }
        found.append((_object(_object(row, "object"), "metadata"), by_name))
    return found


def _host_and_admission(cell: str) -> Tuple[str, str]:
    """The host a route is exposed under and whether its routers admitted it,
    from what the route printer writes: the host, the host and how many more
    routers admitted or rejected it, ``Pending``, or the reason every router
    gave for refusing it."""
    head, separator, tail = cell.partition(" ... ")
    if separator and _HOST.fullmatch(head):
        return head, PARTLY_REJECTED if tail.endswith("rejected") else ADMITTED
    if _HOST.fullmatch(cell):
        return cell, ADMITTED
    return "", safe_text(cell) or NOT_REPORTED


def _termination(cell: str) -> Tuple[str, str]:
    """How a route ends TLS and what it does with insecure traffic, from the
    printer's ``termination/policy``. A route with no TLS says ``None``."""
    kind, _, policy = cell.partition("/")
    if kind in TERMINATIONS:
        termination = kind
    else:
        termination = NONE if kind in ("", DEFAULT_TERMINATION) else NOT_REPORTED
    if policy in INSECURE_POLICIES:
        return termination, policy
    return termination, NONE if not policy else NOT_REPORTED


def _services(cell: str) -> Tuple[List[str], int]:
    """The services a route sends traffic to, without the share each takes:
    those kept, and how many there are."""
    names = {_WEIGHT.sub("", part.strip()) for part in cell.split(",")}
    found = sorted(name for name in names if _LABEL.fullmatch(name))
    return found[:MAX_ROUTE_SERVICES], len(found)


ROUTE_COLUMNS: Tuple[str, ...] = ("Name", "Host/Port", "Path", "Services", "Termination")


def route_rows(table: Optional[Table], namespace: str) -> Optional[List[Row]]:
    """Each route of ``namespace`` as the name and namespace it has, the fields
    a node carries and the services it targets; None when the routes were not
    read or the table is not the route printer's. Only the cells are read: a
    row's object, should the server send one, is not looked at."""
    cells = _cells(table, ROUTE_COLUMNS) if table is not None else None
    if cells is None:
        return None
    routes: List[Row] = []
    for _, by_name in cells:
        name = by_name.get("Name", "")
        if not _HOST.fullmatch(name):
            # A row that names no route is no route.
            continue
        host, admission = _host_and_admission(by_name.get("Host/Port", ""))
        termination, insecure = _termination(by_name.get("Termination", ""))
        services, targeted = _services(by_name.get("Services", ""))
        said = ", ".join(services)
        if targeted > len(services):
            said = f"{said} ({TRUNCATED}: {len(services)} of {targeted})"
        fields: Row = {
            "route_host": host,
            "route_path": safe_text(by_name.get("Path", "")),
            "route_tls_termination": termination,
            "route_insecure_traffic": insecure,
            "route_services": said,
            "route_admission": admission,
        }
        routes.append(
            {
                "metadata": {"name": name, "namespace": namespace},
                "fields": {key: value for key, value in fields.items() if value},
                "services": services,
            }
        )
    return routes


def read_routes(reader: PlatformReader, namespaces: Sequence[str]) -> Optional[List[Row]]:
    """The routes of ``namespaces``, each asked for by itself as a table with no
    object in its rows; None when any of them was not read, so that routes are
    whole or unread and never in part."""
    names = sorted(name for name in namespaces if _LABEL.fullmatch(name))
    if len(names) > MAX_ROUTE_NAMESPACES:
        logging.getLogger(__name__).warning(
            "A cluster has %d namespaces, more than the %d routes are read of; "
            "its routes are not read and those Ardoq holds are kept.",
            len(names),
            MAX_ROUTE_NAMESPACES,
        )
        return None
    routes: List[Row] = []
    for name in names:
        path = NAMESPACED_ROUTES.format(namespace=name)
        found = route_rows(reader.table(path, "route listing", "", INCLUDE_NONE), name)
        if found is None:
            return None
        routes.extend(found)
    return routes


CSV_COLUMNS: Tuple[str, ...] = ("Display", "Version", "Phase")


def _installed_versions(table: Optional[Table]) -> Optional[Dict[Tuple[str, str], Row]]:
    """Each cluster service version that is no copy, by namespace and name, with
    the name it is shown by, its version and its phase."""
    cells = _cells(table, CSV_COLUMNS) if table is not None else None
    if cells is None:
        return None
    found: Dict[Tuple[str, str], Row] = {}
    for metadata, by_name in cells:
        key = (safe_text(metadata.get("namespace")), safe_text(metadata.get("name")))
        if COPIED_LABEL in _object(metadata, "labels") or not all(key):
            continue
        found.setdefault(
            key,
            {
                "operator_display_name": safe_words(by_name.get("Display", "")),
                "operator_version": safe_text(by_name.get("Version", "")),
                "operator_phase": safe_text(by_name.get("Phase", "")),
            },
        )
    return found


def _operator(namespace: str, name: str, fields: Row) -> Row:
    return {
        "namespace": namespace,
        "name": name,
        "fields": {key: value for key, value in fields.items() if value},
    }


def _unversioned(name: str, version: str) -> str:
    """A cluster service version's name without the version it ends in
    (``etcdoperator.v0.9.4`` is ``etcdoperator``): what stays the same from
    one upgrade to the next, so that an operator installed without a
    subscription is one component through its upgrades."""
    for ending in (f".v{version}", f".{version}", f"-v{version}", f"-{version}"):
        if version and name.endswith(ending) and len(name) > len(ending):
            return name[: -len(ending)]
    return name


def operator_rows(
    subscriptions: Optional[Sequence[Mapping[str, Any]]],
    versions: Optional[Table],
    excluded: FrozenSet[str] = frozenset(),
) -> Tuple[List[Row], int]:
    """Each installed operator: every subscription with the cluster service
    version it installed, then every cluster service version no subscription
    names, but the lifecycle manager's own. In namespace and name order, and
    bounded; with how many there are before the bound. An operator of a
    namespace of ``excluded`` is left out. With the subscriptions not read
    (None) the operators are those of the versions alone."""
    installed = _installed_versions(versions)
    unknown = _all(("operator_display_name", "operator_version", "operator_phase"), NOT_REPORTED)
    named: set[Tuple[str, str]] = set()
    operators: Dict[Tuple[str, str], Row] = {}
    for row in subscriptions or ():
        metadata, spec, status = (
            _object(row, "metadata"),
            _object(row, "spec"),
            _object(row, "status"),
        )
        namespace, name = safe_text(metadata.get("namespace")), safe_text(metadata.get("name"))
        if not namespace or not name:
            continue
        current = safe_text(status.get("installedCSV"))
        named.add((namespace, current))
        if namespace in excluded:
            continue
        version = (installed or {}).get((namespace, current), unknown)
        operators.setdefault(
            (namespace, name),
            _operator(
                namespace,
                name,
                {
                    "operator_package": safe_text(spec.get("name")) or NOT_REPORTED,
                    "operator_channel": safe_text(spec.get("channel")) or NOT_SET,
                    "operator_source": safe_text(spec.get("source")) or NOT_REPORTED,
                    "operator_approval": safe_text(spec.get("installPlanApproval")) or NOT_REPORTED,
                    "operator_installed_csv": current or NONE,
                    "operator_state": safe_text(status.get("state")) or NOT_REPORTED,
                    **{key: value or NOT_REPORTED for key, value in version.items()},
                },
            ),
        )
    # Where the subscriptions were not read, what only they say is not
    # reported, and every version read is an operator: a reader that is not
    # granted subscriptions still knows the operators from their versions.
    unsaid = (
        _all(
            ("operator_channel", "operator_source", "operator_approval", "operator_state"),
            NOT_REPORTED,
        )
        if subscriptions is None
        else {}
    )
    for (namespace, name), version in (installed or {}).items():
        if (namespace, name) in named or namespace in excluded or (namespace, name) == OLM_ITSELF:
            continue
        known_as = _unversioned(name, version.get("operator_version", ""))
        operators.setdefault(
            (namespace, known_as),
            _operator(
                namespace,
                known_as,
                {
                    "operator_package": NOT_REPORTED,
                    **unsaid,
                    "operator_installed_csv": name,
                    **{key: value or NOT_REPORTED for key, value in version.items()},
                },
            ),
        )
    return [operators[key] for key in sorted(operators)][:MAX_OPERATORS], len(operators)


def installed_operators(kept: int, total: int, read: bool) -> str:
    """How many installed operators the cluster has, and that some were left
    out where there are more than the bound."""
    if not read:
        return NOT_REPORTED
    if total > kept:
        logging.getLogger(__name__).warning(
            "A cluster has %d installed operators; %d are kept.", total, kept
        )
        return f"{kept} of {total} ({TRUNCATED})"
    return str(total)


def read_platform(
    reader: PlatformReader, excluded: FrozenSet[str] = frozenset(), cluster_name: str = ""
) -> Optional[Platform]:
    """What the cluster behind ``reader`` says as an OpenShift cluster; None for
    a cluster that is not one. A group the cluster does not serve is not asked
    for. ``excluded`` are the namespaces the cluster's entry leaves out.

    The listing of API groups is the one read here that must be answered: it
    decides whether the cluster is OpenShift at all, and every authenticated
    account may read it. An answer that is no group listing fails the source:
    to take such a cluster for a plain one would remove its routes and
    operators from Ardoq and push the platform's own namespaces as an
    estate's."""
    listed = reader.get(API_GROUPS, "API group listing")
    if listed is None or not is_json_array(listed.get("groups")):
        raise APIError(
            f"Kubernetes cluster {sanitize_for_log(cluster_name, 64)} "
            "returned no API group listing."
        )
    groups = served_groups(listed)
    if CONFIG_GROUP not in groups:
        return None

    def listing(group: str, path: str, what: str) -> Optional[List[Row]]:
        return reader.listing(path, what) if group in groups else None

    def table(group: str, path: str, what: str, selector: str = "") -> Optional[Table]:
        if group not in groups:
            return None
        return reader.table(path, what, selector, INCLUDE_METADATA)

    cluster: Row = {
        **version_fields(listing(CONFIG_GROUP, CLUSTER_VERSIONS, "cluster version")),
        **infrastructure_fields(listing(CONFIG_GROUP, INFRASTRUCTURES, "infrastructure")),
        **operator_fields(listing(CONFIG_GROUP, CLUSTER_OPERATORS, "cluster operator listing")),
        **image_fields(listing(CONFIG_GROUP, IMAGE_CONFIGS, "image configuration")),
    }
    hosted = cluster["control_plane_topology"] == TOPOLOGY_EXTERNAL
    cluster.update(
        machine_set_fields(listing(MACHINE_GROUP, MACHINE_SETS, "machine set listing"), hosted)
    )
    # A hosted cluster serves the group and no pools, so they are not asked for.
    pools = (
        None
        if hosted
        else listing(MACHINE_CONFIG_GROUP, MACHINE_CONFIG_POOLS, "machine config pool listing")
    )
    cluster.update(machine_config_pool_fields(pools, hosted))
    cluster["managed_service"] = MANAGED_NOT_CONFIRMED
    subscriptions = listing(OLM_GROUP, SUBSCRIPTIONS, "subscription listing")
    versions = table(
        OLM_GROUP, CLUSTER_SERVICE_VERSIONS, "cluster service version listing", ORIGINALS_ONLY
    )
    # A listing its group serves and that was not read may hold what Ardoq
    # already shows: its components are kept, not taken for gone.
    # An operator installed without a subscription is known from the versions
    # alone, so either listing left unread leaves operators unread.
    whole = subscriptions is not None and versions is not None
    unread = {OPERATOR_TYPE} if OLM_GROUP in groups and not whole else set[str]()
    operators, total = operator_rows(subscriptions, versions, excluded)
    if total > len(operators):
        # Those beyond the bound were read and are not pushed: they are no
        # more gone than those a refused listing holds.
        unread.add(OPERATOR_TYPE)
    cluster["installed_operators"] = (
        installed_operators(len(operators), total, whole) if OLM_GROUP in groups else NONE
    )
    return Platform(cluster, tuple(operators), frozenset(unread), ROUTE_GROUP in groups)
