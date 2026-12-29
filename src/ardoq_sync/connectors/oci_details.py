"""What OCI states of a resource beside its name: how resilient it is, the host
name it is reached at and the address of a Kubernetes cluster (ADR 0052, ADR
0083, ADR 0087).

The search of all resources returns neither. For a type the tenancy holds, one
more search returns the type's additional fields, which name the key of a
bucket or a volume and say how a MySQL system is backed up. The search says
nothing of that kind of an Autonomous Database or a Kubernetes cluster, so those
are listed through their own APIs, in each compartment that holds one.

An item of the SDK is read whole, by the names its API gives its properties, so
the library may name any of them. Of what is read, only the fields
``resiliency_evidence`` and ``stated_hosts.json`` name are kept on a record,
with a cluster's name and addresses, and of a listed Autonomous Database the
capabilities the product reference library looks for (ADR 0090).
A type that is not read leaves its resources without the facts, which is what
"not observable" means to whoever judges them: it never fails the source. Where
the databases were not listed for a reason that may pass, the reader says so
(``unread_for_now``), for what is judged by their capabilities (ADR 0050). A
group that may ``inspect all-resources`` in the tenancy may make every request.
"""

import logging
from datetime import date
from functools import partial
from typing import Any, Callable, Dict, List, Mapping, Sequence, Tuple

from ardoq_sync.architecture.product_capabilities import (
    EMPTY_LIBRARY,
    MAX_PATH_SEGMENTS,
    CapabilityLibrary,
)
from ardoq_sync.architecture.resiliency_evidence import (
    OCI_AUTONOMOUS_DATABASE,
    OCI_KEYED_TYPES,
    OCI_MYSQL_SYSTEM,
    RESILIENCY_SOURCE_FIELDS,
    select_fields,
)
from ardoq_sync.connectors.managed_clusters import (
    CONTROL_PLANE_FIELD,
    OCI_CLUSTER_TYPE,
    oci_control_plane,
)
from ardoq_sync.data_flows.stated_hosts import STATED_HOSTS_FIELD, stated_hosts
from ardoq_sync.utils.json_types import is_json_array, is_json_object, is_mapping
from ardoq_sync.utils.security import sanitize_for_log

RESILIENCY_FIELD = "resiliency"
SEARCHED_TYPES: Tuple[str, ...] = (*OCI_KEYED_TYPES, OCI_MYSQL_SYSTEM)
MAX_COMPARTMENTS = 50
MAX_PAGES = 20
PAGE_SIZE = 100

# The answers that refuse a request, and those of the other refusals of HTTP
# that a later request may not meet: a conflict, a time-out and a throttled one.
REFUSED = frozenset({401, 403, 404})
_PASSING = frozenset({408, 409, 429})


def was_refused(error: BaseException) -> bool:
    """Whether the service answered that the caller may not read the thing, or
    that it is not there, which it says alike."""
    return getattr(error, "status", None) in REFUSED


def may_pass(error: BaseException) -> bool:
    """Whether the same request may be answered in another run: the service was
    not reached, was busy or failed. A request it turned down will be again."""
    status: object = getattr(error, "status", None)
    if not isinstance(status, int) or not 400 <= status < 500:
        return True
    return status in _PASSING


def can_tell(item: object, path: Sequence[str]) -> bool:
    """Whether an item of the SDK can hold the property at ``path``, by the names
    its API gives. One the SDK does not know is lost, whatever the API returned."""
    for name in path:
        names: object = getattr(item, "attribute_map", None)
        if not is_mapping(names):
            # A plain value, or nothing: held as the API gave it.
            return True
        attribute = next((at for at, known in names.items() if known == name), None)
        if attribute is None:
            return False
        item = getattr(item, attribute, None)
    return True


def document_of(item: object, depth: int = MAX_PATH_SEGMENTS + 1) -> Dict[str, Any]:
    """What an item of the SDK holds, as the document its API returned. It goes as
    deep as the path of a capability may."""
    names: object = getattr(item, "attribute_map", None)
    if not is_mapping(names):
        return {}
    held = {str(name): _plain(getattr(item, str(at), None), depth) for at, name in names.items()}
    return {name: value for name, value in held.items() if value is not None}


def _plain(value: object, depth: int) -> Any:
    if value is None or isinstance(value, (str, bool, int, float)):
        return value
    if isinstance(value, date):
        return value.isoformat()
    if depth <= 1:
        return None
    if is_json_object(value):
        return {str(name): _plain(item, depth - 1) for name, item in value.items()}
    if is_json_array(value):
        return [_plain(item, depth - 1) for item in value]
    return document_of(value, depth - 1)


def facts(resource_type: str, document: object) -> Dict[str, Any]:
    """What ``document`` states of a resource of this type, for its record."""
    if not is_json_object(document):
        return {}
    resiliency = select_fields(document, RESILIENCY_SOURCE_FIELDS["oci"])
    hosts = stated_hosts("OCI", resource_type, document)
    return {
        **({RESILIENCY_FIELD: resiliency} if resiliency else {}),
        **({STATED_HOSTS_FIELD: hosts} if hosts else {}),
    }


class OciDetails:
    """Reads the details of what a tenancy holds. ``search`` gives the additional
    fields of a type by OCID. ``databases`` and ``clusters`` are the SDK's
    Database and Container Engine clients: None where the SDK has none, and for
    the second while no Kubernetes cluster is linked to the cloud (ADR 0052)."""

    def __init__(
        self,
        search: Callable[[str], Mapping[str, object]],
        databases: Any,
        clusters: Any,
        log: logging.Logger,
        library: CapabilityLibrary = EMPTY_LIBRARY,
    ) -> None:
        self._search = search
        self._databases, self._clusters = databases, clusters
        self._log = log
        self._library = library
        # Whether the last read left databases the library describes unlisted for
        # a reason that may pass.
        self.unread_for_now = False

    def read(self, places: Mapping[str, Sequence[str]]) -> Dict[str, Dict[str, Any]]:
        """The facts of each resource that has some, by OCID; ``places`` gives
        the compartments of each type the tenancy holds."""
        self.unread_for_now = False
        found: Dict[str, Dict[str, Any]] = {}
        readers: Dict[str, Callable[[str, Sequence[str]], Dict[str, Dict[str, Any]]]] = {
            kind: self._searched for kind in SEARCHED_TYPES
        }
        if self._databases is not None:
            readers[OCI_AUTONOMOUS_DATABASE] = self._listed_databases
        if self._clusters is not None:
            readers[OCI_CLUSTER_TYPE] = self._listed_clusters
        for kind, reader in readers.items():
            if kind not in places:
                continue
            try:
                found.update(reader(kind, sorted(set(places[kind]))))
            except Exception as error:
                if self._library.defined("OCI", kind) is not None and may_pass(error):
                    self.unread_for_now = True
                self._log.warning(
                    "Resource details: OCI %s resources are not reported: %s",
                    kind,
                    sanitize_for_log(type(error).__name__),
                )
        return found

    def _searched(self, kind: str, _places: Sequence[str]) -> Dict[str, Dict[str, Any]]:
        return _stated({ocid: facts(kind, held) for ocid, held in self._search(kind).items()})

    def _listed_databases(self, kind: str, places: Sequence[str]) -> Dict[str, Dict[str, Any]]:
        listed = self._listed(kind, self._databases.list_autonomous_databases, places)
        found: Dict[str, Dict[str, Any]] = {}
        for item in listed:
            document = document_of(item)
            # A database on infrastructure of its own leaves these settings to its
            # container database, so its own document cannot say one is off.
            dedicated = document.get("isDedicated") is True
            stated = (
                {}
                if dedicated
                else self._library.stated("OCI", kind, document, told=partial(can_tell, item))
            )
            found[str(item.id)] = {**facts(kind, document), **stated}
        return _stated(found)

    def _listed_clusters(self, kind: str, places: Sequence[str]) -> Dict[str, Dict[str, Any]]:
        listed = self._listed(kind, self._clusters.list_clusters, places)
        held = {str(item.id): oci_control_plane(item) for item in listed}
        return _stated(
            {ocid: {CONTROL_PLANE_FIELD: plane} if plane else {} for ocid, plane in held.items()}
        )

    def _listed(self, kind: str, operation: Callable[..., Any], places: Sequence[str]) -> List[Any]:
        """Everything ``operation`` lists in the compartments, up to a bound."""
        cut = len(places) > MAX_COMPARTMENTS
        items: List[Any] = []
        for compartment in places[:MAX_COMPARTMENTS]:
            page: Dict[str, str] = {}
            for _ in range(MAX_PAGES):
                response = operation(compartment, limit=PAGE_SIZE, **page)
                items.extend(response.data or ())
                if not response.next_page:
                    break
                page = {"page": response.next_page}
            else:
                cut = True
        if cut:
            self._log.warning(
                "Resource details: the list of OCI %s resources was cut at a bound.", kind
            )
        return items


def _stated(found: Mapping[str, Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    return {ocid: held for ocid, held in found.items() if held}
