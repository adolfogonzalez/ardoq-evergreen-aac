"""What OCI states of a resource beside its name: how resilient it is, the host
name it is reached at and the address of a Kubernetes cluster (ADR 0052, ADR
0083, ADR 0087).

The search of all resources returns neither. For a type the tenancy holds, one
more search returns the type's additional fields, which name the key of a
bucket or a volume and say how a MySQL system is backed up. The search says
nothing of that kind of an Autonomous Database or a Kubernetes cluster, so those
are listed through their own APIs, in each compartment that holds one.

Only the fields ``resiliency_evidence`` and ``stated_hosts.json`` name are kept,
with a cluster's name and addresses.
A type that is not read leaves its resources without the facts, which is what
"not observable" means to whoever judges them: it never fails the source. A
group that may ``inspect all-resources`` in the tenancy may make every request.
"""

import logging
from typing import Any, Callable, Dict, List, Mapping, Sequence, Tuple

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
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.security import sanitize_for_log

RESILIENCY_FIELD = "resiliency"
SEARCHED_TYPES: Tuple[str, ...] = (*OCI_KEYED_TYPES, OCI_MYSQL_SYSTEM)
MAX_COMPARTMENTS = 50
MAX_PAGES = 20
PAGE_SIZE = 100

# The fields kept of an Autonomous Database: the name the API's document gives
# each, by the attribute of the SDK that holds it.
_DATABASE_FIELDS: Mapping[str, str] = {
    "backupRetentionPeriodInDays": "backup_retention_period_in_days",
    "isDedicated": "is_dedicated",
    "isLocalDataGuardEnabled": "is_local_data_guard_enabled",
    "isRemoteDataGuardEnabled": "is_remote_data_guard_enabled",
    "kmsKeyId": "kms_key_id",
    "privateEndpoint": "private_endpoint",
}
_URL_FIELDS: Mapping[str, str] = {"apexUrl": "apex_url", "ordsUrl": "ords_url"}


def _held(item: object, fields: Mapping[str, str]) -> Dict[str, Any]:
    named = ((name, getattr(item, attribute, None)) for name, attribute in fields.items())
    return {name: value for name, value in named if isinstance(value, (str, bool, int))}


def database_document(item: object) -> Dict[str, Any]:
    """The kept fields of a listed Autonomous Database, as its API names them."""
    document = _held(item, _DATABASE_FIELDS)
    document["connectionUrls"] = _held(getattr(item, "connection_urls", None), _URL_FIELDS)
    return document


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
    ) -> None:
        self._search = search
        self._databases, self._clusters = databases, clusters
        self._log = log

    def read(self, places: Mapping[str, Sequence[str]]) -> Dict[str, Dict[str, Any]]:
        """The facts of each resource that has some, by OCID; ``places`` gives
        the compartments of each type the tenancy holds."""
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
        return _stated({str(item.id): facts(kind, database_document(item)) for item in listed})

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
