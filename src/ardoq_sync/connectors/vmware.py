"""VMware vSphere inventory through the vCenter REST API (vSphere 7.0 U2 and later).

The tree is datacenter, then compute cluster, then the ESXi hosts, virtual
machines, datastores and networks. Hosts outside a cluster, and the datastores
and networks a datacenter shares, sit under one group per datacenter.

Lists are scoped as vCenter requires: it answers a list with an error above
4,000 virtual machines, 2,500 hosts or 1,000 networks, so virtual machines are
listed per host and the rest per datacenter or cluster. A list or detail that
cannot be read fails the whole source, because the rest is not the estate.

With a product reference library, a cluster, a virtual machine and a datastore
carry the capabilities their documents show in use (ADR 0039).

Behind a flag, what vCenter's other API says of secure boot, virtual TPM,
encryption, maintenance mode, host version and vSAN is added (ADR 0053).
"""

import concurrent.futures
import logging
import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import quote

import requests
from requests.auth import HTTPBasicAuth

from ardoq_sync.architecture.product_capabilities import CAPABILITIES_FIELD
from ardoq_sync.config import Config
from ardoq_sync.connectors import active_placement
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.vmware_properties import VSpherePropertyReader, stamp_properties
from ardoq_sync.connectors.vmware_tags import TaggingDenied, VSphereTagReader
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.dog_tag import stamp_dog_tag_fields
from ardoq_sync.utils.exceptions import APIError, IntegrationError
from ardoq_sync.utils.feature_flags import (
    FF_CONNECTOR_VMWARE,
    FF_FEATURE_TERRAFORM_STATE_LINKS,
    FF_FEATURE_VMWARE_PLATFORM_PROPERTIES,
)
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.security import (
    PerThreadSession,
    PostRetry,
    create_session_with_retries,
    sanitize_for_log,
    validate_id,
)

SOURCE_NAME = "VMware"
SESSION_PATH = "/api/session"
INVENTORY_PATH = "/api/vcenter"
# vCenter takes the session token in this header on every later call.
SESSION_HEADER = "vmware-api-session-id"
HTTP_TIMEOUT_LONG = 30
# Bounds each kind across the whole vCenter; more fails the source.
MAX_VMWARE_ITEMS_PER_KIND = 50_000
MAX_VM_DETAIL_WORKERS = 8

DEPTH_DATACENTER = 0
DEPTH_CLUSTER = 1
DEPTH_RESOURCE = 2

DATACENTER, CLUSTER, HOST, VM, DATASTORE, NETWORK = (
    "datacenter",
    "cluster",
    "host",
    "vm",
    "datastore",
    "network",
)
RESOURCE_TYPES: Mapping[str, str] = {
    DATACENTER: "VMwareDatacenter",
    CLUSTER: "VMwareCluster",
    HOST: "VMwareESXiHost",
    VM: "VMwareVirtualMachine",
    DATASTORE: "VMwareDatastore",
    NETWORK: "VMwareNetwork",
}
STANDALONE_TYPE = "VMwareStandaloneGroup"
NODE_PREFIXES: Mapping[str, str] = {
    DATACENTER: "vmware-dc-",
    CLUSTER: "vmware-cluster-",
    HOST: "vmware-host-",
    VM: "vmware-vm-",
    DATASTORE: "vmware-datastore-",
    NETWORK: "vmware-network-",
}
# A disk's VMDK path names its datastore first: "[datastore1] web/web.vmdk".
_DATASTORE_OF_PATH = re.compile(r"^\[([^\]]+)\]")


def node_id(kind: str, vmware_id: str) -> str:
    return f"{NODE_PREFIXES[kind]}{vmware_id}"


def standalone_id(datacenter_id: str) -> str:
    return f"{node_id(DATACENTER, datacenter_id)}-standalone"


class VMwareConnector(SourceConnector):
    """Connector for VMware vSphere through the vCenter REST API."""

    # vCenter refuses a list above 4,000 virtual machines; a list that long may have
    # been cut, so it fails the source like a refused one.
    MAX_ITEMS_PER_QUERY = 4000

    def __init__(
        self,
        session: requests.Session,
        base_url: str,
        token: Optional[str] = None,
        credentials: Optional[Tuple[str, str]] = None,
        flags: Any = None,
        settings: Optional[EngineSettings] = None,
    ) -> None:
        super().__init__(source_name=SOURCE_NAME, flags=flags, session=session, settings=settings)
        self.base_url = base_url.rstrip("/")
        self._token = token
        self._credentials = credentials
        # A session this connector opened, and must close.
        self._opened: Optional[str] = None
        self._counts: Dict[str, int] = {}
        # The connector's session is the calling thread's; each pooled worker reads
        # through one configured like it (TLS, proxy, headers), never through it.
        self._sessions = PerThreadSession(session, PostRetry.IDEMPOTENT)
        # The workers that read virtual machines, kept for one read of the vCenter.
        self._detail_pool: Optional[concurrent.futures.ThreadPoolExecutor] = None

    def _http_session(self) -> Any:
        return self._sessions.get()

    def _close_worker_sessions(self) -> None:
        self._sessions.close()

    @classmethod
    def create(
        cls, flags: Any, session: Optional[Any] = None, settings: Optional[EngineSettings] = None
    ) -> Optional["SourceConnector"]:
        active = settings or Config.current()
        log = logging.getLogger(f"{__name__}.VMwareConnector")
        if not flags.is_enabled(FF_CONNECTOR_VMWARE, default=False):
            return None
        if not active.vmware_vcenter_url or not active.vmware_ardoq_workspace_id:
            return None
        user, password = active.vmware_api_user, active.vmware_api_password
        if not active.vmware_api_token and not (user and password):
            log.warning(
                "VMWARE_API_TOKEN, or VMWARE_API_USER and VMWARE_API_PASSWORD, "
                "is not configured - skipping."
            )
            return None
        # A session request repeated after a 429 or 5xx opens at most one more
        # session, which vCenter expires; it changes no inventory.
        http_session = session or create_session_with_retries(post_retry=PostRetry.IDEMPOTENT)
        http_session.headers.update({"Accept": "application/json"})
        return cls(
            http_session,
            active.vmware_vcenter_url,
            token=active.vmware_api_token,
            credentials=(user, password) if user and password else None,
            flags=flags,
            settings=settings,
        )

    def get_ardoq_workspace_id(self) -> str:
        # Never empty: create() builds no connector without it.
        return self.settings.vmware_ardoq_workspace_id or ""

    # --- vCenter -----------------------------------------------------------

    def _authenticate(self) -> None:
        """Sets the session header: the configured token, or one vCenter issues for the
        configured user, which ``close`` releases."""
        if SESSION_HEADER in self.session.headers:
            return
        if self._token:
            self.session.headers[SESSION_HEADER] = self._token
            return
        if self._credentials is None:
            raise APIError("VMware Fetch Failed: no vCenter credentials are configured.")
        try:
            response = self.session.post(
                f"{self.base_url}{SESSION_PATH}",
                auth=HTTPBasicAuth(*self._credentials),
                timeout=HTTP_TIMEOUT_LONG,
            )
            response.raise_for_status()
            token: object = response.json()
        except (requests.RequestException, ValueError) as e:
            self._log.error("vCenter session could not be created: %s", sanitize_for_log(e))
            raise APIError(f"VMware Fetch Failed: {sanitize_for_log(e)}") from e
        if not isinstance(token, str) or not token:
            raise APIError("VMware Fetch Failed: vCenter returned no session token.")
        self._opened = token
        self.session.headers[SESSION_HEADER] = token

    def _get(self, path: str, params: Optional[Dict[str, List[str]]] = None) -> object:
        try:
            response = self._http_session().get(
                f"{self.base_url}{INVENTORY_PATH}/{path}",
                params=params,
                timeout=HTTP_TIMEOUT_LONG,
            )
            response.raise_for_status()
            return response.json()
        except (requests.RequestException, ValueError) as e:
            self._log.error(
                "vCenter %s request failed: %s", sanitize_for_log(path, 120), sanitize_for_log(e)
            )
            raise APIError(f"VMware Fetch Failed: {sanitize_for_log(e)}") from e

    def _list(self, kind: str, counted: bool = True, **filters: str) -> List[Dict[str, Any]]:
        """Every item of ``kind`` matching ``filters`` (a filter name to one ID). A list
        that only says where items belong, ``counted`` False, does not count to the cap."""
        payload = self._get(kind, {name: [value] for name, value in filters.items()})
        if not is_json_array(payload) or not all(is_json_object(item) for item in payload):
            raise APIError(f"VMware Fetch Failed: vCenter returned a malformed {kind} list.")
        if len(payload) >= self.MAX_ITEMS_PER_QUERY:
            self._log.error(
                "A vCenter %s list reached %d items.",
                sanitize_for_log(kind, 120),
                self.MAX_ITEMS_PER_QUERY,
            )
            raise APIError(
                f"VMware query limit ({self.MAX_ITEMS_PER_QUERY}) reached for "
                f"{sanitize_for_log(kind, 120)}; refusing partial inventory."
            )
        if not counted:
            return payload
        self._counts[kind] = self._counts.get(kind, 0) + len(payload)
        if self._counts[kind] > MAX_VMWARE_ITEMS_PER_KIND:
            raise APIError(
                f"VMware Fetch Failed: more than {MAX_VMWARE_ITEMS_PER_KIND} {kind} items."
            )
        return payload

    @staticmethod
    def _identifier(item: Mapping[str, Any], kind: str) -> str:
        """The item's vCenter identifier, such as ``vm-101``; it goes into URLs."""
        value = item.get(kind)
        failure = f"VMware Fetch Failed: a {kind} has no valid identifier."
        # validate_id lets an empty identifier through.
        if not isinstance(value, str) or not value:
            raise APIError(failure)
        try:
            return validate_id(value, f"vCenter {kind}", 128)
        except IntegrationError as e:
            raise APIError(failure) from e

    def _detail(self, kind: str, vmware_id: str) -> Dict[str, Any]:
        detail = self._get(f"{kind}/{quote(vmware_id, safe='')}")
        if not is_json_object(detail):
            raise APIError(f"VMware Fetch Failed: vCenter returned a malformed {kind} detail.")
        return detail

    def _vm_detail(self, vm_id: str) -> Dict[str, Any]:
        return self._detail(VM, vm_id)

    def _capabilities(self, kind: str, document: Mapping[str, Any]) -> Dict[str, Any]:
        """The capabilities ``document`` shows in use, as a record field; nothing
        for a product the reference library does not describe (ADR 0039)."""
        library = self.capability_library()
        found = library.observe(self.source_name, RESOURCE_TYPES[kind], document)
        return {} if found is None else {CAPABILITIES_FIELD: found}

    def _datastore_capabilities(
        self, datastore: Mapping[str, Any], datastore_id: str
    ) -> Dict[str, Any]:
        """A datastore's list item says nothing of thin provisioning or shared
        access, so its detail is read, and only when the library describes it."""
        if not self._capabilities(DATASTORE, {}):
            return {}
        return self._capabilities(DATASTORE, {**datastore, **self._detail(DATASTORE, datastore_id)})

    # --- Records -----------------------------------------------------------

    def fetch_data(self) -> List[Dict[str, Any]]:
        """One record per datacenter, cluster, host, virtual machine, datastore and
        network, each naming the datacenter and cluster it belongs to."""
        self._authenticate()
        self._counts = {}
        # Read here, once, before the detail workers ask for it.
        self.capability_library()
        records: List[Dict[str, Any]] = []
        try:
            for datacenter in self._list(DATACENTER):
                records.extend(self._datacenter_records(datacenter))
        finally:
            self._end_detail_workers()
        self._attach_tags(records)
        self._attach_platform_properties(records)
        self._log.info("Fetched %d VMware inventory items.", len(records))
        return records

    def _attach_tags(self, records: List[Dict[str, Any]]) -> None:
        """Adds each item's vSphere tags as ``tags``, category name to its tag names;
        without the tagging privilege the inventory syncs with no tags."""
        reader = VSphereTagReader(self._sessions, self.base_url, HTTP_TIMEOUT_LONG)
        try:
            tags = reader.read((str(r["kind"]), str(r["id"])) for r in records)
        except TaggingDenied as e:
            self._log.warning("Continuing without vSphere tags: %s", sanitize_for_log(e))
            return
        for record in records:
            found = tags.get((str(record["kind"]), str(record["id"])))
            if found:
                record["tags"] = {category: ", ".join(names) for category, names in found.items()}

    def _on(self, flag: str) -> bool:
        return self._flags is not None and bool(self._flags.is_enabled(flag, default=False))

    def _ties_to_code(self) -> bool:
        """Whether a virtual machine is tied to the code that manages it: with the
        platform properties and the state links both on (ADR 0053)."""
        return self._on(FF_FEATURE_VMWARE_PLATFORM_PROPERTIES) and self._on(
            FF_FEATURE_TERRAFORM_STATE_LINKS
        )

    def _attach_platform_properties(self, records: List[Dict[str, Any]]) -> None:
        """Adds what vCenter's Virtual Infrastructure JSON API says of each virtual
        machine and host, when asked for; what it does not say is "Not reported"
        and the inventory syncs (ADR 0053)."""
        if not self._on(FF_FEATURE_VMWARE_PLATFORM_PROPERTIES):
            return
        reader = VSpherePropertyReader(self._sessions, self.base_url, HTTP_TIMEOUT_LONG)
        stamp_properties(records, reader.read((str(r["kind"]), str(r["id"])) for r in records))

    def _datacenter_records(self, datacenter: Mapping[str, Any]) -> List[Dict[str, Any]]:
        dc_id = self._identifier(datacenter, DATACENTER)
        place = {"datacenter": dc_id, "datacenter_name": str(datacenter.get("name") or dc_id)}
        records: List[Dict[str, Any]] = [self._record(DATACENTER, datacenter, dc_id, place)]
        cluster_of_host: Dict[str, Tuple[str, str]] = {}
        for cluster in self._list(CLUSTER, datacenters=dc_id):
            cluster_id = self._identifier(cluster, CLUSTER)
            name = str(cluster.get("name") or cluster_id)
            records.append(
                self._record(
                    CLUSTER,
                    cluster,
                    cluster_id,
                    place,
                    {
                        "ha_enabled": cluster.get("ha_enabled"),
                        "drs_enabled": cluster.get("drs_enabled"),
                        **self._capabilities(CLUSTER, cluster),
                    },
                )
            )
            for host in self._list(HOST, counted=False, clusters=cluster_id):
                cluster_of_host[self._identifier(host, HOST)] = (cluster_id, name)
        datastores: Dict[str, Optional[str]] = {}
        for datastore in self._list(DATASTORE, datacenters=dc_id):
            datastore_id = self._identifier(datastore, DATASTORE)
            self._index_datastore(datastores, datastore, datastore_id, dc_id)
            records.append(
                self._record(
                    DATASTORE,
                    datastore,
                    datastore_id,
                    place,
                    {
                        "datastore_type": datastore.get("type"),
                        "free_space_bytes": datastore.get("free_space"),
                        "capacity_bytes": datastore.get("capacity"),
                        **self._datastore_capabilities(datastore, datastore_id),
                    },
                )
            )
        for network in self._list(NETWORK, datacenters=dc_id):
            records.append(
                self._record(
                    NETWORK,
                    network,
                    self._identifier(network, NETWORK),
                    place,
                    {"network_type": network.get("type")},
                )
            )
        for host in self._list(HOST, datacenters=dc_id):
            host_id = self._identifier(host, HOST)
            member_of, member_name = cluster_of_host.get(host_id, (None, None))
            in_cluster = {**place, "cluster": member_of, "cluster_name": member_name}
            records.append(
                self._record(
                    HOST,
                    host,
                    host_id,
                    in_cluster,
                    {
                        "connection_state": host.get("connection_state"),
                        "power_state": host.get("power_state"),
                    },
                )
            )
            vms = self._list(VM, hosts=host_id)
            details = self._vm_details_for(vms)
            for vm, detail in zip(vms, details, strict=True):
                records.append(self._vm_record(vm, host_id, in_cluster, datastores, detail))
        return records

    def _vm_details_for(self, vms: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
        vm_ids = [self._identifier(vm, VM) for vm in vms]
        if len(vm_ids) < MAX_VM_DETAIL_WORKERS:
            return [self._vm_detail(vm_id) for vm_id in vm_ids]
        # Asked for here, so this thread keeps the connector's own session.
        self._http_session()
        if self._detail_pool is None:
            # One pool for every host: a pool of threads and a session for each of
            # them were made and thrown away once a host, thousands of times over
            # a large vCenter.
            self._detail_pool = concurrent.futures.ThreadPoolExecutor(
                max_workers=MAX_VM_DETAIL_WORKERS, thread_name_prefix="vmware-vm"
            )
        return list(self._detail_pool.map(self._vm_detail, vm_ids))

    def _end_detail_workers(self) -> None:
        """Stops the workers that read virtual machines and closes their sessions,
        whether the read ended or failed. Reads not yet started are not made."""
        pool, self._detail_pool = self._detail_pool, None
        try:
            if pool is not None:
                pool.shutdown(wait=True, cancel_futures=True)
        finally:
            self._close_worker_sessions()

    def _index_datastore(
        self,
        datastores: Dict[str, Optional[str]],
        datastore: Mapping[str, Any],
        datastore_id: str,
        dc_id: str,
    ) -> None:
        """Maps the datastore's name to its ID, which a VMDK path names it by. Two
        datastores of one datacenter that share a name cannot be told apart in a path,
        so that name maps to neither, and disks on it link to no datastore."""
        name = str(datastore.get("name") or datastore_id)
        known = datastores.get(name, datastore_id)
        if name in datastores and known != datastore_id:
            if known is not None:
                self._log.warning(
                    "Datastores %s and %s of %s share the name %s; disks on it are not "
                    "linked to either.",
                    sanitize_for_log(known, 128),
                    sanitize_for_log(datastore_id, 128),
                    sanitize_for_log(dc_id, 128),
                    sanitize_for_log(name, 128),
                )
            datastores[name] = None
            return
        datastores[name] = datastore_id

    @staticmethod
    def _record(
        kind: str,
        item: Mapping[str, Any],
        vmware_id: str,
        place: Mapping[str, Any],
        fields: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        return {
            "id": vmware_id,
            "kind": kind,
            "type": RESOURCE_TYPES[kind],
            "name": str(item.get("name") or vmware_id),
            **place,
            **(fields or {}),
        }

    def _vm_record(
        self,
        vm: Mapping[str, Any],
        host_id: str,
        place: Mapping[str, Any],
        datastores: Mapping[str, Optional[str]],
        detail: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        vm_id = self._identifier(vm, VM)
        if detail is None:
            detail = self._vm_detail(vm_id)
        identity: object = detail.get("identity")
        hardware: object = detail.get("hardware")
        nics: object = detail.get("nics")
        disks: object = detail.get("disks")
        networks = sorted(
            {
                network
                for nic in (nics.values() if is_json_object(nics) else ())
                if is_json_object(nic)
                and is_json_object(nic.get("backing"))
                and isinstance(network := nic["backing"].get("network"), str)
                and network
            }
        )
        used: set[str] = set()
        for disk in disks.values() if is_json_object(disks) else ():
            backing = disk.get("backing") if is_json_object(disk) else None
            path = backing.get("vmdk_file") if is_json_object(backing) else None
            match = _DATASTORE_OF_PATH.match(path) if isinstance(path, str) else None
            datastore_id = datastores.get(match.group(1)) if match else None
            if datastore_id is not None:
                used.add(datastore_id)
        return self._record(
            VM,
            vm,
            vm_id,
            place,
            {
                "host": host_id,
                "power_state": vm.get("power_state"),
                "cpu_count": vm.get("cpu_count"),
                # The /api endpoints spell it memory_size_mib; earlier ones memory_size_MiB.
                "memory_size_mib": vm.get("memory_size_mib", vm.get("memory_size_MiB")),
                "guest_os": detail.get("guest_os") or detail.get("guest_OS"),
                "instance_uuid": identity.get("instance_uuid")
                if is_json_object(identity)
                else None,
                "hardware_version": hardware.get("version") if is_json_object(hardware) else None,
                # The ID infrastructure as code knows a virtual machine by (ADR 0053).
                "bios_uuid": identity.get("bios_uuid")
                if is_json_object(identity) and self._ties_to_code()
                else None,
                "datastores": sorted(used),
                "networks": networks,
                **self._capabilities(VM, detail),
            },
        )

    # --- Tree --------------------------------------------------------------

    def fetch_resource_tree(self) -> List[ResourceNode]:
        return self.resource_tree_from(self.fetch_data())

    def resource_tree_from(self, data: List[Dict[str, Any]]) -> List[ResourceNode]:
        """Datacenter, then cluster (or the datacenter's standalone group), then the
        hosts, virtual machines, datastores and networks under it."""
        nodes: List[ResourceNode] = []
        groups: Dict[str, str] = {}
        # Each host by its ID, only when placement is read (ADR 0033).
        hosts: Optional[Dict[str, Mapping[str, Any]]] = (
            {str(r.get("id")): r for r in data if r.get("kind") == HOST}
            if self.placement_on()
            else None
        )
        for record in sorted(data, key=lambda r: (str(r.get("kind")), str(r.get("id")))):
            missing = self._missing_field(record)
            if missing is not None:
                self._log.warning(
                    "Skipping a VMware %s record without %s: %s",
                    sanitize_for_log(record.get("kind"), 32),
                    missing,
                    sanitize_for_log(record.get("id"), 128),
                )
                continue
            kind = record.get("kind")
            if kind == DATACENTER:
                nodes.append(self._node(record, DEPTH_DATACENTER, None, "DeploymentNode"))
            elif kind == CLUSTER:
                nodes.append(
                    self._node(
                        record,
                        DEPTH_CLUSTER,
                        node_id(DATACENTER, record["datacenter"]),
                        "DeploymentNode",
                    )
                )
            elif kind in (HOST, VM, DATASTORE, NETWORK):
                parent = (
                    node_id(CLUSTER, record["cluster"])
                    if record.get("cluster")
                    else self._standalone(record, groups, nodes)
                )
                node = self._node(record, DEPTH_RESOURCE, parent, "InfrastructureNode")
                if hosts is not None and kind in (HOST, VM):
                    node.extra_fields.update(self._placement(record, hosts))
                nodes.append(node)
        self._log.info("Built resource tree: %d nodes.", len(nodes))
        return nodes

    @staticmethod
    def _missing_field(record: Mapping[str, Any]) -> Optional[str]:
        """The first field the record's tree node needs that it lacks, or None: every
        record names its kind, ID, name and, unless it is one, its datacenter; a
        virtual machine names its host too."""
        kind = record.get("kind")
        if kind not in RESOURCE_TYPES:
            return "a known kind"
        required = ["id", "name"]
        if kind != DATACENTER:
            required.append("datacenter")
        if kind == VM:
            required.append("host")
        for field_name in required:
            value = record.get(field_name)
            if not isinstance(value, str) or not value.strip():
                return field_name
        return None

    def _node(
        self, record: Mapping[str, Any], depth: int, parent: Optional[str], c4_level: str
    ) -> ResourceNode:
        kind = str(record["kind"])
        extra = self._extra_fields(record)
        stamp_dog_tag_fields(extra, record.get("tags"))
        return ResourceNode(
            id=node_id(kind, str(record["id"])),
            name=str(record["name"]),
            depth=depth,
            source=self.source_name,
            parent_id=parent,
            description=f"VMware {kind}: {record['name']}",
            resource_type=RESOURCE_TYPES[kind],
            c4_level=c4_level,
            extra_fields=extra,
            connections=self._connections(record),
        )

    def _standalone(
        self, record: Mapping[str, Any], groups: Dict[str, str], nodes: List[ResourceNode]
    ) -> str:
        """The datacenter's group for what no cluster holds, added on first use."""
        datacenter = str(record["datacenter"])
        if datacenter not in groups:
            groups[datacenter] = standalone_id(datacenter)
            name = f"{record.get('datacenter_name') or datacenter} standalone and shared"
            nodes.append(
                ResourceNode(
                    id=groups[datacenter],
                    name=name,
                    depth=DEPTH_CLUSTER,
                    source=self.source_name,
                    parent_id=node_id(DATACENTER, datacenter),
                    description="Hosts outside a cluster, and the datacenter's datastores and "
                    "networks",
                    resource_type=STANDALONE_TYPE,
                    c4_level="DeploymentNode",
                )
            )
        return groups[datacenter]

    @staticmethod
    def _extra_fields(record: Mapping[str, Any]) -> Dict[str, Any]:
        skipped = {
            "id",
            "kind",
            "type",
            "name",
            "datacenter",
            "datacenter_name",
            "cluster",
            "cluster_name",
            "host",
            "datastores",
            "networks",
        }
        extra: Dict[str, Any] = {
            "vmware_id": str(record["id"]),
            "datacenter": record.get("datacenter_name"),
            "cluster": record.get("cluster_name") or "",
        }
        extra.update(
            {
                key: value
                for key, value in record.items()
                if key not in skipped and value is not None
            }
        )
        return extra

    @staticmethod
    def _placement(
        record: Mapping[str, Any], hosts: Mapping[str, Mapping[str, Any]]
    ) -> Dict[str, Any]:
        """Whether a host or a virtual machine is serving and where; a machine also
        names the host it runs on, from the listing already read. Its connections
        stay as they are."""
        if record.get("kind") == HOST:
            state = active_placement.vmware_host_state(record)
            host_key, host_name, named = str(record["id"]), record.get("name"), {}
        else:
            host_key = str(record["host"])
            host = hosts.get(host_key)
            state = active_placement.vmware_vm_state(record.get("power_state"), host)
            host_name = host.get("name") if host is not None else host_key
            named = {
                "esxi_host_id": node_id(HOST, host_key),
                "esxi_host_moref": host_key,
                "esxi_host_name": active_placement.named(host_name) or node_id(HOST, host_key),
                "datacenter_id": node_id(DATACENTER, str(record["datacenter"])),
                "cluster_id": node_id(CLUSTER, str(record["cluster"]))
                if record.get("cluster")
                else "",
            }
        unit = active_placement.vmware_unit(
            record.get("cluster_name"), host_name, node_id(HOST, host_key)
        )
        return {**named, **active_placement.vmware(state, record.get("datacenter_name"), unit)}

    @staticmethod
    def _connections(record: Mapping[str, Any]) -> List[str]:
        if record.get("kind") != VM:
            return []
        return [
            node_id(HOST, str(record["host"])),
            *(node_id(DATASTORE, d) for d in record.get("datastores") or ()),
            *(node_id(NETWORK, n) for n in record.get("networks") or ()),
        ]

    def close(self) -> None:
        """Ends the session this connector opened, drops the session header, which is
        dead once the session ends, then releases the connection pool."""
        try:
            if self._opened is not None and self.session is not None:
                try:
                    self.session.delete(f"{self.base_url}{SESSION_PATH}", timeout=HTTP_TIMEOUT_LONG)
                except requests.RequestException as e:
                    self._log.warning(
                        "vCenter session could not be closed: %s", sanitize_for_log(e)
                    )
        finally:
            self._opened = None
            if self.session is not None:
                self.session.headers.pop(SESSION_HEADER, None)
            super().close()
