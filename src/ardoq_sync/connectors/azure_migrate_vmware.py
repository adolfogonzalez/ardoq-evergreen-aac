"""Azure Migrate's discovery as records of the VMware source (ADR 0064).

Nothing here does I/O: ``AzureMigrateReader`` reads, and this module shapes what
it read into the records the VMware connector builds its tree from.

A virtual machine is keyed by its vSphere instance UUID, which vCenter's own
API and Azure Migrate both report, so the machine is one component whichever of
the two read it. Azure Migrate does not report vCenter's own IDs: a datacenter,
a host, a datastore and a network it names are keyed by the vCenter they belong
to and their name, and are built only for machines vCenter's API did not list.

A vCenter is known by its own instance UUID, which Azure Migrate's listing of
vCenters carries and vCenter itself reports: by it a machine is one of the
vCenter the source reads whatever name Azure Migrate has for that vCenter, and
a vCenter two sites discovered is one. Only where either side gives none is a
vCenter known by its name, or by its resource in Azure Migrate.

With both readings on, each field has one owner. vCenter owns the tree and the
fields its API returns. Azure Migrate owns what only it knows of a machine: its
guest, its addresses, its software, and the SQL Server instances, databases and
web applications found on it.
"""

import hashlib
import ipaddress
import logging
import re
from dataclasses import dataclass, field
from typing import (
    Any,
    Callable,
    Collection,
    Dict,
    Iterable,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
)
from urllib.parse import urlsplit

from ardoq_sync import azure_migrate_fields as names
from ardoq_sync.connectors.azure_migrate_dependencies import DependencyReport, stamp_dependencies
from ardoq_sync.connectors.azure_migrate_reader import (
    IIS,
    Discovery,
    LeftOut,
    Resource,
    arm_key,
    is_said,
    properties_of,
    words_of,
)
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.bounded_lists import ended
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.numbers import finite_float
from ardoq_sync.utils.security import sanitize_for_log
from ardoq_sync.utils.text import bounded, one_line
from ardoq_sync.vmware_property_fields import IN_MAINTENANCE, IN_SERVICE

logger = logging.getLogger(__name__)

SQL_INSTANCE, SQL_DATABASE, WEB_APP = "sql_instance", "sql_database", "web_app"
WORKLOAD_TYPES: Mapping[str, str] = {
    SQL_INSTANCE: names.SQL_INSTANCE_TYPE,
    SQL_DATABASE: names.SQL_DATABASE_TYPE,
    WEB_APP: names.WEB_APPLICATION_TYPE,
}
_WORKLOAD_PREFIXES: Mapping[str, str] = {
    SQL_INSTANCE: "vmware-sql-",
    SQL_DATABASE: "vmware-sqldb-",
    WEB_APP: "vmware-webapp-",
}
DEPTH_ON_MACHINE = 3
DEPTH_IN_INSTANCE = 4
VM_PREFIX = "vmware-vm-"

MAX_TEXT = 200
MAX_LIST_TEXT = 500
MAX_ADDRESSES = 20
MAX_SERVER_SOFTWARE = 25
MAX_INSTALLED_SOFTWARE = 500
MAX_DATABASES_PER_INSTANCE = 500
MAX_BINDINGS = 10
# The longest host name DNS allows; a binding's host that is longer is no host.
MAX_HOST_NAME = 253
# The longest label of a host name DNS allows.
MAX_LABEL = 63
# Why a binding or a vCenter's name is left out whole.
BINDING_NOT_WRITTEN = (
    "each has a part longer than such a part can be, a space in a part, or a host "
    "that holds a colon and is no IPv6 address"
)
VCENTER_NOT_WRITTEN = (
    f"each is longer than {MAX_TEXT} characters, holds a space, or has a label that is "
    f"empty or longer than {MAX_LABEL} characters"
)
BYTES_PER_GB = 1024**3

# Matched whole, with ``fullmatch``.
_UUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
# A disk's path names its datastore first: "[datastore1] web/web.vmdk".
_DATASTORE_OF_PATH = re.compile(r"^\[([^\]]+)\]")
_DAY = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}")
# Azure Migrate's power status, folded to letters, as vCenter's API spells it.
_POWER_STATES: Mapping[str, str] = {
    "on": "POWERED_ON",
    "poweredon": "POWERED_ON",
    "off": "POWERED_OFF",
    "poweredoff": "POWERED_OFF",
    "suspended": "SUSPENDED",
}
_SUPPORT = frozenset({names.SUPPORT_MAINSTREAM, names.SUPPORT_EXTENDED, names.SUPPORT_UNKNOWN})
# The server products Azure Migrate names apart from the applications, each
# with the property that names one.
_SERVER_ROLES: Tuple[Tuple[str, str, str], ...] = (
    ("sqlServers", "SQL Server", "edition"),
    ("otherDatabases", "", "databaseType"),
    ("sharePointServers", "SharePoint", "productName"),
    ("exchangeServers", "Exchange", "productName"),
    ("bizTalkServers", "BizTalk", "productName"),
    ("systemCenters", "System Center", "productName"),
    ("webApplications", "", "platform"),
)

Record = Dict[str, Any]


def text_of(value: object, limit: int = MAX_TEXT) -> str:
    """``value`` as one line of text Azure Migrate reported, or nothing."""
    return bounded(one_line(value), limit)


def digest(*parts: str) -> str:
    """A short, stable name for something Azure Migrate names only by text."""
    joined = "\x1f".join(part.strip().lower() for part in parts)
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()[:16]


def instance_key(value: object) -> Optional[str]:
    """A vSphere instance UUID as the key of its machine, or None when ``value``
    is not one."""
    found = value.strip().lower() if isinstance(value, str) else ""
    return found if _UUID.fullmatch(found) else None


def _records_of(value: object) -> List[Mapping[str, Any]]:
    return [item for item in value if is_json_object(item)] if is_json_array(value) else []


def _joined(values: Iterable[str], most: int, refused: int = 0) -> str:
    """Up to ``most`` of ``values``, sorted, as one text of at most
    ``MAX_LIST_TEXT`` characters, which says how many it left out, the
    ``refused`` values that could not be written among them. A value that
    does not fit is left out whole, never cut: masking replaces a host name
    or an address only whole."""
    every = sorted({value for value in values if value})
    kept = every[:most]
    while kept and len(", ".join(kept)) > MAX_LIST_TEXT:
        kept.pop()
    return ended(", ".join(kept), len(every) - len(kept) + refused)


def _spaced(*parts: str) -> str:
    return " ".join(part for part in parts if part)


def _supported(status: str) -> str:
    return status if status in _SUPPORT else names.NOT_REPORTED


def _count(machine: Record, name: str) -> None:
    held = machine.get(name)
    machine[name] = (held if isinstance(held, int) else 0) + 1


def _number(value: object) -> Optional[float]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = finite_float(value)
    return number if number is not None and number >= 0 else None


def power_state(value: object) -> Optional[str]:
    """Azure Migrate's power status in the words vCenter's API uses, or None."""
    folded = re.sub(r"[^a-z]", "", value.lower()) if isinstance(value, str) else ""
    return _POWER_STATES.get(folded)


# --- A machine's own fields ---------------------------------------------


def _support(status: object) -> Dict[str, Any]:
    if not is_json_object(status):
        return {names.OS_SUPPORT_STATUS_FIELD: names.NOT_REPORTED}
    found = text_of(status.get("supportStatus"))
    fields: Dict[str, Any] = {names.OS_SUPPORT_STATUS_FIELD: _supported(found)}
    ends = text_of(status.get("supportEndDate"))
    if _DAY.match(ends):
        fields[names.OS_SUPPORT_END_FIELD] = ends[:10]
    return fields


def _guest_os(held: Mapping[str, Any]) -> str:
    for key in ("guestOsDetails", "operatingSystemDetails"):
        details: object = held.get(key)
        if is_json_object(details):
            # A system's name is several words: it is cut between two (ADR 0067).
            found = _spaced(
                words_of(details.get("osName"), MAX_TEXT),
                words_of(details.get("osVersion"), MAX_TEXT),
            )
            if found:
                return words_of(found, MAX_TEXT)
    return ""


def _software(roles: object, count: object, left_out: LeftOut) -> Dict[str, Any]:
    """A machine's software: how many applications Azure Migrate reported, the
    server products among them, and the list itself for the read model. An
    application whose name cannot be kept whole is counted and not listed.
    Without the applications the count Azure Migrate gives stands alone."""
    if not is_json_object(roles):
        return {names.SOFTWARE_COUNT_FIELD: count} if isinstance(count, int) and count >= 0 else {}
    installed: Set[str] = set()
    reported = 0
    for application in _records_of(roles.get("applications")):
        reported += 1 if is_said(application.get("name")) else 0
        name = left_out.words("application name", application.get("name"), MAX_TEXT)
        if not name:
            continue
        version, provider = (
            left_out.words("application version", application.get("version"), 50),
            left_out.words("application vendor", application.get("provider"), 80),
        )
        installed.add(f"{name} {version}".strip() + (f" ({provider})" if provider else ""))
    servers: Set[str] = set()
    for key, label, named_by in _SERVER_ROLES:
        for role in _records_of(roles.get(key)):
            said = _spaced(
                label,
                left_out.words("server product", role.get(named_by), MAX_TEXT),
                left_out.words("server product version", role.get("version"), 50),
            )
            if said:
                servers.add(said)
    fields: Dict[str, Any] = {
        names.SOFTWARE_COUNT_FIELD: reported,
        names.INSTALLED_SOFTWARE_FIELD: sorted(installed)[:MAX_INSTALLED_SOFTWARE],
    }
    if servers:
        fields[names.SERVER_SOFTWARE_FIELD] = _joined(servers, MAX_SERVER_SOFTWARE)
    return fields


def guest_fields(
    machine: Resource, discovery: Discovery, left_out: Optional[LeftOut] = None
) -> Dict[str, Any]:
    """What only Azure Migrate says of a virtual machine. ``left_out`` counts
    the values left out whole."""
    left_out = left_out if left_out is not None else LeftOut()
    held = properties_of(machine)
    disks = _records_of(held.get("disks"))
    adapters = _records_of(held.get("networkAdapters"))
    addresses = [
        text_of(address, 64)
        for adapter in adapters
        if is_json_array(adapter.get("ipAddressList"))
        for address in adapter["ipAddressList"]
    ]
    sizes = [size for disk in disks if (size := _number(disk.get("maxSizeInBytes"))) is not None]
    roles: object = held.get("appsAndRoles")
    if not is_json_object(roles):
        roles = discovery.software.get(arm_key(machine.get("id")))
    fields: Dict[str, Any] = {
        names.VCENTER_FIELD: vcenter_name(held, discovery, left_out),
        names.GUEST_OS_VERSION_FIELD: _guest_os(held),
        names.GUEST_FQDN_FIELD: text_of(held.get("vmFqdn")),
        names.IP_ADDRESSES_FIELD: _joined(addresses, MAX_ADDRESSES),
        names.TOOLS_STATUS_FIELD: text_of(held.get("vMwareToolsStatus")),
        names.GUEST_DISCOVERY_TIME_FIELD: text_of(held.get("guestDetailsDiscoveryTimestamp"), 40),
        names.DISK_COUNT_FIELD: len(disks),
        names.NIC_COUNT_FIELD: len(adapters),
        **_support(held.get("productSupportStatus")),
        **_software(roles, held.get("numberOfApplications"), left_out),
    }
    if sizes:
        fields[names.DISK_CAPACITY_FIELD] = round(sum(sizes) / BYTES_PER_GB, 1)
    return {key: value for key, value in fields.items() if value != ""}


def vcenter_name(
    held: Mapping[str, Any], discovery: Discovery, left_out: Optional[LeftOut] = None
) -> str:
    """The name Azure Migrate has for the vCenter a machine belongs to, whole,
    or nothing when it is no host name of at most ``MAX_TEXT`` characters: a
    part of one is never written, since masking replaces a host name only
    whole and finds one in text only by labels DNS allows. ``left_out``, when
    given, counts a name left out once for its vCenter, however many machines
    name it."""
    vcenter = discovery.vcenters.get(arm_key(held.get("vCenterId")), {})
    said = text_of(vcenter.get("fqdn"), MAX_TEXT + 1) or text_of(
        held.get("vCenterFqdn"), MAX_TEXT + 1
    )
    if not said or _whole_host_name(said):
        return said
    if left_out is not None:
        left_out.add("vCenter name", VCENTER_NOT_WRITTEN, key=_vcenter_token(held, discovery))
    return ""


def _whole_host_name(name: str) -> bool:
    """Whether ``name`` can be written whole as a host's name: at most
    ``MAX_TEXT`` characters, no space, and no label empty or longer than DNS
    allows."""
    labels = name.removesuffix(".").split(".")
    return (
        len(name) <= MAX_TEXT
        and not any(character.isspace() for character in name)
        and all(0 < len(label) <= MAX_LABEL for label in labels)
    )


def vcenter_uuid(held: Mapping[str, Any], discovery: Discovery) -> Optional[str]:
    """The instance UUID of the vCenter a machine belongs to, as the listing of
    vCenters gives it, or None when it gives none."""
    vcenter = discovery.vcenters.get(arm_key(held.get("vCenterId")), {})
    return instance_key(vcenter.get("instanceUuid"))


def _vcenter_identity(held: Mapping[str, Any], discovery: Discovery) -> Tuple[str, bool]:
    """The vCenter a machine belongs to, as part of an ID, and whether that is
    by the vCenter's instance UUID: a vCenter two sites discovered is then one,
    under whatever resource each site holds it. A vCenter the listing gives no
    instance UUID for is known by its resource in Azure Migrate. The listing of
    vCenters is read whole or the read fails, so no run takes one for the
    other because it was refused."""
    found = vcenter_uuid(held, discovery)
    if found is not None:
        return digest(found), True
    return digest(arm_key(held.get("vCenterId")) or text_of(held.get("vCenterFqdn"))), False


def _vcenter_token(held: Mapping[str, Any], discovery: Discovery) -> str:
    return _vcenter_identity(held, discovery)[0]


def _host_fields(held: Mapping[str, Any]) -> Dict[str, Any]:
    """What a machine says of its host that vCenter's platform properties also
    say (ADR 0053), in the same words."""
    fields: Dict[str, Any] = {}
    mode: object = held.get("hostInMaintenanceMode")
    if isinstance(mode, bool):
        fields[names.SHARED_MAINTENANCE_FIELD] = IN_MAINTENANCE if mode else IN_SERVICE
    version = text_of(held.get("hostVersion"), 50)
    if version:
        fields[names.SHARED_ESXI_VERSION_FIELD] = version
    return fields


def live_machines(discovery: Discovery) -> List[Resource]:
    """The machines Azure Migrate still holds, in a fixed order; one it marks as
    deleted is not part of the estate."""
    kept = [m for m in discovery.machines if properties_of(m).get("isDeleted") is not True]
    return sorted(kept, key=lambda machine: arm_key(machine.get("id")))


# --- The tree of machines only Azure Migrate read -----------------------


class _Tree:
    """Builds the records of machines no vCenter reading listed, with the
    datacenter, host, datastores and networks each names."""

    def __init__(self, discovery: Discovery, keep_bios_uuid: bool, left_out: LeftOut) -> None:
        self._discovery = discovery
        self._keep_bios_uuid = keep_bios_uuid
        self._left_out = left_out
        self.records: Dict[Tuple[str, str], Record] = {}
        self._stores: Dict[Tuple[str, str], Mapping[str, Any]] = {}
        for vcenter, store in discovery.datastores:
            name = text_of(store.get("symbolicName")).lower()
            if name:
                self._stores.setdefault((vcenter, name), store)

    def _add(self, kind: str, record_type: str, item: str, name: str, place: Record) -> Record:
        record = self.records.get((kind, item))
        if record is None:
            record = {
                "id": item,
                "kind": kind,
                "type": record_type,
                "name": name,
                names.DISCOVERY_SOURCE_FIELD: names.FROM_MIGRATE,
                **place,
            }
            self.records[(kind, item)] = record
        return record

    def add_machine(self, machine: Resource, key: str) -> None:
        held = properties_of(machine)
        vcenter = _vcenter_token(held, self._discovery)
        vcenter_fqdn = vcenter_name(held, self._discovery)
        scope = self._left_out.words("datacenter", held.get("dataCenterScope"), MAX_TEXT)
        datacenter = f"{vcenter}-{digest(scope)}"
        site = scope or vcenter_fqdn or "Datacenter not reported"
        place: Record = {
            "datacenter": datacenter,
            "datacenter_name": site,
            # Azure Migrate names no cluster, so the group says so, not that the
            # hosts stand alone.
            "group_name": f"{site} (clusters not reported)",
        }
        root = self._add(
            "datacenter", "VMwareDatacenter", datacenter, place["datacenter_name"], place
        )
        version = text_of(
            self._discovery.vcenters.get(arm_key(held.get("vCenterId")), {}).get("version"), 50
        )
        root.update({names.VCENTER_FIELD: vcenter_fqdn} if vcenter_fqdn else {})
        root.update({names.VCENTER_VERSION_FIELD: version} if version else {})
        host_name = text_of(held.get("hostName"))
        host = f"{vcenter}-{digest(host_name)}"
        host_record = self._add(
            "host", "VMwareESXiHost", host, host_name or "Host not reported", place
        )
        if host_record.get("power_state") is None:
            host_record["power_state"] = power_state(held.get("hostPowerState"))
        for name, value in _host_fields(held).items():
            host_record.setdefault(name, value)
        firmware = text_of(held.get("firmware"), 20)
        record: Record = {
            "id": key,
            "key": key,
            "kind": "vm",
            "type": "VMwareVirtualMachine",
            "name": text_of(held.get("displayName")) or text_of(machine.get("name")) or key,
            **place,
            "host": host,
            "power_state": power_state(held.get("powerStatus")),
            "cpu_count": held.get("numberOfProcessorCore")
            if _number(held.get("numberOfProcessorCore")) is not None
            else None,
            "memory_size_mib": held.get("allocatedMemoryInMb")
            if _number(held.get("allocatedMemoryInMb")) is not None
            else None,
            "guest_os": words_of(held.get("altGuestName"), MAX_TEXT) or None,
            "instance_uuid": key,
            "bios_uuid": instance_key(held.get("biosGuid")) if self._keep_bios_uuid else None,
            "datastores": self._datastores(held, vcenter, place),
            "networks": self._networks(held, datacenter, place),
            names.DISCOVERY_SOURCE_FIELD: names.FROM_MIGRATE,
            **({names.SHARED_FIRMWARE_FIELD: firmware} if firmware else {}),
            **guest_fields(machine, self._discovery, self._left_out),
        }
        tags: object = held.get("tags")
        if is_json_object(tags):
            record["tags"] = {
                text_of(name): text_of(value) for name, value in tags.items() if text_of(name)
            }
        self.records[("vm", key)] = record

    def _datastores(self, held: Mapping[str, Any], vcenter: str, place: Record) -> List[str]:
        used: Set[str] = set()
        for disk in _records_of(held.get("disks")):
            match = _DATASTORE_OF_PATH.match(text_of(disk.get("path"), 1000))
            store = (
                self._stores.get((arm_key(held.get("vCenterId")), match.group(1).strip().lower()))
                if match
                else None
            )
            if store is None:
                continue
            name = text_of(store.get("symbolicName"))
            item = f"{vcenter}-{digest(text_of(store.get('uuid')) or name)}"
            record = self._add("datastore", "VMwareDatastore", item, name, place)
            capacity, free = _number(store.get("capacityInGb")), _number(store.get("freeSpaceInGb"))
            record.setdefault("datastore_type", text_of(store.get("type"), 20) or None)
            record.setdefault(
                "capacity_bytes", int(capacity * BYTES_PER_GB) if capacity is not None else None
            )
            record.setdefault(
                "free_space_bytes", int(free * BYTES_PER_GB) if free is not None else None
            )
            used.add(item)
        return sorted(used)

    def _networks(self, held: Mapping[str, Any], datacenter: str, place: Record) -> List[str]:
        used: Set[str] = set()
        for adapter in _records_of(held.get("networkAdapters")):
            name = text_of(adapter.get("networkName"))
            if name:
                item = f"{datacenter}-{digest(name)}"
                self._add("network", "VMwareNetwork", item, name, place)
                used.add(item)
        return sorted(used)


@dataclass
class Merged:
    """What a merge found beside the records it returns."""

    dependencies: DependencyReport = field(default_factory=DependencyReport)
    # The kinds of record of which only a part was drawn.
    cut_kinds: Set[str] = field(default_factory=set[str])
    # The values left out whole, by kind.
    left_out: LeftOut = field(default_factory=LeftOut)


def _site_of(machine: Resource) -> str:
    return arm_key(machine.get("id")).split("/machines/", 1)[0]


@dataclass
class _Keyed:
    """Each machine by its key, with what the keying found beside."""

    machines: Dict[str, Resource] = field(default_factory=dict[str, Resource])
    # The key of each machine another site discovered too, by the key of its ID.
    again: Dict[str, str] = field(default_factory=dict[str, str])
    unkeyed: int = 0


def _keyed(
    machines: Sequence[Resource],
    own: Callable[[Mapping[str, Any]], bool],
    read: Collection[str],
    discovery: Discovery,
) -> _Keyed:
    """Each machine by its instance UUID. ``own`` says whether a machine belongs
    to the vCenter the source reads itself, and ``read`` holds the keys that
    reading gave its machines: only a machine of that vCenter may have one of
    them, so a machine of another vCenter with the same instance UUID is keyed
    apart, with its vCenter, and with its own resource ID when that is taken
    too. An instance UUID is unique within one vCenter only. Of two other
    machines with one UUID the first by resource ID keeps it, on every run.

    A machine that a second site discovered in the same vCenter, known by the
    vCenter's instance UUID, is the same machine and is not keyed again."""
    found = _Keyed()
    # Of each key given: the vCenter and the site of the machine that has it.
    holders: Dict[str, Tuple[str, str]] = {}
    ordered = sorted(
        machines, key=lambda held: (not own(properties_of(held)), arm_key(held.get("id")))
    )
    for machine in ordered:
        held = properties_of(machine)
        key = instance_key(held.get("instanceUuid"))
        if key is None:
            found.unkeyed += 1
            continue
        vcenter, by_uuid = _vcenter_identity(held, discovery)
        here = (vcenter, _site_of(machine))
        if key in found.machines or (key in read and not own(held)):
            apart = f"{key}-{vcenter}"
            # The same machine, in the same vCenter, as another site listed it.
            again = next(
                (
                    taken
                    for taken in (key, apart)
                    if by_uuid and _other_site(holders.get(taken), here)
                ),
                None,
            )
            if again is not None:
                found.again[arm_key(machine.get("id"))] = again
                continue
            if apart in found.machines:
                apart = f"{key}-{digest(arm_key(machine.get('id')))}"
            key = apart
        if key not in found.machines:
            found.machines[key] = machine
            holders[key] = here
    return found


def _other_site(holder: Optional[Tuple[str, str]], here: Tuple[str, str]) -> bool:
    """Whether ``holder``, the vCenter and site of a machine that has a key, is
    of the vCenter of ``here`` and of another site."""
    return holder is not None and holder[0] == here[0] and holder[1] != here[1]


class _Own:
    """Whether a machine belongs to the vCenter the source reads itself: by the
    vCenter's instance UUID where vCenter reported its own and Azure Migrate's
    listing carries the machine's vCenter's, and only otherwise by the name
    Azure Migrate has for the vCenter, which may be an address or an alias of
    the one the source reads it at."""

    def __init__(self, discovery: Discovery, vcenter_url: str, read_uuid: Optional[str]) -> None:
        self._discovery = discovery
        self._name = (urlsplit(vcenter_url).hostname or "").lower()
        self._uuid = instance_key(read_uuid)

    def by_uuid(self, held: Mapping[str, Any]) -> Optional[bool]:
        """Whether it does, by instance UUID; None when either side has none."""
        theirs = vcenter_uuid(held, self._discovery)
        if self._uuid is None or theirs is None:
            return None
        return theirs == self._uuid

    def named_as_read(self, held: Mapping[str, Any]) -> bool:
        return bool(self._name) and self._name == vcenter_name(held, self._discovery).lower()

    def __call__(self, held: Mapping[str, Any]) -> bool:
        found = self.by_uuid(held)
        return self.named_as_read(held) if found is None else found


def _stamp_shared(record: Record, fields: Mapping[str, Any]) -> None:
    """Fills a field vCenter's platform properties own only where they did not."""
    for name, value in fields.items():
        if record.get(name) in (None, "", names.NOT_REPORTED):
            record[name] = value


def merge(
    vcenter_records: List[Record],
    discovery: Discovery,
    vcenter_url: str = "",
    keep_bios_uuid: bool = False,
    found: Optional[Merged] = None,
    vcenter_instance_uuid: Optional[str] = None,
) -> List[Record]:
    """The records of the VMware source with Azure Migrate's discovery: the
    vCenter reading's own, each machine of them with what Azure Migrate adds,
    then the machines only Azure Migrate read, then the workloads on machines.
    A machine of the two readings is one only when it belongs to the vCenter
    that was read: by ``vcenter_instance_uuid``, which that vCenter reported of
    itself, or without it by the name Azure Migrate has for the vCenter.
    ``found`` is given what the merge could not say whole."""
    found = found if found is not None else Merged()
    by_key: Dict[str, Record] = {}
    hosts: Dict[str, Record] = {}
    for record in vcenter_records:
        record[names.DISCOVERY_SOURCE_FIELD] = names.FROM_VCENTER
        if record.get("kind") == "host":
            hosts[str(record.get("id"))] = record
        # By the key its node will have: a machine keyed by vCenter's own ID,
        # for want of an instance UUID that is its alone, is matched to nothing.
        key = _machine_key(record)
        if key is not None:
            by_key.setdefault(key, record)

    own = _Own(discovery, vcenter_url, vcenter_instance_uuid)
    live = live_machines(discovery)
    keyed = _keyed(live, own, by_key, discovery)
    _warn_of_other_vcenters(live, own, by_key)
    tree = _Tree(discovery, keep_bios_uuid, found.left_out)
    machine_keys: Dict[str, str] = {}
    stale = renamed = 0
    for key, machine in keyed.machines.items():
        held = properties_of(machine)
        matched = by_key.get(key) if own(held) else None
        if matched is not None:
            renamed += 0 if own.named_as_read(held) else 1
            matched[names.DISCOVERY_SOURCE_FIELD] = names.FROM_BOTH
            for name, value in guest_fields(machine, discovery, found.left_out).items():
                matched.setdefault(name, value)
            firmware = text_of(held.get("firmware"), 20)
            _stamp_shared(matched, {names.SHARED_FIRMWARE_FIELD: firmware} if firmware else {})
            host = hosts.get(str(matched.get("host")))
            if host is not None:
                _stamp_shared(host, _host_fields(held))
        elif own(held):
            # vCenter answers for its own inventory: a machine it no longer
            # lists is one Azure Migrate has not yet let go of.
            stale += 1
            continue
        else:
            tree.add_machine(machine, key)
        machine_keys[arm_key(machine.get("id"))] = key
    drawn = set(machine_keys.values())
    # A machine a second site discovered too is known by either site's ID.
    machine_keys.update({item: key for item, key in keyed.again.items() if key in drawn})
    if renamed:
        logger.warning(
            "%d Azure Migrate machine(s) were matched to the vCenter read by the vCenter's "
            "instance UUID: Azure Migrate knows that vCenter by another name than "
            "VMWARE_VCENTER_URL gives it.",
            renamed,
        )
    if keyed.unkeyed or stale:
        logger.warning(
            "Azure Migrate machines left out: %d without an instance UUID, %d that the "
            "vCenter read no longer lists.",
            keyed.unkeyed,
            stale,
        )
    records = [*vcenter_records, *tree.records.values()]
    machines = {key: record for record in records if (key := _machine_key(record)) is not None}
    workloads = _workloads(discovery, machine_keys, machines, found)
    found.dependencies = stamp_dependencies(
        live, discovery.dependencies, machine_keys, machines, VM_PREFIX
    )
    found.left_out.log(logger)
    return [*records, *workloads]


def _warn_of_other_vcenters(live: Sequence[Resource], own: _Own, read: Collection[str]) -> None:
    """Says how many machines hold the instance UUID of a machine the vCenter
    read lists and are kept apart from it, and by what they were told apart."""
    by_uuid = by_name = 0
    for machine in live:
        held = properties_of(machine)
        if instance_key(held.get("instanceUuid")) not in read or own(held):
            continue
        if own.by_uuid(held) is None:
            by_name += 1
        else:
            by_uuid += 1
    if by_uuid:
        logger.warning(
            "%d Azure Migrate machine(s) hold the instance UUID of a machine the vCenter "
            "read lists and belong to another vCenter, by that vCenter's own instance "
            "UUID; they are kept apart.",
            by_uuid,
        )
    if by_name:
        # Told apart by the name Azure Migrate gives the vCenter, for want of an
        # instance UUID on either side. Should that be the vCenter read under
        # another name, each machine shows twice.
        logger.warning(
            "%d Azure Migrate machine(s) hold the instance UUID of a machine the vCenter "
            "read lists and belong to a vCenter of another name; they are kept apart. The "
            "two vCenters could not be compared by instance UUID, which needs vCenter 8.0 "
            "Update 1 or later and the UUID in Azure Migrate's listing of vCenters. If it "
            "is the same vCenter, set VMWARE_VCENTER_URL to the name Azure Migrate has, or "
            "read that vCenter from one of the two alone.",
            by_name,
        )


def _machine_key(record: Mapping[str, Any]) -> Optional[str]:
    if record.get("kind") != "vm":
        return None
    found: object = record.get("key")
    return found if isinstance(found, str) and found else None


# --- SQL Server and web applications ------------------------------------


def _machines_of(held: Mapping[str, Any], machine_keys: Mapping[str, str]) -> List[str]:
    """The keys of the machines a workload names, in a fixed order."""
    listed: object = held.get("machineArmIds")
    named = [arm_key(value) for value in listed] if is_json_array(listed) else []
    named += [
        arm_key(item.get("machineArmId")) for item in _records_of(held.get("machineOverviewList"))
    ]
    return sorted({machine_keys[name] for name in named if name in machine_keys})


def _workload(kind: str, resource: Resource, name: str, parent: str, depth: int) -> Record:
    return {
        "id": digest(arm_key(resource.get("id")) or name),
        "kind": kind,
        "type": WORKLOAD_TYPES[kind],
        "name": name,
        "parent": parent,
        "depth": depth,
        names.DISCOVERY_SOURCE_FIELD: names.FROM_MIGRATE,
    }


def _live(resources: Optional[List[Resource]]) -> List[Resource]:
    kept = [r for r in resources or [] if properties_of(r).get("isDeleted") is not True]
    return sorted(kept, key=lambda resource: arm_key(resource.get("id")))


def _enabled(value: object) -> str:
    if not isinstance(value, bool):
        return names.NOT_REPORTED
    return names.ENABLED if value else names.DISABLED


def _sql_records(
    discovery: Discovery,
    machine_keys: Mapping[str, str],
    machines: Mapping[str, Record],
    found: Merged,
) -> List[Record]:
    records: List[Record] = []
    instances: Dict[str, Record] = {}
    for server in _live(discovery.sql_servers):
        held = properties_of(server)
        on = [key for key in _machines_of(held, machine_keys) if key in machines]
        if not on:
            continue
        name = text_of(held.get("sqlServerName")) or text_of(server.get("name")) or "SQL Server"
        record = _workload(SQL_INSTANCE, server, name, f"{VM_PREFIX}{on[0]}", DEPTH_ON_MACHINE)
        support: object = held.get("productSupportStatus")
        status = text_of(support.get("supportStatus")) if is_json_object(support) else ""
        count: object = held.get("numberOfUserDatabases")
        record.update(
            {
                names.SQL_EDITION_FIELD: words_of(held.get("edition"), MAX_TEXT),
                names.SQL_VERSION_FIELD: text_of(held.get("version"), 50),
                names.SQL_SUPPORT_STATUS_FIELD: status
                if status in _SUPPORT
                else names.NOT_REPORTED,
                names.SQL_HIGH_AVAILABILITY_FIELD: _enabled(held.get("isHighAvailabilityEnabled")),
                # A failover cluster instance runs on its other machines too.
                "connections": [f"{VM_PREFIX}{key}" for key in on[1:]],
            }
        )
        if isinstance(count, int) and not isinstance(count, bool) and count >= 0:
            record[names.SQL_DATABASE_COUNT_FIELD] = count
        for key in on:
            machine = machines[key]
            machine[names.SQL_INSTANCE_COUNT_FIELD] = (
                machine.get(names.SQL_INSTANCE_COUNT_FIELD, 0) + 1
            )
        instances[arm_key(server.get("id"))] = record
        records.append(record)
    held_by: Dict[str, int] = {}
    for database in _live(discovery.sql_databases):
        held = properties_of(database)
        instance = instances.get(arm_key(held.get("sqlServerArmId")))
        name = found.left_out.words("database name", held.get("databaseName"), MAX_TEXT)
        if instance is None or not name:
            continue
        parent = f"{_WORKLOAD_PREFIXES[SQL_INSTANCE]}{instance['id']}"
        held_by[parent] = held_by.get(parent, 0) + 1
        if held_by[parent] > MAX_DATABASES_PER_INSTANCE:
            continue
        record = _workload(SQL_DATABASE, database, name, parent, DEPTH_IN_INSTANCE)
        size = _number(held.get("sizeMb"))
        record.update(
            {
                names.SQL_COMPATIBILITY_FIELD: text_of(held.get("compatibilityLevel"), 50),
                names.SQL_DATABASE_STATUS_FIELD: text_of(held.get("status"), 50),
                **({names.SQL_DATABASE_SIZE_FIELD: round(size, 1)} if size is not None else {}),
            }
        )
        records.append(record)
    cut = sum(1 for count in held_by.values() if count > MAX_DATABASES_PER_INSTANCE)
    if cut:
        found.cut_kinds.add(SQL_DATABASE)
        logger.warning(
            "%d SQL Server instances hold more than %d databases; the rest are not drawn.",
            cut,
            MAX_DATABASES_PER_INSTANCE,
        )
    return records


def _binding(binding: Mapping[str, Any]) -> str:
    """A binding as a URL, or nothing when a part of it is longer than any
    such part can be, or its host holds a colon and is no IPv6 address: a
    part is never cut. An IPv6 host is bracketed, as a URL writes one, so that
    its colons are not taken for the port's."""
    parts = {"protocol": 20, "hostName": MAX_HOST_NAME, "port": 10}
    said = {key: text_of(binding.get(key), limit + 1) for key, limit in parts.items()}
    if any(len(said[key]) > limit or " " in said[key] for key, limit in parts.items()):
        return ""
    host = said["hostName"]
    if ":" in host:
        bare = host[1:-1] if host.startswith("[") and host.endswith("]") else host
        if not _is_ipv6(bare):
            return ""
        host = f"[{bare}]"
    port = said["port"]
    return f"{said['protocol'] or 'http'}://{host or '*'}" + (f":{port}" if port else "")


def _is_ipv6(host: str) -> bool:
    try:
        ipaddress.IPv6Address(host)
    except ValueError:
        return False
    return True


def _web_records(
    discovery: Discovery,
    machine_keys: Mapping[str, str],
    machines: Mapping[str, Record],
    left_out: LeftOut,
) -> List[Record]:
    records: List[Record] = []
    apps = sorted(discovery.web_apps or [], key=lambda app: arm_key(app[1].get("id")))
    for server_type, app in apps:
        held = properties_of(app)
        on = [key for key in _machines_of(held, machine_keys) if key in machines]
        if not on or held.get("isDeleted") is True:
            continue
        name = (
            left_out.words("web application name", held.get("displayName"), MAX_TEXT)
            or left_out.words("web application name", app.get("name"), MAX_TEXT)
            or "Web application"
        )
        record = _workload(WEB_APP, app, name, f"{VM_PREFIX}{on[0]}", DEPTH_ON_MACHINE)
        bindings = [_binding(binding) for binding in _records_of(held.get("bindings"))]
        left_out.add("web binding", BINDING_NOT_WRITTEN, bindings.count(""))
        frameworks = [
            _spaced(text_of(f.get("name"), 50), text_of(f.get("version"), 30))
            for f in _records_of(held.get("frameworks"))
        ]
        record.update(
            {
                names.WEB_SERVER_TYPE_FIELD: names.IIS if server_type == IIS else names.TOMCAT,
                names.WEB_SERVER_FIELD: text_of(held.get("webServerName")),
                names.WEB_BINDINGS_FIELD: _joined(bindings, MAX_BINDINGS, bindings.count("")),
                names.WEB_FRAMEWORKS_FIELD: _joined(frameworks, MAX_BINDINGS),
                "connections": [f"{VM_PREFIX}{key}" for key in on[1:]],
            }
        )
        for key in on:
            _count(machines[key], names.WEB_APP_COUNT_FIELD)
        records.append(record)
    return records


def _workloads(
    discovery: Discovery,
    machine_keys: Mapping[str, str],
    machines: Mapping[str, Record],
    found: Merged,
) -> List[Record]:
    """The SQL Server instances, their databases and the web applications on the
    machines of this tree. A listing that was read and names none of a machine
    says zero of it; one that was not read says nothing."""
    discovered = {machine_keys[name] for name in machine_keys} & set(machines)
    if discovery.sql_servers is not None:
        for key in discovered:
            machines[key].setdefault(names.SQL_INSTANCE_COUNT_FIELD, 0)
    if discovery.web_apps is not None:
        for key in discovered:
            machines[key].setdefault(names.WEB_APP_COUNT_FIELD, 0)
    return [
        *_sql_records(discovery, machine_keys, machines, found),
        *_web_records(discovery, machine_keys, machines, found.left_out),
    ]


_NOT_FIELDS = frozenset({"id", "kind", "type", "name", "parent", "depth", "connections"})


def workload_node(record: Mapping[str, Any], source: str) -> Optional[ResourceNode]:
    """The tree node of a SQL Server instance, a database or a web application,
    or None for a record that is none of them or names no parent."""
    kind = record.get("kind")
    parent, depth = record.get("parent"), record.get("depth")
    if (
        not isinstance(kind, str)
        or kind not in WORKLOAD_TYPES
        or not isinstance(parent, str)
        or not parent
        or not isinstance(depth, int)
    ):
        logger.warning(
            "Skipping an Azure Migrate record that names no parent: %s",
            sanitize_for_log(record.get("id"), 128),
        )
        return None
    connections: object = record.get("connections")
    return ResourceNode(
        id=f"{_WORKLOAD_PREFIXES[kind]}{record.get('id')}",
        name=str(record.get("name")),
        depth=depth,
        source=source,
        parent_id=parent,
        description=f"{WORKLOAD_TYPES[kind]}: {record.get('name')}",
        resource_type=WORKLOAD_TYPES[kind],
        c4_level="InfrastructureNode",
        extra_fields={
            key: value
            for key, value in record.items()
            if key not in _NOT_FIELDS and value not in (None, "")
        },
        connections=[str(item) for item in connections] if is_json_array(connections) else [],
    )
