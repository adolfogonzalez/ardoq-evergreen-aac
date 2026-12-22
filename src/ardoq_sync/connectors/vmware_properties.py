"""What vCenter's Virtual Infrastructure JSON API says of virtual machines and
hosts that its REST inventory API does not (ADR 0053).

The inventory API the VMware connector reads returns nothing of a virtual
machine's secure boot, virtual TPM or encryption, nor of a host's maintenance
mode, version or vSAN. vCenter 8.0 Update 1 and later serve its other API, the
one the vSphere Client uses, as JSON under ``/sdk/vim25``, and take the session
of the inventory API on it. This module asks its property collector for a few
named properties of the objects the connector already listed, a fixed number
of objects to a request, and for nothing else.

The properties only enrich the inventory. An older vCenter, a refused
privilege or an answer that cannot be read stops the reading with a warning,
and what was not read is "Not reported"; the inventory still syncs.

The same API says what vCenter is: its own instance UUID, which is read, by one
``GET``, only when Azure Migrate's discovery is read beside vCenter, to tell
whether a machine Azure Migrate lists is one of this vCenter (ADR 0064).

A property vCenter did not return is never read as off. A virtual machine or a
host whose configuration vCenter cannot reach (an orphaned or inaccessible
machine, an encrypted one whose key is unavailable, a disconnected host) comes
back without it, and says "Not reported" too.

Of an encrypted virtual machine only the fact is kept: the identifier of its
key is read to see that it has one, and is dropped as the answer is parsed.
"""

import logging
from dataclasses import dataclass
from typing import (
    Any,
    Dict,
    FrozenSet,
    Iterable,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
    Union,
)

import requests

from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.numbers import ascii_int
from ardoq_sync.utils.security import PerThreadSession, sanitize_for_log
from ardoq_sync.vmware_property_fields import (
    ABSENT,
    BEHIND,
    DISABLED,
    ENABLED,
    ENCRYPTED,
    ENCRYPTION_FIELD,
    ESXI_BUILD_FIELD,
    ESXI_VERSION_FIELD,
    ESXI_VERSION_STATUS_FIELD,
    FIRMWARE_FIELD,
    IN_MAINTENANCE,
    IN_SERVICE,
    MAINTENANCE_MODE_FIELD,
    NEWEST,
    NOT_ENCRYPTED,
    NOT_REPORTED,
    PRESENT,
    SECURE_BOOT_FIELD,
    VIRTUAL_TPM_FIELD,
    VSAN_FIELD,
)

# The first release that serves the API; a later vCenter answers under it too.
VI_JSON_RELEASE = "8.0.1.0"
VI_JSON_PATH = f"/sdk/vim25/{VI_JSON_RELEASE}"
# vCenter's property collector has this identifier on every vCenter.
_COLLECTOR = f"{VI_JSON_PATH}/PropertyCollector/propertyCollector"
RETRIEVE_PATH = f"{_COLLECTOR}/RetrievePropertiesEx"
CONTINUE_PATH = f"{_COLLECTOR}/ContinueRetrievePropertiesEx"
# What vCenter says of itself: the service's content, whose ``about`` holds the
# instance UUID of the vCenter. Its identifier is the same on every vCenter.
SERVICE_CONTENT_PATH = f"{VI_JSON_PATH}/ServiceInstance/ServiceInstance/content"
OBJECTS_PER_REQUEST = 100
# vCenter may answer one request in parts; more parts than this stops the reading.
MAX_PARTS_PER_REQUEST = 20
MAX_TEXT_LENGTH = 64
# The most digits of a build that is compared.
MAX_BUILD_DIGITS = 12

VM, HOST, CLUSTER, DATASTORE = "vm", "host", "cluster", "datastore"
FIRMWARE = "config.firmware"
SECURE_BOOT = "config.bootOptions.efiSecureBootEnabled"
TPM_PRESENT = "summary.config.tpmPresent"
KEY_ID = "config.keyId"
MAINTENANCE = "runtime.inMaintenanceMode"
PRODUCT_VERSION = "summary.config.product.version"
PRODUCT_BUILD = "summary.config.product.build"
VSAN_ENABLED = "config.vsanHostConfig.enabled"
# Inventory kind -> its managed object type and the only properties read of it.
PROPERTY_PATHS: Mapping[str, Tuple[str, Tuple[str, ...]]] = {
    VM: ("VirtualMachine", (FIRMWARE, SECURE_BOOT, TPM_PRESENT, KEY_ID)),
    HOST: ("HostSystem", (MAINTENANCE, PRODUCT_VERSION, PRODUCT_BUILD, VSAN_ENABLED)),
}
# The properties that are texts; every other, but the key, is a truth.
_TEXT_PATHS = frozenset({FIRMWARE, PRODUCT_VERSION, PRODUCT_BUILD})
# The inventory API's name for a vSAN datastore's type.
_VSAN_DATASTORE_TYPE = "VSAN"

ObjectKey = Tuple[str, str]


# What is kept of a property: a truth or a text. Of a key, only that there is one.
PropertyValue = Union[bool, str]


@dataclass(frozen=True)
class ObjectProperties:
    """What vCenter said of one object: each property it returned, and the
    properties it named as ones it could not return or returned in a form that
    cannot be read."""

    values: Mapping[str, PropertyValue]
    missing: FrozenSet[str]


class _Unavailable(Exception):
    """The API did not answer, or not in a shape that can be read."""


def _unboxed(value: object) -> object:
    """A property's value. Where a property may hold any type, the API writes a
    simple value as an object naming its type beside it."""
    return value["_value"] if is_json_object(value) and "_value" in value else value


def _kept(path: str, value: object) -> Optional[PropertyValue]:
    """What is kept of a property's value; None when it cannot be read. Of a key
    only that vCenter named one: its identifier goes no further than here."""
    if path == KEY_ID:
        return True if is_json_object(value) and value else None
    if path in _TEXT_PATHS:
        return value if isinstance(value, str) else None
    return value if isinstance(value, bool) else None


class VSpherePropertyReader:
    """Reads the named properties of virtual machines and hosts, keyed by
    (kind, vCenter ID)."""

    def __init__(self, sessions: PerThreadSession, base_url: str, timeout: int) -> None:
        self._log = logging.getLogger(f"{__name__}.VSpherePropertyReader")
        self._sessions = sessions
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout

    def read(self, objects: Iterable[ObjectKey]) -> Dict[ObjectKey, ObjectProperties]:
        """What vCenter says of each object. An object it did not answer for is left
        out, as is every object after the first request that failed. Never raises."""
        found: Dict[ObjectKey, ObjectProperties] = {}
        by_kind: Dict[str, List[str]] = {}
        for kind, item in objects:
            if kind in PROPERTY_PATHS and item:
                by_kind.setdefault(kind, []).append(item)
        try:
            for kind in sorted(by_kind):
                items = sorted(set(by_kind[kind]))
                for start in range(0, len(items), OBJECTS_PER_REQUEST):
                    chunk = items[start : start + OBJECTS_PER_REQUEST]
                    for item, properties in self._chunk(kind, chunk).items():
                        found[(kind, item)] = properties
        except _Unavailable as e:
            self._log.warning(
                "Continuing without the rest of vCenter's platform properties: %s",
                sanitize_for_log(e),
            )
        self._log.info("Read platform properties of %d VMware inventory items.", len(found))
        return found

    def _chunk(self, kind: str, items: Sequence[str]) -> Dict[str, ObjectProperties]:
        object_type, paths = PROPERTY_PATHS[kind]
        body: Dict[str, Any] = {
            "specSet": [
                {
                    "_typeName": "PropertyFilterSpec",
                    "propSet": [
                        {
                            "_typeName": "PropertySpec",
                            "type": object_type,
                            "all": False,
                            "pathSet": list(paths),
                        }
                    ],
                    "objectSet": [
                        {
                            "_typeName": "ObjectSpec",
                            "obj": {
                                "_typeName": "ManagedObjectReference",
                                "type": object_type,
                                "value": item,
                            },
                            "skip": False,
                        }
                        for item in items
                    ],
                    # An object removed since it was listed is left out of the
                    # answer and does not fail the request.
                    "reportMissingObjectsInResults": True,
                }
            ],
            "options": {"_typeName": "RetrieveOptions"},
        }
        wanted = set(items)
        found: Dict[str, ObjectProperties] = {}
        result = self._post(RETRIEVE_PATH, body)
        for _ in range(MAX_PARTS_PER_REQUEST):
            token = self._collect(result, object_type, wanted, set(paths), found)
            if token is None:
                return found
            result = self._post(CONTINUE_PATH, {"token": token})
        raise _Unavailable(f"an answer came in more than {MAX_PARTS_PER_REQUEST} parts")

    @staticmethod
    def _collect(
        result: object,
        object_type: str,
        wanted: Set[str],
        paths: Set[str],
        found: Dict[str, ObjectProperties],
    ) -> Optional[str]:
        """Adds one part of an answer to ``found``; returns the token of the next
        part, or None after the last. A name that is not a text is no name asked
        for, whatever else it is."""
        if result is None:
            return None
        objects = result.get("objects") if is_json_object(result) else None
        if not is_json_array(objects):
            raise _Unavailable("a malformed answer")
        for entry in objects:
            reference = entry.get("obj") if is_json_object(entry) else None
            if not is_json_object(reference) or not is_json_object(entry):
                raise _Unavailable("a malformed object in an answer")
            item = reference.get("value")
            if reference.get("type") != object_type or not isinstance(item, str):
                continue
            if item not in wanted:
                continue
            values: Dict[str, PropertyValue] = {}
            unread: Set[str] = set()
            properties: object = entry.get("propSet")
            for found_property in properties if is_json_array(properties) else ():
                name = found_property.get("name") if is_json_object(found_property) else None
                if not is_json_object(found_property) or not isinstance(name, str):
                    continue
                if name not in paths:
                    continue
                value = _unboxed(found_property.get("val"))
                kept = _kept(name, value)
                if kept is not None:
                    values[name] = kept
                elif value is not None:
                    # Returned, but not as the documented type: not read as unset.
                    unread.add(name)
            missing: object = entry.get("missingSet")
            for lost in missing if is_json_array(missing) else ():
                path = lost.get("path") if is_json_object(lost) else None
                if isinstance(path, str) and path in paths:
                    unread.add(path)
            found[item] = ObjectProperties(values, frozenset(unread))
        token = result.get("token") if is_json_object(result) else None
        return token if isinstance(token, str) and token else None

    def _post(self, path: str, body: Mapping[str, Any]) -> object:
        try:
            response = self._sessions.get().post(
                f"{self._base_url}{path}", json=body, timeout=self._timeout
            )
            if response.status_code >= 400:
                raise _Unavailable(f"vCenter answered with status {response.status_code}")
            if response.status_code == 204 or not response.content:
                return None
            return response.json()
        except (requests.RequestException, ValueError, RecursionError) as e:
            # An answer nested past what the parser follows is one that cannot be
            # read, not a reason to lose the inventory.
            raise _Unavailable(sanitize_for_log(e)) from e


def read_instance_uuid(
    sessions: PerThreadSession, base_url: str, timeout: int, log: logging.Logger
) -> Optional[str]:
    """The instance UUID vCenter gives itself, as the text it answered, or None
    when it serves no such answer: a vCenter before 8.0 Update 1, a refusal or
    an answer that cannot be read. Never raises; ``log`` is its caller's."""
    try:
        response = sessions.get().get(
            f"{base_url.rstrip('/')}{SERVICE_CONTENT_PATH}", timeout=timeout
        )
        if response.status_code != 200:
            raise _Unavailable(f"vCenter answered with status {response.status_code}")
        content: object = response.json()
    except (requests.RequestException, ValueError, RecursionError, _Unavailable) as e:
        log.info(
            "vCenter did not report its own instance UUID (%s); it is known to Azure "
            "Migrate's discovery by its name.",
            sanitize_for_log(e),
        )
        return None
    about: object = content.get("about") if is_json_object(content) else None
    found: object = about.get("instanceUuid") if is_json_object(about) else None
    return found.strip()[:MAX_TEXT_LENGTH] if isinstance(found, str) and found.strip() else None


def _answered(properties: Optional[ObjectProperties], path: str) -> bool:
    return properties is not None and path not in properties.missing


def _text(properties: Optional[ObjectProperties], path: str) -> Optional[str]:
    value = properties.values.get(path) if properties is not None else None
    if not isinstance(value, str) or not value.strip():
        return None
    return value.strip()[:MAX_TEXT_LENGTH]


def _version_key(version: object) -> Optional[Tuple[int, ...]]:
    """``8.0.3`` as numbers, or None for a version not written so."""
    parts = version.split(".") if isinstance(version, str) else []
    numbers = [ascii_int(part, 6) for part in parts]
    if not numbers or any(number is None for number in numbers):
        return None
    return tuple(number for number in numbers if number is not None)


def _build_key(build: object) -> Optional[int]:
    """A build written as a number, or None."""
    return ascii_int(build, MAX_BUILD_DIGITS) if isinstance(build, str) else None


def _vm_fields(properties: Optional[ObjectProperties]) -> Dict[str, Any]:
    """A virtual machine's fields. Secure boot, the TPM and the key are optional:
    a machine without one has no such property. They are read as off only when
    vCenter returned the machine's configuration, which its firmware shows; a
    machine vCenter cannot reach comes back without any of it."""
    firmware = _text(properties, FIRMWARE)
    fields: Dict[str, Any] = {
        SECURE_BOOT_FIELD: NOT_REPORTED,
        VIRTUAL_TPM_FIELD: NOT_REPORTED,
        ENCRYPTION_FIELD: NOT_REPORTED,
    }
    if properties is None or firmware is None:
        return fields
    fields[FIRMWARE_FIELD] = firmware
    values = properties.values
    if _answered(properties, SECURE_BOOT):
        fields[SECURE_BOOT_FIELD] = ENABLED if values.get(SECURE_BOOT) is True else DISABLED
    if _answered(properties, TPM_PRESENT):
        fields[VIRTUAL_TPM_FIELD] = PRESENT if values.get(TPM_PRESENT) is True else ABSENT
    if _answered(properties, KEY_ID):
        fields[ENCRYPTION_FIELD] = ENCRYPTED if values.get(KEY_ID) is True else NOT_ENCRYPTED
    return fields


def _host_fields(properties: Optional[ObjectProperties]) -> Dict[str, Any]:
    """A host's fields. Nothing here is read as off unless vCenter said so: a
    disconnected host comes back without its configuration, and a host's vSAN
    setting has no other property beside it to show that it did."""
    fields: Dict[str, Any] = {MAINTENANCE_MODE_FIELD: NOT_REPORTED, VSAN_FIELD: NOT_REPORTED}
    if properties is None:
        return fields
    maintenance = properties.values.get(MAINTENANCE)
    if isinstance(maintenance, bool) and _answered(properties, MAINTENANCE):
        fields[MAINTENANCE_MODE_FIELD] = IN_MAINTENANCE if maintenance else IN_SERVICE
    vsan = properties.values.get(VSAN_ENABLED)
    if isinstance(vsan, bool) and _answered(properties, VSAN_ENABLED):
        fields[VSAN_FIELD] = ENABLED if vsan else DISABLED
    for field_name, path in (
        (ESXI_VERSION_FIELD, PRODUCT_VERSION),
        (ESXI_BUILD_FIELD, PRODUCT_BUILD),
    ):
        text = _text(properties, path)
        if text is not None:
            fields[field_name] = text
    return fields


def _cluster_vsan(states: Sequence[str]) -> str:
    """A cluster uses vSAN when a host of it does, and does not when every host of
    it said so. With no host, or a host that was not reported and none that
    uses it, nothing is known."""
    if ENABLED in states:
        return ENABLED
    return DISABLED if states and all(state == DISABLED for state in states) else NOT_REPORTED


def _datastore_vsan(datastore_type: object) -> str:
    """Whether a datastore is a vSAN datastore, which its type says; a datastore
    whose type was not read says nothing."""
    if not isinstance(datastore_type, str) or not datastore_type.strip():
        return NOT_REPORTED
    return ENABLED if datastore_type.strip().upper() == _VSAN_DATASTORE_TYPE else DISABLED


def stamp_properties(
    records: Sequence[Dict[str, Any]], read: Mapping[ObjectKey, ObjectProperties]
) -> None:
    """Writes what was read onto the connector's records: on each virtual machine
    its firmware, secure boot, virtual TPM and encryption; on each host its
    maintenance mode, version, build and vSAN, and whether its version is
    behind the newest among the hosts; on each cluster whether a host of it
    uses vSAN; on each datastore whether it is a vSAN datastore, which its type
    already says.

    A host is "Newest in estate" only when every host's version and build were
    read: with one unread, a newer one may be there. Two hosts of one version
    are told apart by their build, so a patch that keeps the version counts.
    "Behind" needs no such care: it is said on the version alone when a build
    is unread."""
    every_version_read = True
    vsan_of_cluster: Dict[str, List[str]] = {}
    hosts: List[Tuple[Dict[str, Any], Optional[Tuple[int, ...]]]] = []
    for record in records:
        kind, item = record.get("kind"), str(record.get("id"))
        if kind == VM:
            record.update(_vm_fields(read.get((VM, item))))
        elif kind == HOST:
            record.update(_host_fields(read.get((HOST, item))))
            key = _version_key(record.get(ESXI_VERSION_FIELD))
            hosts.append((record, key))
            if key is None:
                every_version_read = False
            if record.get("cluster"):
                vsan_of_cluster.setdefault(str(record["cluster"]), []).append(record[VSAN_FIELD])
        elif kind == DATASTORE:
            record[VSAN_FIELD] = _datastore_vsan(record.get("datastore_type"))
    builds = [_build_key(host.get(ESXI_BUILD_FIELD)) for host, key in hosts if key is not None]
    every_build_read = all(build is not None for build in builds)
    # The build breaks a tie of versions only when every host's is a number.
    ranked = [
        (host, None if key is None else (key, (_build_key(host.get(ESXI_BUILD_FIELD)) or 0)))
        for host, key in hosts
    ]
    if not every_build_read:
        ranked = [(host, None if rank is None else (rank[0], 0)) for host, rank in ranked]
    newest = max((rank for _, rank in ranked if rank is not None), default=None)
    for host, rank in ranked:
        if rank is None or newest is None:
            host[ESXI_VERSION_STATUS_FIELD] = NOT_REPORTED
        elif rank < newest:
            host[ESXI_VERSION_STATUS_FIELD] = BEHIND
        else:
            whole = every_version_read and every_build_read
            host[ESXI_VERSION_STATUS_FIELD] = NEWEST if whole else NOT_REPORTED
    for record in records:
        if record.get("kind") == CLUSTER:
            record[VSAN_FIELD] = _cluster_vsan(vsan_of_cluster.get(str(record.get("id")), ()))
