"""Whether a resource is serving, and where it is hosted (ADR 0033).

One pure function for each source, taking what its connector already holds of a response and
returning ``active_state`` and, where the source gives them, ``hosting_site`` and
``hosting_unit``. Nothing here makes a request or follows a URL found in a payload. A response
that holds no state named here is UNKNOWN, never ACTIVE: a proof of where an application runs
must not count a resource whose state nobody read. Where signs disagree, stopped wins over
standing by, and standing by over running. An unexpected shape raises nothing.

How a site and a unit longer than ``MAX_TEXT`` are cut is in ``placement_names``.
"""

import re
from typing import Any, Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from ardoq_sync.connectors.placement_names import MAX_TEXT as MAX_TEXT
from ardoq_sync.connectors.placement_names import named as named
from ardoq_sync.connectors.placement_names import text as _text
from ardoq_sync.connectors.placement_names import unit_named as unit_named
from ardoq_sync.csdm import ACTIVE, STANDBY, STOPPED, UNKNOWN
from ardoq_sync.default_registries import ACTIVE_STATE, HOSTING_SITE, HOSTING_UNIT
from ardoq_sync.utils.json_types import is_json_array, is_mapping

MAX_ZONES = 10
# The key a connector keeps the leaves under on the record it built.
LEAVES = "placement"

Path = Tuple[str, ...]


def _word(value: object) -> str:
    return _text(value).lower()


def _leaf(document: object, path: Path) -> object:
    current = document
    for key in path:
        if not is_mapping(current):
            return None
        current = current.get(key)
    return current


def _scalar(value: object) -> Optional[object]:
    if isinstance(value, bool):
        return value
    text = _text(value)
    return text or None


def leaves(document: object, paths: Sequence[Path]) -> Dict[str, Any]:
    """The bounded scalars at ``paths``, keyed by dotted path; the rest is dropped."""
    kept: Dict[str, Any] = {}
    for path in paths:
        value = _scalar(_leaf(document, path))
        if value is not None:
            kept[".".join(path)] = value
    return kept


def _held(record: Mapping[str, Any]) -> Mapping[str, Any]:
    held = record.get(LEAVES)
    return held if is_mapping(held) else {}


def _state(
    words: Iterable[object],
    stopped: FrozenSet[str],
    standby: FrozenSet[str],
    active: FrozenSet[str],
    replica: bool = False,
    off: bool = False,
) -> str:
    seen = {_word(word) for word in words} - {""}
    if off or seen & stopped:
        return STOPPED
    if replica or seen & standby:
        return STANDBY
    if seen & active:
        return ACTIVE
    return UNKNOWN


def _placement(state: str, site: object = None, unit: object = None) -> Dict[str, str]:
    placed = {ACTIVE_STATE: state}
    for key, value in ((HOSTING_SITE, site), (HOSTING_UNIT, unit)):
        text = named(value)
        if text:
            placed[key] = text
    return placed


# --- Azure ---------------------------------------------------------------

AZURE_PATHS: Tuple[Path, ...] = (
    ("extended", "instanceView", "powerState", "code"),
    ("powerState", "code"),
    ("instanceView", "state"),
    ("state",),
    ("status",),
    ("enabled",),
    ("replicationRole",),
    ("secondaryType",),
    ("availabilityZone",),
    ("highAvailability", "standbyAvailabilityZone"),
)
_AZURE_STOPPED = frozenset(
    {"powerstate/stopped", "powerstate/deallocated", "stopped", "paused", "disabled"}
)
_AZURE_ACTIVE = frozenset({"powerstate/running", "running", "ready", "online", "active"})
_AZURE_REPLICA_ROLES = frozenset({"secondary", "asyncreplica", "geoasyncreplica"})
_AZURE_SECONDARY_TYPES = frozenset({"geo", "standby", "named"})
_WRITE_LOCATION = "writeLocations.locationName"
_AZURE_NO_ZONE = "nopreference"


def azure_leaves(properties: object) -> Dict[str, Any]:
    """What the Azure connector keeps of a resource's properties for placement."""
    kept = leaves(properties, AZURE_PATHS)
    locations = _leaf(properties, ("writeLocations",))
    if is_json_array(locations) and locations:
        name = _text(_leaf(locations[0], ("locationName",)))
        if name:
            kept[_WRITE_LOCATION] = name
    return kept


def azure(resource: Mapping[str, Any]) -> Dict[str, str]:
    held = _held(resource)
    role = _word(held.get("replicationRole"))
    state = _state(
        (
            held.get("extended.instanceView.powerState.code"),
            held.get("powerState.code"),
            held.get("instanceView.state"),
            held.get("state"),
            held.get("status"),
        ),
        _AZURE_STOPPED,
        frozenset(),
        _AZURE_ACTIVE,
        replica=role in _AZURE_REPLICA_ROLES
        or _word(held.get("secondaryType")) in _AZURE_SECONDARY_TYPES,
        off=held.get("enabled") is False,
    )
    if state == UNKNOWN and role == "primary":
        state = ACTIVE
    location = _word(resource.get("location"))
    # An account that writes in one region is active there, whatever its home region.
    site = _word(held.get(_WRITE_LOCATION)).replace(" ", "") or location
    zones: object = resource.get("zones")
    names: List[str] = (
        sorted({_text(zone) for zone in zones} - {""})[:MAX_ZONES] if is_json_array(zones) else []
    )
    zone = _text(held.get("availabilityZone"))
    # Azure SQL answers "NoPreference" for a database that is in no chosen zone.
    if not names and zone and _word(zone) != _AZURE_NO_ZONE:
        names = [zone]
    return _placement(state, site, ",".join(f"{location}-{zone}" for zone in names))


# --- AWS -----------------------------------------------------------------

_AWS_STOPPED = frozenset(
    {"stopped", "stopping", "terminated", "shutting-down", "inactive", "disabled"}
)
_AWS_ACTIVE = frozenset({"running", "available", "active", "prepared", "enabled"})
_AWS_REPLICA_SOURCES = ("ReadReplicaSourceDBInstanceIdentifier", "SourceDBInstanceIdentifier")
_AWS_REPLICA_LIST = "ReadReplicaDBInstanceIdentifiers"


def aws_replicas(resources: Iterable[Mapping[str, Any]]) -> FrozenSet[str]:
    """The identifiers and ARNs the database instances of ``resources`` name as their
    read replicas. Cloud Control returns a replica without its source, so the
    source's own list is what tells a replica from a primary."""
    named: Set[str] = set()
    for properties in resources:
        listed: object = properties.get(_AWS_REPLICA_LIST)
        if is_json_array(listed):
            named.update(_text(name) for name in listed)
    return frozenset(named - {""})


def aws(properties: Mapping[str, Any], region: str, replica: bool = False) -> Dict[str, str]:
    """Read before the connector drops the nested properties. ``replica`` says the
    region's listing names this resource as another's read replica."""
    state = properties.get("State")
    words = (
        _leaf(state, ("Name",)) if is_mapping(state) else state,
        properties.get("DBInstanceStatus"),
        properties.get("Status"),
        properties.get("AgentStatus"),
    )
    replica = replica or any(_text(properties.get(name)) for name in _AWS_REPLICA_SOURCES)
    zone = _text(properties.get("AvailabilityZone")) or _text(
        _leaf(properties, ("Placement", "AvailabilityZone"))
    )
    if not zone:
        zones: object = properties.get("AvailabilityZones")
        if is_json_array(zones):
            zone = ",".join(sorted({_text(name) for name in zones} - {""})[:MAX_ZONES])
    return _placement(
        _state(words, _AWS_STOPPED, frozenset(), _AWS_ACTIVE, replica=replica), region, zone
    )


# --- GCP -----------------------------------------------------------------

GCP_PATHS: Tuple[Path, ...] = (
    ("status",),
    ("state",),
    ("settings", "activationPolicy"),
    ("instanceType",),
    ("masterInstanceName",),
    ("role",),
    ("gceZone",),
    ("secondaryGceZone",),
    ("zone",),
)
_GCP_STOPPED = frozenset({"terminated", "stopped", "suspended", "disabled"})
_GCP_ACTIVE = frozenset({"running", "runnable", "ready", "active"})
_GCP_REPLICA_TYPES = frozenset({"read_replica_instance", "read_pool_instance"})
_GCP_ZONE = re.compile(r"[a-z]+(-[a-z]+)*[0-9]+-[a-z]")


def _last_segment(value: object) -> str:
    """A zone's name from the URL or path a document names it by; never requested."""
    return _text(value).rsplit("/", 1)[-1]


def gcp(asset: Mapping[str, Any]) -> Dict[str, str]:
    held = _held(asset)
    replica = (
        _word(held.get("instanceType")) in _GCP_REPLICA_TYPES
        or _word(held.get("role")) == "secondary"
        or bool(_text(held.get("masterInstanceName")))
    )
    state = _state(
        (asset.get("state"), held.get("status"), held.get("state")),
        _GCP_STOPPED,
        frozenset(),
        _GCP_ACTIVE,
        replica=replica,
        off=_word(held.get("settings.activationPolicy")) == "never",
    )
    location = _word(asset.get("location"))
    if _GCP_ZONE.fullmatch(location):
        return _placement(state, location.rsplit("-", 1)[0], location)
    unit = _last_segment(held.get("gceZone")) or _last_segment(held.get("zone"))
    return _placement(state, location, unit)


# --- OCI -----------------------------------------------------------------

OCI_DETAIL_KEYS: Tuple[str, ...] = ("role", "dataguardRole", "faultDomain")
_OCI_STOPPED = frozenset({"stopped", "inactive", "terminated", "terminating", "disabled"})
_OCI_ACTIVE = frozenset({"running", "available", "active"})
_OCI_STANDBY_ROLES = frozenset({"standby", "disabled_standby"})


def oci_leaves(lifecycle_state: object, details: object) -> Dict[str, Any]:
    """What the OCI connector keeps of a search result for placement."""
    kept = leaves(details, tuple((key,) for key in OCI_DETAIL_KEYS))
    state = _text(lifecycle_state)
    if state:
        kept["lifecycle_state"] = state
    return kept


def oci(resource: Mapping[str, Any], region: Optional[str]) -> Dict[str, str]:
    held = _held(resource)
    lifecycle = _word(held.get("lifecycle_state"))
    replica = lifecycle == "standby" or bool(
        {_word(held.get("role")), _word(held.get("dataguardRole"))} & _OCI_STANDBY_ROLES
    )
    return _placement(
        _state((lifecycle,), _OCI_STOPPED, frozenset(), _OCI_ACTIVE, replica=replica),
        region,
        resource.get("availability_domain"),
    )


# --- VMware --------------------------------------------------------------

_CONNECTED = "connected"
_POWERED_ON = "powered_on"
_POWERED_OFF = "powered_off"


def vmware_host_state(host: Optional[Mapping[str, Any]]) -> str:
    """A host that is not connected runs nothing; one in standby is held in reserve."""
    if host is None:
        return UNKNOWN
    connection, power = _word(host.get("connection_state")), _word(host.get("power_state"))
    if (connection and connection != _CONNECTED) or power == _POWERED_OFF:
        return STOPPED
    if power == "standby":
        return STANDBY
    return ACTIVE if connection == _CONNECTED and power == _POWERED_ON else UNKNOWN


def vmware_vm_state(power_state: object, host: Optional[Mapping[str, Any]]) -> str:
    power = _word(power_state)
    if power == _POWERED_OFF:
        return STOPPED
    if power == "suspended":
        return STANDBY
    return vmware_host_state(host) if power == _POWERED_ON else UNKNOWN


def vmware_unit(cluster_name: object, host_name: object, host_id: str) -> str:
    """``<cluster>/<host> (<host id>)``: the ledger reads the zone before the first
    ``/`` and the host from what follows, so a cluster's name may hold neither. A
    host named by its address, or not named, is named by its ID. Long names are cut
    before they are joined, so the host's ID always ends the unit."""
    suffix = f" ({host_id})"
    room = MAX_TEXT - len(suffix)
    cluster = named(cluster_name).replace("/", "_")[: room // 2].strip()
    prefix = f"{cluster}/" if cluster else ""
    host = (named(host_name) or host_id).replace("/", "_")[: room - len(prefix)].strip()
    return f"{prefix}{host}{suffix}"


def vmware(state: str, datacenter_name: object, unit: str) -> Dict[str, str]:
    return _placement(state, datacenter_name, unit)


# --- IBM ACE, Ansible, ServiceNow ----------------------------------------

_ACE_ACTIVE = frozenset({"running", "started"})
_STANDBY_ROLES = frozenset({"standby", "passive", "dr"})


def ace(run_state: object, endpoint_host: str, server_name: object) -> Dict[str, str]:
    """``run_state`` is the ``state`` of an ACE resource's ``active`` block."""
    state = _state((run_state,), frozenset({"stopped"}), frozenset({"standby"}), _ACE_ACTIVE)
    return _placement(state, endpoint_host, unit_named(server_name))


def _role(*values: object) -> bool:
    return any(_word(value) in _STANDBY_ROLES for value in values)


def ansible(
    host: Mapping[str, Any], variables: Mapping[str, Any], fqdn: object, serial: object
) -> Dict[str, str]:
    enabled = host.get("enabled")
    if enabled is False:
        state = STOPPED
    elif enabled is True:
        state = STANDBY if _role(variables.get("ha_role"), variables.get("role")) else ACTIVE
    else:
        state = UNKNOWN
    # The host's name is cut as a unit is. A serial number that does not fit
    # after it whole is left out: a part of one names no machine.
    name, number = unit_named(fqdn), _text(serial)
    unit = f"{name} ({number})" if name and number else name
    if len(unit) > MAX_TEXT:
        unit = name
    return _placement(state, variables.get("site") or variables.get("datacenter"), unit)


_SERVICENOW_ACTIVE = frozenset({"1", "operational"})
_SERVICENOW_STANDBY = frozenset({"4", "dr standby"})
_SERVICENOW_STOPPED = frozenset({"2", "non-operational", "6", "retired"})


def servicenow(
    status: object, label: object, roles: Sequence[object], location: object, rack: object
) -> Dict[str, str]:
    """``status`` is the stored value of operational_status and ``label`` what the
    instance shows for it; either may name the state."""
    state = _state(
        (status, label),
        _SERVICENOW_STOPPED,
        _SERVICENOW_STANDBY,
        _SERVICENOW_ACTIVE,
        replica=_role(*roles),
    )
    return _placement(state, location, unit_named(rack))


def site_and_unit(site: object, unit: object) -> Dict[str, str]:
    """A site and a unit alone, for a record that says where and not in what state:
    a Kubernetes cluster and a ServiceNow hardware asset."""
    placed = _placement(UNKNOWN, site, unit_named(unit))
    del placed[ACTIVE_STATE]
    return placed
