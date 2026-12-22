"""The VMware guest inventory as Gold views (ADR 0064).

Three views over the cleansed VMware table: each virtual machine with what the
guest says of itself, each piece of software installed on one, and each
dependency of one: a machine or an address it was seen to call. All read the
source's newest batch only, so a machine that went, software that was removed
or a dependency no longer seen is in no later batch and is not shown.

The software list is what Azure Migrate's discovery reports; the vCenter reading
has none. A machine whose guest was never read has a row in the first view, with
empty guest columns, and none in the second, which is not the same as a machine
with nothing installed: the discovery source column says which reading a row
came from.

The dependencies are what Azure Migrate's dependency analysis exported, read
only with a flag of its own. A machine without a row in the third view either
calls nothing or was not reported: the dependency status column of the first
view says which.

The views are refreshed with the other Gold views whatever the sync's feature
flags say; while Azure Migrate is off the guest columns are empty and the
software and dependency views have no row. Statement text is built only from constants and
validated names.
"""

from typing import Mapping, Tuple

from ardoq_sync import azure_migrate_fields as names
from ardoq_sync.canonical import dog_tags
from ardoq_sync.canonical.cleanse_tables import (
    KIND_RECORDS,
    TOKEN_SOURCES,
    batch_log_table,
    clean_table,
    latest_source_batch_sql,
)
from ardoq_sync.canonical.layout import CanonicalSchemas
from ardoq_sync.canonical.statements import validated_names
from ardoq_sync.store.uc_semantics import Relation, Semantics, semantics_for
from ardoq_sync.utils.dog_tag import DOG_TAG_APM_FIELD, DOG_TAG_TRMP_FIELD

VIEW_MACHINES_CURRENT = "vw_vmware_machines_current"
VIEW_INSTALLED_SOFTWARE_CURRENT = "vw_vmware_installed_software_current"
VIEW_DEPENDENCIES_CURRENT = "vw_vmware_dependencies_current"
VMWARE_GUEST_VIEWS: Tuple[str, ...] = (
    VIEW_MACHINES_CURRENT,
    VIEW_INSTALLED_SOFTWARE_CURRENT,
    VIEW_DEPENDENCIES_CURRENT,
)

_SOURCE_TABLE = "vmware"
# The virtual machine's type as the cleansed table holds it: case-folded.
MACHINE_TYPE = "vmwarevirtualmachine"

_TEXT = "STRING"
_COUNT = "BIGINT"
_DAY = "DATE"
_SIZE = "DOUBLE"
# Each published field of a machine, with the type it is read as.
_MACHINE_FIELDS: Mapping[str, str] = {
    names.DISCOVERY_SOURCE_FIELD: _TEXT,
    names.VCENTER_FIELD: _TEXT,
    "power_state": _TEXT,
    "cpu_count": _COUNT,
    "memory_size_mib": _COUNT,
    "guest_os": _TEXT,
    names.GUEST_OS_VERSION_FIELD: _TEXT,
    names.OS_SUPPORT_STATUS_FIELD: _TEXT,
    names.OS_SUPPORT_END_FIELD: _DAY,
    names.GUEST_FQDN_FIELD: _TEXT,
    names.IP_ADDRESSES_FIELD: _TEXT,
    names.TOOLS_STATUS_FIELD: _TEXT,
    names.DISK_COUNT_FIELD: _COUNT,
    names.DISK_CAPACITY_FIELD: _SIZE,
    names.NIC_COUNT_FIELD: _COUNT,
    names.SOFTWARE_COUNT_FIELD: _COUNT,
    names.SERVER_SOFTWARE_FIELD: _TEXT,
    names.SQL_INSTANCE_COUNT_FIELD: _COUNT,
    names.WEB_APP_COUNT_FIELD: _COUNT,
    names.GUEST_DISCOVERY_TIME_FIELD: _TEXT,
    names.DEPENDENCY_STATUS_FIELD: _TEXT,
    names.DEPENDENCY_LAST_READ_FIELD: _TEXT,
    names.DEPENDENCY_OUTBOUND_FIELD: _COUNT,
    names.DEPENDENCY_INBOUND_FIELD: _COUNT,
    names.DEPENDENCY_EXTERNAL_FIELD: _COUNT,
    names.DEPENDENCY_CROSS_DATACENTER_FIELD: _COUNT,
}
# Each field of one dependency of a machine, with the type it is read as.
_DEPENDENCY_FIELDS: Mapping[str, str] = {
    "destination_record_id": _TEXT,
    "destination_name": _TEXT,
    "destination_address": _TEXT,
    "destination_ports": _TEXT,
    "source_processes": _TEXT,
    "destination_processes": _TEXT,
    "observations": _COUNT,
    names.DEPENDENCY_ROW_LAST_READ: _TEXT,
}
_KEY_COLUMNS: Tuple[str, ...] = (
    "machine_source_record_id",
    "machine_name",
    "instance_uuid",
    DOG_TAG_APM_FIELD,
    DOG_TAG_TRMP_FIELD,
)
VIEW_MACHINES_COLUMNS: Tuple[str, ...] = (*_KEY_COLUMNS, *_MACHINE_FIELDS, "batch_id")
VIEW_INSTALLED_SOFTWARE_COLUMNS: Tuple[str, ...] = (
    *_KEY_COLUMNS,
    names.DISCOVERY_SOURCE_FIELD,
    "software",
    "batch_id",
)
VIEW_DEPENDENCIES_COLUMNS: Tuple[str, ...] = (*_KEY_COLUMNS, *_DEPENDENCY_FIELDS, "batch_id")

_COMMENTS: Mapping[str, str] = {
    "machine_source_record_id": (
        "The record ID of the virtual machine in the cleansed VMware table; joins the three "
        "views, and the entity through the cross-reference of source records."
    ),
    "machine_name": "The name of the virtual machine as vCenter or Azure Migrate gives it.",
    "instance_uuid": "The instance UUID vCenter gave the machine, lower-cased, or null.",
    DOG_TAG_APM_FIELD: "The application key (APMnnnnn) the machine is tagged with, or null.",
    DOG_TAG_TRMP_FIELD: "The product key (TRMPnnnnn) the machine is tagged with, or null.",
    names.DISCOVERY_SOURCE_FIELD: (
        "Which reading the row came from: vCenter, Azure Migrate, or both. Null while "
        "Azure Migrate is off. A guest column is filled only where Azure Migrate read."
    ),
    names.VCENTER_FIELD: "The vCenter Server that manages the machine.",
    "power_state": "POWERED_ON, POWERED_OFF or SUSPENDED.",
    "cpu_count": "Virtual processor cores.",
    "memory_size_mib": "Allocated memory, in MiB.",
    "guest_os": "The guest operating system as the source names it.",
    names.GUEST_OS_VERSION_FIELD: "The operating system name and version the guest reports.",
    names.OS_SUPPORT_STATUS_FIELD: (
        "The support status of the operating system as Azure Migrate reports it: Mainstream, "
        "Extended, Unknown or Not reported."
    ),
    names.OS_SUPPORT_END_FIELD: "The day support of the operating system ends, when reported.",
    names.GUEST_FQDN_FIELD: "The fully qualified domain name the guest reports.",
    names.IP_ADDRESSES_FIELD: "The IP addresses of the network adapters of the machine.",
    names.TOOLS_STATUS_FIELD: "The status of VMware Tools in the guest.",
    names.DISK_COUNT_FIELD: "Virtual disks.",
    names.DISK_CAPACITY_FIELD: "The summed maximum size of the virtual disks, in GB.",
    names.NIC_COUNT_FIELD: "Network adapters.",
    names.SOFTWARE_COUNT_FIELD: (
        "Applications installed in the guest; the list is in vw_vmware_installed_software_current."
    ),
    names.SERVER_SOFTWARE_FIELD: "The server products found among the installed software.",
    names.SQL_INSTANCE_COUNT_FIELD: "SQL Server instances found on the machine.",
    names.WEB_APP_COUNT_FIELD: "Web applications found on the machine.",
    names.GUEST_DISCOVERY_TIME_FIELD: "When the guest was last read, in UTC.",
    names.DEPENDENCY_STATUS_FIELD: (
        "Whether the dependency analysis of Azure Migrate reported the machine: Reported or "
        "Not reported. Null while dependencies are not read. Only a Reported machine with "
        "no dependency calls nothing."
    ),
    names.DEPENDENCY_LAST_READ_FIELD: (
        "The day the dependencies shown were read, on a machine whose export could not be "
        "read in this batch: its counts and its rows in vw_vmware_dependencies_current are "
        "those of that day. Null on a machine read in this batch and on one never read."
    ),
    names.DEPENDENCY_OUTBOUND_FIELD: "Machines of the estate this machine was seen to call.",
    names.DEPENDENCY_INBOUND_FIELD: "Machines of the estate seen to call this machine.",
    names.DEPENDENCY_EXTERNAL_FIELD: (
        "Addresses outside the estate this machine was seen to call or to be called from."
    ),
    names.DEPENDENCY_CROSS_DATACENTER_FIELD: (
        "Machines this machine was seen to call that are in another datacenter."
    ),
    "destination_record_id": (
        "The record ID of the machine called, which is machine_source_record_id of its own "
        "rows; null when the destination is an address outside the estate."
    ),
    "destination_name": "The name of the machine called; null for an address outside the estate.",
    "destination_address": "The IP address the destination was called at, when reported.",
    "destination_ports": "The destination ports seen, at most 20, in ascending order.",
    "source_processes": "The processes on this machine seen to call, at most 20.",
    "destination_processes": "The processes on the destination seen to answer, at most 20.",
    "observations": "How many rows of the export of Azure Migrate were seen for the pair.",
    names.DEPENDENCY_ROW_LAST_READ: (
        "The day the row was last read, when it is a call to a machine of the estate that no "
        "export could name since, as one Azure Migrate no longer discovers: the call is kept "
        "as last read and counted in the columns of the machine. Null on any other row."
    ),
    "software": "One installed application: its name, its version and, in brackets, its publisher.",
    "batch_id": "The run the row was read in: the newest batch of the VMware source.",
}

VIEW_SEMANTICS: Mapping[str, Semantics] = {
    VIEW_MACHINES_CURRENT: semantics_for(
        "Each VMware virtual machine in the newest batch of the VMware source, once, with "
        "what vCenter and the discovery of Azure Migrate say of it and of its guest. The guest "
        "columns are filled only for a machine Azure Migrate read; an empty one says the "
        "guest was not read, never that the guest has none. Metadata only; the IP "
        "addresses, the host name of the guest and the vCenter are network metadata of the "
        "estate, so the view is for the exposure readers.",
        VIEW_MACHINES_COLUMNS,
        _COMMENTS,
    ),
    VIEW_INSTALLED_SOFTWARE_CURRENT: semantics_for(
        "Each application installed on a VMware virtual machine in the newest batch of the "
        "VMware source, as the discovery of Azure Migrate reports it: one row for each machine "
        "and application. A machine without a row was not read for software, which is not "
        "the same as holding none; at most 500 applications of one machine are listed, and "
        "vw_vmware_machines_current holds the count. Count applications as rows.",
        VIEW_INSTALLED_SOFTWARE_COLUMNS,
        _COMMENTS,
    ),
    VIEW_DEPENDENCIES_CURRENT: semantics_for(
        "Each dependency of a VMware virtual machine in the newest batch of the VMware "
        "source, as the agentless dependency analysis of Azure Migrate exported it for the "
        "last 30 days: one row for each machine and each machine or outside address it was "
        "seen to call, with the ports and processes. A machine without a row either calls "
        "nothing or was not reported; vmware_dependency_status in vw_vmware_machines_current "
        "says which, and vmware_dependency_last_read there names the day of the rows of a "
        "machine whose export could not be read in this batch; last_read names the day of a "
        "call kept to a machine no export could name since. At most 200 dependencies of "
        "one machine are listed. Addresses are "
        "network metadata of the estate; treat them as restricted.",
        VIEW_DEPENDENCIES_COLUMNS,
        _COMMENTS,
    ),
}


def _text(path: str) -> str:
    return f"nullif(trim(get_json_object(attributes_json, '$.extra_fields.{path}')), '')"


def _field(name: str, kind: str) -> str:
    """A published field of a cleansed row, read from its extra fields as ``kind``."""
    return _text(name) if kind == _TEXT else f"try_cast({_text(name)} AS {kind})"


def _dependency(name: str, kind: str) -> str:
    """A field of one exploded dependency, read as ``kind``."""
    text = f"nullif(trim(get_json_object(dependency, '$.{name}')), '')"
    return text if kind == _TEXT else f"try_cast({text} AS {kind})"


def _keys() -> str:
    return (
        "source_record_id AS machine_source_record_id, natural_name AS machine_name, "
        f"lower({_text('instance_uuid')}) AS instance_uuid, "
        f"{dog_tags.primary_sql(_SOURCE_TABLE, dog_tags.APM)} AS {DOG_TAG_APM_FIELD}, "
        f"{dog_tags.primary_sql(_SOURCE_TABLE, dog_tags.TRMP)} AS {DOG_TAG_TRMP_FIELD}"
    )


def view_bodies(catalog: str, schemas: CanonicalSchemas) -> Mapping[str, str]:
    """The three views' bodies, over the machines of the source's newest batch."""
    catalog, schemas = validated_names(catalog, schemas)
    table = clean_table(catalog, schemas, _SOURCE_TABLE)
    latest = latest_source_batch_sql(
        KIND_RECORDS, table, batch_log_table(catalog, schemas), TOKEN_SOURCES[_SOURCE_TABLE]
    )
    machines = (
        f"FROM {table} WHERE _ingest_batch_id = {latest} "
        f"AND lower(coalesce(entity_type, '')) = '{MACHINE_TYPE}'"
    )
    fields = ", ".join(f"{_field(name, kind)} AS {name}" for name, kind in _MACHINE_FIELDS.items())
    software = (
        "from_json(get_json_object(attributes_json, "
        f"'$.extra_fields.{names.INSTALLED_SOFTWARE_FIELD}'), 'ARRAY<STRING>')"
    )
    source = names.DISCOVERY_SOURCE_FIELD
    # Each dependency is an object, read as the JSON text the document holds.
    dependencies = (
        "from_json(get_json_object(attributes_json, "
        f"'$.extra_fields.{names.DEPENDENCIES_FIELD}'), 'ARRAY<STRING>')"
    )
    dependency_fields = ", ".join(
        f"{_dependency(name, kind)} AS {name}" for name, kind in _DEPENDENCY_FIELDS.items()
    )
    return {
        VIEW_MACHINES_CURRENT: (
            f"SELECT {_keys()}, {fields}, _ingest_batch_id AS batch_id {machines}"  # noqa: S608
        ),
        VIEW_INSTALLED_SOFTWARE_CURRENT: (
            f"SELECT {', '.join(_KEY_COLUMNS)}, {source}, software, batch_id FROM ("  # noqa: S608
            f"SELECT {_keys()}, {_field(source, _TEXT)} AS {source}, "
            f"explode({software}) AS software, _ingest_batch_id AS batch_id {machines}"
            ") WHERE software IS NOT NULL"
        ),
        VIEW_DEPENDENCIES_CURRENT: (
            f"SELECT {', '.join(_KEY_COLUMNS)}, {dependency_fields}, batch_id FROM ("  # noqa: S608
            f"SELECT {_keys()}, explode({dependencies}) AS dependency, "
            f"_ingest_batch_id AS batch_id {machines}"
            ") WHERE dependency IS NOT NULL"
        ),
    }


class VMwareGuestViews:
    """The three views as a set of derived views the Gold task refreshes. They own
    no table and record nothing of a batch."""

    def __init__(self, catalog: str, schemas: CanonicalSchemas) -> None:
        self._catalog, self._schemas = validated_names(catalog, schemas)

    def tables(self) -> Tuple[Tuple[Relation, str, Semantics], ...]:
        return ()

    def views(self) -> Tuple[Tuple[Relation, str, Semantics], ...]:
        bodies = view_bodies(self._catalog, self._schemas)
        return tuple(
            (Relation(self._catalog, self._schemas.gold, name), bodies[name], VIEW_SEMANTICS[name])
            for name in VMWARE_GUEST_VIEWS
        )

    def materialise(self) -> None:
        """Nothing: the views read the cleansed table as it is."""

    def evaluate(self, run_id: str) -> None:
        """Nothing: the views say nothing of a batch that is audited."""
