"""The names and values of what Azure Migrate's discovery says of a VMware
estate: its virtual machines, their guests, and the SQL Server instances,
databases and web applications found on them (ADR 0064).

Names only, with no import, so the reader that writes the fields, the registries
that publish them and the Ardoq blueprint that shows them share one spelling.
The report, the viewpoint, the broadcast and the charts made of the fields are
listed here too, as plain rows the use case catalogue reads.
"""

from typing import Dict, Mapping, Tuple

# Switched on like a product (feature.vmware_azure_migrate.enabled): its fields,
# types, report, viewpoint, broadcast and charts are looked for in Ardoq, and
# written to a blueprint, only while it is on.
PRODUCT_AZURE_MIGRATE = "migrate"

# The record types only this reading produces, and the Ardoq component type each
# becomes. A virtual machine, host, datacenter, datastore and network keep the
# VMware source's own types.
SQL_INSTANCE_TYPE = "VMwareSqlServerInstance"
SQL_DATABASE_TYPE = "VMwareSqlDatabase"
WEB_APPLICATION_TYPE = "VMwareWebApplication"
AZURE_MIGRATE_TYPE_REGISTRY: Dict[str, str] = {
    f"VMware_{SQL_INSTANCE_TYPE}": "Database Server",
    f"VMware_{SQL_DATABASE_TYPE}": "Database",
    f"VMware_{WEB_APPLICATION_TYPE}": "Web Application",
}
AZURE_MIGRATE_TYPE_NAMES: Tuple[str, ...] = tuple(AZURE_MIGRATE_TYPE_REGISTRY.values())

# On every node of the VMware tree: which reading it came from.
DISCOVERY_SOURCE_FIELD = "vmware_discovery_source"
FROM_VCENTER = "vCenter"
FROM_MIGRATE = "Azure Migrate"
FROM_BOTH = "vCenter and Azure Migrate"

# On a virtual machine.
VCENTER_FIELD = "vmware_vcenter"
GUEST_OS_VERSION_FIELD = "vmware_guest_os_version"
OS_SUPPORT_STATUS_FIELD = "vmware_os_support_status"
OS_SUPPORT_END_FIELD = "vmware_os_support_end_date"
GUEST_FQDN_FIELD = "vmware_guest_fqdn"
IP_ADDRESSES_FIELD = "vmware_ip_addresses"
TOOLS_STATUS_FIELD = "vmware_tools_status"
DISK_COUNT_FIELD = "vmware_disk_count"
DISK_CAPACITY_FIELD = "vmware_disk_capacity_gb"
NIC_COUNT_FIELD = "vmware_nic_count"
SOFTWARE_COUNT_FIELD = "vmware_installed_software_count"
SERVER_SOFTWARE_FIELD = "vmware_server_software"
SQL_INSTANCE_COUNT_FIELD = "vmware_sql_instance_count"
WEB_APP_COUNT_FIELD = "vmware_web_app_count"
GUEST_DISCOVERY_TIME_FIELD = "vmware_guest_discovery_time"
# On a datacenter.
VCENTER_VERSION_FIELD = "vmware_vcenter_version"
# On a SQL Server instance.
SQL_EDITION_FIELD = "vmware_sql_edition"
SQL_VERSION_FIELD = "vmware_sql_version"
SQL_SUPPORT_STATUS_FIELD = "vmware_sql_support_status"
SQL_DATABASE_COUNT_FIELD = "vmware_sql_database_count"
SQL_HIGH_AVAILABILITY_FIELD = "vmware_sql_high_availability"
# On a SQL Server database.
SQL_DATABASE_SIZE_FIELD = "vmware_sql_database_size_mb"
SQL_COMPATIBILITY_FIELD = "vmware_sql_compatibility_level"
SQL_DATABASE_STATUS_FIELD = "vmware_sql_database_status"
# On a web application.
WEB_SERVER_TYPE_FIELD = "vmware_web_server_type"
WEB_SERVER_FIELD = "vmware_web_server"
WEB_BINDINGS_FIELD = "vmware_web_bindings"
WEB_FRAMEWORKS_FIELD = "vmware_web_frameworks"

# The full list of a machine's installed software, each "name version (provider)".
# It reaches the read model and the Gold view; it has no field in Ardoq, where
# the count and the server software stand for it.
INSTALLED_SOFTWARE_FIELD = "installed_software"

# Three fields vCenter's platform properties own (ADR 0053) that Azure Migrate
# can also say: the machine's firmware and its host's maintenance mode and
# version. This reading fills one only where the other has not.
SHARED_FIRMWARE_FIELD = "vmware_firmware"
SHARED_MAINTENANCE_FIELD = "vmware_maintenance_mode"
SHARED_ESXI_VERSION_FIELD = "vmware_esxi_version"
SHARED_PLATFORM_FIELDS: Tuple[str, ...] = (
    SHARED_FIRMWARE_FIELD,
    SHARED_MAINTENANCE_FIELD,
    SHARED_ESXI_VERSION_FIELD,
)

ENABLED = "Enabled"
DISABLED = "Disabled"
IIS = "IIS"
TOMCAT = "Tomcat"
# What Azure Migrate's product support status says, as its API spells it.
SUPPORT_MAINSTREAM = "Mainstream"
SUPPORT_EXTENDED = "Extended"
SUPPORT_UNKNOWN = "Unknown"
# Azure Migrate was asked and did not say: a listing the identity may not read,
# a guest the appliance holds no credential for, or a property left out.
NOT_REPORTED = "Not reported"

# Source attribute -> the Ardoq field it is published as.
AZURE_MIGRATE_OWN_FIELDS: Dict[str, str] = {
    DISCOVERY_SOURCE_FIELD: "VMware_Discovery_Source",
    VCENTER_FIELD: "VMware_vCenter",
    VCENTER_VERSION_FIELD: "VMware_vCenter_Version",
    GUEST_OS_VERSION_FIELD: "VMware_Guest_OS_Version",
    OS_SUPPORT_STATUS_FIELD: "VMware_OS_Support_Status",
    OS_SUPPORT_END_FIELD: "VMware_OS_Support_End_Date",
    GUEST_FQDN_FIELD: "VMware_Guest_FQDN",
    IP_ADDRESSES_FIELD: "VMware_IP_Addresses",
    TOOLS_STATUS_FIELD: "VMware_Tools_Status",
    DISK_COUNT_FIELD: "VMware_Disk_Count",
    DISK_CAPACITY_FIELD: "VMware_Disk_Capacity_GB",
    NIC_COUNT_FIELD: "VMware_NIC_Count",
    SOFTWARE_COUNT_FIELD: "VMware_Installed_Software_Count",
    SERVER_SOFTWARE_FIELD: "VMware_Server_Software",
    SQL_INSTANCE_COUNT_FIELD: "VMware_SQL_Instance_Count",
    WEB_APP_COUNT_FIELD: "VMware_Web_App_Count",
    GUEST_DISCOVERY_TIME_FIELD: "VMware_Guest_Discovery_Time",
    SQL_EDITION_FIELD: "VMware_SQL_Edition",
    SQL_VERSION_FIELD: "VMware_SQL_Version",
    SQL_SUPPORT_STATUS_FIELD: "VMware_SQL_Support_Status",
    SQL_DATABASE_COUNT_FIELD: "VMware_SQL_Database_Count",
    SQL_HIGH_AVAILABILITY_FIELD: "VMware_SQL_High_Availability",
    SQL_DATABASE_SIZE_FIELD: "VMware_SQL_Database_Size_MB",
    SQL_COMPATIBILITY_FIELD: "VMware_SQL_Compatibility_Level",
    SQL_DATABASE_STATUS_FIELD: "VMware_SQL_Database_Status",
    WEB_SERVER_TYPE_FIELD: "VMware_Web_Server_Type",
    WEB_SERVER_FIELD: "VMware_Web_Server",
    WEB_BINDINGS_FIELD: "VMware_Web_Bindings",
    WEB_FRAMEWORKS_FIELD: "VMware_Web_Frameworks",
}
# The attributes only this reading writes, and with the shared three every
# attribute it writes: the row the flag gates.
AZURE_MIGRATE_OWN_ATTRIBUTES: Tuple[str, ...] = tuple(AZURE_MIGRATE_OWN_FIELDS)
AZURE_MIGRATE_ATTRIBUTES: Tuple[str, ...] = (
    *AZURE_MIGRATE_OWN_ATTRIBUTES,
    *SHARED_PLATFORM_FIELDS,
)
# The Ardoq field type of each field that is not text.
AZURE_MIGRATE_FIELD_TYPES: Mapping[str, str] = {
    "VMware_Discovery_Source": "List",
    "VMware_OS_Support_Status": "List",
    "VMware_Disk_Count": "Number",
    "VMware_Disk_Capacity_GB": "Number",
    "VMware_NIC_Count": "Number",
    "VMware_Installed_Software_Count": "Number",
    "VMware_SQL_Instance_Count": "Number",
    "VMware_Web_App_Count": "Number",
    "VMware_SQL_Support_Status": "List",
    "VMware_SQL_Database_Count": "Number",
    "VMware_SQL_High_Availability": "List",
    "VMware_SQL_Database_Size_MB": "Number",
    "VMware_Web_Server_Type": "List",
}

AZURE_MIGRATE_REPORT_NAME = "VMware Guest Inventory"
AZURE_MIGRATE_WORKLOADS_NAME = "VMware SQL Server and Web Applications"
# Each report: name, workspace, columns. Each virtual machine with its guest,
# its support and its software; then each SQL Server instance, database and web
# application found on one.
AZURE_MIGRATE_REPORTS: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
    (
        AZURE_MIGRATE_REPORT_NAME,
        "vmware",
        (
            "VMware_Discovery_Source",
            "VMware_vCenter",
            "VMware_Guest_OS_Version",
            "VMware_OS_Support_Status",
            "VMware_OS_Support_End_Date",
            "VMware_Guest_FQDN",
            "VMware_IP_Addresses",
            "VMware_Installed_Software_Count",
            "VMware_Server_Software",
            "VMware_SQL_Instance_Count",
            "VMware_Web_App_Count",
        ),
    ),
    (
        AZURE_MIGRATE_WORKLOADS_NAME,
        "vmware",
        (
            "VMware_SQL_Edition",
            "VMware_SQL_Version",
            "VMware_SQL_Support_Status",
            "VMware_SQL_Database_Count",
            "VMware_SQL_High_Availability",
            "VMware_SQL_Database_Size_MB",
            "VMware_Web_Server_Type",
            "VMware_Web_Server",
            "VMware_Web_Bindings",
        ),
    ),
)
# Each viewpoint: name, use case, component types, reference types. From a
# datacenter through its hosts and virtual machines to what runs on them.
AZURE_MIGRATE_VIEWPOINTS: Tuple[Tuple[str, str, Tuple[str, ...], Tuple[str, ...]], ...] = (
    (
        "VMware Guest Workloads",
        "UC-10",
        (
            "Datacenter",
            "Cluster",
            "Host",
            "Infrastructure CI",
            "Database Server",
            "Database",
            "Web Application",
        ),
        ("contains", "connects"),
    ),
)
# Each broadcast: name, use case, workspace, field, operator, value, cadence.
AZURE_MIGRATE_BROADCASTS: Tuple[Tuple[str, str, str, str, str, str, str], ...] = (
    (
        "Virtual machine on an operating system in extended support",
        "UC-06",
        "vmware",
        "VMware_OS_Support_Status",
        "is",
        SUPPORT_EXTENDED,
        "weekly",
    ),
)
# Each chart: workspace, field, chart. For the CTO, then for the CISO.
AZURE_MIGRATE_UPKEEP_WIDGETS: Tuple[Tuple[str, str, str], ...] = (
    ("vmware", "VMware_Discovery_Source", "pie"),
    ("vmware", "VMware_OS_Support_Status", "pie"),
)
AZURE_MIGRATE_SECURITY_WIDGETS: Tuple[Tuple[str, str, str], ...] = (
    ("vmware", "VMware_SQL_Support_Status", "pie"),
)

# --- Dependencies between servers (ADR 0064) -------------------------------
#
# Switched on like a product of its own
# (feature.vmware_azure_migrate_dependencies.enabled): it is the one reading
# that asks Azure for more than a read, so it has a flag, and a product, apart.
PRODUCT_AZURE_MIGRATE_DEPENDENCIES = "migrate_dependencies"

# On a virtual machine. The two address fields hold IP addresses of machines
# outside the tree and are named so that what masks addresses finds them.
DEPENDENCY_STATUS_FIELD = "vmware_dependency_status"
DEPENDENCY_OUTBOUND_FIELD = "vmware_dependency_outbound_count"
DEPENDENCY_INBOUND_FIELD = "vmware_dependency_inbound_count"
DEPENDENCY_EXTERNAL_FIELD = "vmware_dependency_external_count"
DEPENDENCY_CROSS_DATACENTER_FIELD = "vmware_dependency_cross_datacenter_count"
DEPENDENCY_TARGETS_FIELD = "vmware_dependency_targets"
DEPENDENCY_PORTS_FIELD = "vmware_dependency_ports"
DEPENDENCY_PROCESSES_FIELD = "vmware_dependency_processes"
DEPENDENCY_DESTINATION_ADDRESSES_FIELD = "vmware_dependency_destination_addresses"
DEPENDENCY_SOURCE_ADDRESSES_FIELD = "vmware_dependency_source_addresses"
# The day the dependencies shown were read, on a machine whose export could not
# be read this run and which shows what the last one that could said.
DEPENDENCY_LAST_READ_FIELD = "vmware_dependency_last_read"
# Set by the reading on a machine whose site's export was not read, for the run
# to take off again: it is no field of Ardoq or of the read model.
DEPENDENCIES_UNREAD_FIELD = "vmware_dependencies_unread"
# Set by the reading on a machine of the tree that no export can name, as one
# Azure Migrate does not discover or lists as deleted: whether a call to it has
# ended cannot be told, so the run keeps the references to it as last kept. It
# is no field of Ardoq or of the read model either.
DEPENDENCIES_UNNAMED_FIELD = "vmware_dependencies_unnamed"
# Each dependency of a machine, for the read model and the Gold view; it has no
# field in Ardoq, where the references and the fields above stand for it.
DEPENDENCIES_FIELD = "dependencies"
# On one dependency of a machine read this run: the day a call kept to a machine
# no export can name this run was last read. Such a call is shown as last kept.
DEPENDENCY_ROW_LAST_READ = "last_read"

# The reference from a machine to each machine it calls: a type of its own,
# which the VMware source owns, so that one a later whole export no longer
# lists is removed (sync/tree_references.py). Its setting holds an ID or a
# name; the blueprint's key names it in the VMware workspace.
DEPENDENCY_REFERENCE_NAME = "Depends On"
DEPENDENCY_REFERENCE_KEY = "vmwareDependencyLink"
DEPENDENCY_REFERENCE_SETTING = "vmware_dependency_reference_type"

DEPENDENCIES_REPORTED = "Reported"

AZURE_MIGRATE_DEPENDENCY_FIELDS: Dict[str, str] = {
    DEPENDENCY_STATUS_FIELD: "VMware_Dependency_Status",
    DEPENDENCY_OUTBOUND_FIELD: "VMware_Dependency_Outbound_Count",
    DEPENDENCY_INBOUND_FIELD: "VMware_Dependency_Inbound_Count",
    DEPENDENCY_EXTERNAL_FIELD: "VMware_Dependency_External_Count",
    DEPENDENCY_CROSS_DATACENTER_FIELD: "VMware_Dependency_Cross_Datacenter_Count",
    DEPENDENCY_TARGETS_FIELD: "VMware_Dependency_Targets",
    DEPENDENCY_PORTS_FIELD: "VMware_Dependency_Ports",
    DEPENDENCY_PROCESSES_FIELD: "VMware_Dependency_Processes",
    DEPENDENCY_DESTINATION_ADDRESSES_FIELD: "VMware_Dependency_Destination_Addresses",
    DEPENDENCY_SOURCE_ADDRESSES_FIELD: "VMware_Dependency_Source_Addresses",
    DEPENDENCY_LAST_READ_FIELD: "VMware_Dependency_Last_Read",
}
AZURE_MIGRATE_DEPENDENCY_ATTRIBUTES: Tuple[str, ...] = tuple(AZURE_MIGRATE_DEPENDENCY_FIELDS)
AZURE_MIGRATE_DEPENDENCY_FIELD_TYPES: Mapping[str, str] = {
    "VMware_Dependency_Status": "List",
    "VMware_Dependency_Outbound_Count": "Number",
    "VMware_Dependency_Inbound_Count": "Number",
    "VMware_Dependency_External_Count": "Number",
    "VMware_Dependency_Cross_Datacenter_Count": "Number",
}

AZURE_MIGRATE_DEPENDENCY_REPORT_NAME = "VMware Server Dependencies"
AZURE_MIGRATE_CROSS_DATACENTER_REPORT_NAME = "VMware Servers Talking Across Datacenters"
# Each report: name, workspace, columns. Each virtual machine with whom it calls
# and who calls it; then, to sort by its count, what each calls in another
# datacenter and the addresses outside the tree on either side.
AZURE_MIGRATE_DEPENDENCY_REPORTS: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
    (
        AZURE_MIGRATE_DEPENDENCY_REPORT_NAME,
        "vmware",
        (
            "VMware_Dependency_Status",
            "VMware_Dependency_Last_Read",
            "VMware_Dependency_Outbound_Count",
            "VMware_Dependency_Inbound_Count",
            "VMware_Dependency_External_Count",
            "VMware_Dependency_Targets",
            "VMware_Dependency_Ports",
            "VMware_Dependency_Processes",
        ),
    ),
    (
        AZURE_MIGRATE_CROSS_DATACENTER_REPORT_NAME,
        "vmware",
        (
            "VMware_Dependency_Cross_Datacenter_Count",
            "VMware_Dependency_Targets",
            "VMware_Dependency_Ports",
            "VMware_Dependency_Destination_Addresses",
            "VMware_Dependency_Source_Addresses",
        ),
    ),
)
# Each viewpoint: name, use case, component types, reference types. From a
# virtual machine along the machines it calls, with the datacenter each is in.
AZURE_MIGRATE_DEPENDENCY_VIEWPOINTS: Tuple[
    Tuple[str, str, Tuple[str, ...], Tuple[str, ...]], ...
] = (
    (
        "VMware Application Dependency Map",
        "UC-10",
        ("Datacenter", "Host", "Infrastructure CI"),
        ("contains", DEPENDENCY_REFERENCE_KEY),
    ),
)
# Each chart: workspace, field, chart. For the CTO.
AZURE_MIGRATE_DEPENDENCY_WIDGETS: Tuple[Tuple[str, str, str], ...] = (
    ("vmware", "VMware_Dependency_Status", "pie"),
)
