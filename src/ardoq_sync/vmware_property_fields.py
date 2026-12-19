"""The names and values of what vCenter's Virtual Infrastructure JSON API says of
a virtual machine, a host, a cluster and a datastore (ADR 0053).

Names only, with no import, so the connector that writes the fields, the
registries that publish them and the Ardoq blueprint that shows them share one
spelling. The report, the viewpoint, the broadcasts and the charts made of the
fields are listed here too, as plain rows the use case catalogue reads.
"""

from typing import Dict, Mapping, Tuple

# On a virtual machine.
FIRMWARE_FIELD = "vmware_firmware"
SECURE_BOOT_FIELD = "vmware_secure_boot"
VIRTUAL_TPM_FIELD = "vmware_virtual_tpm"
ENCRYPTION_FIELD = "vmware_encryption"
# On a host.
MAINTENANCE_MODE_FIELD = "vmware_maintenance_mode"
ESXI_VERSION_FIELD = "vmware_esxi_version"
ESXI_BUILD_FIELD = "vmware_esxi_build"
ESXI_VERSION_STATUS_FIELD = "vmware_esxi_version_status"
# On a host, a cluster and a datastore.
VSAN_FIELD = "vmware_vsan"
# On a virtual machine, with the state links on too: whether code manages it,
# and the workspace and address that do. Fields of their own, not the clouds':
# they are part of this feature and are gone with it.
MANAGED_BY_CODE_FIELD = "vmware_managed_by_code"
TERRAFORM_WORKSPACE_FIELD = "vmware_terraform_workspace"
TERRAFORM_ADDRESS_FIELD = "vmware_terraform_address"
VMWARE_COVERAGE_FIELDS: Tuple[str, str, str] = (
    MANAGED_BY_CODE_FIELD,
    TERRAFORM_WORKSPACE_FIELD,
    TERRAFORM_ADDRESS_FIELD,
)

ENABLED = "Enabled"
DISABLED = "Disabled"
PRESENT = "Present"
ABSENT = "Absent"
ENCRYPTED = "Encrypted"
NOT_ENCRYPTED = "Not encrypted"
IN_MAINTENANCE = "In maintenance mode"
IN_SERVICE = "In service"
NEWEST = "Newest in estate"
BEHIND = "Behind newest in estate"
# vCenter was asked and did not say: an older vCenter, a refused privilege or a
# property it left out.
NOT_REPORTED = "Not reported"

VMWARE_PROPERTY_ATTRIBUTES: Tuple[str, ...] = (
    FIRMWARE_FIELD,
    SECURE_BOOT_FIELD,
    VIRTUAL_TPM_FIELD,
    ENCRYPTION_FIELD,
    MAINTENANCE_MODE_FIELD,
    ESXI_VERSION_FIELD,
    ESXI_BUILD_FIELD,
    ESXI_VERSION_STATUS_FIELD,
    VSAN_FIELD,
    *VMWARE_COVERAGE_FIELDS,
)
# Source attribute -> the Ardoq field it is published as.
VMWARE_PROPERTY_FIELDS: Dict[str, str] = {
    FIRMWARE_FIELD: "VMware_Firmware",
    SECURE_BOOT_FIELD: "VMware_Secure_Boot",
    VIRTUAL_TPM_FIELD: "VMware_Virtual_TPM",
    ENCRYPTION_FIELD: "VMware_Encryption",
    MAINTENANCE_MODE_FIELD: "VMware_Maintenance_Mode",
    ESXI_VERSION_FIELD: "VMware_ESXi_Version",
    ESXI_BUILD_FIELD: "VMware_ESXi_Build",
    ESXI_VERSION_STATUS_FIELD: "VMware_ESXi_Version_Status",
    VSAN_FIELD: "VMware_vSAN",
    MANAGED_BY_CODE_FIELD: "VMware_Managed_By_Code",
    TERRAFORM_WORKSPACE_FIELD: "VMware_Terraform_Workspace",
    TERRAFORM_ADDRESS_FIELD: "VMware_Terraform_Address",
}
# The Ardoq field type of each field that is not text.
VMWARE_PROPERTY_FIELD_TYPES: Mapping[str, str] = {
    "VMware_Secure_Boot": "List",
    "VMware_Virtual_TPM": "List",
    "VMware_Encryption": "List",
    "VMware_Maintenance_Mode": "List",
    "VMware_ESXi_Version_Status": "List",
    "VMware_vSAN": "List",
    "VMware_Managed_By_Code": "List",
}

# Switched on like a product (feature.vmware_platform_properties.enabled): its
# fields, report, viewpoint, broadcasts and charts are looked for in Ardoq, and
# written to a blueprint, only while it is on. The broadcasts and the charts
# name its fields, which is what leaves them out with it off.
PRODUCT_VMWARE_PLATFORM = "vmware"

VMWARE_PLATFORM_NAME = "VMware Platform Security"
# Each report: name, workspace, columns. Each virtual machine's secure boot,
# virtual TPM and encryption, and each host's maintenance mode, version and vSAN.
VMWARE_PLATFORM_REPORTS: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
    (
        VMWARE_PLATFORM_NAME,
        "vmware",
        (
            "VMware_Secure_Boot",
            "VMware_Virtual_TPM",
            "VMware_Encryption",
            "VMware_Firmware",
            "VMware_Maintenance_Mode",
            "VMware_ESXi_Version",
            "VMware_ESXi_Version_Status",
            "VMware_vSAN",
            "VMware_Managed_By_Code",
        ),
    ),
)
# Each viewpoint: name, use case, component types, reference types. A
# datacenter's clusters, hosts, virtual machines and datastores.
VMWARE_PLATFORM_VIEWPOINTS: Tuple[Tuple[str, str, Tuple[str, ...], Tuple[str, ...]], ...] = (
    (
        VMWARE_PLATFORM_NAME,
        "UC-10",
        ("Datacenter", "Cluster", "Host", "Infrastructure CI", "Datastore"),
        ("contains", "connects"),
    ),
)
# Each broadcast: name, use case, workspace, field, operator, value, cadence.
VMWARE_PLATFORM_BROADCASTS: Tuple[Tuple[str, str, str, str, str, str, str], ...] = (
    (
        "VMware host behind the newest version",
        "UC-06",
        "vmware",
        "VMware_ESXi_Version_Status",
        "is",
        BEHIND,
        "weekly",
    ),
    (
        "Virtual machine without secure boot",
        "UC-10",
        "vmware",
        "VMware_Secure_Boot",
        "is",
        DISABLED,
        "weekly",
    ),
)
# Each chart: workspace, field, chart. For the CTO, then for the CISO.
VMWARE_UPKEEP_WIDGETS: Tuple[Tuple[str, str, str], ...] = (
    ("vmware", "VMware_Managed_By_Code", "pie"),
    ("vmware", "VMware_ESXi_Version_Status", "pie"),
)
VMWARE_SECURITY_WIDGETS: Tuple[Tuple[str, str, str], ...] = (
    ("vmware", "VMware_Secure_Boot", "pie"),
    ("vmware", "VMware_Encryption", "pie"),
)
