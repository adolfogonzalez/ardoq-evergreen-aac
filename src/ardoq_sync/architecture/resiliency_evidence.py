"""Resiliency capabilities observed on discovered cloud resources.

Each extractor reads one provider field whose meaning was checked against the
provider's documentation:

- AWS ``AWS::RDS::DBInstance`` (Cloud Control properties, CloudFormation
  template reference): ``MultiAZ``, ``StorageEncrypted`` and
  ``BackupRetentionPeriod`` (days). Cloud Control ``list-resources`` may return
  only part of a resource's properties, so an absent property is not observable.
- Azure, any resource (Resource Graph ``Resources`` table): ``zones``; two or
  more zones is multi-zone, exactly one is single-zone, none is not observable.
- Azure ``microsoft.storage/storageaccounts``: ``properties.encryption.services``,
  each service's ``enabled``.
- Azure ``microsoft.documentdb/databaseaccounts``: ``properties.backupPolicy``;
  ``Periodic`` gives ``periodicModeProperties.backupRetentionIntervalInHours``.
  ``Continuous`` retention is not observable here.
- GCP ``sqladmin.googleapis.com/Instance`` (Cloud SQL Admin API, read from
  Cloud Asset ``versionedResources``): ``settings.availabilityType``, ``REGIONAL``
  serving from more than one zone and ``ZONAL`` from one.
- GCP ``compute.googleapis.com/Disk``: ``diskEncryptionKey``, a customer-managed
  or customer-supplied key. Its absence does not show a disk is unencrypted, so
  it is not observable rather than false.

- VMware cluster (vSphere Automation API cluster summary): ``ha_enabled``.
  False shows the cluster restarts nothing elsewhere, so multi-zone is not met.
  True shows only failover between the hosts of one cluster, which may share a
  site, so multi-zone stays not observable (ADR 0032).

- OCI bucket and volume (Resource Search, additional fields): ``kmsKeyId``, a key
  of the tenancy's own vault. Its absence does not show that nothing is
  encrypted, so it is not observable rather than false.
- OCI MySQL system (Resource Search, additional fields): ``isHighlyAvailable``
  and ``backupPolicy``. False shows one instance, so multi-zone is not met. True
  shows three, which may stand in the fault domains of one availability domain.
- OCI Autonomous Database (Database API): ``kmsKeyId``, the master key of its
  encryption, Oracle's own included; ``backupRetentionPeriodInDays``; and the two
  Data Guard fields. With neither standby it stands in the one availability
  domain it reports. A local standby may stand in the same one, and a remote one
  is another region's, so neither shows a second zone.

Any other OCI resource reports one availability domain at most and is not
observable. A capability without an extractor is never reported as compliant.

Connectors keep only the provider fields listed in ``RESILIENCY_SOURCE_FIELDS``,
bounded by ``select_fields``, so key material and large documents never reach
Bronze.
"""

from dataclasses import dataclass
from typing import Any, Dict, Mapping, Optional, Sequence, Tuple, Union

from ardoq_sync.utils.json_types import is_json_array, is_mapping, is_sequence

CAPABILITY_MULTI_ZONE = "multiZone"
CAPABILITY_ENCRYPTION_AT_REST = "encryptionAtRest"
CAPABILITY_BACKUP_RETENTION = "backupRetentionDays"

# The AWS connector records CloudFormation types with "::" replaced by "-".
AWS_RDS_INSTANCE = "aws-rds-dbinstance"
AZURE_STORAGE_ACCOUNT = "microsoft.storage/storageaccounts"
AZURE_COSMOS_ACCOUNT = "microsoft.documentdb/databaseaccounts"
GCP_SQL_INSTANCE = "sqladmin.googleapis.com/instance"
GCP_DISK = "compute.googleapis.com/disk"
OCI_KEYED_TYPES: Tuple[str, ...] = ("bucket", "volume", "bootvolume")
OCI_MYSQL_SYSTEM = "mysqldbsystem"
OCI_AUTONOMOUS_DATABASE = "autonomousdatabase"

_AZURE_ENCRYPTION_SERVICES = ("blob", "file", "queue", "table")
MAX_SELECTED_STRING = 256
MAX_SELECTED_LIST = 10
_HOURS_PER_DAY = 24

Path = Tuple[str, ...]
# Leaf paths each connector copies from the provider's resource document.
RESILIENCY_SOURCE_FIELDS: Dict[str, Tuple[Path, ...]] = {
    "azure": (
        ("zones",),
        *(
            ("properties", "encryption", "services", service, "enabled")
            for service in _AZURE_ENCRYPTION_SERVICES
        ),
        ("properties", "backupPolicy", "type"),
        ("properties", "backupPolicy", "periodicModeProperties", "backupRetentionIntervalInHours"),
    ),
    # Only the key's name and digest: never key material.
    "gcp": (
        ("settings", "availabilityType"),
        ("diskEncryptionKey", "kmsKeyName"),
        ("diskEncryptionKey", "sha256"),
    ),
    "oci": (
        ("kmsKeyId",),
        ("isHighlyAvailable",),
        ("backupPolicy", "isEnabled"),
        ("backupPolicy", "retentionInDays"),
        ("backupRetentionPeriodInDays",),
        ("isDedicated",),
        ("isLocalDataGuardEnabled",),
        ("isRemoteDataGuardEnabled",),
    ),
}

Scalar = Union[bool, int, str]


@dataclass(frozen=True)
class Observation:
    """One capability as the inventory shows it; ``value`` None means not observable."""

    capability: str
    value: Optional[Union[bool, int]]
    evidence_field: str
    reason: Optional[str] = None


def _bounded(value: Any) -> Optional[Union[Scalar, Tuple[str, ...]]]:
    if isinstance(value, bool) or isinstance(value, int):
        return value
    if isinstance(value, str):
        return value if len(value) <= MAX_SELECTED_STRING else None
    if (
        is_sequence(value)
        and len(value) <= MAX_SELECTED_LIST
        and all(isinstance(item, str) and len(item) <= MAX_SELECTED_STRING for item in value)
    ):
        return tuple(value)
    return None


def select_fields(document: Mapping[str, Any], paths: Sequence[Path]) -> Dict[str, Any]:
    """Copies the listed leaf paths that hold a bounded scalar or a short string list.

    Anything else, including oversized values and objects, is dropped.
    """
    selected: Dict[str, Any] = {}
    for path in paths:
        current: Any = document
        for key in path:
            if not is_mapping(current) or key not in current:
                current = None
                break
            current = current[key]
        value = _bounded(current)
        if value is None:
            continue
        target = selected
        for key in path[:-1]:
            target = target.setdefault(key, {})
        target[path[-1]] = list(value) if isinstance(value, tuple) else value
    return selected


def _get(document: Mapping[str, Any], *path: str) -> Any:
    current: Any = document
    for key in path:
        if not is_mapping(current) or key not in current:
            return None
        current = current[key]
    return current


def _absent(capability: str, field: str, why: str) -> Observation:
    return Observation(capability, None, field, why)


def _aws(resource_type: str, properties: Mapping[str, Any]) -> Dict[str, Observation]:
    if resource_type != AWS_RDS_INSTANCE:
        return {}
    observed: Dict[str, Observation] = {}
    for capability, key, kind in (
        (CAPABILITY_MULTI_ZONE, "MultiAZ", bool),
        (CAPABILITY_ENCRYPTION_AT_REST, "StorageEncrypted", bool),
        (CAPABILITY_BACKUP_RETENTION, "BackupRetentionPeriod", int),
    ):
        field = f"aws:{key}"
        value = properties.get(key)
        # bool is an int subclass; a retention of True is not a number of days.
        if type(value) is kind:
            observed[capability] = Observation(capability, value, field)
        else:
            observed[capability] = _absent(
                capability, field, "not reported by Cloud Control list-resources"
            )
    return observed


def _azure(resource_type: str, fields: Mapping[str, Any]) -> Dict[str, Observation]:
    observed: Dict[str, Observation] = {}
    zones = fields.get("zones")
    if is_json_array(zones) and zones:
        observed[CAPABILITY_MULTI_ZONE] = Observation(
            CAPABILITY_MULTI_ZONE, len(zones) >= 2, "azure:zones"
        )
    else:
        observed[CAPABILITY_MULTI_ZONE] = _absent(
            CAPABILITY_MULTI_ZONE, "azure:zones", "the resource reports no availability zones"
        )
    if resource_type == AZURE_STORAGE_ACCOUNT:
        field = "azure:properties.encryption.services"
        flags = [
            _get(fields, "properties", "encryption", "services", service, "enabled")
            for service in _AZURE_ENCRYPTION_SERVICES
        ]
        reported = [flag for flag in flags if isinstance(flag, bool)]
        observed[CAPABILITY_ENCRYPTION_AT_REST] = (
            Observation(CAPABILITY_ENCRYPTION_AT_REST, all(reported), field)
            if reported
            else _absent(CAPABILITY_ENCRYPTION_AT_REST, field, "no encryption service is reported")
        )
    if resource_type == AZURE_COSMOS_ACCOUNT:
        field = "azure:properties.backupPolicy"
        policy_type = _get(fields, "properties", "backupPolicy", "type")
        hours = _get(
            fields,
            "properties",
            "backupPolicy",
            "periodicModeProperties",
            "backupRetentionIntervalInHours",
        )
        if policy_type == "Periodic" and type(hours) is int:
            observed[CAPABILITY_BACKUP_RETENTION] = Observation(
                CAPABILITY_BACKUP_RETENTION, hours // _HOURS_PER_DAY, field
            )
        else:
            observed[CAPABILITY_BACKUP_RETENTION] = _absent(
                CAPABILITY_BACKUP_RETENTION,
                field,
                "only a Periodic policy's retention is observable",
            )
    return observed


def _gcp(resource_type: str, fields: Mapping[str, Any]) -> Dict[str, Observation]:
    if resource_type == GCP_SQL_INSTANCE:
        field = "gcp:settings.availabilityType"
        availability = _get(fields, "settings", "availabilityType")
        if availability in ("REGIONAL", "ZONAL"):
            return {
                CAPABILITY_MULTI_ZONE: Observation(
                    CAPABILITY_MULTI_ZONE, availability == "REGIONAL", field
                )
            }
        return {
            CAPABILITY_MULTI_ZONE: _absent(
                CAPABILITY_MULTI_ZONE, field, "availabilityType is not reported"
            )
        }
    if resource_type == GCP_DISK:
        field = "gcp:diskEncryptionKey"
        if _get(fields, "diskEncryptionKey", "kmsKeyName") or _get(
            fields, "diskEncryptionKey", "sha256"
        ):
            return {
                CAPABILITY_ENCRYPTION_AT_REST: Observation(
                    CAPABILITY_ENCRYPTION_AT_REST, True, field
                )
            }
        return {
            CAPABILITY_ENCRYPTION_AT_REST: _absent(
                CAPABILITY_ENCRYPTION_AT_REST,
                field,
                "no customer-managed key; default encryption is not reported as a field",
            )
        }
    return {}


VMWARE_HA_FIELD = "ha_enabled"
HA_WITHIN_ONE_CLUSTER = "high availability within one cluster does not show a second site"


def _vmware(fields: Mapping[str, Any]) -> Dict[str, Observation]:
    enabled = fields.get(VMWARE_HA_FIELD)
    if not isinstance(enabled, bool):
        return {}
    field = f"vmware:{VMWARE_HA_FIELD}"
    if enabled:
        return {CAPABILITY_MULTI_ZONE: _absent(CAPABILITY_MULTI_ZONE, field, HA_WITHIN_ONE_CLUSTER)}
    return {CAPABILITY_MULTI_ZONE: Observation(CAPABILITY_MULTI_ZONE, False, field)}


OCI_NO_KEY = "no key is named; encryption with a key of Oracle's is not reported as a field"
OCI_WITHIN_ONE_DOMAIN = "its instances may all stand in one availability domain"
OCI_DEDICATED = "a standby of a database on dedicated infrastructure is not reported"


def _oci_key(fields: Mapping[str, Any]) -> Observation:
    key = fields.get("kmsKeyId")
    if isinstance(key, str) and key:
        return Observation(CAPABILITY_ENCRYPTION_AT_REST, True, "oci:kmsKeyId")
    return _absent(CAPABILITY_ENCRYPTION_AT_REST, "oci:kmsKeyId", OCI_NO_KEY)


def _oci_days(value: object, field: str) -> Observation:
    if type(value) is int:
        return Observation(CAPABILITY_BACKUP_RETENTION, value, field)
    return _absent(CAPABILITY_BACKUP_RETENTION, field, "no retention of backups is reported")


def _oci_standby(fields: Mapping[str, Any], names: Sequence[str]) -> Observation:
    """Not met where every one of ``names`` says there is no second instance."""
    field = f"oci:{', '.join(names)}"
    stated = [fields.get(name) for name in names]
    if all(value is False for value in stated):
        return Observation(CAPABILITY_MULTI_ZONE, False, field)
    why = OCI_WITHIN_ONE_DOMAIN if True in stated else "no standby is reported"
    return _absent(CAPABILITY_MULTI_ZONE, field, why)


def _oci(resource_type: str, fields: Mapping[str, Any]) -> Dict[str, Observation]:
    if resource_type in OCI_KEYED_TYPES:
        return {CAPABILITY_ENCRYPTION_AT_REST: _oci_key(fields)}
    if resource_type == OCI_MYSQL_SYSTEM:
        # A policy that is off keeps the days it would hold a backup for.
        off = _get(fields, "backupPolicy", "isEnabled") is not True
        days = None if off else _get(fields, "backupPolicy", "retentionInDays")
        return {
            CAPABILITY_MULTI_ZONE: _oci_standby(fields, ("isHighlyAvailable",)),
            CAPABILITY_BACKUP_RETENTION: _oci_days(days, "oci:backupPolicy.retentionInDays"),
        }
    if resource_type == OCI_AUTONOMOUS_DATABASE:
        standby = ("isLocalDataGuardEnabled", "isRemoteDataGuardEnabled")
        return {
            # Neither field applies to a database on infrastructure of its own.
            CAPABILITY_MULTI_ZONE: _absent(
                CAPABILITY_MULTI_ZONE, f"oci:{', '.join(standby)}", OCI_DEDICATED
            )
            if fields.get("isDedicated") is True
            else _oci_standby(fields, standby),
            CAPABILITY_ENCRYPTION_AT_REST: _oci_key(fields),
            CAPABILITY_BACKUP_RETENTION: _oci_days(
                fields.get("backupRetentionPeriodInDays"), "oci:backupRetentionPeriodInDays"
            ),
        }
    return {}


def observe(
    provider: str,
    resource_type: str,
    properties: Mapping[str, Any],
    resiliency_fields: Mapping[str, Any],
) -> Dict[str, Observation]:
    """Capability -> observation for one resource; capabilities with no extractor are
    left out, so callers report them as not observable."""
    kind = resource_type.lower().replace("::", "-")
    if provider == "aws":
        return _aws(kind, properties)
    if provider == "azure":
        return _azure(kind, resiliency_fields)
    if provider == "gcp":
        return _gcp(kind, resiliency_fields)
    if provider == "oci":
        return _oci(kind, resiliency_fields)
    if provider == "vmware":
        return _vmware(resiliency_fields)
    return {}
