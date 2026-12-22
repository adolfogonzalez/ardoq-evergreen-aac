"""Keeps a feature's default Ardoq fields, and a reference type it owns, out of
the sync while its flag is off.

A default in ``DEFAULT_ATTRIBUTE_REGISTRY`` makes the sync the owner of an Ardoq
field: it writes the field and, with unsourced fields cleared, empties it on a
component that has no value for it. A feature that is off stamps nothing, so its
defaults would only empty a field of the same name that a workspace keeps by
hand. ``GATED_DEFAULTS`` names each such feature's flag and attributes; a feature
behind a flag adds one row here for the attributes it writes; an attribute that
several features write is listed in each of their rows.
"""

import dataclasses
from typing import FrozenSet, Mapping, Optional, Tuple

from ardoq_sync.architecture.cloud_network_catalogue import NETWORK_ATTRIBUTES
from ardoq_sync.architecture.network_exposure_catalogue import NETWORK_EXPOSURE_ATTRIBUTES
from ardoq_sync.architecture.scorecard_fields import ALL_ATTRIBUTES as SCORECARD_ATTRIBUTES
from ardoq_sync.aws_iam_attributes import AWS_IAM_ATTRIBUTES
from ardoq_sync.azure_migrate_fields import (
    AZURE_MIGRATE_ATTRIBUTES,
    AZURE_MIGRATE_DEPENDENCY_ATTRIBUTES,
    DEPENDENCY_REFERENCE_SETTING,
)
from ardoq_sync.cmdb_first.attributes import (
    CMDB_FIRST_ATTRIBUTES,
)
from ardoq_sync.data_architecture.model import DATA_ARCHITECTURE_REGISTRY
from ardoq_sync.default_registries import (
    BUSINESS_ARCHITECTURE_ATTRIBUTES,
    DEFAULT_TYPE_REGISTRY,
    MANAGED_BY_CODE_ATTRIBUTES,
    PLACEMENT_ATTRIBUTES,
    ROTATION_POSTURE,
    TERRAFORM_GOVERNANCE_ATTRIBUTES,
    TERRAFORM_LINK_ATTRIBUTES,
)
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.entra_attributes import ENTRA_ATTRIBUTES
from ardoq_sync.entrio_attributes import NAME_ATTRIBUTES, VENDOR_ATTRIBUTES
from ardoq_sync.gcp_identity_attributes import GCP_IDENTITY_ATTRIBUTES
from ardoq_sync.kubernetes_attributes import KUBERNETES_CLUSTER_ATTRIBUTES
from ardoq_sync.lucid_design_attributes import DESIGN_ATTRIBUTES
from ardoq_sync.messaging.model import MESSAGING_ATTRIBUTES, MESSAGING_TYPES
from ardoq_sync.oci_identity_attributes import OCI_IDENTITY_ATTRIBUTES
from ardoq_sync.openshift_attributes import (
    OPENSHIFT_CLUSTER_MANAGER_ATTRIBUTES,
    OPENSHIFT_PLATFORM_ATTRIBUTES,
)
from ardoq_sync.security_findings.catalog import ATTRIBUTES as SECURITY_FINDINGS_ATTRIBUTES
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.feature_flags import (
    FF_CONNECTOR_ARCHITECTURE_SCORECARD,
    FF_CONNECTOR_AWS_IAM,
    FF_CONNECTOR_ENTRA_ID,
    FF_CONNECTOR_GCP_IDENTITY,
    FF_CONNECTOR_OCI_IDENTITY,
    FF_FEATURE_CLOUD_NETWORK_MODEL,
    FF_FEATURE_CLOUD_SECURITY_FINDINGS,
    FF_FEATURE_CMDB_FIRST,
    FF_FEATURE_DATA_ARCHITECTURE,
    FF_FEATURE_ENTRIO_NAME_NORMALISATION,
    FF_FEATURE_ENTRIO_VENDOR_PROFILE,
    FF_FEATURE_KUBERNETES_CLOUD_LINKS,
    FF_FEATURE_KUBERNETES_OPENSHIFT,
    FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE,
    FF_FEATURE_MESSAGING_INTERNALS,
    FF_FEATURE_NETWORK_EXPOSURE,
    FF_FEATURE_OPENSHIFT_CLUSTER_MANAGER,
    FF_FEATURE_SERVICENOW_BUSINESS_ARCHITECTURE,
    FF_FEATURE_SITE_ROTATION_ATTESTATION,
    FF_FEATURE_TERRAFORM_GOVERNANCE,
    FF_FEATURE_TERRAFORM_STATE_LINKS,
    FF_FEATURE_VMWARE_AZURE_MIGRATE,
    FF_FEATURE_VMWARE_AZURE_MIGRATE_DEPENDENCIES,
    FF_FEATURE_VMWARE_PLATFORM_PROPERTIES,
    FeatureFlags,
    decided_or_read,
    in_effect,
)
from ardoq_sync.vmware_property_fields import VMWARE_PROPERTY_ATTRIBUTES

# Each row: a flag that is off by default, and the attributes it writes.
GATED_DEFAULTS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    (FF_FEATURE_SITE_ROTATION_ATTESTATION, (*PLACEMENT_ATTRIBUTES, *ROTATION_POSTURE)),
    (
        FF_FEATURE_TERRAFORM_STATE_LINKS,
        (*MANAGED_BY_CODE_ATTRIBUTES, *TERRAFORM_LINK_ATTRIBUTES),
    ),
    (FF_FEATURE_TERRAFORM_GOVERNANCE, TERRAFORM_GOVERNANCE_ATTRIBUTES),
    (FF_FEATURE_DATA_ARCHITECTURE, tuple(DATA_ARCHITECTURE_REGISTRY)),
    (FF_FEATURE_CMDB_FIRST, CMDB_FIRST_ATTRIBUTES),
    (FF_FEATURE_SERVICENOW_BUSINESS_ARCHITECTURE, BUSINESS_ARCHITECTURE_ATTRIBUTES),
    (FF_CONNECTOR_ENTRA_ID, ENTRA_ATTRIBUTES),
    (FF_CONNECTOR_AWS_IAM, AWS_IAM_ATTRIBUTES),
    # The fields Google Cloud shares with Entra ID are in both rows.
    (FF_CONNECTOR_GCP_IDENTITY, GCP_IDENTITY_ATTRIBUTES),
    (FF_FEATURE_CLOUD_SECURITY_FINDINGS, SECURITY_FINDINGS_ATTRIBUTES),
    (FF_FEATURE_NETWORK_EXPOSURE, NETWORK_EXPOSURE_ATTRIBUTES),
    (FF_FEATURE_CLOUD_NETWORK_MODEL, NETWORK_ATTRIBUTES),
    (FF_CONNECTOR_ARCHITECTURE_SCORECARD, SCORECARD_ATTRIBUTES),
    (FF_FEATURE_KUBERNETES_CLOUD_LINKS, KUBERNETES_CLUSTER_ATTRIBUTES),
    (FF_FEATURE_VMWARE_PLATFORM_PROPERTIES, VMWARE_PROPERTY_ATTRIBUTES),
    (FF_CONNECTOR_OCI_IDENTITY, OCI_IDENTITY_ATTRIBUTES),
    # The names with one flag, what is public about a vendor with another (ADR 0059).
    (FF_FEATURE_ENTRIO_NAME_NORMALISATION, NAME_ATTRIBUTES),
    (FF_FEATURE_ENTRIO_VENDOR_PROFILE, VENDOR_ATTRIBUTES),
    # Three of them are in the row of vCenter's platform properties too.
    (FF_FEATURE_VMWARE_AZURE_MIGRATE, AZURE_MIGRATE_ATTRIBUTES),
    (FF_FEATURE_VMWARE_AZURE_MIGRATE_DEPENDENCIES, AZURE_MIGRATE_DEPENDENCY_ATTRIBUTES),
    (FF_FEATURE_MESSAGING_INTERNALS, MESSAGING_ATTRIBUTES),
    (FF_FEATURE_KUBERNETES_OPENSHIFT, OPENSHIFT_PLATFORM_ATTRIBUTES),
    # Red Hat's record of a cluster, by the flag of its own reading (ADR 0063).
    (FF_FEATURE_OPENSHIFT_CLUSTER_MANAGER, OPENSHIFT_CLUSTER_MANAGER_ATTRIBUTES),
    (FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE, DESIGN_ATTRIBUTES),
)
# Each row: a flag that is off by default, and the type registry keys whose
# default gives a resource the inventory already lists a component type of the
# feature's own. While the flag is off such a resource keeps the type it had.
GATED_TYPE_DEFAULTS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    (FF_FEATURE_MESSAGING_INTERNALS, tuple(MESSAGING_TYPES)),
)


def withheld_attributes(
    flags: FeatureFlags, decided: Optional[Mapping[str, bool]] = None
) -> FrozenSet[str]:
    """The attributes whose every feature in ``GATED_DEFAULTS`` is off. An
    attribute two features share stays a default while either of them is on.
    ``decided`` answers a flag the run decided on once, when it built the
    connector that reads it, so the fields follow that decision and the flag is
    not read again."""
    off: set[str] = set()
    on: set[str] = set()
    for flag, attributes in GATED_DEFAULTS:
        (on if decided_or_read(flags, flag, decided) else off).update(attributes)
    return frozenset(off - on)


def ardoq_settings(
    flags: FeatureFlags,
    settings: EngineSettings,
    decided: Optional[Mapping[str, bool]] = None,
) -> EngineSettings:
    """``settings`` as the Ardoq clients take them. While a feature is off its
    attributes are none of the sync's defaults, so it neither writes nor empties a
    field of that name a workspace holds, as before the feature. A field a
    published ATTRIBUTE_REGISTRY maps one to stays the operator's to own. While
    the VMware dependencies are off their reference type is none of the sync's
    either; with them on it is refused when another setting shares it.
    ``decided`` is as ``withheld_attributes`` takes it."""
    if _dependencies_on(flags):
        refuse_shared_dependency_type(settings)
    elif settings.vmware_dependency_reference_type is not None:
        settings = dataclasses.replace(settings, vmware_dependency_reference_type=None)
    gated = settings.attribute_registry_defaults & withheld_attributes(flags, decided)
    types = withheld_types(flags, settings)
    if not gated and not types:
        return settings
    return dataclasses.replace(
        settings,
        attribute_registry={
            key: target for key, target in settings.attribute_registry.items() if key not in gated
        },
        attribute_registry_defaults=settings.attribute_registry_defaults - gated,
        type_registry={
            key: target for key, target in settings.type_registry.items() if key not in types
        },
    )


def _dependencies_on(flags: FeatureFlags) -> bool:
    """Whether the VMware dependencies are on, as their product is."""
    return in_effect(flags, FF_FEATURE_VMWARE_AZURE_MIGRATE_DEPENDENCIES)


def refuse_shared_dependency_type(settings: EngineSettings) -> None:
    """With the VMware dependencies on, their reference type is the VMware
    source's own (ADR 0064): a reference of it that two whole reads no longer
    state is removed. It must then be the type of no other reference the sync
    writes, or the source would take those for its own; the run is refused,
    and says which two settings share it."""
    held = settings.vmware_dependency_reference_type
    if held is None:
        return
    for spec in dataclasses.fields(settings):
        if "reference_type" not in spec.name or spec.name == DEPENDENCY_REFERENCE_SETTING:
            continue
        other: object = getattr(settings, spec.name)
        if other is not None and str(other) == str(held):
            raise ConfigurationError(
                f"{DEPENDENCY_REFERENCE_SETTING.upper()} must not be the reference type of "
                f"{spec.name.upper()} while {FF_FEATURE_VMWARE_AZURE_MIGRATE_DEPENDENCIES} is "
                "on: the VMware source removes its own references of that type when its tree "
                "no longer states them, and would take the others for them. Give one of the "
                "two a type of its own."
            )


def withheld_types(flags: FeatureFlags, settings: EngineSettings) -> FrozenSet[str]:
    """The type registry keys of ``GATED_TYPE_DEFAULTS`` whose flag is off and
    whose entry is still the default. An entry a published TYPE_REGISTRY names
    another type for stays the operator's to own."""
    off: set[str] = set()
    for flag, keys in GATED_TYPE_DEFAULTS:
        if not flags.is_enabled(flag, default=False):
            off.update(
                key for key in keys if settings.type_registry.get(key) == DEFAULT_TYPE_REGISTRY[key]
            )
    return frozenset(off)
