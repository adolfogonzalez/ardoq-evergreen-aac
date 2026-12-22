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
from typing import FrozenSet, Mapping, Optional

from ardoq_sync.azure_migrate_fields import (
    DEPENDENCY_REFERENCE_SETTING,
)
from ardoq_sync.default_registries import (
    DEFAULT_TYPE_REGISTRY,
)
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.feature_manifest import GATED_DEFAULTS as GATED_DEFAULTS
from ardoq_sync.feature_manifest import GATED_TYPE_DEFAULTS as GATED_TYPE_DEFAULTS
from ardoq_sync.feature_manifest import decided_or_read, in_effect
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.feature_flags import (
    FF_FEATURE_VMWARE_AZURE_MIGRATE_DEPENDENCIES,
    FeatureFlags,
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
