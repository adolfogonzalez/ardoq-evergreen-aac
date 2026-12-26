"""Keeps a feature's default Ardoq fields, and a reference type it owns, out of
the sync while its flag is off.

A default in ``DEFAULT_ATTRIBUTE_REGISTRY`` makes the sync the owner of an Ardoq
field: it writes the field and, with unsourced fields cleared, empties it on a
component that has no value for it. A feature that is off stamps nothing, so its
defaults would only empty a field of the same name that a workspace keeps by
hand. ``GATED_DEFAULTS`` names each such feature's flag and attributes; a feature
behind a flag adds one row here for the attributes it writes; an attribute that
several features write is listed in each of their rows. ``GATED_CARRIERS`` does
the same for one source of an attribute other sources always write.
"""

import dataclasses
from typing import Any, Dict, FrozenSet, Mapping, Optional, Tuple

from ardoq_sync.default_registries import (
    DEFAULT_TYPE_REGISTRY,
)
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.feature_manifest import (
    GATED_CARRIERS,
    OWNED_REFERENCES,
    OwnedReference,
    decided_or_read,
    in_effect,
)
from ardoq_sync.feature_manifest import GATED_DEFAULTS as GATED_DEFAULTS
from ardoq_sync.feature_manifest import GATED_TYPE_DEFAULTS as GATED_TYPE_DEFAULTS
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.feature_flags import FeatureFlags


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


def withheld_carriers(
    flags: FeatureFlags, decided: Optional[Mapping[str, bool]] = None
) -> FrozenSet[Tuple[str, str]]:
    """(source, attribute) for each source of ``GATED_CARRIERS`` whose flag is
    off: it supplies no value this run, so its components keep the field as a
    person left it. ``decided`` is as ``withheld_attributes`` takes it."""
    return frozenset(
        (source, attribute)
        for flag, _, source, attributes in GATED_CARRIERS
        if not decided_or_read(flags, flag, decided)
        for attribute in attributes
    )


def ardoq_settings(
    flags: FeatureFlags,
    settings: EngineSettings,
    decided: Optional[Mapping[str, bool]] = None,
) -> EngineSettings:
    """``settings`` as the Ardoq clients take them. While a feature is off its
    attributes are none of the sync's defaults, so it neither writes nor empties a
    field of that name a workspace holds, as before the feature. A field a
    published ATTRIBUTE_REGISTRY maps one to stays the operator's to own. While
    a feature that owns a reference type is off (the VMware dependencies), that
    type is none of the sync's either; with it on it is refused when another
    setting shares it.
    ``decided`` is as ``withheld_attributes`` takes it."""
    for flag, owned in OWNED_REFERENCES:
        # On as its product is.
        if in_effect(flags, flag):
            refuse_shared_reference_type(settings, flag, owned)
        elif getattr(settings, owned.setting) is not None:
            without: Dict[str, Any] = {owned.setting: None}
            settings = dataclasses.replace(settings, **without)
    gated = settings.attribute_registry_defaults & withheld_attributes(flags, decided)
    types = withheld_types(flags, settings)
    # A published entry is the operator's on every source, so only a default is withheld.
    carriers = frozenset(
        pair
        for pair in withheld_carriers(flags, decided)
        if pair[1] in settings.attribute_registry_defaults
    )
    if not gated and not types and carriers == settings.attribute_carriers_withheld:
        return settings
    return dataclasses.replace(
        settings,
        attribute_carriers_withheld=carriers,
        attribute_registry={
            key: target for key, target in settings.attribute_registry.items() if key not in gated
        },
        attribute_registry_defaults=settings.attribute_registry_defaults - gated,
        type_registry={
            key: target for key, target in settings.type_registry.items() if key not in types
        },
    )


def refuse_shared_reference_type(
    settings: EngineSettings, flag: str, owned: OwnedReference
) -> None:
    """With a feature that owns a reference type on, that type is its
    sources' own (ADR 0064): a reference of it that two whole reads no longer
    state is removed. It must then be the type of no other reference the sync
    writes, or the source would take those for its own; the run is refused,
    and says which two settings share it."""
    held: object = getattr(settings, owned.setting)
    if held is None:
        return
    for spec in dataclasses.fields(settings):
        if "reference_type" not in spec.name or spec.name == owned.setting:
            continue
        other: object = getattr(settings, spec.name)
        if other is not None and str(other) == str(held):
            raise ConfigurationError(
                f"{owned.setting.upper()} must not be the reference type of "
                f"{spec.name.upper()} while {flag} is "
                f"on: the {' and '.join(owned.sources)} source removes its own references of "
                "that type when its tree "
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
