"""The switches of a run that are no feature of a source (ADR 0066).

Each is on unless its flag turns it off. The runners ask here by what the
switch does, so they name no flag of their own.
"""

from ardoq_sync.utils.feature_flags import FeatureFlags
from ardoq_sync.utils.flag_keys import (
    FF_FEATURE_ALIGNER_ORPHAN_DELETION,
    FF_FEATURE_CLEAR_UNSOURCED_FIELDS,
    FF_FEATURE_MODEL_ALIGNER,
)


def aligner_on(flags: FeatureFlags) -> bool:
    """Whether a tree is pushed through the aligner, which reports drift and
    removes the orphans, or is only pushed."""
    return flags.is_enabled(FF_FEATURE_MODEL_ALIGNER, default=True)


def orphan_deletion_on(flags: FeatureFlags) -> bool:
    """Whether the aligner deletes the orphans it finds, or only logs them."""
    return flags.is_enabled(FF_FEATURE_ALIGNER_ORPHAN_DELETION, default=True)


def clear_unsourced_on(flags: FeatureFlags) -> bool:
    """Whether a field the source no longer states is emptied in Ardoq."""
    return flags.is_enabled(FF_FEATURE_CLEAR_UNSOURCED_FIELDS, default=True)
