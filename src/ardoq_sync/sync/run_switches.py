"""The switches of a run that are no feature of a source (ADR 0066).

Each is on unless its flag turns it off. The runners ask here by what the
switch does, so they name no flag of their own.
"""

from typing import Dict, Mapping

from ardoq_sync.utils.feature_flags import FeatureFlags
from ardoq_sync.utils.flag_keys import (
    FF_FEATURE_ALIGNER_ORPHAN_DELETION,
    FF_FEATURE_CLEAR_UNSOURCED_FIELDS,
    FF_FEATURE_MODEL_ALIGNER,
    FF_FEATURE_SITE_ROTATION_ATTESTATION,
)

# The flags several parts of one run ask for and must agree on, each with what it
# is when nobody set it.
_READ_ONCE: Mapping[str, bool] = {
    FF_FEATURE_SITE_ROTATION_ATTESTATION: False,
    FF_FEATURE_MODEL_ALIGNER: True,
    FF_FEATURE_ALIGNER_ORPHAN_DELETION: True,
}


class PinnedFlags:
    """``flags`` with the site rotation flag and the two switches of the aligner
    read once: the parts of a run that ask for one then agree on it, though it
    changes while the run goes on. Every other flag is read as ``flags`` reads it."""

    def __init__(self, flags: FeatureFlags) -> None:
        self._flags = flags
        self._read: Dict[str, bool] = {
            key: bool(flags.is_enabled(key, default=unset)) for key, unset in _READ_ONCE.items()
        }

    def is_enabled(self, flag_key: str, default: bool = False) -> bool:
        if flag_key in self._read:
            return self._read[flag_key]
        return self._flags.is_enabled(flag_key, default)

    def close(self) -> None:
        self._flags.close()


def aligner_on(flags: FeatureFlags) -> bool:
    """Whether the aligner may remove anything from Ardoq. Off, a tree is still
    pushed through it, with everything it does to keep a component (ADR 0088)."""
    return flags.is_enabled(FF_FEATURE_MODEL_ALIGNER, default=True)


def orphan_deletion_on(flags: FeatureFlags) -> bool:
    """Whether the aligner deletes the orphans it finds, or only logs them."""
    return flags.is_enabled(FF_FEATURE_ALIGNER_ORPHAN_DELETION, default=True)


def orphans_judged(flags: FeatureFlags) -> bool:
    """Whether what a tree lacks is marked and may be deleted, and a link that is
    no longer stated removed: with both switches on."""
    return aligner_on(flags) and orphan_deletion_on(flags)


def clear_unsourced_on(flags: FeatureFlags) -> bool:
    """Whether a field the source no longer states is emptied in Ardoq."""
    return flags.is_enabled(FF_FEATURE_CLEAR_UNSOURCED_FIELDS, default=True)
