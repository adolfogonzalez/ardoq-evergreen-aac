"""Which Ardoq environments are sent pseudonyms, and with which key (ADR 0061).

UAT and production are never masked. Every other environment is: DEV, QA and
one this platform has no name for. A masked environment may be the only one a
deployment pushes to, or the one of the highest priority: what a run needs to
know of the names such an environment holds, it works out again from its own
model, because a pseudonym is a function of the name and the key.

A deployment has one masking key, 64 hexadecimal digits, read at run time as
``ARDOQ_MASKING_KEY``. Every masked environment of the deployment is sent the
same pseudonyms, so a name the model no longer holds, which no run can turn
back, is found under one name in each of them. Masking without the key is
refused before anything is pushed, and so is masking with nothing to mask: a
deployment whose only environments are UAT and production, which is what a
single tenant configured without a number is, would go on sending real values
with the feature switched on.

DEV and QA each have a switch that sends them real values while it is on. An
environment without a name has none and stays masked. The state each
environment was last seen in is kept with the sync state, with a fingerprint
of the key and never the key:

- a run that sees a state change says so in the audit log, naming the
  environment and no value;
- with the feature switched off, an environment the state says was masked is
  still pushed through its masking client, which renames its components back
  in place, until a whole run has reached it; the key is needed until then;
- a key that is not the one the state was written with is refused while an
  environment holds pseudonyms: they could not be found again.

Beside the states, and kept whatever they become, is the record of the names
the masked trees had (``masking.departed``): for each, a digest under the
key, its pseudonym and its number of words, so that a name that leaves its
tree stays masked where a text still names it.
"""

from dataclasses import dataclass
from typing import Collection, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from ardoq_sync.masking.pseudonyms import KEY_SETTING, Pseudonymizer, checked_key
from ardoq_sync.settings_sources import SettingsSource
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.feature_flags import FeatureFlags
from ardoq_sync.utils.flag_keys import (
    FF_FEATURE_ENVIRONMENT_MASKING,
    FF_FEATURE_ENVIRONMENT_MASKING_UNMASK_DEV,
    FF_FEATURE_ENVIRONMENT_MASKING_UNMASK_QA,
)
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.numbers import ascii_int

PRIORITY_DEV = 1
PRIORITY_QA = 2
# UAT and production: real values, whatever is configured.
NEVER_MASKED = frozenset({3, 4})
UNMASK_FLAGS: Mapping[int, str] = {
    PRIORITY_DEV: FF_FEATURE_ENVIRONMENT_MASKING_UNMASK_DEV,
    PRIORITY_QA: FF_FEATURE_ENVIRONMENT_MASKING_UNMASK_QA,
}
# Where the sync state keeps the state each environment was last seen in, and,
# beside them, the fingerprint of the key they were written with.
MASKING_STATE_KEY = "environment_masking"
KEY_FINGERPRINT_STATE = "key"
STATE_MASKED = "masked"
STATE_UNMASKED = "unmasked"
# The feature is off and the environment is being renamed back to real names.
STATE_REVERTING = "reverting"
# An environment a run before masked or unmasked, and this one does neither to.
STATE_OFF = "off"
HELD_STATES = frozenset({STATE_MASKED, STATE_UNMASKED, STATE_REVERTING})
# The sources whose trees a masked environment was pushed, kept beside the
# states: an environment is renamed back only once each has been pushed again.
MASKED_SOURCES_STATE = "sources"
# For each environment, the flat sources whose whole catalogue it was sent in
# the state it is in now, kept beside the states with that state. A flat
# source sends only what changed, so a component an earlier run sent in
# another state would keep the name it was given then.
FLAT_SENT_STATE = "flat_sent"
_FLAT_SENT_STATE = "state"
_FLAT_SENT_SOURCES = "sources"
# How a deployment names the Ardoq environment of each priority.
ENVIRONMENT_SETTING = "ARDOQ_BASE_URL_<n>"
_FINGERPRINT_KIND = "fingerprint"
_FINGERPRINT_OF = "ardoq-sync"
FINGERPRINT_DIGITS = 16


def masking_key(source: SettingsSource) -> Optional[str]:
    """The deployment's masking key, where one is set. A key that is not 64
    hexadecimal digits raises; whether a missing one matters is decided when
    the clients are built."""
    value = source.get_secret(KEY_SETTING)
    return checked_key(value, KEY_SETTING).hex() if value else None


def key_fingerprint(pseudonymizer: Pseudonymizer) -> str:
    """What may be written down of a key: enough to tell it from another, and
    nothing a pseudonym could be worked out from. The published views work out
    the same digits in SQL (``ardoq_sync.masking.views``)."""
    return pseudonymizer.digest(_FINGERPRINT_KIND, _FINGERPRINT_OF)[:FINGERPRINT_DIGITS]


def maskable(priorities: Collection[int]) -> List[int]:
    """The configured environments that are neither UAT nor production."""
    return sorted(priority for priority in priorities if priority not in NEVER_MASKED)


def masks_primary(flags: FeatureFlags, priorities: Collection[int]) -> bool:
    """Whether the deployment's authoritative environment, the one of the
    highest priority, is one the feature masks: such a deployment is a DEV or QA
    one, and what it publishes to Unity Catalog is masked with it."""
    return (
        bool(priorities)
        and max(priorities) not in NEVER_MASKED
        and flags.is_enabled(FF_FEATURE_ENVIRONMENT_MASKING, default=False)
    )


@dataclass(frozen=True)
class EnvironmentMasking:
    """One environment that is not UAT or production: its pseudonyms, and
    whether it is sent them now or real values. ``reverting`` says the feature
    is off: the environment is sent real values, and matters only while it may
    still hold pseudonyms."""

    priority: int
    masked: bool
    pseudonymizer: Pseudonymizer
    reverting: bool = False

    @property
    def state(self) -> str:
        if self.reverting:
            return STATE_REVERTING
        return STATE_MASKED if self.masked else STATE_UNMASKED


def environment_masking(
    flags: FeatureFlags,
    key: Optional[str],
    priorities: Collection[int],
    public_domains: Sequence[str] = (),
    public_domains_fault: Optional[str] = None,
) -> Dict[int, EnvironmentMasking]:
    """The masking of each configured environment that is neither UAT nor
    production, where the deployment has a key; none without one. With the
    feature off each is ``reverting``. ``public_domains`` are those the
    operator adds to the built-in list, whose hosts stay as they are, and
    ``public_domains_fault`` says why their setting was left out, where it
    was. Raises ConfigurationError, and audits the refusal, when the feature
    is on and either no environment it can mask is configured, or no key is
    set, which would send real values, or the public domains were left out,
    which would mask the hosts the operator listed."""
    environments = maskable(priorities)
    enabled = flags.is_enabled(FF_FEATURE_ENVIRONMENT_MASKING, default=False)
    if not environments:
        if enabled and priorities:
            raise _refused(
                "no_maskable_environment",
                f"{FF_FEATURE_ENVIRONMENT_MASKING} is on and no Ardoq environment it can "
                f"mask is configured: every {ENVIRONMENT_SETTING} of this deployment is UAT "
                "(3) or production (4), and the unnumbered ARDOQ_BASE_URL is production. "
                "Configure a DEV tenant as ARDOQ_BASE_URL_1 with ARDOQ_API_TOKEN_1, or a QA "
                "tenant as 2, or switch the feature off (Runbook 34).",
            )
        return {}
    if enabled and public_domains_fault:
        raise _refused("public_domains", public_domains_fault)
    if not key:
        if enabled:
            raise _refused(
                "no_key",
                f"Environment masking is on and {KEY_SETTING} is not set: Ardoq environment "
                f"{environments[0]} would be sent real values.",
            )
        return {}
    pseudonymizer = Pseudonymizer(checked_key(key, KEY_SETTING), public_domains)
    masked: Dict[int, EnvironmentMasking] = {}
    for priority in environments:
        flag = UNMASK_FLAGS.get(priority)
        unmasked = flag is not None and flags.is_enabled(flag, default=False)
        masked[priority] = EnvironmentMasking(
            priority, enabled and not unmasked, pseudonymizer, reverting=not enabled
        )
    return masked


def _refused(reason: str, message: str) -> ConfigurationError:
    AuditLogger("EnvironmentMasking").log("masking.environment.refused", reason=reason)
    return ConfigurationError(message)


def recorded_states(previous: object) -> Dict[int, str]:
    """The state of each environment as the run before kept it. A state file
    is read as it is found: what is no state, of whatever type, is left out."""
    if not is_json_object(previous):
        return {}
    return {
        priority: value
        for key, value in previous.items()
        if (priority := ascii_int(key)) is not None
        and isinstance(value, str)
        and value in HELD_STATES
    }


def recorded_sources(previous: object) -> List[str]:
    """The sources the run before kept as pushed to a masked environment."""
    held: object = previous.get(MASKED_SOURCES_STATE) if is_json_object(previous) else None
    if not is_json_array(held):
        return []
    return sorted({item for item in held if isinstance(item, str) and item})


def flat_sent_record(
    states: Mapping[int, str], sent: Mapping[int, Collection[str]]
) -> Dict[str, object]:
    """What is kept of the flat sources each environment was sent whole in
    the state it is in, in ``states``."""
    return {
        str(priority): {_FLAT_SENT_STATE: states[priority], _FLAT_SENT_SOURCES: sorted(sources)}
        for priority, sources in sorted(sent.items())
        if priority in states and sources
    }


def recorded_flat_sent(previous: object, states: Mapping[int, str]) -> Dict[int, Set[str]]:
    """For each environment, the flat sources the runs before sent it whole
    while it was in the state ``states`` gives it now; none for one that was
    in another."""
    held: object = previous.get(FLAT_SENT_STATE) if is_json_object(previous) else None
    if not is_json_object(held):
        return {}
    sent: Dict[int, Set[str]] = {}
    for key, entry in held.items():
        priority = ascii_int(key)
        if priority is None or not is_json_object(entry):
            continue
        sources: object = entry.get(_FLAT_SENT_SOURCES)
        if entry.get(_FLAT_SENT_STATE) != states.get(priority) or not is_json_array(sources):
            continue
        found = {item for item in sources if isinstance(item, str) and item}
        if found:
            sent[priority] = found
    return sent


def recorded_fingerprint(previous: object) -> Optional[str]:
    """The fingerprint of the key the states were written with, or None."""
    held: object = previous.get(KEY_FINGERPRINT_STATE) if is_json_object(previous) else None
    return held if isinstance(held, str) and held else None


def state_changes(
    before: Mapping[int, str], current: Mapping[int, str]
) -> List[Tuple[int, Optional[str], str]]:
    """Each environment whose state differs from the one the run before kept:
    (priority, state before or None, state now). An environment seen for the
    first time is a change, so the first masked run is on record too, and so
    is one the feature no longer covers: it keeps what it was last sent."""
    changes = [
        (priority, before.get(priority), state)
        for priority, state in sorted(current.items())
        if before.get(priority) != state
    ]
    changes.extend(
        (priority, state, STATE_OFF)
        for priority, state in sorted(before.items())
        if priority not in current
    )
    return changes
