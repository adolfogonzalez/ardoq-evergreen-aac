"""Where a deployment publishes its model: Ardoq, or nowhere (ADR 0072).

One setting, ``PUBLISH_TARGET``, names the target. ``ardoq`` is the default
and changes nothing. ``none`` is a deployment that has its sources and
Databricks and no Ardoq tenant: it reads, stages and curates as any other,
builds no Ardoq client, reads no Ardoq address or token, and says in what it
writes that Ardoq was not updated.

The target is never a fallback. It is read once, when the settings are
loaded; a value that is neither word stops the start, and so does a missing
Ardoq address while the target is ``ardoq``. No failed push changes it.

The two targets never share a sync state. A run with no target marks the state
it starts (``STATE_KEY``) before it writes anything else, and each target
refuses the state of the other, so a deployment that later moves to Ardoq
begins with a state that holds nothing and pushes everything
(``--adopt-publish-target``).

This module holds names and rules only and imports nothing of the engine, so
the API, which holds no engine setting, reads the same words from it.
"""

from typing import Any, Callable, Dict, Mapping

from ardoq_sync.utils.exceptions import ConfigurationError

PUBLISH_TARGET_SETTING = "PUBLISH_TARGET"
TARGET_ARDOQ = "ardoq"
TARGET_NONE = "none"
TARGETS = (TARGET_ARDOQ, TARGET_NONE)
# The API's and the MCP server's own setting of the same name: they hold no
# engine setting, so the deployment gives them the target in their environment.
API_PUBLISH_TARGET_SETTING = "ARDOQ_API_PUBLISH_TARGET"
# The problem code the API answers a request that needs Ardoq with.
PUBLISHING_OFF_CODE = "ardoq-publishing-off"
# The key a sync state written with no target holds, with TARGET_NONE under
# it. A state of the Ardoq target has no such key, as it had none before the
# setting existed.
STATE_KEY = "publish_target"
# What the store itself keeps in a state that no run has written to yet.
_HOUSEKEEPING_KEYS = frozenset({"masking_names_generation"})
# What a setting that names an Ardoq workspace reads as while nothing is
# published and it is not set: a name of the deployment's own, which is the
# address of nothing.
UNPUBLISHED_WORKSPACE = "unpublished"
_WORKSPACE_SETTING_SUFFIX = "_ARDOQ_WORKSPACE_ID"
NOT_UPDATED = "Ardoq was not updated: this deployment publishes to no Ardoq environment"


class PublishingOffError(ConfigurationError):
    """Something that needs Ardoq was asked of a deployment that publishes
    nowhere, or of a sync state the other publishing target wrote."""


class OtherTargetStateError(PublishingOffError):
    """The sync state was written by the other publishing target."""


def parse_publish_target(value: object, setting: str = PUBLISH_TARGET_SETTING) -> str:
    """The publishing target ``value`` names: ``ardoq`` when it is not set.
    Any other text than the two words raises, so a misspelt ``none`` is never
    taken for ``ardoq`` and a misspelt ``ardoq`` never for ``none``.
    ``setting`` is the name the value was read under, for the message."""
    if not isinstance(value, str) or not value.strip():
        return TARGET_ARDOQ
    named = value.strip().lower()
    if named not in TARGETS:
        raise ConfigurationError(f"{setting} must be one of {', '.join(TARGETS)}; it is neither.")
    return named


def publishing_off(settings: object) -> bool:
    """Whether ``settings`` name no publishing target. Settings that say
    nothing of a target publish to Ardoq, as every deployment did before the
    setting existed."""
    return getattr(settings, "publish_target", TARGET_ARDOQ) == TARGET_NONE


def unpublished_workspace(setting: str) -> str:
    """What the workspace setting ``setting`` reads as with no target and no
    value: ``unpublished`` for the default workspace, ``unpublished-<source>``
    for a source's own, so that two settings still name two workspaces."""
    if not setting.endswith(_WORKSPACE_SETTING_SUFFIX):
        return UNPUBLISHED_WORKSPACE
    return f"{UNPUBLISHED_WORKSPACE}-{setting[: -len(_WORKSPACE_SETTING_SUFFIX)].lower()}"


def refusal(what: str, setting: str = PUBLISH_TARGET_SETTING) -> str:
    """Why ``what`` is refused where nothing is published. ``setting`` is the
    setting the process that refuses read its target from: the reason names
    what that process was told, and nothing it cannot know."""
    return (
        f"{what} needs an Ardoq environment, and this deployment publishes to none "
        f"({setting} is {TARGET_NONE}). Nothing was read from or written to Ardoq."
    )


def require_publishing(settings: object, what: str) -> None:
    """Raises ``PublishingOffError`` when ``settings`` name no target: ``what``
    is a readiness check, a backup, a restore, a purge or another thing done
    in Ardoq."""
    if publishing_off(settings):
        raise PublishingOffError(refusal(what))


def written_to(state: Mapping[str, Any]) -> bool:
    """Whether ``state`` records anything of a run: more than which target it
    belongs to and what the store itself keeps in it."""
    return any(key not in _HOUSEKEEPING_KEYS and key != STATE_KEY for key in state)


def check_state(settings: object, state: Mapping[str, Any]) -> bool:
    """Whether ``state`` is one the target of ``settings`` may go on from;
    raises ``OtherTargetStateError`` when the other target wrote it. False means
    a state nothing was written to yet, which a run with no target must mark
    before it writes anything (``claim_state``)."""
    held: object = state.get(STATE_KEY)
    if not publishing_off(settings):
        if held is None or held == TARGET_ARDOQ:
            return True
        raise OtherTargetStateError(
            f"The sync state was written with {PUBLISH_TARGET_SETTING} {TARGET_NONE}: nothing "
            "it records was ever pushed to Ardoq. Run --adopt-publish-target ardoq, which "
            "empties it, so that the first run pushes everything (Runbook 36)."
        )
    if held == TARGET_NONE:
        return True
    if held is None and not written_to(state):
        return False
    raise OtherTargetStateError(
        f"The sync state was written while this deployment published to Ardoq, and "
        f"{PUBLISH_TARGET_SETTING} is now {TARGET_NONE}. Run --adopt-publish-target none, "
        "which empties it (Runbook 36)."
    )


def claim_state(
    settings: object, state: Dict[str, Any], save: Callable[[Dict[str, Any]], None]
) -> None:
    """Checks ``state`` (``check_state``) and, for a run with no target that
    starts on a state nothing was written to, marks it and saves it at once:
    whatever the run writes ahead of its end is then written into a state
    that already says which target it belongs to."""
    if check_state(settings, state):
        return
    state[STATE_KEY] = TARGET_NONE
    save(state)


def adopted_state(target: str, archives: object) -> Dict[str, Any]:
    """The sync state a deployment starts with after it changed its target to
    ``target``: the record of the archives it made, and for no target the
    mark that says so. Nothing else of the other target's state is kept."""
    state: Dict[str, Any] = {}
    if isinstance(archives, dict):
        state["archives"] = archives
    if target == TARGET_NONE:
        state[STATE_KEY] = TARGET_NONE
    return state
