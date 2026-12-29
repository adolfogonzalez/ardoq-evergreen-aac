"""Priority fan-out to every configured Ardoq environment.

The single-environment transport is ``ardoq_sync.sync.client.ArdoqClient``; this
module pushes the same work to each environment through one client per
environment, the authoritative one first, and tracks which secondaries drifted.
"""

import concurrent.futures
import logging
import threading
import time
from dataclasses import dataclass, replace
from datetime import date, datetime
from typing import Any, Collection, Dict, List, Mapping, Optional, Protocol, Sequence, Set, Tuple
from urllib.parse import urlsplit

import requests

from ardoq_sync.architecture.ardoq_blueprint import environment_label
from ardoq_sync.config import Config
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.masking.departed import (
    EARLIER_STATE_KEY,
    DepartedNames,
    Saver,
    with_earlier,
)
from ardoq_sync.masking.policy import (
    FLAT_SENT_STATE,
    KEY_FINGERPRINT_STATE,
    MASKED_SOURCES_STATE,
    STATE_OFF,
    STATE_REVERTING,
    environment_masking,
    flat_sent_record,
    key_fingerprint,
    maskable,
    recorded_fingerprint,
    recorded_flat_sent,
    recorded_sources,
    recorded_states,
    state_changes,
)
from ardoq_sync.masking.pseudonyms import KEY_SETTING
from ardoq_sync.models import ResourceNode, qualify_duplicate_names
from ardoq_sync.setting_parsers import ReferenceType
from ardoq_sync.sync.calm_identity import Rename
from ardoq_sync.sync.catalog_ops import delete_operations
from ardoq_sync.sync.client import ArdoqClient, owner_of
from ardoq_sync.sync.cut_name_rename import (
    RenameJournal,
    marked_where_not_renamed,
    without_namesake_names,
)
from ardoq_sync.sync.link_authorship import StoodFor
from ardoq_sync.sync.link_sets import CrossWorkspaceLink, LinkReconciliation, LinkTarget
from ardoq_sync.sync.masked_client import MaskedEnvironmentClient
from ardoq_sync.sync.run_switches import clear_unsourced_on, orphans_judged
from ardoq_sync.sync.tree_references import TreeReferences
from ardoq_sync.utils.exceptions import ConfigurationError, IntegrationError
from ardoq_sync.utils.feature_flags import (
    FeatureFlags,
)
from ardoq_sync.utils.identity_names import description_key
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import is_session, sanitize_for_log, session_like
from ardoq_sync.utils.timeutils import utc_now

# The most of a source's flat components a drift catch-up deletes at once.
DRIFT_DELETE_SHARE = 0.20
SECONDARY_SYNC_ATTEMPTS = 3
# How many names a line about what an environment had to leave gives.
MAX_LOGGED_LEFT = 10


def label_for(env_id: int) -> str:
    return environment_label(env_id)


@dataclass(frozen=True)
class EnvironmentStatus:
    """One Ardoq environment as this process last saw it."""

    env_id: int
    label: str
    role: str
    host: str
    attempted: bool = False
    drifted: bool = False
    last_push_at: Optional[datetime] = None
    # Drifted in an earlier run and not yet brought back by a full run.
    carried_drift: bool = False

    @property
    def drift_status(self) -> str:
        """in_sync, drifted (a secondary that failed every retry, now or in a run since
        which no full run reached it) or unknown (not pushed)."""
        if self.drifted or self.carried_drift:
            return "drifted"
        return "in_sync" if self.attempted else "unknown"


@dataclass(frozen=True)
class ArdoqEnvironment:
    """One configured Ardoq environment and the client scoped to it."""

    priority: int
    label: str
    host: str
    client: ArdoqClient


class NamesStore(Protocol):
    """Where the record of the names of the masked trees is kept
    (``store.databricks.DatabricksStore``)."""

    def load_masking_names(self) -> Dict[str, Any]: ...

    def save_masking_names(self, record: Mapping[str, Any]) -> None: ...


class ArdoqMultiClient:
    """
    Fan-out wrapper that synchronises to multiple Ardoq environments in priority
    order: Prod (4) > UAT (3) > QA (2) > Dev (1).

    The highest-priority environment is mandatory - its failure aborts the run.
    Secondary environments are retried independently and only raise a drift alert.
    """

    def __init__(
        self,
        flags: FeatureFlags,
        session: Optional[requests.Session] = None,
        settings: Optional[EngineSettings] = None,
    ) -> None:
        self._log = logging.getLogger(f"{__name__}.ArdoqMultiClient")
        self._settings = settings

        if not self.settings.ardoq_environments:
            raise ConfigurationError("No Ardoq environments configured - load the settings first.")

        self._audit = AuditLogger("ArdoqMultiClient")
        self._clients: List[Tuple[int, ArdoqClient]] = []
        # The environments that are sent pseudonyms, or real values while their
        # switch is on, each behind the client that masks for it (ADR 0061).
        # Refused here, before any client exists, where the key is missing.
        self._masking = environment_masking(
            flags,
            self.settings.ardoq_masking_key,
            list(self.settings.ardoq_environments),
            self.settings.ardoq_masking_public_domains,
            self.settings.ardoq_masking_public_domains_fault,
        )
        self._masked: Dict[int, MaskedEnvironmentClient] = {}
        # The record of the names the masked trees had, shared by the masked
        # environments and kept in a store of its own (``departed_names``).
        # It refuses every masked push until it is handed what the run before
        # kept (``open_departed_names``): a client that was never given the
        # record knows no name that left.
        self._departed = DepartedNames(fingerprint=self._key_fingerprint(), loaded=False)
        # The ones pushed through their masking client now. With the feature off
        # that is none, until the state of the run before says one of them may
        # still hold pseudonyms (``masking_states``).
        self._through_masking: Set[int] = {
            env_id for env_id, masking in self._masking.items() if not masking.reverting
        }
        self._masking_states: Dict[int, str] = {}
        # The sources whose trees a masked environment holds, as the run before
        # kept them, and the ones this run pushed to every environment.
        self._masked_sources: Set[str] = set()
        self._pushed_sources: Set[str] = set()
        # For each environment, the flat sources whose whole catalogue it was
        # sent in the state it is in now (``flat_resend_targets``).
        self._flat_sent: Dict[int, Set[str]] = {}
        self._statuses: Dict[int, EnvironmentStatus] = {}
        self._status_lock = threading.Lock()
        # The workspaces and names a catch-up of drift had to leave, by
        # environment: each holds a component that stays there, so the
        # environment stays drifted and is caught up again next run.
        self._left_on_catch_up: Dict[int, Set[Tuple[str, str]]] = {}
        clear_unsourced = clear_unsourced_on(flags)
        delete_stale_links = orphans_judged(flags)
        for env_id in sorted(self.settings.ardoq_environments, reverse=True):
            env_config = self.settings.ardoq_environments[env_id]
            url = env_config["url"]
            routes = self.settings.workspace_routes(env_id)
            env_session = session
            if self._clients and session is not None and is_session(session):
                # The secondaries are pushed from their own threads; a session is
                # not safe to share between them, so each takes one configured alike.
                env_session = session_like(session)
            client = ArdoqClient(
                base_url_override=url,
                token_override=env_config["token"],
                org_override=env_config["org_label"],
                session=env_session,
                workspace_routes=routes,
                clear_unsourced_fields=clear_unsourced,
                delete_stale_links=delete_stale_links,
                settings=settings,
                cache_reads=True,
            )
            self._clients.append((env_id, client))
            if env_id in self._masking:
                self._masked[env_id] = MaskedEnvironmentClient(
                    client, self._masking[env_id], label_for(env_id), departed=self._departed
                )
            self._statuses[env_id] = EnvironmentStatus(
                env_id=env_id,
                label=label_for(env_id),
                role="primary" if len(self._clients) == 1 else "secondary",
                host=(urlsplit(str(url)).hostname or "").lower(),
            )
            self._log.info(
                "Registered Ardoq %s (Priority %d) at %s with %d workspace ID override(s)",
                label_for(env_id),
                env_id,
                url,
                len(routes),
            )

    @property
    def settings(self) -> EngineSettings:
        """The settings this object was built with, or the ones in force when it
        was built with none."""
        return self._settings if self._settings is not None else Config.current()

    def close(self) -> None:
        """Releases every environment's connections; one that cannot be closed does
        not keep the others open."""
        for env_id, client in self._clients:
            try:
                client.close()
            except Exception as e:
                self._log.warning(
                    "Could not close the Ardoq client of %s: %s",
                    label_for(env_id),
                    sanitize_for_log(e),
                )

    @property
    def primary(self) -> ArdoqClient:
        """The highest-priority (authoritative) environment client."""
        return self._clients[0][1]

    def environments(self) -> List[ArdoqEnvironment]:
        """Every configured environment, highest priority first."""
        with self._status_lock:
            statuses = dict(self._statuses)
        return [
            ArdoqEnvironment(env_id, statuses[env_id].label, statuses[env_id].host, client)
            for env_id, client in self._clients
        ]

    def environment_statuses(self) -> List[EnvironmentStatus]:
        """Each environment, highest priority first, as pushed by this client so far."""
        with self._status_lock:
            return [self._statuses[env_id] for env_id, _ in self._clients]

    def carry_drift(self, env_ids: Sequence[int]) -> None:
        """Marks the environments an earlier run left drifted. A push that failed on a
        secondary is not retried there, so it stays drifted until a full run reaches
        it without a failure (``drifted_environments``)."""
        with self._status_lock:
            for env_id in env_ids:
                if env_id in self._statuses:
                    self._statuses[env_id] = replace(self._statuses[env_id], carried_drift=True)

    def drifted_environments(self, full_run: bool) -> List[int]:
        """The environments to record as drifted: those that drifted this run, and the
        carried ones unless this was a full run that pushed to them without a failure
        and whose catch-up left nothing there."""
        with self._status_lock:
            return sorted(
                env_id
                for env_id, status in self._statuses.items()
                if status.drifted
                or (
                    status.carried_drift
                    and not (
                        full_run and status.attempted and not self._left_on_catch_up.get(env_id)
                    )
                )
            )

    def _record_push(self, env_id: int, succeeded: bool) -> None:
        with self._status_lock:
            status = self._statuses[env_id]
            self._statuses[env_id] = replace(
                status,
                attempted=True,
                drifted=status.drifted or not succeeded,
                last_push_at=utc_now() if succeeded else status.last_push_at,
            )

    def masking_states(self, previous: object) -> Dict[str, Any]:
        """The state each environment that may be masked is in, to keep with the
        sync state before anything is pushed; ``previous`` is what the run
        before kept. Each environment whose state changed is logged and audited
        by its label, with no value.

        With the feature off, an environment the run before left masked,
        unmasked or still being renamed back is pushed through its masking
        client from here on, so its components are renamed back in place
        instead of being made a second time under their real names. Raises
        ConfigurationError where that cannot be done: the key is gone, or is
        not the one the pseudonyms were made with."""
        before = {
            env_id: state
            for env_id, state in recorded_states(previous).items()
            if env_id in self.settings.ardoq_environments
        }
        if not self._masking:
            if before and maskable(before):
                raise ConfigurationError(
                    f"The sync state says Ardoq {label_for(min(before))} holds pseudonyms, and "
                    f"{KEY_SETTING} is not set: its components cannot be renamed back. Set the "
                    "key they were masked with."
                )
            return {}
        fingerprint = key_fingerprint(next(iter(self._masking.values())).pseudonymizer)
        written_with = recorded_fingerprint(previous)
        if before and written_with is not None and written_with != fingerprint:
            raise ConfigurationError(
                f"{KEY_SETTING} is not the key Ardoq {label_for(min(before))} was masked with: "
                "its components could not be found again. Put the key back, switch "
                "environment masking off until a whole run has renamed them back, then "
                "change the key (Runbook 34)."
            )
        current: Dict[int, str] = {}
        for env_id, masking in self._masking.items():
            if not masking.reverting:
                current[env_id] = masking.state
            elif env_id in before:
                current[env_id] = STATE_REVERTING
                self._through_masking.add(env_id)
        self._audit_states(state_changes(before, current))
        self._masking_states = current
        self._masked_sources = set(recorded_sources(previous)) if current else set()
        self._flat_sent = recorded_flat_sent(previous, current) if current else {}
        return self._kept_states(fingerprint)

    @property
    def may_mask(self) -> bool:
        """Whether the deployment has a masking key: an environment of it is
        masked, unmasked by its switch or, with the feature off, may still
        hold pseudonyms to rename back."""
        return bool(self._masking)

    @property
    def keeps_departed_names(self) -> bool:
        """Whether environment masking is on for the deployment, and so a
        record of the names of its trees to read and to keep: while every
        environment is unmasked by its switch too, so that a name that came
        and left in that time is known once one is masked again. With the
        feature off nothing is read and nothing is kept."""
        return any(not masking.reverting for masking in self._masking.values())

    def open_departed_names(
        self,
        store: "NamesStore",
        state: Dict[str, Any],
        run_id: Optional[str] = None,
        day: Optional[date] = None,
    ) -> None:
        """Reads the record of the names of the masked trees (ADR 0061) from
        ``store``, which each push has it written to before it sends
        anything. Whatever pushes a tree through this client calls it first:
        until it has, no tree is pushed masked. A record an earlier version
        kept in the sync state (``state``) is moved into the store and taken
        out of ``state``, which the caller saves. Where the record cannot be
        read, is not there while the state says one was written, or is not
        wholly a record, no tree is pushed masked and the rest of the run
        goes on: the names that left their trees are in it. With the feature
        off nothing is read."""
        if not self.keeps_departed_names:
            return
        try:
            previous: object = store.load_masking_names()
            if EARLIER_STATE_KEY in state:
                previous = with_earlier(previous, state[EARLIER_STATE_KEY])
                store.save_masking_names(previous)
                del state[EARLIER_STATE_KEY]
        except IntegrationError as e:
            self._log.error(
                "No tree is pushed masked this run (Runbook 34): %s", sanitize_for_log(e)
            )
            self._refuse_departed_names(run_id, day)
            return
        if not self.read_departed_names(previous, day, store.save_masking_names):
            self._log.error(
                "No tree is pushed masked this run (Runbook 34): the record of the names of "
                "the masked trees is not wholly a record."
            )
            self._refuse_departed_names(run_id, day)

    def _refuse_departed_names(self, run_id: Optional[str], day: Optional[date]) -> None:
        self._audit.log("ardoq.masking.record_unreadable", run_id=run_id)
        self.read_departed_names(None, day, unreadable=True)

    def read_departed_names(
        self,
        previous: object,
        day: Optional[date] = None,
        saver: Optional[Saver] = None,
        unreadable: bool = False,
    ) -> bool:
        """Starts from the record of the names of the masked trees that the
        run before kept (``DepartedNames``), and says whether it is one; a
        part written with another key is none. ``day`` is today where it is
        not given. ``saver`` writes the record to its store, which each push
        has it do before it sends anything. ``unreadable`` says the store
        holds a record that could not be read: no tree is then pushed
        masked, as none is beside what is not wholly a record."""
        return self._departed.load(previous, self._key_fingerprint(), day, saver, unreadable)

    def _key_fingerprint(self) -> Optional[str]:
        """The fingerprint of the deployment's masking key, or None where
        nothing is masked."""
        for masking in self._masking.values():
            return key_fingerprint(masking.pseudonymizer)
        return None

    def departed_names(self, full_run: bool = False) -> Dict[str, Any]:
        """The record of the names of the masked trees as its store keeps
        it: digests under the key, pseudonyms and counts.

        Only after a ``full_run``, one that pushed every tree without a
        failure and held nothing back, in which a masked environment was
        reached, is anything dated: a name that left its source and that no
        text of the run named. A run that reached no masked environment read
        no text, and dates nothing."""
        with self._status_lock:
            reached = {
                env_id
                for env_id, status in self._statuses.items()
                if status.attempted and not status.drifted
            }
        read = any(
            env_id in reached and env_id in self._through_masking and client.masked
            for env_id, client in self._masked.items()
        )
        return dict(self._departed.record(full_run and read))

    def keep_departed_names(self, full_run: bool = False) -> None:
        """Dates what the end of a run decides (``departed_names``) and has
        the record written to its store where that changed it; each push had
        its names written before. Raises ``MaskingRecordError`` where it
        cannot be written. With the feature off nothing is kept."""
        if not self.keeps_departed_names:
            return
        self.departed_names(full_run)
        self._departed.save()

    def flat_resend_targets(self, source: str) -> List[int]:
        """The environments the whole flat catalogue of ``source`` is to be
        sent to again: each that is masked, unmasked or being renamed back and
        was not sent the catalogue since it came to be in that state. A flat
        source sends only what changed, so without it a component nothing
        changed would keep the name an earlier state gave it. Production, UAT
        and an environment whose state did not change are none of them."""
        with self._status_lock:
            return sorted(
                env_id
                for env_id in self._masking_states
                if source not in self._flat_sent.get(env_id, set())
            )

    def flat_resend_due(self, source: str) -> bool:
        """Whether an environment is to be sent the whole flat catalogue of
        ``source`` again (``flat_resend_targets``)."""
        return bool(self.flat_resend_targets(source))

    def resend_flat_catalogue(
        self,
        source: str,
        operations: List[Dict[str, Any]],
        workspace_id: str,
        in_grace: Sequence[Dict[str, Any]] = (),
    ) -> None:
        """Sends ``operations``, the whole flat catalogue of ``source``, to each
        environment ``flat_resend_targets`` names, through its masking, and to
        no other. ``in_grace`` are the items the source no longer reads and
        still keeps: each goes to the environments that hold it, where it is
        named as the state before named it, and to no environment that never
        held it, where it would be made only to be deleted. Each that took it
        is recorded as sent it in its state; one that did not is sent it again
        by the next run. Once every one took it,
        the source counts as pushed to them, so an environment being renamed
        back is not done before it was. A failure of the primary environment
        raises, as any push to it does."""
        primary_id = self._clients[0][0]
        targets = self.flat_resend_targets(source)
        sent: List[int] = []
        for env_id in targets:
            boundary = self._boundary(env_id)
            if boundary is None:
                continue
            if env_id == primary_id:
                boundary.push_flat_catalogue(operations, in_grace, workspace_id)
                self._record_push(env_id, succeeded=True)
                sent.append(env_id)
                continue
            with self._status_lock:
                drifted = self._statuses[env_id].drifted
            if drifted:
                continue
            self._sync_secondary(env_id, "push_flat_catalogue", operations, in_grace, workspace_id)
            with self._status_lock:
                if not self._statuses[env_id].drifted:
                    sent.append(env_id)
        with self._status_lock:
            for env_id in sent:
                self._flat_sent.setdefault(env_id, set()).add(source)
            if len(sent) == len(targets):
                self._pushed_sources.add(source)
        self._log.info(
            "Sent the whole %s catalogue again to %d environment(s) whose masking changed.",
            sanitize_for_log(source, 64),
            len(sent),
        )

    @property
    def renaming_back(self) -> bool:
        """Whether an environment is being renamed back to its real names. What
        is buffered for it is then pushed at once: after the last such run the
        buffer would go to it without its masking client."""
        return STATE_REVERTING in self._masking_states.values()

    def settled_masking_states(self, full_run: bool) -> Dict[str, Any]:
        """The states to keep once the run is over. An environment that was being
        renamed back is done, and off the record, when ``full_run`` says the run
        pushed every tree without a failure, the environment was reached, and
        every source a masked environment was ever pushed has been pushed since
        the feature went off. A source switched off in the meantime keeps its
        pseudonyms: without this, the run that enabled it again would have made
        each of its components a second time under its real name."""
        if not self._masking:
            return {}
        with self._status_lock:
            reached = {
                env_id
                for env_id, status in self._statuses.items()
                if status.attempted and not status.drifted
            }
            pushed = set(self._pushed_sources)
        reverting = [e for e, state in self._masking_states.items() if state == STATE_REVERTING]
        if len(reverting) < len(self._masking_states):
            # An environment is masked, or unmasked by its switch: what was
            # pushed to it is what a later revert has to push again.
            self._masked_sources |= pushed
        elif reverting and all(env_id in reached for env_id in reverting):
            self._masked_sources -= pushed
        done = [
            env_id
            for env_id in reverting
            if full_run and env_id in reached and not self._masked_sources
        ]
        if reverting and not done and self._masked_sources:
            self._log.warning(
                "Ardoq %s still hold(s) pseudonyms: the tree(s) of %s were masked and have "
                "not been pushed since environment masking went off. Run with those sources "
                "enabled; %s is needed until then (Runbook 34).",
                ", ".join(label_for(env_id) for env_id in sorted(reverting)),
                ", ".join(sanitize_for_log(source, 64) for source in sorted(self._masked_sources)),
                KEY_SETTING,
            )
        for env_id in done:
            del self._masking_states[env_id]
            self._through_masking.discard(env_id)
        self._audit_states([(env_id, STATE_REVERTING, STATE_OFF) for env_id in done])
        return self._kept_states(key_fingerprint(next(iter(self._masking.values())).pseudonymizer))

    def _kept_states(self, fingerprint: str) -> Dict[str, Any]:
        states: Dict[str, Any] = {
            str(env_id): state for env_id, state in sorted(self._masking_states.items())
        }
        if states:
            states[KEY_FINGERPRINT_STATE] = fingerprint
            if self._masked_sources:
                states[MASKED_SOURCES_STATE] = sorted(self._masked_sources)
            with self._status_lock:
                sent = flat_sent_record(self._masking_states, self._flat_sent)
            if sent:
                states[FLAT_SENT_STATE] = sent
        return states

    def _audit_states(self, changes: Sequence[Tuple[int, Optional[str], str]]) -> None:
        for env_id, before, now in changes:
            self._log.warning(
                "Ardoq %s is now %s (it was %s).", label_for(env_id), now, before or "not recorded"
            )
            self._audit.log(
                "ardoq.masking.state_changed",
                environment=label_for(env_id),
                previous=before or "none",
                state=now,
            )

    def _boundary(self, env_id: int) -> Optional[MaskedEnvironmentClient]:
        """The masking client environment ``env_id`` is pushed through, if any."""
        return self._masked.get(env_id) if env_id in self._through_masking else None

    def _reader(self) -> int:
        """The environment a run compares its model with: the one of the highest
        priority that holds real names, so that a name the model no longer
        holds is read as every environment can find it; the primary when each
        holds pseudonyms, which they then share."""
        for env_id, _ in self._clients:
            boundary = self._boundary(env_id)
            if boundary is None or not boundary.masked:
                return env_id
        return self._clients[0][0]

    def _stored_names(
        self, env_id: int, names: Collection[str], workspace_id: Optional[str] = None
    ) -> Set[str]:
        """``names`` as environment ``env_id`` holds them; in ``workspace_id``,
        also as the components of a model tree that carry their marks do."""
        masked = self._boundary(env_id)
        if masked is None:
            return set(names)
        return set(masked.stored_names(sorted(names), workspace_id))

    def _sync_secondary(
        self,
        env_id: int,
        method: str,
        *args: Any,
        record_success: bool = True,
        as_held: bool = False,
        **kwargs: Any,
    ) -> Any:
        """Retries a secondary environment, raising a drift alert if it never succeeds.
        Without ``record_success``, a call that succeeds is not recorded as a push.
        ``as_held`` says the arguments name what the environment itself holds,
        read from it, so they go to its client as they are; anything else is
        the model's and goes through the environment's masking. Returns what
        the call returned, or None when it never succeeded."""
        label = label_for(env_id)
        client: Any = dict(self._clients)[env_id]
        if not as_held:
            client = self._boundary(env_id) or client
        self._log.debug("Syncing to Secondary %s...", label)

        for attempt in range(SECONDARY_SYNC_ATTEMPTS):
            try:
                result = getattr(client, method)(*args, **kwargs)
                if record_success:
                    self._record_push(env_id, succeeded=True)
                return result
            except Exception as e:
                self._log.warning(
                    "DRIFT ALERT: %s sync attempt %d/%d failed: %s",
                    label,
                    attempt + 1,
                    SECONDARY_SYNC_ATTEMPTS,
                    sanitize_for_log(e),
                )
                if attempt < SECONDARY_SYNC_ATTEMPTS - 1:
                    time.sleep(2**attempt)

        self._log.error(
            "DRIFT ALERT: %s is definitively out of sync with the primary environment "
            "after %d attempts.",
            label,
            SECONDARY_SYNC_ATTEMPTS,
        )
        self._record_push(env_id, succeeded=False)
        return None

    def _fan_out(self, method: str, *args: Any, **kwargs: Any) -> Any:
        """Runs the primary environment first, then the secondaries concurrently;
        returns what the primary returned, as the authoritative environment's answer."""
        return self._fan_out_each(method, *args, **kwargs)[0][1]

    def _fan_out_each(self, method: str, *args: Any, **kwargs: Any) -> List[Tuple[int, Any]]:
        """Runs the primary environment first, then the secondaries concurrently;
        returns each environment that was called with what it returned, the
        primary first, and None for a secondary that never succeeded."""
        primary_env_id, primary_client = self._clients[0]
        primary_label = label_for(primary_env_id)
        # A masked primary takes the model through its masking like any other.
        primary_target: Any = self._boundary(primary_env_id) or primary_client

        try:
            self._log.debug("Syncing to Primary %s...", primary_label)
            primary_result = getattr(primary_target, method)(*args, **kwargs)
            self._record_push(primary_env_id, succeeded=True)
        except Exception as e:
            self._log.critical(
                "FATAL: Primary sync to %s failed: %s",
                primary_label,
                sanitize_for_log(e),
            )
            raise

        secondaries = self._clients[1:]
        if not secondaries:
            return [(primary_env_id, primary_result)]

        with self._status_lock:
            active_ids = [env_id for env_id, _ in secondaries if not self._statuses[env_id].drifted]
        if not active_ids:
            return [(primary_env_id, primary_result)]

        with concurrent.futures.ThreadPoolExecutor(max_workers=len(active_ids)) as executor:
            futures = [
                executor.submit(self._sync_secondary, env_id, method, *args, **kwargs)
                for env_id in active_ids
            ]
            # Secondary failures are logged as drift alerts, never propagated.
            concurrent.futures.wait(futures)
        answers = [future.result() for future in futures]
        return [(primary_env_id, primary_result), *zip(active_ids, answers, strict=True)]

    def push_batch(
        self,
        operations: List[Dict[str, Any]],
        workspace_id: Optional[str] = None,
        deletion_reason: str = "sync",
        trigger: str = "automatic",
        atomic: bool = False,
    ) -> None:
        self._fan_out(
            "push_batch",
            operations,
            workspace_id=workspace_id,
            deletion_reason=deletion_reason,
            trigger=trigger,
            atomic=atomic,
        )

    def delete_owned_components(
        self,
        workspace_id: str,
        names: Sequence[str],
        sources: Sequence[str],
        stood_for: Optional[Mapping[str, StoodFor]] = None,
    ) -> Dict[str, List[str]]:
        """Deletes the named owned components in every environment, by each one's IDs,
        and returns the names of which any environment left a component, as each
        environment's own components decide, with the environments that left it.
        A secondary that could not be reached says nothing: the catch-up of drift
        deletes what it missed."""
        where: Dict[str, Set[str]] = {}
        asked: List[Any] = [workspace_id, names, sources]
        if stood_for:
            asked.append(stood_for)
        calls = self._fan_out_each("delete_owned_components", *asked)
        for env_id, answer in calls:
            for name in _left_names(answer):
                where.setdefault(name, set()).add(label_for(env_id))
        return {name: sorted(where[name]) for name in sorted(where)}

    def mark_unread_components(
        self, workspace_id: str, names: Sequence[str], source: str, lines: Mapping[str, str]
    ) -> int:
        """Has the named components of ``source`` say, in every environment, that
        their kind was not read; the count returned is the primary environment's."""
        changed: int = self._fan_out("mark_unread_components", workspace_id, names, source, lines)
        return changed

    def reconcile_carried_orphans(
        self,
        workspace_id: str,
        keep_names: Collection[str],
        sources: Sequence[str],
        dependants: Sequence[str] = (),
        stood_for: Optional[Mapping[str, StoodFor]] = None,
    ) -> None:
        """Deletes owned components on previously drifted secondaries that are absent
        from ``keep_names`` (active nodes plus still-marked orphans). A component of
        a ``dependants`` owner under one of those goes with it: left there, it would
        keep its parent from being deleted. One named in ``stood_for`` is judged as
        ``delete_owned_components`` judges it."""
        with self._status_lock:
            drifted_ids = [
                env_id
                for env_id, _ in self._clients[1:]
                if self._statuses[env_id].carried_drift and not self._statuses[env_id].drifted
            ]
        if not drifted_ids:
            return
        owners = set(sources)
        clients = dict(self._clients)
        for env_id in drifted_ids:
            client = clients[env_id]
            try:
                keep = self._stored_names(env_id, keep_names, workspace_id)
                existing = client.fetch_components(workspace_id)
            except Exception as e:
                self._log.warning(
                    "DRIFT ALERT: %s orphan catch-up read failed: %s",
                    label_for(env_id),
                    sanitize_for_log(e),
                )
                self._record_push(env_id, succeeded=False)
                continue
            missed = sorted(
                {
                    str(comp["name"])
                    for comp in existing
                    if comp.get("_id")
                    and isinstance(comp.get("name"), str)
                    and owner_of(comp.get("description")) in owners
                    and str(comp["name"]) not in keep
                }
            )
            boundary, guard = self._boundary(env_id), dict(stood_for or {})
            if guard and boundary is not None:
                guard = boundary.stood_for_held(guard, workspace_id)
            guards = [guard] if guard else []
            under_missed = self._under(existing, missed, owners, set(dependants))
            if under_missed:
                answer = self._sync_secondary(
                    env_id,
                    "delete_owned_components",
                    workspace_id,
                    sorted({*missed, *under_missed}),
                    sorted({*sources, *dependants}),
                    *guards,
                    as_held=True,
                )
            elif missed:
                answer = self._sync_secondary(
                    env_id,
                    "delete_owned_components",
                    workspace_id,
                    missed,
                    sources,
                    *guards,
                    as_held=True,
                )
            else:
                with self._status_lock:
                    status = self._statuses[env_id]
                    if not status.drifted:
                        self._statuses[env_id] = replace(status, attempted=True)
                continue
            left = _left_names(answer)
            self._note_left_on_catch_up(
                env_id, workspace_id, left, hidden=_names_a_person(existing, left)
            )

    def _note_left_on_catch_up(
        self, env_id: int, workspace_id: str, names: Collection[str], *, hidden: bool
    ) -> None:
        """Keeps ``env_id`` drifted for the names its catch-up had to leave in
        ``workspace_id``, each holding a component that stays there or being a
        duplicate that is kept (ADR 0086), so that the
        next run asks again; says so once a run for each name of a workspace, and
        counts them without naming them when ``hidden`` (ADR 0056)."""
        with self._status_lock:
            known = self._left_on_catch_up.setdefault(env_id, set())
            new = sorted(name for name in set(names) if (workspace_id, name) not in known)
            known.update((workspace_id, name) for name in new)
        if not new:
            return
        shown = [] if hidden else [sanitize_for_log(name, 120) for name in new[:MAX_LOGGED_LEFT]]
        more = len(new) - len(shown) if shown else 0
        self._log.warning(
            "DRIFT ALERT: %s keeps %d orphan(s) in workspace '%s' that its catch-up could "
            "not delete, as each holds a component that stays there or is a duplicate that "
            "is kept; it stays drifted and "
            "is caught up again next run%s%s",
            label_for(env_id),
            len(new),
            sanitize_for_log(workspace_id, 64),
            f": {', '.join(shown)}" if shown else ".",
            f" and {more} more" if more else "",
        )

    @staticmethod
    def _under(
        existing: Sequence[Dict[str, Any]],
        missed: Sequence[str],
        owners: Set[str],
        dependants: Set[str],
    ) -> Set[str]:
        """The names of the ``dependants`` owners' components held by a missed one."""
        if not dependants or not missed:
            return set()
        names = set(missed)
        parents = {
            str(comp["_id"])
            for comp in existing
            if comp.get("_id")
            and comp.get("name") in names
            and owner_of(comp.get("description")) in owners
        }
        return {
            str(comp["name"])
            for comp in existing
            if isinstance(comp.get("name"), str)
            and comp.get("parent") in parents
            and owner_of(comp.get("description")) in dependants
        }

    def reconcile_carried_flat_items(
        self, workspace_id: str, keep_names: Collection[str], source: str
    ) -> None:
        """Deletes, on previously drifted secondaries, the flat catalogue components
        of ``source`` whose names are not in ``keep_names`` (its active items and the
        ones still in their grace period): the deletes those environments missed
        while they were unreachable. A component is the source's when its description
        is the one a flat upsert writes. More than DRIFT_DELETE_SHARE of the source's
        components going at once is refused and leaves the environment drifted."""
        with self._status_lock:
            drifted_ids = [
                env_id
                for env_id, _ in self._clients[1:]
                if self._statuses[env_id].carried_drift and not self._statuses[env_id].drifted
            ]
        written = f"Synced from {source}. Type:"
        clients = dict(self._clients)
        for env_id in drifted_ids:
            keep = self._stored_names(env_id, keep_names)
            try:
                existing = clients[env_id].fetch_components(workspace_id)
            except Exception as e:
                self._log.warning(
                    "DRIFT ALERT: %s flat catalogue catch-up read failed: %s",
                    label_for(env_id),
                    sanitize_for_log(e),
                )
                self._record_push(env_id, succeeded=False)
                continue
            owned = sorted(
                {
                    str(comp["name"])
                    for comp in existing
                    if isinstance(comp.get("name"), str)
                    and isinstance(comp.get("description"), str)
                    and comp["description"].startswith(written)
                }
            )
            missed = [name for name in owned if name not in keep]
            if not missed:
                with self._status_lock:
                    status = self._statuses[env_id]
                    if not status.drifted:
                        self._statuses[env_id] = replace(status, attempted=True)
                continue
            if len(missed) / len(owned) > DRIFT_DELETE_SHARE:
                self._log.error(
                    "DRIFT ALERT: %s holds %d %s catalogue component(s) of %d that the "
                    "source no longer has; too many to delete unseen.",
                    label_for(env_id),
                    len(missed),
                    source,
                    len(owned),
                )
                self._record_push(env_id, succeeded=False)
                continue
            self._sync_secondary(
                env_id,
                "push_batch",
                delete_operations([{"name": name} for name in missed], workspace_id),
                workspace_id,
                deletion_reason="catalog_gc",
                trigger="automatic",
                as_held=True,
            )

    def push_model_tree(self, nodes: List[ResourceNode], workspace_id: str) -> None:
        # Once, here: the environments then read the same names from several threads,
        # and push_qualified_tree never changes a node.
        qualify_duplicate_names(nodes)
        self._read_ahead(nodes, workspace_id)
        self._fan_out("push_qualified_tree", nodes, workspace_id)
        if self._masking_states:
            with self._status_lock:
                self._pushed_sources.update(node.source for node in nodes)

    def _read_ahead(self, nodes: Sequence[ResourceNode], workspace_id: str) -> None:
        """Has each masked environment that is not drifted read its workspace
        before any is pushed, and put on record the names it holds unmasked
        that the model no longer names, so that each masks what any of them
        holds (ADR 0061). A read that fails is logged: the push that follows
        reads again, and fails as any does."""
        with self._status_lock:
            drifted = {env_id for env_id, status in self._statuses.items() if status.drifted}
        for env_id, _ in self._clients:
            boundary = self._boundary(env_id)
            if boundary is None or not boundary.masked or env_id in drifted:
                continue
            try:
                boundary.read_ahead(workspace_id, nodes)
            except Exception as e:
                self._log.warning(
                    "Could not read what Ardoq %s holds before its push: %s",
                    label_for(env_id),
                    sanitize_for_log(e),
                )

    def reconcile_cross_workspace_links(
        self,
        links: List[CrossWorkspaceLink],
        source_workspace: str,
        target_workspace: str,
        reference_type: int,
        target_template: Optional[ResourceNode],
        description: str = "Implemented by repository",
        known_unresolved: Sequence[str] = (),
        target_owners: Optional[Sequence[str]] = None,
    ) -> LinkReconciliation:
        """Each environment resolves its own component ids, so the work fans out; the
        result is the primary environment's."""
        result: LinkReconciliation = self._fan_out(
            "reconcile_cross_workspace_links",
            links,
            source_workspace,
            target_workspace,
            reference_type,
            target_template,
            description=description,
            known_unresolved=known_unresolved,
            target_owners=target_owners,
        )
        return result

    def reconcile_link_targets(
        self, source_workspace: str, targets: Sequence[LinkTarget]
    ) -> List[List[LinkReconciliation]]:
        """Every link set one source workspace holds, to all of its target
        workspaces, in one pass over each environment; the results are the primary
        environment's."""
        results: List[List[LinkReconciliation]] = self._fan_out(
            "reconcile_link_targets", source_workspace, targets
        )
        return results

    def _rename_in(
        self,
        env_id: int,
        workspace_id: str,
        nodes: Sequence[ResourceNode],
        components: Optional[Sequence[Dict[str, Any]]],
        journal: Optional[RenameJournal] = None,
    ) -> List[Rename]:
        boundary = self._boundary(env_id)
        if boundary is not None:
            return boundary.rename_calm_components(workspace_id, nodes, None, journal)
        return dict(self._clients)[env_id].rename_calm_components(
            workspace_id, nodes, components, journal
        )

    def reconcile_tree_references(
        self,
        workspace_id: str,
        nodes: Sequence[ResourceNode],
        source: str,
        reference_types: Sequence[ReferenceType],
        limit: int,
        day: str,
    ) -> TreeReferences:
        """The references a source's tree no longer states between its own
        components, removed in each environment by its own IDs; the result is
        the primary environment's.

        This is a clean-up after the push, not a push: it records no
        environment as pushed, a failure of the primary is the caller's to
        report as it sees fit, and a secondary that fails is tried once, said,
        and not recorded as drifted: its next run does the same work. Whatever
        a secondary does, the primary's count is returned. A masked environment
        is given the nodes as it holds them, through its masking."""
        primary_id, primary = self._clients[0]
        result: TreeReferences = (self._boundary(primary_id) or primary).reconcile_tree_references(
            workspace_id, nodes, source, reference_types, limit, day
        )
        for env_id, client in self._clients[1:]:
            with self._status_lock:
                drifted = self._statuses[env_id].drifted
            if drifted:
                continue
            try:
                (self._boundary(env_id) or client).reconcile_tree_references(
                    workspace_id, nodes, source, reference_types, limit, day
                )
            except Exception as e:
                self._log.warning(
                    "%s: the references a tree no longer states were not removed; "
                    "tried again next run: %s",
                    label_for(env_id),
                    sanitize_for_log(e),
                )
        return result

    def _place(self, env_id: int) -> str:
        return (self._boundary(env_id) or dict(self._clients)[env_id]).place

    def record_places(self) -> Sequence[str]:
        """The places a record of pushed names is kept for (ADR 0069): that
        of the environment a run reads and, where it is another, that of the
        primary. A run cannot go on without either, so neither falls behind
        the record; no other environment is renamed by it."""
        places = (self._place(self._reader()), self._place(self._clients[0][0]))
        return tuple(dict.fromkeys(places))

    def settle_renames(self, workspace_id: str, journal: RenameJournal) -> None:
        """The primary and the environment the run reads say what each holds
        of the renames a run that was stopped wrote down, the primary first:
        a rename it made and the other did not is then made there
        (``settle_renames_begun``). A failure of either is raised, and the
        tree waits."""
        for env_id in dict.fromkeys((self._clients[0][0], self._reader())):
            (self._boundary(env_id) or dict(self._clients)[env_id]).settle_renames(
                workspace_id, journal
            )

    def rename_calm_components(
        self,
        workspace_id: str,
        nodes: Sequence[ResourceNode],
        components: Optional[Sequence[Dict[str, Any]]] = None,
        journal: Optional[RenameJournal] = None,
    ) -> List[Rename]:
        """Each environment renames its own components by its own IDs; the
        renames returned are those of the environment the run reads
        (``held_as_modelled``: the primary, unless it holds pseudonyms and
        another holds real names). ``components`` are that environment's, as
        it served them; every other reads its own. A rename is not a push, so
        it records no environment as pushed; a secondary whose rename fails is
        recorded as drifted. A failed rename may still have been made on the
        primary, so the secondaries are then left alone and recorded as
        drifted too: the catch-up of the next full run removes what they hold
        under old names. A rename that the environment the run reads made and
        another did not is returned as no person's, so that the old name is
        marked and ages out there (``marked_where_not_renamed``).

        A component whose name changed because a namesake came or went
        (ADR 0069) is renamed in the environment the run reads and in the
        primary only, with ``journal``. Where they are two, the one the run
        reads plans first, since what it leaves under an earlier name the
        primary leaves too, and is renamed last: a run stopped between the
        two has then renamed the primary alone, and the next finishes the
        other from what was written down. Every other environment is handed
        the nodes without those names (``without_namesake_names``) and no
        journal: it is pushed by name, as it was before that decision."""
        primary_id = self._clients[0][0]
        reader = self._reader()
        secondaries = self._clients[1:]
        made: Dict[int, Optional[List[Rename]]] = {}
        try:
            if reader == primary_id:
                made[reader] = self._rename_in(reader, workspace_id, nodes, components, journal)
            else:
                # The one the run reads holds real names beside a primary that
                # does not, and is a client with no masking of its own.
                read = dict(self._clients)[reader]
                begun = read.begin_name_renames(workspace_id, nodes, components, journal)
                made[primary_id] = self._rename_in(primary_id, workspace_id, nodes, None, journal)
                made[reader] = [
                    *read.rename_elements_and_people(workspace_id, nodes, components),
                    *begun.send(),
                ]
        except Exception:
            for env_id, _ in secondaries:
                self._record_push(env_id, succeeded=False)
            raise
        if secondaries:
            with self._status_lock:
                active_ids = [
                    env_id
                    for env_id, _ in secondaries
                    if env_id != reader and not self._statuses[env_id].drifted
                ]
            if active_ids:
                by_name = without_namesake_names(nodes)
                with concurrent.futures.ThreadPoolExecutor(max_workers=len(active_ids)) as executor:
                    futures = {
                        env_id: executor.submit(
                            self._sync_secondary,
                            env_id,
                            "rename_calm_components",
                            workspace_id,
                            by_name,
                            record_success=False,
                        )
                        for env_id in active_ids
                    }
                    concurrent.futures.wait(futures.values())
                made.update({env_id: future.result() for env_id, future in futures.items()})
        elsewhere = [env_id for env_id, _ in self._clients if env_id != reader]
        others = [made.get(env_id) for env_id in elsewhere]
        needless = [
            boundary.needless_renames(workspace_id) if boundary is not None else set[str]()
            for boundary in map(self._boundary, elsewhere)
        ]
        return marked_where_not_renamed(made[reader] or [], nodes, others, needless)

    def stored_forms(
        self, names: Collection[str], workspace_id: Optional[str] = None
    ) -> Dict[str, Set[str]]:
        """By each of ``names``, every name the environment a run compares its
        model with (``held_as_modelled``) may hold it under, where a component
        the model no longer holds keeps the name it was given there; in
        ``workspace_id``, read once for all of them."""
        masked = self._boundary(self._reader())
        if masked is None:
            return {name: {name} for name in names}
        return masked.stored_forms(sorted(names), workspace_id)

    def held_as_modelled(
        self, workspace_id: str, nodes: Sequence[ResourceNode]
    ) -> List[Dict[str, Any]]:
        """What a run compares its model with: the components of the environment
        it reads, each under the name ``nodes`` give it. An environment that
        holds real names serves them as they are; one that holds pseudonyms
        says which component is which node's (ADR 0061)."""
        reader = self._reader()
        boundary = self._boundary(reader)
        if boundary is not None:
            return boundary.held_as_modelled(workspace_id, nodes)
        return dict(self._clients)[reader].fetch_components(workspace_id)

    def fetch_components(self, workspace_id: str) -> List[Dict[str, Any]]:
        """Reads are served by the highest-priority environment only, as it holds
        them: a backup of a masked environment is a backup of pseudonyms."""
        return self.primary.fetch_components(workspace_id)

    def fetch_references(self, workspace_id: str) -> List[Dict[str, Any]]:
        return self.primary.fetch_references(workspace_id)

    def fetch_workspaces(self) -> List[Dict[str, Any]]:
        return self.primary.fetch_workspaces()

    def fetch_metamodel(self, workspace_id: str) -> Dict[str, Any]:
        return self.primary.fetch_metamodel(workspace_id)


def _names_a_person(existing: Sequence[Mapping[str, Any]], names: Collection[str]) -> bool:
    """Whether a component of one of ``names`` carries a person's key: those names
    are counted, never logged (ADR 0056)."""
    wanted = set(names)
    return any(
        isinstance(comp.get("name"), str)
        and comp["name"] in wanted
        and description_key(comp.get("description")) is not None
        for comp in existing
    )


def _left_names(answer: object) -> List[str]:
    """The names an answer of ``ArdoqClient.delete_owned_components`` says were
    left: the keys of a mapping. Any other answer, as None from a secondary
    that never succeeded, says nothing was left."""
    if not is_json_object(answer):
        return []
    return sorted(answer)
