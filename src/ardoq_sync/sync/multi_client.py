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
from datetime import datetime
from typing import Any, Collection, Dict, List, Mapping, Optional, Sequence, Set, Tuple
from urllib.parse import urlsplit

import requests

from ardoq_sync.architecture.ardoq_blueprint import environment_label
from ardoq_sync.config import Config
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode, qualify_duplicate_names
from ardoq_sync.setting_parsers import ReferenceType
from ardoq_sync.sync.calm_identity import Rename
from ardoq_sync.sync.catalog_ops import delete_operations
from ardoq_sync.sync.client import ArdoqClient, owner_of
from ardoq_sync.sync.link_sets import CrossWorkspaceLink, LinkReconciliation, LinkTarget
from ardoq_sync.sync.tree_references import TreeReferences
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.feature_flags import (
    FF_FEATURE_CLEAR_UNSOURCED_FIELDS,
    FeatureFlags,
)
from ardoq_sync.utils.security import is_session, sanitize_for_log, session_like
from ardoq_sync.utils.timeutils import utc_now

# The most of a source's flat components a drift catch-up deletes at once.
DRIFT_DELETE_SHARE = 0.20
SECONDARY_SYNC_ATTEMPTS = 3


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

        self._clients: List[Tuple[int, ArdoqClient]] = []
        self._statuses: Dict[int, EnvironmentStatus] = {}
        self._status_lock = threading.Lock()
        clear_unsourced = flags.is_enabled(FF_FEATURE_CLEAR_UNSOURCED_FIELDS, default=True)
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
                settings=settings,
                cache_reads=True,
            )
            self._clients.append((env_id, client))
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
        carried ones unless this was a full run that pushed to them without a failure."""
        with self._status_lock:
            return sorted(
                env_id
                for env_id, status in self._statuses.items()
                if status.drifted or (status.carried_drift and not (full_run and status.attempted))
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

    def _sync_secondary(
        self, env_id: int, method: str, *args: Any, record_success: bool = True, **kwargs: Any
    ) -> None:
        """Retries a secondary environment, raising a drift alert if it never succeeds.
        Without ``record_success``, a call that succeeds is not recorded as a push."""
        label = label_for(env_id)
        client = dict(self._clients)[env_id]
        self._log.debug("Syncing to Secondary %s...", label)

        for attempt in range(SECONDARY_SYNC_ATTEMPTS):
            try:
                getattr(client, method)(*args, **kwargs)
                if record_success:
                    self._record_push(env_id, succeeded=True)
                return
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

    def _fan_out(self, method: str, *args: Any, **kwargs: Any) -> Any:
        """Runs the primary environment first, then the secondaries concurrently;
        returns what the primary returned, as the authoritative environment's answer."""
        primary_env_id, primary_client = self._clients[0]
        primary_label = label_for(primary_env_id)

        try:
            self._log.debug("Syncing to Primary %s...", primary_label)
            primary_result = getattr(primary_client, method)(*args, **kwargs)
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
            return primary_result

        with self._status_lock:
            active_ids = [env_id for env_id, _ in secondaries if not self._statuses[env_id].drifted]
        if not active_ids:
            return primary_result

        with concurrent.futures.ThreadPoolExecutor(max_workers=len(active_ids)) as executor:
            futures = [
                executor.submit(self._sync_secondary, env_id, method, *args, **kwargs)
                for env_id in active_ids
            ]
            # Secondary failures are logged as drift alerts, never propagated.
            concurrent.futures.wait(futures)
        return primary_result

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
        self, workspace_id: str, names: Sequence[str], sources: Sequence[str]
    ) -> None:
        """Deletes the named owned components in every environment, by each one's IDs."""
        self._fan_out("delete_owned_components", workspace_id, names, sources)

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
    ) -> None:
        """Deletes owned components on previously drifted secondaries that are absent
        from ``keep_names`` (active nodes plus still-marked orphans). A component of
        a ``dependants`` owner under one of those goes with it: left there, it would
        keep its parent from being deleted."""
        with self._status_lock:
            drifted_ids = [
                env_id
                for env_id, _ in self._clients[1:]
                if self._statuses[env_id].carried_drift and not self._statuses[env_id].drifted
            ]
        if not drifted_ids:
            return
        keep = set(keep_names)
        owners = set(sources)
        clients = dict(self._clients)
        for env_id in drifted_ids:
            client = clients[env_id]
            try:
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
            under_missed = self._under(existing, missed, owners, set(dependants))
            if under_missed:
                self._sync_secondary(
                    env_id,
                    "delete_owned_components",
                    workspace_id,
                    sorted({*missed, *under_missed}),
                    sorted({*sources, *dependants}),
                )
            elif missed:
                self._sync_secondary(
                    env_id, "delete_owned_components", workspace_id, missed, sources
                )
            else:
                with self._status_lock:
                    status = self._statuses[env_id]
                    if not status.drifted:
                        self._statuses[env_id] = replace(status, attempted=True)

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
        keep = set(keep_names)
        written = f"Synced from {source}. Type:"
        clients = dict(self._clients)
        for env_id in drifted_ids:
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
            )

    def push_model_tree(self, nodes: List[ResourceNode], workspace_id: str) -> None:
        # Once, here: the environments then read the same names from several threads,
        # and push_qualified_tree never changes a node.
        qualify_duplicate_names(nodes)
        self._fan_out("push_qualified_tree", nodes, workspace_id)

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
        a secondary does, the primary's count is returned."""
        result = self.primary.reconcile_tree_references(
            workspace_id, nodes, source, reference_types, limit, day
        )
        for env_id, client in self._clients[1:]:
            with self._status_lock:
                drifted = self._statuses[env_id].drifted
            if drifted:
                continue
            try:
                client.reconcile_tree_references(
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

    def rename_calm_components(
        self,
        workspace_id: str,
        nodes: Sequence[ResourceNode],
        components: Optional[Sequence[Dict[str, Any]]] = None,
    ) -> List[Rename]:
        """Each environment renames its own components by its own IDs, the primary
        first; the renames returned are the primary environment's. ``components`` are
        the primary's, as ``fetch_components`` served them; each secondary reads its
        own. A rename is not a push, so it records no environment as pushed; a
        secondary whose rename fails is recorded as drifted. A failed rename may still
        have been made on the primary, so the secondaries are then left alone and
        recorded as drifted too: the catch-up of the next full run removes what they
        hold under old names."""
        secondaries = self._clients[1:]
        try:
            renamed = self.primary.rename_calm_components(workspace_id, nodes, components)
        except Exception:
            for env_id, _ in secondaries:
                self._record_push(env_id, succeeded=False)
            raise
        if secondaries:
            with self._status_lock:
                active_ids = [
                    env_id for env_id, _ in secondaries if not self._statuses[env_id].drifted
                ]
            if active_ids:
                with concurrent.futures.ThreadPoolExecutor(max_workers=len(active_ids)) as executor:
                    futures = [
                        executor.submit(
                            self._sync_secondary,
                            env_id,
                            "rename_calm_components",
                            workspace_id,
                            nodes,
                            record_success=False,
                        )
                        for env_id in active_ids
                    ]
                    concurrent.futures.wait(futures)
        return renamed

    def fetch_components(self, workspace_id: str) -> List[Dict[str, Any]]:
        """Reads are served by the highest-priority environment only."""
        return self.primary.fetch_components(workspace_id)

    def fetch_references(self, workspace_id: str) -> List[Dict[str, Any]]:
        return self.primary.fetch_references(workspace_id)

    def fetch_workspaces(self) -> List[Dict[str, Any]]:
        return self.primary.fetch_workspaces()

    def fetch_metamodel(self, workspace_id: str) -> Dict[str, Any]:
        return self.primary.fetch_metamodel(workspace_id)
