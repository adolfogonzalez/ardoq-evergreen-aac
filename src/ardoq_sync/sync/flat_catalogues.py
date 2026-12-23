"""The flat catalogues of a run: what a source that builds no tree sends to Ardoq.

A flat source's changes are buffered and pushed as catalogue components. Three
things can make a run send more than the changes: an environment that drifted
is sent the whole catalogue again and has the components its source no longer
has removed, an environment whose masking changed is sent the whole catalogue
under its new names (ADR 0061), and a native-delta source, whose read holds only
what changed, has its whole catalogue read from the store. The native-delta read
itself, and the alert window it may record, are here too: it stages the
catalogue those three read.

``SyncManager`` holds one ``FlatCatalogues`` and hands it the run state it
shares with its other collaborators. The store and the lifecycle are asked for
what ``sync/catalog_contract.py`` names, whatever class they are.
"""

import threading
from datetime import datetime
from typing import (
    Any,
    Collection,
    Dict,
    Iterable,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
)

from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.sync.catalog_ops import (
    merge_pending,
    push_pending,
    resolve_name,
    upsert_operations,
)
from ardoq_sync.sync.lifecycle import catalog_item_id
from ardoq_sync.sync.manager_handoff import SyncHandoffPublisher, SyncRunState
from ardoq_sync.sync.native_delta import (
    ENTRIO_CATALOG,
    EntrioAlertReader,
    alert_window,
    native_delta_source,
)
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.security import sanitize_for_log

ConnectorResult = Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, Any]]


class FlatCatalogues:
    """The flat sources of one manager, composed inside ``SyncManager``."""

    def __init__(self, state: SyncRunState, handoff: SyncHandoffPublisher) -> None:
        self._state = state
        self._handoff = handoff
        # True while a run re-sends the flat catalogues to an environment that drifted,
        # and then the names each flat source should have there.
        self.resync_for_drift = False
        self._keep: Dict[str, Set[str]] = {}
        # The whole catalogue of each flat source a change of masking made due
        # again, for the environments whose state changed (ADR 0061).
        self._resends: Dict[str, Tuple[List[Any], Set[str]]] = {}
        # Guards the alert-dedup set shared by the connector worker threads.
        self._alert_lock = threading.Lock()

    def begin(self, resync_for_drift: bool) -> None:
        """Starts a run: whether an environment drifted, and nothing due again yet."""
        self.resync_for_drift = resync_for_drift
        self._resends = {}

    @property
    def has_names_to_keep(self) -> bool:
        """Whether a source was read whose flat components a drifted environment
        must be caught up on."""
        return bool(self._keep)

    def merge(
        self,
        connector: SourceConnector,
        result: ConnectorResult,
        pending_buffers: Dict[str, List[Any]],
        pending_deletes: Dict[str, List[Any]],
    ) -> None:
        """Adds what a flat source read to the buffers the run pushes, with its
        whole catalogue where an environment drifted, and notes the catalogue a
        change of masking made due again."""
        updates, deletes, new_stale = result
        source_name = connector.source_name
        effective_updates = updates
        if self.resync_for_drift:
            whole = self.whole(connector, new_stale)
            effective_updates = merge_pending(whole, updates)
            self._keep[source_name] = self._names_to_keep(source_name, whole, deletes)
        if self._state.ardoq.flat_resend_due(source_name) is True:
            # Sent this run to the environments whose masking changed
            # alone; until one of them takes it, it stays due there.
            # The items still in their grace period go too: they are
            # held there under the names the state before gave them.
            # Those are for the environments that hold them alone: one
            # that never did is not given an item about to be deleted.
            self._resends[source_name] = (
                self.whole(connector, new_stale, in_grace=deletes),
                set(new_stale),
            )
        if effective_updates:
            pending_buffers[source_name] = merge_pending(
                pending_buffers.get(source_name, []), effective_updates
            )
        if deletes:
            pending_deletes[source_name] = merge_pending(
                pending_deletes.get(source_name, []), deletes
            )

    def _names_to_keep(
        self, source_name: str, active: Sequence[Any], deletes: Sequence[Any]
    ) -> Set[str]:
        """The names of the flat components ``source_name`` should have in Ardoq: its
        active items and the stored ones still in their grace period, without those
        this run deletes."""
        stored = self._stored(source_name)
        names = {resolve_name(item) for item in (*active, *stored) if is_json_object(item)}
        gone = {resolve_name(item) for item in deletes if is_json_object(item)}
        return {name for name in names - gone if name}

    def _stored(self, source_name: str) -> Iterable[Any]:
        """The catalogue a flat source keeps between runs, as this run left it
        where it staged one."""
        catalog_key = ENTRIO_CATALOG if not self._has_own_catalog(source_name) else source_name
        return self._state.store.stream_latest_catalog(
            catalog_key, prefer_staged=self._state.lifecycle.has_staged_catalog(catalog_key)
        )

    def _has_own_catalog(self, source_name: str) -> bool:
        connector = self._handoff.connector_for(source_name)
        return connector is None or not connector.supports_native_delta

    def catch_up_deletes(self) -> None:
        """On environments that drifted, removes the flat components their sources
        no longer have: the deletes pushed while those environments were out."""
        for source_name, keep in sorted(self._keep.items()):
            connector = self._handoff.connector_for(source_name)
            if connector is None or source_name in self._state.push_failures:
                continue
            self._state.ardoq.reconcile_carried_flat_items(
                connector.get_ardoq_workspace_id(), keep, source_name
            )

    def resend(self) -> None:
        """Sends the whole catalogue of each flat source a change of masking made
        due to the environments whose state changed, and to no other: the
        names its unchanged items have there are those of the state before. A
        source whose catalogue one of them did not take is sent it again by
        the next run; where that was the primary environment, the source's
        push failed this run."""
        for source_name, (items, stale) in sorted(self._resends.items()):
            connector = self._handoff.connector_for(source_name)
            if connector is None:
                continue
            workspace = connector.get_ardoq_workspace_id()
            in_grace: List[Any] = []
            active: List[Any] = []
            for item in items:
                kept_only = is_json_object(item) and str(catalog_item_id(item) or "") in stale
                (in_grace if kept_only else active).append(item)
            configured = self._state.configured
            operations = upsert_operations(active, workspace, source_name, configured)
            kept = upsert_operations(in_grace, workspace, source_name, configured)
            try:
                self._state.ardoq.resend_flat_catalogue(source_name, operations, workspace, kept)
            except Exception as e:
                self._state.record_push_failure([source_name])
                self._state.log.error(
                    "Sending the whole %s catalogue again after a change of masking failed; "
                    "it is sent again next run: %s",
                    sanitize_for_log(source_name, 64),
                    sanitize_for_log(e),
                )
        self._resends = {}

    def whole(
        self,
        connector: SourceConnector,
        stale_markers: Mapping[str, Any],
        in_grace: Optional[Sequence[Any]] = None,
    ) -> List[Any]:
        """Every active item of a flat source, to send again to an environment that
        drifted: what the source returned this run, or, for a native-delta source
        whose read holds only what changed, its stored catalogue without the items
        marked stale. Given this run's deletes as ``in_grace``, the stored items
        still in their grace period too, for an environment whose masking changed:
        it holds them under the names the state before gave them. The ones this
        run deletes are not among them."""
        source_name = connector.source_name
        with self._state.results_lock:
            records = self._state.extracted_records.get(source_name)
        if in_grace is not None:
            return self._in_grace(connector, records, stale_markers, in_grace)
        if records is not None:
            return list(records)
        if not connector.supports_native_delta:
            return []
        stale_ids = set(stale_markers)
        return [
            item
            for item in self._state.store.stream_latest_catalog(
                ENTRIO_CATALOG,
                prefer_staged=self._state.lifecycle.has_staged_catalog(ENTRIO_CATALOG),
            )
            if not (is_json_object(item) and str(item.get("entrioID") or "") in stale_ids)
        ]

    def _in_grace(
        self,
        connector: SourceConnector,
        records: Optional[Collection[Any]],
        stale_markers: Mapping[str, Any],
        deletes: Sequence[Any],
    ) -> List[Any]:
        """The items of a flat source this run read and the stored ones marked
        stale and still kept, without this run's deletes. A native-delta source's
        stored catalogue holds both."""
        gone = {resolve_name(item) for item in deletes if is_json_object(item)}
        if records is not None:
            stale = set(stale_markers)
            kept = [
                item
                for item in self._stored(connector.source_name)
                if is_json_object(item) and str(catalog_item_id(item) or "") in stale
            ]
            items = merge_pending(kept, list(records))
        elif connector.supports_native_delta:
            items = list(self._stored(connector.source_name))
        else:
            return []
        return [item for item in items if not (is_json_object(item) and resolve_name(item) in gone)]

    def push_pending(
        self, pending_buffers: Dict[str, List[Any]], pending_deletes: Dict[str, List[Any]]
    ) -> None:
        """Flushes the buffered upserts and deletes to Ardoq, per source workspace;
        a source whose push failed keeps its buffer and fails the run."""
        self._state.record_push_failure(
            push_pending(
                self._state.ardoq,
                pending_buffers,
                pending_deletes,
                lambda source: (
                    self._handoff.connector_for(source)
                    if self._handoff.flat_catalog(source)
                    else None
                ),
                lambda source: self._handoff.connector_for(source) is not None,
                self._state.log,
                self._state.configured,
            )
        )

    def read_native_delta(
        self,
        connector: SourceConnector,
        now: datetime,
        last_run_iso: Optional[str],
        processed_alert_ids: Set[str],
        stale_items: Dict[str, Dict[str, Any]],
    ) -> Optional[ConnectorResult]:
        """What changed in a native-delta source since its last run, its merged
        catalogue staged for the run to commit; None for a connector that says
        it reads a delta and does not, which the caller reads in full. Runs on
        a worker thread."""
        source_name = connector.source_name
        delta = native_delta_source(connector)
        if delta is None:
            self._state.log.error(
                "%s declares native delta support but does not implement the "
                "native-delta interface - falling back to full fetch and local diff.",
                source_name,
            )
            return None
        reader = EntrioAlertReader(
            self._state.store,
            self._alert_lock,
            self._state.log,
            lifecycle=self._state.lifecycle,
        )
        updates, unread = reader.read(
            source_name,
            delta,
            now,
            last_run_iso,
            processed_alert_ids,
            stale_items=stale_items,
        )
        if unread:
            with self._state.results_lock:
                self._state.delta_incomplete.add(source_name)
            self._state.log.error(
                "[%s] %d changed company(ies) could not be read; their alerts are read "
                "again on the next run.",
                source_name,
                unread,
            )
        self._state.record_extracted(source_name, len(updates))
        if reader.last_catalog is None:
            self._handoff.capture_native_catalog(source_name, reader.last_stale_markers)
        elif self._state.canonical is not None and not unread:
            stale_ids = set(reader.last_stale_markers)
            self._handoff.keep_canonical(
                source_name,
                [
                    item
                    for item in reader.last_catalog
                    if not (is_json_object(item) and str(item.get("entrioID") or "") in stale_ids)
                ],
            )
        return updates, reader.last_deleted, reader.last_stale_markers

    def alert_window(
        self,
        now: datetime,
        last_processed_date: Optional[str],
        processed_alert_ids: Set[str],
        prior_alert_ids: Tuple[str, ...] = (),
        carried_day_alerts: Optional[Set[str]] = None,
    ) -> Dict[str, Any]:
        """What this run may record about the alert window of the native-delta sources.

        They read their changes since ``last_run_timestamp``. A run in which none of
        them ran (left out by a source filter, or switched off) records nothing, so
        the window and the dedup cache stay where they were. A run in which one
        failed, or left alerts unread, records only the dedup cache: what was
        processed stays processed, and the window stays put so the rest is read
        again.
        """
        ran = {c.source_name for c in self._state.connectors if c.supports_native_delta}
        if not ran or any(c.supports_native_delta for c in self._state.excluded):
            return {}
        with self._state.results_lock:
            unfinished = ran & (self._state.failed_sources | self._state.delta_incomplete)
        effective_ids = set(processed_alert_ids)
        effective_prior = prior_alert_ids
        effective_date = last_processed_date
        if not unfinished and carried_day_alerts:
            effective_ids -= carried_day_alerts
            effective_prior = tuple(a for a in prior_alert_ids if a not in carried_day_alerts)
            effective_date = now.strftime("%Y-%m-%d")
        return alert_window(
            now,
            effective_date,
            effective_ids,
            unfinished,
            self._state.log,
            prior_alert_ids=effective_prior,
        )
