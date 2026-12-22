"""Entrio's alert-driven delta: the companies that changed since the last run.

Entrio reports changes as alerts naming a company. A run reads the company each
new alert names and merges it into the stored catalogue, and falls back to the
whole catalogue when the last run is too old for the alerts to cover the gap.
"""

import hashlib
import json
import logging
import threading
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Protocol, Set, Tuple, cast, runtime_checkable

from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.sync.lifecycle import (
    GC_SAFETY_THRESHOLD_PERCENT,
    GC_STALE_DAYS_LIMIT,
    LifecycleOrchestrator,
)
from ardoq_sync.utils.exceptions import APIError, IntegrationError
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.security import sanitize_for_log
from ardoq_sync.utils.timeutils import parse_iso_utc

ENTRIO_CATALOG = "entrio"
ENTRIO_FULL_RESYNC_AFTER_DAYS = 5
ALERT_ID_KEYS = ("id", "_id", "identifier", "name")
# Bounds the alert IDs the state keeps for one day. One dropped from it only means
# its company is read again, so the cap trades a repeat read for a bounded state.
MAX_PROCESSED_ALERT_IDS = 50_000


@runtime_checkable
class EntrioDeltaSource(Protocol):
    """
    What the alert-driven delta reads from Entrio: the whole catalogue, the alerts
    of a window, and the company an alert names.

    The Entrio connector returns True from ``supports_native_delta``; SyncManager
    checks against this Protocol before taking the delta path, so a partial
    implementation degrades to a full fetch instead of AttributeError.
    """

    def fetch_full_catalog(self) -> List[Dict[str, Any]]: ...

    def fetch_alerts(self, start_date_str: str, end_date_str: str) -> List[Dict[str, Any]]: ...

    def fetch_company_by_id(self, company_id: str) -> Optional[Dict[str, Any]]:
        """None when the source holds nothing for the company; raises when it could
        not be read."""
        ...


def native_delta_source(connector: object) -> Optional[EntrioDeltaSource]:
    """``connector`` as what the alert-driven delta reads from, or None when it
    does not implement the whole of that interface."""
    return connector if isinstance(connector, EntrioDeltaSource) else None


def alert_id(alert: Dict[str, Any]) -> str:
    """Stable identity for an Entrio alert; falls back to a content hash."""
    for key in ALERT_ID_KEYS:
        if key in alert:
            return str(alert[key])
    content_str = json.dumps(alert, sort_keys=True, default=str)
    return hashlib.sha256(content_str.encode("utf-8")).hexdigest()


def alert_window(
    now: datetime,
    last_processed_date: Optional[str],
    processed_alert_ids: Set[str],
    unfinished: Set[str],
    log: logging.Logger,
    prior_alert_ids: Tuple[str, ...] = (),
) -> Dict[str, Any]:
    """The alert window a run that read the native-delta sources records: the dedup
    cache always, and the window's new start only when none of ``unfinished`` (the
    sources that failed or left alerts unread) did, so the rest is read again."""
    existing = [aid for aid in prior_alert_ids if aid in processed_alert_ids]
    added = sorted(processed_alert_ids - set(existing))
    total = len(existing) + len(added)
    if total > MAX_PROCESSED_ALERT_IDS:
        log.warning(
            "Keeping %d of %d processed alert IDs; the rest may be read again.",
            MAX_PROCESSED_ALERT_IDS,
            total,
        )
        kept_added = added[-MAX_PROCESSED_ALERT_IDS:]
        room = MAX_PROCESSED_ALERT_IDS - len(kept_added)
        alert_ids = (existing[-room:] if room > 0 else []) + kept_added
    else:
        alert_ids = sorted(processed_alert_ids)
    recorded: Dict[str, Any] = {
        "last_processed_date": last_processed_date,
        "processed_alert_ids": alert_ids,
    }
    if unfinished:
        log.warning(
            "The alert window stays at its last position; %s did not finish.",
            ", ".join(sorted(unfinished)),
        )
    else:
        recorded["last_run_timestamp"] = now.isoformat()
    return recorded


class EntrioAlertReader:
    """Reads one run's Entrio delta into the stored catalogue. The sync manager
    builds one per call from its store, alert lock and logger, so every message goes
    to the manager's logger."""

    def __init__(
        self,
        store: DatabricksStore,
        alert_lock: threading.Lock,
        log: logging.Logger,
        lifecycle: Optional[Any] = None,
    ) -> None:
        self._store = store
        self._alert_lock = alert_lock
        self._log = log
        self._lifecycle = lifecycle if isinstance(lifecycle, LifecycleOrchestrator) else None
        self.last_deleted: List[Dict[str, Any]] = []
        self.last_stale_markers: Dict[str, str] = {}
        self.last_catalog: Optional[List[Dict[str, Any]]] = None

    def _persist_catalog(
        self, items: List[Dict[str, Any]], source_name: str = ENTRIO_CATALOG
    ) -> None:
        self.last_catalog = list(items)
        if self._lifecycle is not None:
            self._lifecycle.stage_catalog_items(source_name, self.last_catalog)
        else:
            self._store.save_catalog_stream(self.last_catalog, ENTRIO_CATALOG)

    def read(
        self,
        source_name: str,
        connector: EntrioDeltaSource,
        now: datetime,
        last_run_iso: Optional[str],
        processed_alert_ids: Set[str],
        stale_items: Optional[Dict[str, Any]] = None,
    ) -> Tuple[List[Dict[str, Any]], int]:
        """The changed companies, and how many alerted companies could not be read:
        the alert-driven delta, falling back to a full catalog.

        An alert is recorded as processed only once the company it names has been
        read and merged into the stored catalog. One whose company could not be read
        stays unprocessed, and the caller marks the source incomplete, so the alert
        window does not move and the next run reads the alert again.

        The merged catalog is staged here and written by
        ``LifecycleOrchestrator.commit_native_catalogs`` before the run saves its
        state: a run that stops in between leaves the window where it was, and the
        same alerts are read again. Without a lifecycle it is written at once.
        """
        self.last_deleted = []
        self.last_catalog = None
        now_utc = parse_iso_utc(now) or now
        entry = stale_items.get(source_name) if stale_items is not None else None
        raw_stale: Dict[str, Any] = dict(entry) if is_json_object(entry) else {}
        self.last_stale_markers = {str(k): str(v) for k, v in raw_stale.items()}
        last_run_dt = parse_iso_utc(last_run_iso)
        if last_run_dt is None or (
            (now_utc - last_run_dt) > timedelta(days=ENTRIO_FULL_RESYNC_AFTER_DAYS)
        ):
            catalog = connector.fetch_full_catalog()
            current_ids = {
                str(item["entrioID"])
                for item in catalog
                if is_json_object(item) and item.get("entrioID")
            }
            previous = [
                item
                for item in self._store.stream_catalog(ENTRIO_CATALOG)
                if is_json_object(item) and item.get("entrioID")
            ]
            if stale_items is None:
                removed = [item for item in previous if str(item["entrioID"]) not in current_ids]
                if previous and len(removed) / len(previous) > GC_SAFETY_THRESHOLD_PERCENT:
                    self._log.error(
                        "[%s] %d of %d Entrio catalog entries disappeared in full resync; "
                        "retaining deleted items.",
                        source_name,
                        len(removed),
                        len(previous),
                    )
                else:
                    self.last_deleted = removed
                self._persist_catalog(list(catalog))
            else:
                previously_active = {
                    str(item["entrioID"])
                    for item in previous
                    if str(item["entrioID"]) not in raw_stale
                }
                newly_missing = previously_active - current_ids
                if (
                    previously_active
                    and len(newly_missing) / len(previously_active) > GC_SAFETY_THRESHOLD_PERCENT
                ):
                    self._log.error(
                        "[%s] %d of %d Entrio catalog entries disappeared in full resync; "
                        "retaining deleted items.",
                        source_name,
                        len(newly_missing),
                        len(previously_active),
                    )
                    retained = [
                        item for item in previous if str(item["entrioID"]) not in current_ids
                    ]
                    self._persist_catalog(list(catalog) + retained)
                else:
                    deletes, retained_stale, markers = self._age_missing_entrio(
                        previous, current_ids, raw_stale, now_utc
                    )
                    self.last_deleted = deletes
                    self.last_stale_markers = markers
                    self._persist_catalog(list(catalog) + retained_stale)
            with self._alert_lock:
                processed_alert_ids.clear()
            return list(catalog), 0

        alerts = connector.fetch_alerts(
            last_run_dt.strftime("%d-%m-%Y"), now_utc.strftime("%d-%m-%Y")
        )
        with self._alert_lock:
            new_alerts = {
                key: alert
                for alert in alerts
                if (key := alert_id(alert)) not in processed_alert_ids
            }
        updates, removed_ids, settled, unread = self._read_alerted_companies(
            source_name, connector, new_alerts
        )
        if stale_items is None:
            if updates or removed_ids:
                self.last_deleted = self.merge_into_catalog(updates, removed_ids, source_name)
        elif updates or removed_ids or raw_stale:
            self.last_deleted, self.last_stale_markers = self._merge_with_stale_grace(
                updates, removed_ids, source_name, raw_stale, now_utc
            )
        with self._alert_lock:
            processed_alert_ids.update(settled)
        return updates, unread

    def _age_missing_entrio(
        self,
        previous: List[Dict[str, Any]],
        current_ids: Set[str],
        raw_stale: Dict[str, Any],
        now_utc: datetime,
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, str]]:
        deletes: List[Dict[str, Any]] = []
        retained: List[Dict[str, Any]] = []
        markers: Dict[str, str] = {}
        for item in previous:
            cid = str(item["entrioID"])
            if cid in current_ids:
                continue
            stale_since = parse_iso_utc(raw_stale.get(cid))
            if stale_since is None:
                markers[cid] = now_utc.isoformat()
                retained.append(item)
            elif (now_utc - stale_since).days >= GC_STALE_DAYS_LIMIT:
                deletes.append({**item, "id": cid})
            else:
                markers[cid] = stale_since.isoformat()
                retained.append(item)
        return deletes, retained, markers

    def _merge_with_stale_grace(
        self,
        updates: List[Dict[str, Any]],
        removed_ids: Set[str],
        source_name: str,
        raw_stale: Dict[str, Any],
        now_utc: datetime,
    ) -> Tuple[List[Dict[str, Any]], Dict[str, str]]:
        master_catalog: Dict[str, Dict[str, Any]] = {
            str(item["entrioID"]): item
            for item in self._store.stream_catalog(ENTRIO_CATALOG)
            if is_json_object(item) and item.get("entrioID")
        }
        markers: Dict[str, str] = {
            str(k): str(v) for k, v in raw_stale.items() if str(k) in master_catalog
        }
        previously_active = {cid for cid in master_catalog if cid not in markers}
        for item in cast(List[object], updates):
            if not is_json_object(item):
                self._log.warning("Ignoring an Entrio update that is not an object.")
                continue
            entrio_id = item.get("entrioID")
            if entrio_id:
                cid = str(entrio_id)
                master_catalog[cid] = item
                markers.pop(cid, None)

        newly_missing = {cid for cid in removed_ids if cid in previously_active}
        if (
            newly_missing
            and previously_active
            and len(newly_missing) / len(previously_active) > GC_SAFETY_THRESHOLD_PERCENT
        ):
            self._log.error(
                "[%s] %d of %d Entrio catalog entries reported deleted in one run; "
                "deletion withheld.",
                source_name,
                len(newly_missing),
                len(previously_active),
            )
        else:
            for cid in sorted(newly_missing):
                markers[cid] = now_utc.isoformat()

        deleted: List[Dict[str, Any]] = []
        for cid in sorted(list(markers)):
            stale_since = parse_iso_utc(markers[cid])
            if stale_since is not None and (now_utc - stale_since).days >= GC_STALE_DAYS_LIMIT:
                markers.pop(cid, None)
                popped = master_catalog.pop(cid, None)
                if popped is not None:
                    deleted.append({**popped, "id": cid})

        self._persist_catalog(list(master_catalog.values()))
        return deleted, markers

    def _read_alerted_companies(
        self, source_name: str, connector: EntrioDeltaSource, alerts: Dict[str, Dict[str, Any]]
    ) -> Tuple[List[Dict[str, Any]], Set[str], Set[str], int]:
        """Reads the company each alert names: (the companies read, company IDs no
        longer held by Entrio, the IDs of the alerts now dealt with, how many
        companies could not be read)."""
        alerts_by_company: Dict[str, List[str]] = {}
        settled: Set[str] = set()
        for aid, alert in alerts.items():
            company_id = alert.get("companyId")
            if company_id:
                alerts_by_company.setdefault(str(company_id), []).append(aid)
            else:
                settled.add(aid)

        updates: List[Dict[str, Any]] = []
        removed_ids: Set[str] = set()
        unread = 0
        for company_id, alert_ids in sorted(alerts_by_company.items()):
            usable_id = True
            try:
                details = connector.fetch_company_by_id(company_id)
            except APIError as e:
                unread += 1
                self._log.warning(
                    "[%s] Company %s could not be read: %s",
                    source_name,
                    sanitize_for_log(company_id, 64),
                    sanitize_for_log(e),
                )
                continue
            except IntegrationError as e:
                # An ID that cannot be sent in a request will never be readable; an
                # alert left unprocessed for it would hold the window back for good.
                self._log.warning(
                    "[%s] Ignoring an alert for an unusable company ID: %s",
                    source_name,
                    sanitize_for_log(e),
                )
                details = None
                usable_id = False
            if details:
                updates.append(details)
            elif usable_id:
                removed_ids.add(company_id)
            settled.update(alert_ids)
        return updates, removed_ids, settled, unread

    def merge_into_catalog(
        self,
        updates: List[Dict[str, Any]],
        removed_ids: Optional[Set[str]] = None,
        source_name: str = "Entrio",
    ) -> List[Dict[str, Any]]:
        """Replaces the stored catalogue's items by ``updates``, removing ``removed_ids``
        unless more than the deletion breaker's share disappeared in one run."""
        master_catalog: Dict[Any, Dict[str, Any]] = {
            item["entrioID"]: item
            for item in self._store.stream_catalog(ENTRIO_CATALOG)
            if is_json_object(item) and item.get("entrioID")
        }
        prior_total = len(master_catalog)
        for item in cast(List[object], updates):
            if not is_json_object(item):
                self._log.warning("Ignoring an Entrio update that is not an object.")
                continue
            entrio_id = item.get("entrioID")
            if entrio_id:
                master_catalog[entrio_id] = item
        deleted: List[Dict[str, Any]] = []
        candidates = [cid for cid in sorted(removed_ids or ()) if cid in master_catalog]
        if (
            candidates
            and prior_total
            and len(candidates) / prior_total > GC_SAFETY_THRESHOLD_PERCENT
        ):
            self._log.error(
                "[%s] %d of %d Entrio catalog entries reported deleted in one run; "
                "deletion withheld.",
                source_name,
                len(candidates),
                prior_total,
            )
        else:
            for cid in candidates:
                deleted.append(master_catalog.pop(cid))
        self._persist_catalog(list(master_catalog.values()), source_name)
        return deleted
