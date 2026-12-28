import itertools
import logging
import re
import threading
from datetime import datetime
from typing import Any, Collection, Dict, FrozenSet, Iterable, List, Optional, Set, Tuple

from ardoq_sync.catalog_identity import (
    CONTENT_HASH_FIELD,
    GC_STALE_DAYS_LIMIT,
    HASH_HEX_LENGTH,
    IDENTITY_KEYS,
    catalog_content_hash,
    catalog_item_kind,
)
from ardoq_sync.connectors.contract import ReadReport
from ardoq_sync.store.volume_files import OVERSIZE_FIELD, oversize_marker
from ardoq_sync.sync.catalog_contract import CatalogStore
from ardoq_sync.utils.exceptions import IntegrationError
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import sanitize_for_log
from ardoq_sync.utils.timeutils import parse_iso_utc

GC_SAFETY_THRESHOLD_PERCENT = 0.20
# The most missing items one read of the stored catalogue holds for ageing.
MAX_MISSING_ITEMS_HELD = 10_000
# State key for the items a tripped breaker held back, per source:
# {"workspace_id", "ids", "at"}.
LIFECYCLE_WITHHELD_KEY = "lifecycle_withheld"

# Keys tried in order when deriving a stable identity for a catalog item.
_ID_KEYS = (*IDENTITY_KEYS, "name")

# In the catalogue's marker for an item too long for a line: the item's own hash, so
# the next diff still sees whether it changed.
_VALID_HASH = re.compile(rf"^[0-9a-f]{{{HASH_HEX_LENGTH}}}$")


# What a fetch that is whole says: what it lacks is gone.
_WHOLE = ReadReport()


def stored_content_hash(item: Dict[str, Any]) -> str:
    """The hash of a stored catalogue item: its persisted ``_content_hash`` when valid,
    else computed from its payload."""
    kept = item.get(CONTENT_HASH_FIELD)
    if isinstance(kept, str) and (
        _VALID_HASH.fullmatch(kept) or (OVERSIZE_FIELD in item and bool(kept))
    ):
        return kept
    return catalog_content_hash(item)


def slim_catalog_item(item: Any, size: int) -> Dict[str, Any]:
    """An item too long for a catalogue line, as its marker with its content hash."""
    marker = oversize_marker(item, size)
    marker[CONTENT_HASH_FIELD] = catalog_content_hash(item)
    return marker


def catalog_item_id(item: Dict[str, Any]) -> Optional[str]:
    """The item's stable identity: the first non-empty key in _ID_KEYS."""
    for key in _ID_KEYS:
        value = item.get(key)
        if value:
            return str(value)
    return None


class LifecycleOrchestrator:
    """Handles catalog diffing, garbage collection (GC), and threshold auditing.

    A diff does not write its catalog. The catalog is the baseline the next run
    compares with, so it may only change once the sync state holding this diff's
    updates, deletes and stale markers has been saved: written first, a run that
    stopped before saving state would leave a baseline that hides those changes
    for good. ``commit_catalogs`` writes the staged catalogs after that save.
    """

    def __init__(self, store: CatalogStore) -> None:
        self._log = logging.getLogger(f"{__name__}.LifecycleOrchestrator")
        self._audit = AuditLogger("LifecycleOrchestrator")
        self.store = store
        # Connectors run on worker threads; the breaker records trips from each.
        self._tripped: Set[str] = set()
        # The items each tripped source's breaker held back, for the operator.
        self._withheld: Dict[str, List[str]] = {}
        self._tripped_lock = threading.Lock()
        self._staged_on_disk: Dict[str, int] = {}
        self._staged_errors: Dict[str, IntegrationError] = {}
        # The staged catalogs a native-delta reader wrote, not a diff.
        self._staged_native: Set[str] = set()
        self._staged_lock = threading.Lock()

    def stage_catalog_items(self, source_name: str, items: Iterable[Dict[str, Any]]) -> None:
        """Stages the catalog a native-delta reader merged (raising IntegrationError
        on failure); ``commit_native_catalogs`` writes it."""
        with self._staged_lock:
            self._staged_native.add(source_name)
        stamped = (
            item
            if CONTENT_HASH_FIELD in item
            else {**item, CONTENT_HASH_FIELD: stored_content_hash(item)}
            for item in items
        )
        replaced = self.store.stage_catalog_stream(stamped, source_name, slim=slim_catalog_item)
        with self._staged_lock:
            self._staged_on_disk[source_name] = replaced
            self._staged_errors.pop(source_name, None)

    def discard_staged_catalogs(self) -> None:
        """Removes any uncommitted staged catalog files left by an aborted run."""
        with self._staged_lock:
            on_disk, self._staged_on_disk = self._staged_on_disk, {}
            self._staged_errors = {}
            self._staged_native.clear()
        for source_name in on_disk:
            self.store.discard_staged_catalog(source_name)

    @property
    def tripped_sources(self) -> FrozenSet[str]:
        """Sources whose deletion breaker tripped since this orchestrator was created."""
        with self._tripped_lock:
            return frozenset(self._tripped)

    @property
    def withheld_items(self) -> Dict[str, List[str]]:
        """The item IDs each tripped source's breaker held back, sorted."""
        with self._tripped_lock:
            return {source: list(ids) for source, ids in self._withheld.items()}

    def _parse_stale_since(self, value: Any, source_name: str, item_id: str) -> Optional[datetime]:
        """Parses a persisted stale-marker timestamp, tolerating corrupted state."""
        if value is None:
            return None
        parsed = parse_iso_utc(value)
        if parsed is None:
            self._log.warning(
                "[%s] Ignoring unparseable stale timestamp for item '%s'.",
                source_name,
                sanitize_for_log(item_id, 128),
            )
        return parsed

    def _read_stored_catalog(
        self, source_name: str, current_ids: Set[str]
    ) -> Tuple[Dict[str, str], Optional[List[Dict[str, Any]]]]:
        """The stored catalogue in one read: each item's content hash by ID, and the
        items this fetch lacks, which are the ones to age.

        The second is None when more than MAX_MISSING_ITEMS_HELD are missing: that
        many is a source that all but vanished, which the breaker stops, and holding
        them would hold the catalogue. They are then read again if they are needed.
        """
        previous: Dict[str, str] = {}
        missing: Optional[List[Dict[str, Any]]] = []
        for item in self.store.stream_catalog(source_name):
            item_id = catalog_item_id(item)
            if not item_id:
                continue
            previous[item_id] = stored_content_hash(item)
            if missing is not None and item_id not in current_ids:
                missing.append(item)
                if len(missing) > MAX_MISSING_ITEMS_HELD:
                    missing = None
        return previous, missing

    def process_catalog_diff(
        self,
        source_name: str,
        current_data: Iterable[Dict[str, Any]],
        stale_items: Dict[str, Any],
        now: datetime,
        report: Optional[ReadReport] = None,
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, str]]:
        """
        Diffs the freshly fetched catalog against the stored one.

        Returns (updates, deletes, stale_markers). Items missing from the current
        fetch are marked stale and only hard-deleted after GC_STALE_DAYS_LIMIT, and
        the whole diff is abandoned if the catalog shrank past the safety threshold.

        Stale items stay in the stored catalog until they return or are deleted;
        dropping them on the run that marks them would lose them, so the hard
        delete would never come. The threshold counts only newly missing items,
        so items already stale do not count as a fresh drop on every run.

        An item of a type the fetch may lack though the source still holds it
        (``ReadReport.may_lack``) is not missing: it stays, without a mark, and is
        no part of the drop the threshold is held against. It is marked by the
        first fetch that lacks it and read its type whole. Where the type was
        unread under some of the source's roots alone, the item counts in the
        drop once and is marked, and each such fetch moves the mark to its own
        day, so its days run from the last fetch that may have lacked it. A fetch
        of nothing at all counts every item, whatever its type.

        The new catalog is staged, not written; see ``commit_catalogs``.
        """
        self._log.info("Computing diff for %s...", source_name)

        # Normalised so a naive caller clock cannot collide with the aware
        # timestamps persisted in the stale-marker state.
        now = parse_iso_utc(now) or now

        # Copied so the caller's persisted state is never mutated in place.
        raw_source_stale: Dict[str, Any] = stale_items.get(source_name) or {}
        source_stale: Dict[str, Any] = dict(raw_source_stale)

        # Materialised once: the caller may pass a generator, and the catalog is
        # both diffed and re-serialised below. Each item is a copy carrying its
        # derived ID: the caller keeps the records as read, which the canonical
        # model stages, and an item without an ID must stay without one there.
        # Records that share an item ID, as overlapping pages return them, collapse
        # to the last one read, so the catalog and the updates hold each ID once.
        deduped: Dict[str, Tuple[Dict[str, Any], str]] = {}
        duplicates_collapsed = 0
        for record in current_data:
            content_hash = catalog_content_hash(record)
            item_id = catalog_item_id(record) or content_hash
            if item_id in deduped:
                duplicates_collapsed += 1
            deduped[item_id] = ({**record, "id": item_id}, content_hash)
        if duplicates_collapsed:
            self._log.info(
                "[%s] Collapsed %d duplicate record(s) sharing an item ID in current fetch.",
                source_name,
                duplicates_collapsed,
            )

        current_ids: Set[str] = set(deduped)
        previous_hashes, missing = self._read_stored_catalog(source_name, current_ids)
        updates = [
            item
            for item_id, (item, content_hash) in deduped.items()
            if previous_hashes.get(item_id) != content_hash
        ]
        for item_id in current_ids:
            source_stale.pop(item_id, None)

        # An empty fetch is a 100% drop and trips the breaker like any other.
        previously_active = set(previous_hashes) - set(raw_source_stale)
        kept, in_part = self._not_missing(source_name, current_ids, missing, report or _WHOLE)
        newly_missing = previously_active - current_ids - (kept if current_ids else set())
        if self._breaker_trips(source_name, previously_active, newly_missing):
            # Preserve the existing stale markers untouched: this run proved nothing.
            return [], [], dict(raw_source_stale)

        deletes, retained_stale, new_source_stale = self._age_missing_items(
            source_name, current_ids, source_stale, now, missing, kept, in_part
        )
        if updates or deletes or new_source_stale != raw_source_stale:
            stream = itertools.chain(
                (
                    {**item, CONTENT_HASH_FIELD: content_hash}
                    for item, content_hash in deduped.values()
                ),
                (
                    item
                    if CONTENT_HASH_FIELD in item
                    else {**item, CONTENT_HASH_FIELD: stored_content_hash(item)}
                    for item in retained_stale
                ),
            )
            try:
                replaced = self.store.stage_catalog_stream(
                    stream, source_name, slim=slim_catalog_item
                )
                with self._staged_lock:
                    self._staged_on_disk[source_name] = replaced
                    self._staged_errors.pop(source_name, None)
            except IntegrationError as e:
                with self._staged_lock:
                    self._staged_errors[source_name] = e
                    self._staged_on_disk.pop(source_name, None)

        return updates, deletes, new_source_stale

    def has_staged_catalog(self, source_name: str) -> bool:
        """Whether ``source_name`` staged an uncommitted catalog on disk in this run."""
        with self._staged_lock:
            return source_name in self._staged_on_disk

    def commit_native_catalogs(self) -> List[str]:
        """Writes the catalogs the native-delta readers staged; call it before the
        sync state is saved. Returns the catalogs that could not be written.

        A native-delta source has no diff to find its changes again: the state
        records its alerts as processed, so a catalog written after the state, or
        not at all, would keep the old values of companies whose alerts are never
        read again. The caller must record nothing for a catalog returned here.
        """
        with self._staged_lock:
            native, self._staged_native = self._staged_native, set()
        return self._commit(native, exclude=())

    def commit_catalogs(self, exclude: Collection[str] = ()) -> List[str]:
        """Writes the catalogs this run's diffs staged; call it once the sync state
        has been saved. Returns the sources whose catalog could not be written.

        The staged catalog of a source in ``exclude`` is dropped, not written: its
        changes did not reach Ardoq and its stale markers were put back, so its next
        diff must find them again.

        A catalog that cannot be written is logged and the others are still written.
        The state already holds that source's changes, so its next diff finds them
        again and they are pushed twice, never lost.
        """
        with self._staged_lock:
            sources = set(self._staged_on_disk) | set(self._staged_errors)
            self._staged_native.clear()
        return self._commit(sources, exclude)

    def _commit(self, sources: Collection[str], exclude: Collection[str]) -> List[str]:
        with self._staged_lock:
            on_disk = {s: self._staged_on_disk.pop(s) for s in sources if s in self._staged_on_disk}
            errors = {s: self._staged_errors.pop(s) for s in sources if s in self._staged_errors}
        failed: List[str] = []
        all_sources = sorted(set(on_disk) | set(errors))
        for source_name in all_sources:
            if source_name in exclude:
                if source_name in on_disk:
                    self.store.discard_staged_catalog(source_name)
                continue
            if source_name in errors:
                failed.append(source_name)
                self._log.error(
                    "[%s] Could not write the catalog; its changes are found again on the "
                    "next run: %s",
                    source_name,
                    sanitize_for_log(errors[source_name]),
                )
                continue
            try:
                self.store.commit_staged_catalog(source_name, on_disk[source_name])
            except IntegrationError as e:
                failed.append(source_name)
                self._log.error(
                    "[%s] Could not write the catalog; its changes are found again on the "
                    "next run: %s",
                    source_name,
                    sanitize_for_log(e),
                )
        return failed

    def _breaker_trips(
        self, source_name: str, previously_active: Set[str], newly_missing: Set[str]
    ) -> bool:
        """True, logged and audited, when more than GC_SAFETY_THRESHOLD_PERCENT of the
        previously active items went missing in this run."""
        if not previously_active:
            return False
        drop_ratio = len(newly_missing) / len(previously_active)
        if drop_ratio <= GC_SAFETY_THRESHOLD_PERCENT:
            return False
        self._log.error(
            "Safety threshold exceeded for %s. Drop ratio: %.2f%%. "
            "This run's changes for the source are discarded.",
            source_name,
            drop_ratio * 100,
        )
        self._audit.log(
            "lifecycle.deletion_breaker.tripped",
            source=source_name,
            previously_active=len(previously_active),
            newly_missing=len(newly_missing),
            threshold=GC_SAFETY_THRESHOLD_PERCENT,
        )
        with self._tripped_lock:
            self._tripped.add(source_name)
            self._withheld[source_name] = sorted(newly_missing)
        return True

    def _not_missing(
        self,
        source_name: str,
        current_ids: Set[str],
        missing: Optional[List[Dict[str, Any]]],
        report: ReadReport,
    ) -> Tuple[Set[str], Set[str]]:
        """The IDs of the stored items this fetch lacks and may lack though the
        source still holds them, and apart those whose type some of the source's
        roots listed whole. ``missing`` as for ``_age_missing_items``."""
        kept: Set[str] = set()
        in_part: Set[str] = set()
        if not report.may_lack(None):
            return kept, in_part
        stored: Iterable[Dict[str, Any]] = (
            self.store.stream_catalog(source_name) if missing is None else missing
        )
        for item in stored:
            stored_id = catalog_item_id(item)
            if not stored_id or stored_id in current_ids:
                continue
            # The marker of an item too long for a line does not say its type.
            kind = None if OVERSIZE_FIELD in item else catalog_item_kind(item)
            if report.may_lack_everywhere(kind):
                kept.add(stored_id)
            elif report.may_lack(kind):
                in_part.add(stored_id)
        return kept, in_part

    def _age_missing_items(
        self,
        source_name: str,
        current_ids: Set[str],
        source_stale: Dict[str, Any],
        now: datetime,
        missing: Optional[List[Dict[str, Any]]] = None,
        kept: Collection[str] = (),
        in_part: Collection[str] = (),
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, str]]:
        """(deletes, retained stale items, stale markers) for the stored items this
        fetch lacks: a newly missing item is marked, and one stale for
        GC_STALE_DAYS_LIMIT days or more is deleted. One of ``kept`` is not missing
        (``_not_missing``): it stays without a mark. One of ``in_part`` is marked
        with ``now`` whatever its mark said. ``missing`` are those items
        when the diff's read of the catalogue kept them; otherwise it is read here."""
        deletes: List[Dict[str, Any]] = []
        retained_stale: List[Dict[str, Any]] = []
        markers: Dict[str, str] = {}
        stored: Iterable[Dict[str, Any]] = (
            self.store.stream_catalog(source_name) if missing is None else missing
        )
        for item in stored:
            stored_id = catalog_item_id(item)
            if not stored_id or stored_id in current_ids:
                continue
            if stored_id in kept:
                retained_stale.append(item)
                continue
            stale_since = self._parse_stale_since(
                source_stale.get(stored_id), source_name, stored_id
            )
            if stored_id in in_part and stale_since is not None:
                markers[stored_id] = now.isoformat()
                retained_stale.append(item)
                continue
            if stale_since is None:
                self._log.info(
                    "[%s] Marking item as stale: %s", source_name, sanitize_for_log(stored_id, 128)
                )
                markers[stored_id] = now.isoformat()
                retained_stale.append(item)
                continue
            days_stale = (now - stale_since).days
            if days_stale >= GC_STALE_DAYS_LIMIT:
                self._log.info(
                    "[%s] Hard delete item: %s (stale for %d days)",
                    source_name,
                    sanitize_for_log(stored_id, 128),
                    days_stale,
                )
                item["id"] = stored_id
                deletes.append(item)
            else:
                markers[stored_id] = stale_since.isoformat()
                retained_stale.append(item)
        return deletes, retained_stale, markers


def accept_withheld_items(
    state: Dict[str, Any], workspace_id: str, source: str, now: datetime
) -> int:
    """Marks the items the catalogue breaker last held back for ``source`` as stale
    from ``now``, so the next diff no longer counts them as a fresh drop and they are
    deleted after the grace period unless they return. Returns how many were
    accepted; 0 when nothing is withheld for the source in ``workspace_id``.

    Without this a deliberate removal of more than the breaker's share of a source's
    items trips it on every run, and the source is never published again.
    """
    withheld = state.get(LIFECYCLE_WITHHELD_KEY)
    entry = withheld.get(source) if is_json_object(withheld) else None
    if not is_json_object(entry) or entry.get("workspace_id") != workspace_id:
        return 0
    ids = entry.get("ids")
    accepted = sorted({i for i in ids if isinstance(i, str) and i}) if is_json_array(ids) else []
    if is_json_object(withheld):
        withheld.pop(source, None)
    if not accepted:
        return 0
    stale = state.get("stale_items")
    if not is_json_object(stale):
        stale = state["stale_items"] = {}
    markers = stale.get(source)
    markers = dict(markers) if is_json_object(markers) else {}
    for item_id in accepted:
        markers.setdefault(item_id, now.isoformat())
    stale[source] = markers
    return len(accepted)
