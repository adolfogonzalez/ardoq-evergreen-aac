"""Doubles for the catalogue path of a run (``ardoq_sync.sync.catalog_contract``).

Each is a small class that implements its protocol for real, in memory, so the
code under test takes the one path it has: nothing in the engine can tell a
double from the store or the lifecycle, and nothing asks.
"""

from datetime import datetime
from typing import (
    Any,
    Callable,
    Collection,
    Dict,
    FrozenSet,
    Iterable,
    Iterator,
    List,
    Optional,
    Set,
    Tuple,
)
from unittest.mock import MagicMock

from ardoq_sync.connectors.contract import ReadReport
from ardoq_sync.sync.catalog_contract import CatalogLifecycle, CatalogStore
from ardoq_sync.utils.exceptions import IntegrationError

Diff = Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, str]]


class MemoryCatalogs:
    """A ``CatalogStore`` that keeps its catalogues in two maps: ``committed``,
    what a reader of the store finds, and ``staged``, what waits beside it.

    ``baseline`` is what a source with no catalogue of its own yet is found to
    hold, for a test that says what was stored without naming a source. A
    source named in ``cannot_stage`` or ``cannot_commit`` fails that step as a
    full volume would."""

    def __init__(self) -> None:
        self.committed: Dict[str, List[Dict[str, Any]]] = {}
        self.staged: Dict[str, List[Dict[str, Any]]] = {}
        self.baseline: List[Dict[str, Any]] = []
        self.cannot_stage: Set[str] = set()
        self.cannot_commit: Set[str] = set()

    def stream_catalog(self, source_name: str = "master") -> Iterator[Dict[str, Any]]:
        return iter(list(self.committed.get(source_name, self.baseline)))

    def stream_latest_catalog(
        self, source_name: str = "master", *, prefer_staged: bool = True
    ) -> Iterator[Dict[str, Any]]:
        if prefer_staged and source_name in self.staged:
            return iter(list(self.staged[source_name]))
        return self.stream_catalog(source_name)

    def save_catalog_stream(
        self,
        catalog_items: Iterable[Dict[str, Any]],
        source_name: str = "master",
        slim: Optional[Callable[[Any, int], Any]] = None,
    ) -> None:
        self.committed[source_name] = list(catalog_items)

    def stage_catalog_stream(
        self,
        catalog_items: Iterable[Dict[str, Any]],
        source_name: str = "master",
        slim: Optional[Callable[[Any, int], Any]] = None,
    ) -> int:
        if source_name in self.cannot_stage:
            raise IntegrationError("volume full")
        self.staged[source_name] = list(catalog_items)
        return 0

    def commit_staged_catalog(self, source_name: str, replaced: int = 0) -> None:
        if source_name in self.cannot_commit:
            raise IntegrationError("volume full")
        self.committed[source_name] = self.staged.pop(source_name)

    def discard_staged_catalog(self, source_name: str) -> None:
        self.staged.pop(source_name, None)


class StoreDouble(MemoryCatalogs):
    """The store of a manager under test. Its catalogues are ``MemoryCatalogs``;
    every other call of the store goes to ``other``, a mock a test scripts and
    reads as it would the store's own method (``store.load_state.return_value``,
    ``store.save_state.assert_called_once()``)."""

    def __init__(self) -> None:
        super().__init__()
        self.other = MagicMock()
        self.other.load_state.return_value = {}

    def __getattr__(self, name: str) -> Any:
        return getattr(self.other, name)


class ScriptedLifecycle:
    """A ``CatalogLifecycle`` that answers what a test tells it to. ``seen``
    records each call under the method's name, for a test to assert on."""

    def __init__(self, store: Optional[CatalogStore] = None) -> None:
        self.store = store
        # What every diff answers, unless ``diff_by`` is given to work it out.
        self.diff: Diff = ([], [], {})
        self.diff_by: Optional[Callable[..., Diff]] = None
        self.tripped_sources: FrozenSet[str] = frozenset()
        self.withheld_items: Dict[str, List[str]] = {}
        # The catalogues a commit of the native-delta sources fails to write.
        self.native_uncommitted: List[str] = []
        self.uncommitted: List[str] = []
        self.staged_native: Dict[str, List[Dict[str, Any]]] = {}
        self.seen = MagicMock()

    def process_catalog_diff(
        self,
        source_name: str,
        current_data: Iterable[Dict[str, Any]],
        stale_items: Dict[str, Any],
        now: datetime,
        report: Optional[ReadReport] = None,
    ) -> Diff:
        self.seen.process_catalog_diff(source_name, current_data, stale_items, now)
        if self.diff_by is not None:
            return self.diff_by(source_name, current_data, stale_items, now)
        return self.diff

    def stage_catalog_items(self, source_name: str, items: Iterable[Dict[str, Any]]) -> None:
        staged = list(items)
        self.seen.stage_catalog_items(source_name, staged)
        if self.store is not None:
            self.store.stage_catalog_stream(staged, source_name)
        self.staged_native[source_name] = staged

    def has_staged_catalog(self, source_name: str) -> bool:
        return source_name in self.staged_native

    def discard_staged_catalogs(self) -> None:
        self.seen.discard_staged_catalogs()
        if self.store is not None:
            for source_name in self.staged_native:
                self.store.discard_staged_catalog(source_name)
        self.staged_native = {}

    def commit_native_catalogs(self) -> List[str]:
        self.seen.commit_native_catalogs()
        failed = set(self.native_uncommitted)
        if self.store is not None:
            for source_name in sorted(set(self.staged_native) - failed):
                self.store.commit_staged_catalog(source_name)
        self.staged_native = {
            name: self.staged_native[name] for name in failed & set(self.staged_native)
        }
        return list(self.native_uncommitted)

    def commit_catalogs(self, exclude: Collection[str] = ()) -> List[str]:
        self.seen.commit_catalogs(exclude=exclude)
        return list(self.uncommitted)


def as_store(double: object) -> CatalogStore:
    """``double`` as the protocol it must meet; the type check fails here when
    a double no longer implements it."""
    assert isinstance(double, MemoryCatalogs)
    store: CatalogStore = double
    return store


def as_lifecycle(double: ScriptedLifecycle) -> CatalogLifecycle:
    lifecycle: CatalogLifecycle = double
    return lifecycle


def scripted(lifecycle: object) -> ScriptedLifecycle:
    """``lifecycle`` as the double a test put in its place; fails when it is not one."""
    if not isinstance(lifecycle, ScriptedLifecycle):
        raise AssertionError(f"{lifecycle!r} is not a scripted lifecycle")
    return lifecycle


def doubled(store: object) -> StoreDouble:
    """``store`` as the double a test put in its place; fails when it is not one."""
    if not isinstance(store, StoreDouble):
        raise AssertionError(f"{store!r} is not a store double")
    return store
