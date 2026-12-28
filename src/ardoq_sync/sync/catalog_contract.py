"""What the catalogue path of a run asks of its store and of its lifecycle.

The lifecycle, the native-delta reader and the flat catalogues are written
against these protocols and never against a class: a store that wraps or
extends ``DatabricksStore`` takes the same path as the store itself, and a test
hands in a small class that implements the protocol in memory. Nothing here
asks what an object is; it is asked for what the protocol names.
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
    Protocol,
    Tuple,
)

from ardoq_sync.connectors.contract import ReadReport


class CatalogStore(Protocol):
    """The catalogues of a store: read a line at a time, staged beside their
    place and committed by a rename (``store/catalog_files.py``)."""

    def stream_catalog(self, source_name: str = "master") -> Iterator[Dict[str, Any]]: ...

    def stream_latest_catalog(
        self, source_name: str = "master", *, prefer_staged: bool = True
    ) -> Iterator[Dict[str, Any]]: ...

    def save_catalog_stream(
        self,
        catalog_items: Iterable[Dict[str, Any]],
        source_name: str = "master",
        slim: Optional[Callable[[Any, int], Any]] = None,
    ) -> None: ...

    def stage_catalog_stream(
        self,
        catalog_items: Iterable[Dict[str, Any]],
        source_name: str = "master",
        slim: Optional[Callable[[Any, int], Any]] = None,
    ) -> int: ...

    def commit_staged_catalog(self, source_name: str, replaced: int = 0) -> None: ...

    def discard_staged_catalog(self, source_name: str) -> None: ...


class CatalogStager(Protocol):
    """Where a native-delta reader stages the catalogue it merged."""

    def stage_catalog_items(self, source_name: str, items: Iterable[Dict[str, Any]]) -> None: ...


class CatalogLifecycle(CatalogStager, Protocol):
    """The diff of each source's catalogue and the catalogues it staged
    (``sync/lifecycle.py``)."""

    @property
    def tripped_sources(self) -> FrozenSet[str]: ...

    @property
    def withheld_items(self) -> Dict[str, List[str]]: ...

    def process_catalog_diff(
        self,
        source_name: str,
        current_data: Iterable[Dict[str, Any]],
        stale_items: Dict[str, Any],
        now: datetime,
        report: Optional[ReadReport] = None,
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, str]]: ...

    def has_staged_catalog(self, source_name: str) -> bool: ...

    def discard_staged_catalogs(self) -> None: ...

    def commit_native_catalogs(self) -> List[str]: ...

    def commit_catalogs(self, exclude: Collection[str] = ()) -> List[str]: ...
