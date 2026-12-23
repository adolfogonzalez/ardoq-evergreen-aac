import logging
import threading
from abc import ABC, abstractmethod
from dataclasses import replace
from typing import (
    TYPE_CHECKING,
    Any,
    Dict,
    List,
    Mapping,
    Optional,
    Unpack,
)

from ardoq_sync.config import Config
from ardoq_sync.connectors.contract import ReadReport, StatedFields
from ardoq_sync.engine_settings import EngineSettings

if TYPE_CHECKING:
    from ardoq_sync.connectors.contract import TreesSoFar
    from ardoq_sync.models import ResourceNode


class SourceConnector(ABC):
    """
    Abstract base class for all data source connectors.

    Subclasses must call ``super().__init__`` so ``source_name``, the feature-flag
    client, the shared HTTP session and the settings are populated.
    """

    def __init__(
        self,
        source_name: str,
        flags: Any = None,
        session: Optional[Any] = None,
        settings: Optional[EngineSettings] = None,
    ) -> None:
        self._source_name = source_name
        self._flags = flags
        self._settings = settings
        self.session: Any = session
        # What the latest read found and could not read (``read_report``),
        # stated through ``_state`` alone.
        self._report = ReadReport()
        self._report_lock = threading.Lock()
        self._log = logging.getLogger(f"{type(self).__module__}.{type(self).__name__}")

    @abstractmethod
    def fetch_data(self) -> List[Dict[str, Any]]:
        """
        Fetches architectural data from the source.
        Returns a list of dictionaries representing assets/components.
        """

    @abstractmethod
    def get_ardoq_workspace_id(self) -> str:
        """Returns the Ardoq Workspace ID target for this source."""

    def fetch_resource_tree(self) -> Optional[List["ResourceNode"]]:
        """The source's model tree, for a connector that overrides this: every
        node of the tree in one list, a child naming its parent in
        ``parent_id``. A node holds no children, so one left out of the list
        is not pushed, and a child that names a parent the list lacks is
        pushed without a parent, with a warning (sync/mapper.py). An estate
        that holds nothing is an empty list.

        None from a connector that does not override this, which has no tree.
        The sync asks ``reads_tree`` first and never calls this on a source
        without one; None from a connector that does override it fails the
        read."""
        return None

    @classmethod
    def reads_tree(cls) -> bool:
        """Whether this connector builds a model tree: whether it overrides
        ``fetch_resource_tree``. A source without one reaches Ardoq as flat
        catalogue components."""
        return cls.fetch_resource_tree is not SourceConnector.fetch_resource_tree

    def read_report(self) -> ReadReport:
        """What the latest read found and could not read
        (``ardoq_sync.connectors.contract.ReadReport``). The sync reads it after
        each read, and reads nothing else of a connector to decide what Ardoq
        keeps. A connector states it with ``_state``."""
        return self._report

    def _state(self, **stated: Unpack[StatedFields]) -> None:
        """States the named fields of the read report and keeps the others.

        The one way a connector changes its report. The report is replaced
        under a lock, so two threads that state different fields each keep
        the other's. A statement replaces a field whole: readers that work
        in several threads gather what they could not read and state it once,
        after they have joined."""
        with self._report_lock:
            self._report = replace(self._report, **stated)

    def _state_more_former_names(self, names: Mapping[str, str]) -> None:
        """Adds ``names`` to the former names the report states (ADR 0068),
        under the same lock. For a tree several readers name: the read states
        none at its start (``self._state(former_names={})``) and each reader
        adds its own, where a statement would replace another reader's."""
        with self._report_lock:
            self._report = replace(
                self._report, former_names={**self._report.former_names, **names}
            )

    @property
    def settings(self) -> EngineSettings:
        """The settings this connector was built with, or the ones in force when it
        was built with none."""
        return self._settings if self._settings is not None else Config.current()

    @property
    def source_name(self) -> str:
        """Human-readable name for the source (e.g. 'Entrio', 'Azure')."""
        return self._source_name

    def resource_tree_from(self, data: List[Dict[str, Any]]) -> Optional[List["ResourceNode"]]:
        """The model tree built from records ``fetch_data`` already returned this run, or
        None when the connector builds no tree from them. The sync uses it so a
        provider is read once per run, and the catalog and tree come from one read."""
        return None

    def withhold_reason(self, run: "TreesSoFar") -> Optional[str]:
        """Why this connector's tree cannot be built from the run so far, or
        None when it can. A source read from its own system has no reason; one
        built from the other sources' trees says which of them it lacks, as
        text that is safe to log. The sync asks once per run, when the
        connector's turn comes, and with a reason reads and pushes no tree for
        it, so Ardoq keeps what it had."""
        return None

    def release_run_data(self) -> None:
        """Drops what the connector kept of the estate it read this run. The sync
        calls it once everything that takes that data has; a connector that keeps
        none has nothing to do."""
        return None

    def close(self) -> None:
        """Releases the connector's connections. The sync calls it once a run has ended."""
        if self.session is not None:
            self.session.close()

    @property
    def supports_native_delta(self) -> bool:
        """
        Whether the source itself says what changed since the last run, so the
        sync asks it for the changes (``ardoq_sync.sync.native_delta``). False,
        unless a connector overrides it, for a source the sync fetches whole and
        diffs locally.
        """
        return False

    @classmethod
    @abstractmethod
    def create(
        cls,
        flags: Any,
        session: Optional[Any] = None,
        settings: Optional[EngineSettings] = None,
    ) -> Optional["SourceConnector"]:
        """
        Factory method. Returns the connector when it is enabled and configured,
        or None when it is disabled or missing required configuration. It is
        configured from ``settings``, or from the settings in force without them.
        """
