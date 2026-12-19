import logging
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Any, Dict, FrozenSet, List, Optional

from ardoq_sync.config import Config
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.utils.feature_flags import (
    FF_FEATURE_NETWORK_EXPOSURE,
    FF_FEATURE_SITE_ROTATION_ATTESTATION,
)

if TYPE_CHECKING:
    from ardoq_sync.architecture.product_capabilities import CapabilityLibrary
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
        self._capability_library: Optional["CapabilityLibrary"] = None
        # The client of the cloud's findings service, where a connector builds one
        # beside its own (ADR 0048).
        self.security_findings_client: Any = None
        # The resource types the latest tree could not read (a listing the reader
        # was refused). A component of one of them that the tree lacks is not
        # gone: it is neither marked as an orphan nor deleted.
        self.unread_resource_types: FrozenSet[str] = frozenset()
        # The resource types whose listing is optional: the run keeps the last
        # whole read of each, and carries it into the tree, marked as not read,
        # while the listing stays refused (sync/unread_kinds.py).
        self.optional_resource_types: FrozenSet[str] = frozenset()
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

    @property
    def settings(self) -> EngineSettings:
        """The settings this connector was built with, or the ones in force when it
        was built with none."""
        return self._settings if self._settings is not None else Config.current()

    def capability_library(self) -> "CapabilityLibrary":
        """The product reference library this connector's settings name, read once;
        empty when none is configured, so no resource says anything of capabilities
        (ADR 0037)."""
        if self._capability_library is None:
            from ardoq_sync.architecture.product_capabilities import library_of

            self._capability_library = library_of(self.settings.product_reference_path)
        return self._capability_library

    def placement_on(self) -> bool:
        """Whether this run reads where each resource is active (ADR 0033)."""
        return self._flags is not None and bool(
            self._flags.is_enabled(FF_FEATURE_SITE_ROTATION_ATTESTATION, default=False)
        )

    def exposure_on(self) -> bool:
        """Whether this run reads whether the internet reaches each resource (ADR 0049)."""
        return self._flags is not None and bool(
            self._flags.is_enabled(FF_FEATURE_NETWORK_EXPOSURE, default=False)
        )

    @property
    def source_name(self) -> str:
        """Human-readable name for the source (e.g. 'Entrio', 'Azure')."""
        return self._source_name

    def resource_tree_from(self, data: List[Dict[str, Any]]) -> Optional[List["ResourceNode"]]:
        """The model tree built from records ``fetch_data`` already returned this run, or
        None when the connector builds no tree from them. The sync uses it so a
        provider is read once per run, and the catalog and tree come from one read."""
        return None

    def release_run_data(self) -> None:
        """Drops what the connector kept of the estate it read this run. The sync
        calls it once everything that takes that data has; a connector that keeps
        none has nothing to do."""
        return None

    def close(self) -> None:
        """Releases the connector's connections. The sync calls it once a run has ended."""
        try:
            if self.security_findings_client is not None:
                from ardoq_sync.security_findings.readers import close_client

                close_client(self.security_findings_client)
        finally:
            if self.session is not None:
                self.session.close()

    @property
    def supports_native_delta(self) -> bool:
        """
        True for Entrio, whose alerts name the companies that changed
        (``ardoq_sync.sync.native_delta.EntrioDeltaSource``). False for every
        source the sync fetches whole and diffs locally.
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
