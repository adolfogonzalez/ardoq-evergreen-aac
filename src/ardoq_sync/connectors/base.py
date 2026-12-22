import logging
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Any, Dict, FrozenSet, List, Mapping, Optional, Tuple

from ardoq_sync.config import Config
from ardoq_sync.connectors import cloud_network
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.setting_parsers import ReferenceType
from ardoq_sync.utils.feature_flags import (
    FF_FEATURE_CLOUD_NETWORK_MODEL,
    FF_FEATURE_MESSAGING_INTERNALS,
    FF_FEATURE_NETWORK_EXPOSURE,
    FF_FEATURE_SITE_ROTATION_ATTESTATION,
)

if TYPE_CHECKING:
    from ardoq_sync.architecture.product_capabilities import CapabilityLibrary
    from ardoq_sync.models import CarriedFacet, ResourceNode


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
        # By resource type named above, why it was not read where that is not
        # the source's own listing of it: a clause naming what was not read, for
        # the line its components are marked with and the run's summary.
        self.unread_causes: Mapping[str, str] = {}
        # How many resources the latest tree read that the source named no type
        # for. With any, the type of what the tree lacks cannot be told, so the
        # run takes every type the source holds anywhere for unread, and nothing
        # of the source is marked, deleted or removed (sync/manager_tree_gaps.py).
        self.untyped_resources = 0
        # Whether the source names a resource type in no set case, so that two
        # types that differ in case alone are one type wherever a type it could
        # not list is matched (sync/unread_kinds.py). For any other, two.
        self.case_insensitive_types = False
        # The resource types whose listing is optional: the run keeps the last
        # whole read of each, and carries it into the tree, marked as not read,
        # while the listing stays refused (sync/unread_kinds.py).
        self.optional_resource_types: FrozenSet[str] = frozenset()
        # The same as ``unread_resource_types`` for a source that reads several
        # trees: by the id of a tree's root node, the resource types it could
        # not read under that root. A type named here is unread under those
        # roots alone; one named in ``unread_resource_types`` is unread everywhere.
        # A source that names any root, one read whole with no type included,
        # has the run keep a record of its Bronze copy (sync/manager_tree_gaps.py).
        self.unread_resource_types_by_root: Mapping[str, FrozenSet[str]] = {}
        # The reference types this source owns between components of its own
        # tree, and which the latest tree stated whole: after a push, a
        # reference of one of them that the sync wrote between two components
        # the tree states, which two whole reads in a row do not state, is
        # deleted (sync/tree_references.py). Named only for a read with no gap
        # that could hide such a reference; none by default, so nothing is
        # deleted. The setting that holds such a type is named in that module.
        self.owned_reference_types: Tuple[ReferenceType, ...] = ()
        self._network_models: List[cloud_network.Model] = []
        # The parts of listed components that may go unread and are then shown
        # as last read (sync/carried_facets.py).
        self.carried_facets: Tuple["CarriedFacet", ...] = ()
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

    def network_on(self) -> bool:
        """Whether this run reads the cloud's network into the network model
        (ADR 0060)."""
        return self._flags is not None and bool(
            self._flags.is_enabled(FF_FEATURE_CLOUD_NETWORK_MODEL, default=False)
        )

    def network_model(self) -> cloud_network.Model:
        """This run's network model of one tree: off unless its flag is on, and
        sending each reference with the type the settings hold for it."""
        model = cloud_network.Model(self.network_on(), cloud_network.reference_types(self.settings))
        if model.on:
            self._network_models.append(model)
        return model

    def own_network_references(self) -> None:
        """Declares the network's references this source owns (ADR 0060): those
        every network model handed out since the last call stated whole, and
        none with the model off or where a tree was not finished."""
        models, self._network_models = self._network_models, []
        whole = [model.stated_whole() for model in models]
        self.owned_reference_types = tuple(
            reference
            for reference in (whole[0] if whole else ())
            if all(reference in stated for stated in whole)
        )

    def messaging_on(self) -> bool:
        """Whether this run reads the internals of messaging services (ADR 0062)."""
        return self._flags is not None and bool(
            self._flags.is_enabled(FF_FEATURE_MESSAGING_INTERNALS, default=False)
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
