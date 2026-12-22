"""The reference architecture of the technology products the other sources hold.

This source reads no system of its own. The sync hands it each tree as it is
pushed, and its own tree, built last, is each vendor, the vendor's products and,
for a product the reference library describes, its capabilities (ADR 0037).

A tree built from part of the inventory would read as products that are gone,
so the sync builds it only in a run that read every other source that has a
tree; in any other run what Ardoq holds is left as it is.
"""

from typing import Any, Dict, List, Optional, Sequence, Set

from ardoq_sync.architecture.product_capabilities import CapabilityLibrary, library_of
from ardoq_sync.architecture.product_reference import (
    SOURCE_NAME,
    ProductReferenceLimitError,
    ProductReferenceModel,
)
from ardoq_sync.config import Config
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.contract import TreesSoFar
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.source_descriptors import STAGE_SCORECARDS, sources_in_stage
from ardoq_sync.utils.dog_tag import stamp_tag
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.feature_flags import FF_CONNECTOR_PRODUCT_REFERENCE
from ardoq_sync.utils.security import sanitize_for_log

# The sources read from this tree, so pushed after it: the reference does not
# wait for theirs.
BUILT_AFTER = sources_in_stage(STAGE_SCORECARDS)


class ProductReferenceConnector(SourceConnector):
    """Builds the product reference tree from the trees of one run."""

    def __init__(
        self,
        library: CapabilityLibrary,
        flags: Any = None,
        settings: Optional[EngineSettings] = None,
    ) -> None:
        super().__init__(source_name=SOURCE_NAME, flags=flags, settings=settings)
        self._library = library
        self._model = ProductReferenceModel(library)
        self._observed: Set[str] = set()
        self._overflow: Optional[str] = None

    @classmethod
    def create(
        cls, flags: Any, session: Optional[Any] = None, settings: Optional[EngineSettings] = None
    ) -> Optional["SourceConnector"]:
        active = settings or Config.current()
        if not flags.is_enabled(FF_CONNECTOR_PRODUCT_REFERENCE, default=False):
            return None
        if not active.product_reference_ardoq_workspace_id:
            return None
        # Without a library every product is drawn at level 1; a library that
        # cannot be read stops the run, as any setting that does not parse does.
        return cls(library_of(active.product_reference_path), flags=flags, settings=settings)

    def get_ardoq_workspace_id(self) -> str:
        # Never empty: create() builds no connector without it.
        return self.settings.product_reference_ardoq_workspace_id or ""

    def fetch_data(self) -> List[Dict[str, Any]]:
        """The reference is synced as a model tree; the flat catalog path is unused."""
        return []

    def start_run(self) -> None:
        """Forgets what an earlier run observed."""
        self._model = ProductReferenceModel(self._library)
        self._observed = set()
        self._overflow = None

    def observe(self, source: str, nodes: Sequence[ResourceNode]) -> None:
        """Takes one source's tree of this run, whole and with its products stamped.
        A failure here is this source's own: it never fails the tree it was given."""
        if source == SOURCE_NAME:
            return
        try:
            self._model.add_tree(source, nodes)
        except ProductReferenceLimitError as e:
            self._overflow = str(e)
            self._log.error(
                "The product reference cannot take the tree of %s: %s",
                sanitize_for_log(source),
                sanitize_for_log(e),
            )
        self._observed.add(source)

    def unobserved(self, sources: Sequence[str]) -> List[str]:
        """Those of ``sources`` whose tree this run did not hand over."""
        return sorted(set(sources) - self._observed - {SOURCE_NAME})

    def withhold_reason(self, run: TreesSoFar) -> Optional[str]:
        """Names the sources with a tree, in this run or left out of it, that did
        not hand their tree over. Products built from part of the inventory
        would read as products that are gone, so the reference keeps what it had."""
        missing = self.unobserved(
            [source for source in run.tree_sources() if source not in BUILT_AFTER]
        )
        if not missing:
            return None
        return f"the tree of {sanitize_for_log(', '.join(missing))} was not read whole"

    def fetch_resource_tree(self) -> List[ResourceNode]:
        if self._overflow is not None:
            raise APIError(f"Product reference failed: {self._overflow}")
        nodes = self._model.tree()
        tags = self._model.dog_tags()
        for node in nodes:
            if node.id in tags:
                stamp_tag(node.extra_fields, tags[node.id])
        self._log.info(
            "Built the product reference: %d products from %d sources, %d nodes.",
            len(self._model),
            len(self._observed),
            len(nodes),
        )
        return nodes

    def release_run_data(self) -> None:
        self.start_run()
