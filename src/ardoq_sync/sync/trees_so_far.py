"""What the tree stage tells a connector of the run so far (ADR 0066).

A source built from the other sources' trees decides for itself whether it has
what it needs (``SourceConnector.withhold_reason``). This is what it is given
to decide with: the ``TreesSoFar`` of ``ardoq_sync.connectors.contract``, read
from the run's state when each answer is asked for.
"""

from typing import Collection, Dict, Mapping, Sequence

from ardoq_sync.connectors.contract import NamesUnloadedInputs
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.manager_handoff import SyncRunState
from ardoq_sync.sync.rotation_posture import ROTATION_INPUT
from ardoq_sync.sync.unity_catalog import run_started_at


class RunSoFar:
    """The run's state, as a connector may read it. ``whole_without_tree`` is
    the runner's own set of the sources read whole that have no tree."""

    def __init__(self, state: SyncRunState, whole_without_tree: Collection[str]) -> None:
        self._state = state
        self._whole_without_tree = whole_without_tree

    def tree_sources(self) -> Sequence[str]:
        """Every source that reads a tree, in this run or left out of it."""
        return [
            c.source_name for c in self._state.connectors + self._state.excluded if c.reads_tree()
        ]

    def pushed_trees(self) -> Mapping[str, Sequence[ResourceNode]]:
        """The trees this run pushed, by source."""
        # A source read whole that has no tree is among them: it has nothing to
        # be read from, and waiting for a tree it will never have would keep
        # whatever is built from the trees from ever being built.
        whole: Dict[str, Sequence[ResourceNode]] = {
            source: () for source in self._whole_without_tree
        }
        return {**whole, **self._state.pushed_trees}

    def started_at(self) -> str:
        """When the run started, or empty when its ID does not say."""
        started = run_started_at(self._state.run_id or "")
        return f"{started:%Y-%m-%dT%H:%M:%SZ}" if started else ""

    def unloaded_inputs(self) -> Mapping[str, Sequence[str]]:
        """What each source of this run says it was asked for and did not load."""
        unloaded: Dict[str, Sequence[str]] = {}
        for connector in self._state.connectors:
            names = (
                tuple(connector.unloaded_inputs())
                if isinstance(connector, NamesUnloadedInputs)
                else ()
            )
            if names:
                unloaded[connector.source_name] = names
        rotation = self._state.rotation_posture
        if rotation is not None and rotation.unloaded_inputs():
            unloaded[ROTATION_INPUT] = rotation.unloaded_inputs()
        return unloaded
