"""What a step of the tree stage is (ADR 0066).

The tree stage reads each source's tree, copies it to Bronze, pushes it to
Ardoq and then joins the trees. Whatever is done to one tree for one feature
or one source is a ``TreeStep``: a small object that says for which sources it
applies and what it does to their tree. The runner
(``ardoq_sync.sync.manager_trees``) runs the steps of
``ardoq_sync.sync.tree_steps.TREE_STEPS`` in the order they are listed there.
It imports no connector and names no connector class, source constant or
feature flag: ``tests/test_runner_hygiene.py`` lists the forms it checks, the
modules it reads and what it cannot see. This is the strategy pattern with a
registry: adding a behaviour is adding a step, not editing the runner.

A step keeps nothing on itself. What it has to remember within one run (what
was read ahead of the push, what a comparison found) it keeps in a note of its
own type on the ``TreeRun``, which the runner empties when a run starts.
"""

import enum
from dataclasses import dataclass, field
from typing import (
    TYPE_CHECKING,
    Callable,
    Dict,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Type,
    TypeVar,
    cast,
)

from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.security import sanitize_for_log

if TYPE_CHECKING:
    from ardoq_sync.connectors.base import SourceConnector
    from ardoq_sync.sync.design_workspace import DesignWorkspace
    from ardoq_sync.sync.manager_handoff import SyncRunState
    from ardoq_sync.sync.manager_tree_gaps import TreeGaps

_Note = TypeVar("_Note")


class Phase(enum.Enum):
    """When in a tree's turn a step runs. The Bronze copy is the line that
    matters: what is written before it is data Databricks holds as well as
    Ardoq, and what is written after it is the sync's reading of this run, for
    Ardoq alone."""

    # Once the tree is read and the kinds it could not list are carried into
    # it, for every tree, an empty one too. A step that fails here stops the
    # stage: nothing says what the trees after it would have been compared with.
    READ = "read"
    # Inside the push of a tree that holds something, before the Bronze copy.
    # A step that fails here, or in a later phase, fails this source's push.
    BEFORE_COPY = "before_copy"
    # After the Bronze copy and before the tree goes to Ardoq.
    AFTER_COPY = "after_copy"
    # Once the tree is in Ardoq and stands as the source's whole read of this
    # run; also for a source confirmed to hold nothing, with an empty tree.
    AFTER_PUSH = "after_push"


@dataclass
class AddedFormerNames:
    """A note of the run: by source, the former names (ADR 0068) of the nodes
    a step added to that source's tree after its read, by node ID. The push
    takes them with those the connector's read stated; a step never writes
    into a connector's report."""

    by_source: Dict[str, Dict[str, str]] = field(default_factory=lambda: {})

    def state(self, source: str, names: Mapping[str, str]) -> None:
        self.by_source.setdefault(source, {}).update(names)

    def of(self, source: str) -> Mapping[str, str]:
        return self.by_source.get(source, {})


@dataclass
class TreeRun:
    """What a step may read and write of the run: the run's state, where each
    source's read was whole in part only, the design workspace, a way to read
    a connector's tree, and the notes steps keep for the length of one run."""

    state: "SyncRunState"
    gaps: "TreeGaps"
    design: "DesignWorkspace"
    read_tree: Callable[["SourceConnector"], List[ResourceNode]]
    # The sources whose read ahead of the push failed and was recorded then:
    # they are not read a second time in their turn.
    unread_ahead: Set[str] = field(default_factory=lambda: set())
    # Each tree a step read ahead of the push, by source, until its own turn.
    read_first: Dict[str, List[ResourceNode]] = field(default_factory=lambda: {})
    _notes: Dict[type, object] = field(default_factory=lambda: {})

    def note(self, kind: Type[_Note]) -> _Note:
        """This run's note of ``kind``, made empty the first time it is asked for."""
        if kind not in self._notes:
            self._notes[kind] = kind()
        return cast(_Note, self._notes[kind])

    def start(self) -> None:
        """Forgets the last run's notes."""
        self._notes.clear()
        self.unread_ahead = set()
        self.read_first = {}

    def read_ahead_of_push(self, connector: "SourceConnector") -> Optional[List[ResourceNode]]:
        """The connector's tree, read before any is pushed; None when the read
        fails, which is recorded once: it is not read again in its turn."""
        source = connector.source_name
        try:
            return self.read_tree(connector)
        except Exception as e:
            self.unread_ahead.add(source)
            self.state.record_read_failure(source, tree=True)
            self.state.log.error(
                "[%s] Model-tree read failed: %s", source, sanitize_for_log(e), exc_info=True
            )
            return None


class TreeStep:
    """One thing done to a source's tree. A subclass sets ``name`` and
    ``phase`` and overrides ``applies`` and ``stamp``; the other two hooks are
    for the few steps that need them."""

    name: str = ""
    phase: Phase = Phase.READ

    def read_ahead(
        self, run: TreeRun, ordered: Sequence["SourceConnector"]
    ) -> Mapping[str, List[ResourceNode]]:
        """The trees this step has to read before any tree is pushed, by
        source. Each is pushed in its own turn, from this read. None by
        default."""
        return {}

    def applies(self, source: str, run: TreeRun) -> bool:
        """Whether the step has anything to do for ``source`` in this run: a
        fact of the source (its name, a trait of its description) and of the
        run (a feature flag, what a step read ahead)."""
        raise NotImplementedError

    def stamp(self, run: TreeRun, connector: "SourceConnector", nodes: List[ResourceNode]) -> None:
        """Does the step's work on ``nodes``, in place."""
        raise NotImplementedError

    def finish(self, run: TreeRun, ordered: Sequence["SourceConnector"]) -> None:
        """Once every tree has had its turn. Nothing by default."""
        return None


def run_steps(
    steps: Sequence[TreeStep],
    phase: Phase,
    run: TreeRun,
    connector: "SourceConnector",
    nodes: List[ResourceNode],
) -> None:
    """Runs, in the order listed, each of ``steps`` that is of ``phase`` and
    applies to the connector's source."""
    source = connector.source_name
    for step in steps:
        if step.phase is phase and step.applies(source, run):
            step.stamp(run, connector, nodes)
