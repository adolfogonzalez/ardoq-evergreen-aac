"""What a connector tells the sync beside its records and its tree (ADR 0066).

``ReadReport`` is what a read found and could not read. Every connector has
one, ``SourceConnector.read_report()``; the sync reads nothing else of a
connector to decide what Ardoq keeps. A report says nothing by default: a
connector that names no kind as unread has read its source whole, and what its
tree lacks is gone. So a connector that could not list a kind MUST name it, and
a field that is misspelled is refused when the report is built, by the type
checkers and by Python, and never read as empty.

The protocols below are what single sources offer and one collaborator of the
sync asks for. That collaborator checks for the protocol with ``isinstance``;
no other code reads the members.
"""

from dataclasses import dataclass, field
from typing import (
    TYPE_CHECKING,
    Any,
    Collection,
    Dict,
    FrozenSet,
    List,
    Mapping,
    NamedTuple,
    Optional,
    Protocol,
    Sequence,
    Tuple,
    TypedDict,
    runtime_checkable,
)

from ardoq_sync.setting_parsers import ReferenceType

if TYPE_CHECKING:
    from ardoq_sync.architecture.c4 import RuntimeBinding
    from ardoq_sync.architecture.manifest_parser import ParsedManifest
    from ardoq_sync.architecture.patterns import ReferencePattern
    from ardoq_sync.models import CarriedFacet, ResourceNode


def _no_texts() -> Mapping[str, str]:
    return {}


def _no_kinds_by_root() -> Mapping[str, FrozenSet[str]]:
    return {}


class UntoldTypes(NamedTuple):
    """The records a source kept from the reader without saying their type: they
    are of none of the types in ``but_for``, each of which was read whole or is
    named unread. ``cause`` says why they were not read, as a clause."""

    but_for: FrozenSet[str]
    cause: str


@dataclass(frozen=True)
class ReadReport:
    """What a connector's latest read found and could not read.

    unread_resource_types: the resource types the latest tree could not read
    (a listing the reader was refused). A component of one of them that the
    tree lacks is not gone: it is neither marked as an orphan nor deleted.

    unread_causes: by resource type named above, why it was not read where
    that is not the source's own listing of it: a clause naming what was not
    read, for the line its components are marked with and the run's summary.

    untyped_resources: how many resources the latest tree read that the source
    named no type for. With any, the type of what the tree lacks cannot be
    told, so the run takes every type the source holds anywhere for unread,
    and nothing of the source is marked, deleted or removed
    (sync/manager_tree_gaps.py).

    untold_types: set when the source held records back and did not say of
    which type, only of which they are not. Every other type the source's tree
    or its last Bronze copy holds is then unread (sync/manager_tree_gaps.py).

    held_back: whether what is unread is unread because the source left records
    out and counted them, so the first such run is the day since when
    (sync/unread_kinds.py).

    software_held_back: whether the source held back rows of what is installed on
    its records, or of what is open against them. What it says of either then
    covers a part, so nothing is taken for gone on the word of it
    (sync/tree_threats.py).

    case_insensitive_types: whether the source names a resource type in no set
    case, so that two types that differ in case alone are one type wherever a
    type it could not list is matched (sync/unread_kinds.py). For any other,
    two.

    optional_resource_types: the resource types whose listing is optional: the
    run keeps the last whole read of each, and carries it into the tree,
    marked as not read, while the listing stays refused (sync/unread_kinds.py).

    unread_resource_types_by_root: the same as ``unread_resource_types`` for a
    source that reads several trees: by the id of a tree's root node, the
    resource types it could not read under that root. A type named here is
    unread under those roots alone; one named in ``unread_resource_types``, or
    under every root, is unread everywhere. A source that names any root, one read whole with no
    type included, has the run keep a record of its Bronze copy
    (sync/manager_tree_gaps.py).

    owned_reference_types: the reference types this source owns between
    components of its own tree, and which the latest tree stated whole: after
    a push, a reference of one of them that the sync wrote between two
    components the tree states, which two whole reads in a row do not state,
    is deleted (sync/tree_references.py). Named only for a read with no gap
    that could hide such a reference; none by default, so nothing is deleted.
    The setting that holds such a type is named in that module.

    carried_facets: the parts of listed components that may go unread and are
    then shown as last read (sync/carried_facets.py).

    former_names: by node ID, the name an earlier release gave a node of the
    latest tree where it differs from the one it gives it now, so the
    component is renamed in place (sync/cut_name_rename.py).

    names_as_read: by node ID, the name the source gave a node of the latest
    tree that the connector itself told apart from a namesake, so the run
    knows the node kept its name when a namesake comes or goes
    (sync/pushed_names.py). None for a connector that leaves that to the run.
    """

    unread_resource_types: FrozenSet[str] = frozenset()
    unread_causes: Mapping[str, str] = field(default_factory=_no_texts)
    untyped_resources: int = 0
    untold_types: Optional[UntoldTypes] = None
    held_back: bool = False
    software_held_back: bool = False
    case_insensitive_types: bool = False
    optional_resource_types: FrozenSet[str] = frozenset()
    unread_resource_types_by_root: Mapping[str, FrozenSet[str]] = field(
        default_factory=_no_kinds_by_root
    )
    owned_reference_types: Tuple[ReferenceType, ...] = ()
    carried_facets: Tuple["CarriedFacet", ...] = ()
    former_names: Mapping[str, str] = field(default_factory=_no_texts)
    names_as_read: Mapping[str, str] = field(default_factory=_no_texts)

    def may_lack(self, kind: Optional[str]) -> bool:
        """Whether a record of the type ``kind`` may still be in the source though
        this read does not hold it: its type was not read whole, under one root at
        least, or the read held something it named no type for. ``kind`` is None
        for a record whose type is not known, which may be of any."""
        everywhere = self.unread_resource_types
        return self._lacks(kind, everywhere.union(*self.unread_resource_types_by_root.values()))

    def may_lack_everywhere(self, kind: Optional[str]) -> bool:
        """``may_lack``, but for a type some of the source's trees listed whole: an
        item of it that the read lacks may well be gone, and how many of them are
        missing says something of the read. A type no tree listed whole is lacked
        everywhere, whichever way the source names it."""
        by_root = self.unread_resource_types_by_root.values()
        nowhere_listed = frozenset[str].intersection(*by_root) if by_root else frozenset[str]()
        return self._lacks(kind, self.unread_resource_types | nowhere_listed)

    def _lacks(self, kind: Optional[str], unread: FrozenSet[str]) -> bool:
        if self.untyped_resources > 0:
            return True
        if kind is None:
            return bool(unread) or self.untold_types is not None
        if self.case_insensitive_types:
            unread, kind = frozenset(name.casefold() for name in unread), kind.casefold()
        return kind in unread or (
            self.untold_types is not None and kind not in self.untold_types.but_for
        )


class StatedFields(TypedDict, total=False):
    """The fields of a ``ReadReport`` a connector states in one statement
    (``SourceConnector._state``): any of them, each of the type the report
    holds it with. A name that is no field fails the type check."""

    unread_resource_types: FrozenSet[str]
    unread_causes: Mapping[str, str]
    untyped_resources: int
    untold_types: Optional[UntoldTypes]
    held_back: bool
    software_held_back: bool
    case_insensitive_types: bool
    optional_resource_types: FrozenSet[str]
    unread_resource_types_by_root: Mapping[str, FrozenSet[str]]
    owned_reference_types: Tuple[ReferenceType, ...]
    carried_facets: Tuple["CarriedFacet", ...]
    former_names: Mapping[str, str]
    names_as_read: Mapping[str, str]


@runtime_checkable
class ReadsCosts(Protocol):
    """A source that reads TBM cost rows beside its records (ADR 0023), for
    ``ardoq_sync.sync.canonical_handoff``."""

    # The cost rows of the latest read: a list, or the file the sync moved them to.
    last_finops_records: Collection[Dict[str, Optional[str]]]
    # Whether the latest read asked for cost rows, so that none is an answer.
    finops_read: bool


@runtime_checkable
class ReadsDesigns(Protocol):
    """The source of the architects' designs (ADR 0065), for
    ``ardoq_sync.sync.design_workspace``."""

    # How many kit documents the latest read left out.
    design_kits_skipped: int

    @property
    def design_workspace(self) -> bool:
        """Whether the connector was built to read the designs."""
        ...


@runtime_checkable
class StatesPolicy(Protocol):
    """A source that evaluates architecture policies as it reads, for
    ``ardoq_sync.sync.run_records``."""

    last_policy_report: Any
    last_risk_summary: Any
    last_risk_violations: Any


@runtime_checkable
class BindsRuntime(Protocol):
    """A source whose elements carry a runtime binding beside the tree, by
    node ID, for ``ardoq_sync.sync.run_records``."""

    last_canonical_bindings: Any


@runtime_checkable
class DeclaresArchitecture(Protocol):
    """A source that declares an architecture: the nodes its latest read bound
    to running resources, each with its binding, and the manifests and
    reference patterns it parsed, or None when it parsed none."""

    last_runtime_links: List[Tuple["ResourceNode", "RuntimeBinding"]]
    last_parsed: Optional["ParsedManifest"]
    last_patterns: Optional[Dict[str, "ReferencePattern"]]


@runtime_checkable
class NamesUnloadedInputs(Protocol):
    """A source that says what it was asked for and did not load, for the
    scorecards (ADR 0050)."""

    def unloaded_inputs(self) -> Tuple[str, ...]: ...


class TreesSoFar(Protocol):
    """What the tree stage tells a connector of the run so far, when it asks
    the connector whether its tree can be built (``withhold_reason``). Each
    answer is worked out when it is asked for."""

    def tree_sources(self) -> Sequence[str]:
        """Every source that reads a tree, in this run or left out of it."""
        ...

    def pushed_trees(self) -> Mapping[str, Sequence["ResourceNode"]]:
        """The trees this run pushed, by source; a source read whole that has
        no tree is among them, with none."""
        ...

    def started_at(self) -> str:
        """When the run started, as a UTC timestamp, or empty when it is not known."""
        ...

    def unloaded_inputs(self) -> Mapping[str, Sequence[str]]:
        """What each source of this run says it was asked for and did not load."""
        ...


@runtime_checkable
class TakesTrees(Protocol):
    """A source built from the trees of the others (ADR 0037): the tree stage
    tells it a run starts and hands it each tree as it is pushed."""

    def start_run(self) -> None: ...

    def observe(self, source: str, nodes: Sequence["ResourceNode"]) -> None: ...

    def unobserved(self, sources: Sequence[str]) -> List[str]: ...
