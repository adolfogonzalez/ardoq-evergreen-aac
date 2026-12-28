"""A double for the destination a run pushes to (``ArdoqTarget`` of
``ardoq_sync.sync.client``).

``OneEnvironment`` is one environment that holds the names themselves, as
``ArdoqClient`` is: what a run compares its model with is what the environment
holds, and each name is held under itself. Those two answers are its own.
Every request Ardoq would be sent is answered by ``calls``, a mock, and each
such member of the double is that mock's, so a test scripts and reads it as it
would the client's own method (``target.fetch_components.return_value``,
``target.push_model_tree.assert_called_once()``). Nothing in the engine can
tell it from a client, and nothing asks.
"""

from typing import TYPE_CHECKING, Any, Collection, Dict, List, Mapping, Optional, Sequence, Set
from unittest.mock import MagicMock

from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.calm_identity import Rename
from ardoq_sync.sync.client import ArdoqTarget
from ardoq_sync.sync.cut_name_rename import RenameJournal
from ardoq_sync.sync.link_authorship import StoodFor


class OneEnvironment:
    if TYPE_CHECKING:
        # What Ardoq would be sent, answered by ``calls``: declared for the
        # type check alone and looked up on the mock each time, so a test
        # that replaces one on the mock or on the double is heard.
        def fetch_components(self, workspace_id: str) -> List[Dict[str, Any]]: ...

        def push_model_tree(self, nodes: List[ResourceNode], workspace_id: str) -> None: ...

        def delete_owned_components(
            self,
            workspace_id: str,
            names: Sequence[str],
            sources: Sequence[str],
            stood_for: Optional[Mapping[str, StoodFor]] = None,
        ) -> Dict[str, List[str]]: ...

        def rename_calm_components(
            self,
            workspace_id: str,
            nodes: Sequence[ResourceNode],
            components: Optional[Sequence[Dict[str, Any]]] = None,
            journal: Optional[RenameJournal] = None,
        ) -> List[Rename]: ...

        def settle_renames(self, workspace_id: str, journal: RenameJournal) -> None: ...

        def record_places(self) -> Sequence[str]: ...

        def mark_unread_components(
            self, workspace_id: str, names: Sequence[str], source: str, lines: Mapping[str, str]
        ) -> int: ...

        def reconcile_carried_orphans(
            self,
            workspace_id: str,
            keep_names: Collection[str],
            sources: Sequence[str],
            dependants: Sequence[str] = (),
            stood_for: Optional[Mapping[str, StoodFor]] = None,
        ) -> None: ...

    def __init__(self, calls: Optional[MagicMock] = None) -> None:
        self.calls: MagicMock = calls if calls is not None else MagicMock()

    def held_as_modelled(
        self, workspace_id: str, nodes: Sequence[ResourceNode]
    ) -> List[Dict[str, Any]]:
        return self.fetch_components(workspace_id)

    def stored_forms(
        self, names: Collection[str], workspace_id: Optional[str] = None
    ) -> Dict[str, Set[str]]:
        return {name: {name} for name in names}

    def __getattr__(self, name: str) -> Any:
        # Whatever else a run asks of its client is the mock's to answer.
        return getattr(self.calls, name)


def one_environment(calls: Optional[MagicMock] = None) -> ArdoqTarget:
    """A destination over ``calls``, as the protocol it must meet: the type
    check fails here when the double no longer implements it."""
    target: ArdoqTarget = OneEnvironment(calls)
    return target


def calls_of(target: object) -> MagicMock:
    """The mock behind the double a test put in a client's place; fails when
    ``target`` is not one."""
    if not isinstance(target, OneEnvironment):
        raise AssertionError(f"{target!r} is not a double of one environment")
    return target.calls
