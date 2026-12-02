"""Which Ardoq workspaces the API may operate on (ADR 0011).

The API holds no Ardoq credential, so it cannot list workspaces; settings name
them instead. Non-destructive operations (backups, archives, backup reads) need
the workspace in either list; destructive ones (purges, deletions, restores)
need it in the purgeable list.
"""

from dataclasses import dataclass
from typing import FrozenSet, Iterable

from ardoq_sync.api.problems import ApiProblem

SEEDED_WORKSPACE_IDS = ("ws-cloud-inventory", "ws-architecture")


@dataclass(frozen=True)
class WorkspacePolicy:
    operable: FrozenSet[str]
    destructible: FrozenSet[str]

    @classmethod
    def from_ids(
        cls, workspace_ids: Iterable[str], purgeable_ids: Iterable[str]
    ) -> "WorkspacePolicy":
        destructible = frozenset(purgeable_ids)
        return cls(operable=frozenset(workspace_ids) | destructible, destructible=destructible)

    @classmethod
    def seeded(cls) -> "WorkspacePolicy":
        """Development: the seeded workspaces, all destructible."""
        return cls.from_ids((), SEEDED_WORKSPACE_IDS)

    def allows(self, workspace_id: str, destructive: bool = False) -> bool:
        return workspace_id in (self.destructible if destructive else self.operable)

    def require(self, workspace_id: str, destructive: bool = False) -> None:
        """404, so a caller cannot tell an unknown workspace from one it may not touch."""
        if not self.allows(workspace_id, destructive):
            raise ApiProblem(
                404, "not-found", "workspace not found", detail=f"No workspace '{workspace_id}'."
            )
