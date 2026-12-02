"""The authenticated caller, as established by the gateway."""

from dataclasses import dataclass, field
from typing import FrozenSet, Optional

from starlette.requests import Request
from starlette.types import Scope

from ardoq_sync.utils.json_types import EMPTY_OBJECT


@dataclass(frozen=True)
class Principal:
    subject: str
    client_id: str
    scopes: FrozenSet[str] = field(default_factory=frozenset[str])

    @property
    def partition_key(self) -> str:
        """Stable per-caller key for rate limits and idempotency scoping."""
        return f"{self.client_id}:{self.subject}"


def principal_of(scope: Scope) -> Optional[Principal]:
    value = (scope.get("state") or EMPTY_OBJECT).get("principal")
    return value if isinstance(value, Principal) else None


def request_principal(request: Request) -> Optional[Principal]:
    return principal_of(request.scope)
