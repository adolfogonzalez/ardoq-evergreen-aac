"""Scope-based authorisation for domain handlers."""

from typing import Annotated, Callable

from fastapi import Depends
from starlette.requests import Request

from ardoq_sync.api import SCOPE_ADMIN as SCOPE_ADMIN
from ardoq_sync.api import SCOPE_INTEL, SCOPE_READ
from ardoq_sync.api import SCOPE_OPERATE as SCOPE_OPERATE
from ardoq_sync.api.gateway.principal import Principal, request_principal
from ardoq_sync.api.problems import ApiProblem
from ardoq_sync.utils.logging import AuditLogger

_audit = AuditLogger("Authorization")


def ensure_scopes(request: Request, principal: Principal, *required: str) -> None:
    """Refuses, audited, a principal that lacks one of ``required``; for a handler
    whose need of a scope depends on what was asked for."""
    missing = sorted(set(required) - principal.scopes)
    if not missing:
        return
    _audit.log(
        "api.authorization.denied",
        client=principal.client_id,
        path=request.url.path,
        missing=",".join(missing),
    )
    raise ApiProblem(
        403,
        "insufficient-scope",
        "Insufficient scope",
        detail=f"Requires scope: {' '.join(missing)}.",
        headers={
            "WWW-Authenticate": f'Bearer error="insufficient_scope", scope="{" ".join(required)}"'
        },
    )


def require_scopes(*required: str) -> Callable[[Request], Principal]:
    def dependency(request: Request) -> Principal:
        principal = request_principal(request)
        if principal is None:
            raise ApiProblem(
                401,
                "unauthenticated",
                "Authentication required",
                headers={"WWW-Authenticate": "Bearer"},
            )
        ensure_scopes(request, principal, *required)
        return principal

    return dependency


def require_any_scope(*accepted: str) -> Callable[[Request], Principal]:
    """A principal that holds at least one of ``accepted``; the handler decides
    what each scope may read."""

    def dependency(request: Request) -> Principal:
        principal = request_principal(request)
        if principal is None:
            raise ApiProblem(
                401,
                "unauthenticated",
                "Authentication required",
                headers={"WWW-Authenticate": "Bearer"},
            )
        if not principal.scopes.intersection(accepted):
            ensure_scopes(request, principal, accepted[0])
        return principal

    return dependency


ReadPrincipal = Annotated[Principal, Depends(require_scopes(SCOPE_READ))]
OperatePrincipal = Annotated[Principal, Depends(require_scopes(SCOPE_OPERATE))]
AdminPrincipal = Annotated[Principal, Depends(require_scopes(SCOPE_ADMIN))]
IntelPrincipal = Annotated[Principal, Depends(require_scopes(SCOPE_INTEL))]
# One envelope, by its ID: intel.read reads any, sync.read only what it may.
EvidencePrincipal = Annotated[Principal, Depends(require_any_scope(SCOPE_INTEL, SCOPE_READ))]
