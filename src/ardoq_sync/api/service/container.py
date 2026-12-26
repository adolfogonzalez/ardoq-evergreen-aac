"""Per-application service dependencies, held on app.state."""

import asyncio
from dataclasses import dataclass, field
from typing import Any, Dict, Optional, Protocol, Tuple

from starlette.requests import Request

from ardoq_sync.api.core.expiring import ExpiringValues
from ardoq_sync.api.core.idempotency import IdempotencyStore
from ardoq_sync.api.core.jobs import JobStore, JobWorker
from ardoq_sync.api.core.querying import CursorCodec
from ardoq_sync.api.core.serving_switch import ServingSwitch
from ardoq_sync.api.problems import ApiProblem
from ardoq_sync.api.service.data import DataSource
from ardoq_sync.api.service.workspaces import WorkspacePolicy
from ardoq_sync.api.settings import ApiSettings
from ardoq_sync.publish_target import (
    API_PUBLISH_TARGET_SETTING,
    PUBLISHING_OFF_CODE,
    publishing_off,
    refusal,
)

# Shorter than a client keeps its copy: a sync that just started shows on the
# next poll but one at the latest.
MOBILE_BUILD_SECONDS = 5.0


class SyncEngine(Protocol):
    """The Databricks job that runs the engine; None in development."""

    def has_active_run(self) -> bool: ...

    def require_single_concurrency(self) -> None:
        """Raises unless the job allows exactly one active run."""
        ...


@dataclass
class ServiceContainer:
    settings: ApiSettings
    codec: CursorCodec
    jobs: JobStore
    worker: JobWorker
    data: DataSource
    idempotency: IdempotencyStore
    workspaces: WorkspacePolicy
    engine: Optional[SyncEngine] = None
    # Decides between the Lakebase copy and the SQL warehouse; None where the
    # warehouse, or seeded data, is the only store (ADR 0057).
    serving: Optional[ServingSwitch] = None
    # The web console overview last built, and when (``bff``). One build runs at a
    # time: readers that arrive during it await ``overview_in_flight``, and for a
    # short window after a failed build they are answered with ``overview_failure``
    # instead of each starting the four warehouse reads again.
    overview: Optional[Tuple[float, Dict[str, Any]]] = None
    overview_in_flight: Optional["asyncio.Future[Dict[str, Any]]"] = None
    overview_failure: Optional[Tuple[float, Exception]] = None
    # The mobile dashboard last built (``bff``); polls that arrive together share it.
    mobile: ExpiringValues = field(default_factory=lambda: ExpiringValues(MOBILE_BUILD_SECONDS, 1))


def container_of(request: Request) -> ServiceContainer:
    container = getattr(request.app.state, "container", None)
    if not isinstance(container, ServiceContainer):
        raise RuntimeError("Service container is not initialised.")
    return container


def require_ardoq(container: ServiceContainer, what: str) -> None:
    """409 ``ardoq-publishing-off`` where the deployment publishes to no Ardoq
    environment (ADR 0072): ``what`` is done in Ardoq, so no job is created
    for it and nothing is read for it."""
    if publishing_off(container.settings):
        raise ApiProblem(
            409,
            PUBLISHING_OFF_CODE,
            "This deployment publishes to no Ardoq environment",
            detail=refusal(what, API_PUBLISH_TARGET_SETTING),
        )
