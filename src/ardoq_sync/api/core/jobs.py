"""Asynchronous jobs: lifecycle, stores, queue, background worker and cooperative cancellation.

Lifecycle: pending -> in_progress -> completed | failed, plus cancelled from
pending or in_progress. Terminal states never change.

``InMemoryJobStore`` and ``InMemoryJobQueue`` serve one process (development
and tests). ``RedisJobStore`` and ``RedisJobQueue`` (``redis_jobs.py``) keep
jobs across restarts and replicas: a worker claims a job under a lease it renews
while the handler runs, and a job whose lease lapses is resumed by another
replica. Handlers must therefore be safe to run again for the same job.

A worker changes a job only while it holds the job's lease: it passes its lease
token with every progress update and transition, and the store refuses one
whose token no longer holds the lease (``LeaseLost``). A worker whose lease
lapsed while it was blocked therefore cannot fail, complete or unlock a job
that another replica has since resumed.

A job holds every concurrency key it is created with until it ends; a second
job that names any of them is refused (``JobConflict``).
"""

import asyncio
import logging
import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import (
    Any,
    Awaitable,
    Callable,
    Dict,
    FrozenSet,
    List,
    Mapping,
    Optional,
    Protocol,
    Sequence,
    Tuple,
)

from pydantic import BaseModel, ConfigDict, Field

from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import sanitize_for_log

DEFAULT_LEASE_SECONDS = 60
RECOVERY_INTERVAL_SECONDS = 30.0
QUEUE_POLL_SECONDS = 5.0
TERMINAL_TRANSITION_BACKOFF_SECONDS: Tuple[float, ...] = (0.2, 0.5, 1.0, 2.0)


class JobStatus(str, Enum):
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


TERMINAL_STATUSES = frozenset({JobStatus.COMPLETED, JobStatus.FAILED, JobStatus.CANCELLED})
_TRANSITIONS: Mapping[JobStatus, FrozenSet[JobStatus]] = {
    JobStatus.PENDING: frozenset({JobStatus.IN_PROGRESS, JobStatus.FAILED, JobStatus.CANCELLED}),
    JobStatus.IN_PROGRESS: frozenset({JobStatus.COMPLETED, JobStatus.FAILED, JobStatus.CANCELLED}),
}


class JobProgress(BaseModel):
    model_config = ConfigDict(extra="forbid")

    percent: int = Field(0, ge=0, le=100)
    message: Optional[str] = None


class JobError(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str
    title: str
    detail: Optional[str] = None


class Job(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    type: str
    status: JobStatus
    requested_by: str
    request: Dict[str, Any]
    created_at: datetime
    updated_at: datetime
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    progress: JobProgress = Field(default_factory=lambda: JobProgress(percent=0))
    result: Optional[Dict[str, Any]] = None
    error: Optional[JobError] = None
    cancel_requested: bool = False
    concurrency_keys: Tuple[str, ...] = Field(default=(), exclude=True)

    @property
    def is_terminal(self) -> bool:
        return self.status in TERMINAL_STATUSES


class JobConflict(Exception):
    """An active job holds ``key``, one of the keys the new job asked for."""

    def __init__(self, existing_job_id: str, key: str = "") -> None:
        super().__init__(existing_job_id)
        self.existing_job_id = existing_job_id
        self.key = key


class InvalidTransition(Exception):
    pass


class JobCancelled(Exception):
    """Raised inside a handler to stop at a safe point after cancellation is requested."""


class JobFailed(Exception):
    """Raised by a handler to fail its job with a specific, client-safe error code."""

    def __init__(self, code: str, title: str, detail: Optional[str] = None) -> None:
        super().__init__(title)
        self.error = JobError(code=code, title=title, detail=detail)


class LeaseLost(Exception):
    """This worker no longer holds the job's lease; it must stop without changing it."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def new_job(
    job_type: str,
    request: Dict[str, Any],
    requested_by: str,
    concurrency_keys: Sequence[str] = (),
) -> Job:
    if isinstance(concurrency_keys, str):
        # A lone string would be taken as one key per character.
        raise TypeError("concurrency_keys must be a sequence of keys, not a string.")
    now = _now()
    return Job(
        id=f"job_{uuid.uuid4().hex}",
        type=job_type,
        status=JobStatus.PENDING,
        requested_by=requested_by,
        request=request,
        created_at=now,
        updated_at=now,
        concurrency_keys=tuple(concurrency_keys),
    )


def apply_transition(job: Job, status: JobStatus, **changes: Any) -> Job:
    """The job after moving to ``status``; raises InvalidTransition for an illegal move."""
    if status not in _TRANSITIONS.get(job.status, frozenset()):
        raise InvalidTransition(f"{job.status.value} -> {status.value}")
    now = _now()
    updates: Dict[str, Any] = {"status": status, "updated_at": now, **changes}
    if status is JobStatus.IN_PROGRESS:
        updates["started_at"] = now
    if status in TERMINAL_STATUSES:
        updates["completed_at"] = now
    return job.model_copy(update=updates)


def apply_cancel_request(job: Job) -> Job:
    """Cancels a pending job outright; flags an in-progress job for its handler."""
    if job.is_terminal:
        raise InvalidTransition(f"{job.status.value} is terminal")
    flagged = job.model_copy(update={"cancel_requested": True, "updated_at": _now()})
    if job.status is JobStatus.PENDING:
        return apply_transition(flagged, JobStatus.CANCELLED)
    return flagged


class JobStore(Protocol):
    @property
    def queues_on_create(self) -> bool:
        """Whether ``create`` also queues the job, in the same step as storing it."""
        ...

    async def create(
        self,
        job_type: str,
        request: Dict[str, Any],
        requested_by: str,
        concurrency_keys: Sequence[str] = (),
    ) -> Job:
        """A new pending job holding ``concurrency_keys``, checked and taken in one
        step; JobConflict names the first key an active job already holds."""
        ...

    async def get(self, job_id: str) -> Optional[Job]: ...

    async def all(self) -> List[Job]: ...

    async def active(self) -> List[Job]: ...

    async def transition(
        self, job_id: str, status: JobStatus, *, owner: Optional[str] = None, **changes: Any
    ) -> Job:
        """Moves the job to ``status``. With ``owner``, a worker's lease token, raises
        LeaseLost unless that token still holds the job's lease."""
        ...

    async def update_progress(
        self, job_id: str, percent: int, message: Optional[str], owner: Optional[str] = None
    ) -> None:
        """Records progress; with ``owner``, only while that token holds the lease."""
        ...

    async def request_cancel(self, job_id: str) -> Job: ...

    async def is_cancel_requested(self, job_id: str) -> bool: ...

    async def claim(self, job_id: str, owner: str, lease_seconds: int) -> Optional[Job]:
        """The job, now in progress and leased to ``owner``; None if it is not claimable."""
        ...

    async def renew(self, job_id: str, owner: str, lease_seconds: int) -> bool:
        """Extends the lease; False when ``owner`` no longer holds it."""
        ...

    async def release_lease(self, job_id: str, owner: str) -> None:
        """Gives up the lease ``owner`` holds, so another worker may resume the job now."""
        ...

    async def orphans(self) -> List[str]:
        """Jobs that need a worker: queued too long, or in progress with a lapsed lease."""
        ...


class JobQueue(Protocol):
    async def put(self, job_id: str) -> None: ...

    async def get(self) -> Optional[str]:
        """The next job ID, or None when none arrived within the poll interval."""
        ...

    def task_done(self) -> None: ...


MAX_KEPT_TERMINAL_JOBS = 1_000


class InMemoryJobStore:
    # The worker's queue is separate; JobWorker.queue_created queues the job.
    queues_on_create = False

    def __init__(self) -> None:
        self._jobs: Dict[str, Job] = {}
        self._active: Dict[str, str] = {}
        self._lock = asyncio.Lock()

    async def create(
        self,
        job_type: str,
        request: Dict[str, Any],
        requested_by: str,
        concurrency_keys: Sequence[str] = (),
    ) -> Job:
        async with self._lock:
            for key in concurrency_keys:
                if key in self._active:
                    raise JobConflict(self._active[key], key)
            job = new_job(job_type, request, requested_by, concurrency_keys)
            self._jobs[job.id] = job
            for key in concurrency_keys:
                self._active[key] = job.id
            return job.model_copy(deep=True)

    async def get(self, job_id: str) -> Optional[Job]:
        async with self._lock:
            job = self._jobs.get(job_id)
            return job.model_copy(deep=True) if job else None

    async def all(self) -> List[Job]:
        async with self._lock:
            return [job.model_copy(deep=True) for job in self._jobs.values()]

    async def active(self) -> List[Job]:
        async with self._lock:
            return [job.model_copy(deep=True) for job in self._jobs.values() if not job.is_terminal]

    async def transition(
        self, job_id: str, status: JobStatus, *, owner: Optional[str] = None, **changes: Any
    ) -> Job:
        # One process hands each job to one worker; there is no lease for ``owner`` to hold.
        async with self._lock:
            return self._store_locked(apply_transition(self._jobs[job_id], status, **changes))

    def _store_locked(self, job: Job) -> Job:
        self._jobs[job.id] = job
        if job.is_terminal:
            for key in job.concurrency_keys:
                if self._active.get(key) == job.id:
                    del self._active[key]
            self._forget_oldest_terminal_locked()
        return job.model_copy(deep=True)

    def _forget_oldest_terminal_locked(self) -> None:
        """Keeps at most MAX_KEPT_TERMINAL_JOBS finished jobs, as Redis lists at most
        that many: a long-lived replica must not hold every job it ever ran."""
        terminal = [j for j in self._jobs.values() if j.is_terminal]
        excess = len(terminal) - MAX_KEPT_TERMINAL_JOBS
        if excess > 0:
            for old in sorted(terminal, key=lambda j: (j.updated_at, j.id))[:excess]:
                del self._jobs[old.id]

    async def update_progress(
        self, job_id: str, percent: int, message: Optional[str], owner: Optional[str] = None
    ) -> None:
        async with self._lock:
            job = self._jobs[job_id]
            if job.status is JobStatus.IN_PROGRESS:
                self._jobs[job_id] = job.model_copy(
                    update={
                        "progress": JobProgress(percent=percent, message=message),
                        "updated_at": _now(),
                    }
                )

    async def request_cancel(self, job_id: str) -> Job:
        # One critical section: the worker cannot start the job between the
        # check and the cancellation.
        async with self._lock:
            return self._store_locked(apply_cancel_request(self._jobs[job_id]))

    async def is_cancel_requested(self, job_id: str) -> bool:
        async with self._lock:
            return self._jobs[job_id].cancel_requested

    async def claim(self, job_id: str, owner: str, lease_seconds: int) -> Optional[Job]:
        # One process: the queue hands each job to one worker, so no lease is needed.
        async with self._lock:
            job = self._jobs.get(job_id)
            if job is None or job.status is not JobStatus.PENDING:
                return None
            return self._store_locked(apply_transition(job, JobStatus.IN_PROGRESS))

    async def renew(self, job_id: str, owner: str, lease_seconds: int) -> bool:
        return True

    async def release_lease(self, job_id: str, owner: str) -> None:
        return None

    async def orphans(self) -> List[str]:
        return []


class InMemoryJobQueue:
    def __init__(self) -> None:
        self._queue: "asyncio.Queue[str]" = asyncio.Queue()

    async def put(self, job_id: str) -> None:
        self._queue.put_nowait(job_id)

    async def get(self) -> Optional[str]:
        return await self._queue.get()

    def task_done(self) -> None:
        self._queue.task_done()

    async def join(self) -> None:
        await self._queue.join()


class JobContext:
    """What a handler may do: report progress, keep its lease and honour cancellation."""

    def __init__(
        self,
        store: JobStore,
        job_id: str,
        owner: str = "",
        lease_seconds: int = DEFAULT_LEASE_SECONDS,
    ) -> None:
        self._store = store
        self.job_id = job_id
        self._owner = owner
        self._lease_seconds = lease_seconds

    async def heartbeat(self) -> None:
        if not await self._store.renew(self.job_id, self._owner, self._lease_seconds):
            raise LeaseLost(self.job_id)

    async def progress(self, percent: int, message: str) -> None:
        await self.heartbeat()
        await self._store.update_progress(self.job_id, percent, message, owner=self._owner)

    async def cancel_requested(self) -> bool:
        return await self._store.is_cancel_requested(self.job_id)

    async def raise_if_cancelled(self) -> None:
        if await self.cancel_requested():
            raise JobCancelled()


JobHandler = Callable[[Job, JobContext], Awaitable[Dict[str, Any]]]


class JobWorker:
    def __init__(
        self,
        store: JobStore,
        handlers: Mapping[str, JobHandler],
        concurrency: int = 2,
        queue: Optional[JobQueue] = None,
        lease_seconds: int = DEFAULT_LEASE_SECONDS,
        recovery_interval_seconds: float = RECOVERY_INTERVAL_SECONDS,
        terminal_backoff_seconds: Optional[Sequence[float]] = None,
    ) -> None:
        self._store = store
        self._handlers = dict(handlers)
        self._concurrency = concurrency
        self._queue: JobQueue = queue if queue is not None else InMemoryJobQueue()
        self._lease_seconds = lease_seconds
        self._recovery_interval = recovery_interval_seconds
        self._terminal_backoff: Tuple[float, ...] = tuple(
            TERMINAL_TRANSITION_BACKOFF_SECONDS
            if terminal_backoff_seconds is None
            else terminal_backoff_seconds
        )
        self._owner = f"worker_{uuid.uuid4().hex}"
        self._worker_tasks: List["asyncio.Task[None]"] = []
        self._recovery_task: Optional["asyncio.Task[None]"] = None
        self._tasks: List["asyncio.Task[None]"] = []
        self._log = logging.getLogger(f"{__name__}.JobWorker")
        self._audit = AuditLogger("JobWorker")

    @property
    def is_running(self) -> bool:
        """True while every consumer worker task and the recovery task are alive."""
        return (
            bool(self._worker_tasks)
            and all(not task.done() for task in self._worker_tasks)
            and self._recovery_task is not None
            and not self._recovery_task.done()
        )

    def start(self) -> None:
        self._worker_tasks = [
            asyncio.create_task(self._run(), name=f"job-worker-{index}")
            for index in range(self._concurrency)
        ]
        self._recovery_task = asyncio.create_task(self._recover(), name="job-recovery")
        self._tasks = [*self._worker_tasks, self._recovery_task]

    async def stop(self) -> None:
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()
        self._worker_tasks.clear()
        self._recovery_task = None

    async def queue_created(self, job: Job) -> None:
        """Queues a job the store just created, unless the store queued it with the
        job, so each job is queued once."""
        if not self._store.queues_on_create:
            await self._queue.put(job.id)

    async def _run(self) -> None:
        while True:
            try:
                job_id = await self._queue.get()
            except asyncio.CancelledError:
                raise
            except Exception as e:
                self._log.error("Job queue poll failed: %s", sanitize_for_log(e))
                await asyncio.sleep(1.0)
                continue
            if job_id is None:
                continue
            try:
                await self._process(job_id)
            except Exception as e:
                self._log.error(
                    "Worker failed processing job %s: %s",
                    job_id,
                    sanitize_for_log(e),
                    exc_info=True,
                )
            finally:
                self._queue.task_done()

    async def _recover(self) -> None:
        """Re-queues jobs whose worker vanished; the claim lets only one replica take each."""
        while True:
            await asyncio.sleep(self._recovery_interval)
            try:
                for job_id in await self._store.orphans():
                    self._log.warning("Re-queuing orphaned job %s.", job_id)
                    await self._queue.put(job_id)
            except Exception as e:
                self._log.error("Job recovery sweep failed: %s", sanitize_for_log(e))

    async def _run_leased(self, handler: JobHandler, job: Job, context: JobContext) -> Any:
        """Runs ``handler`` while renewing its lease, so slow polls cannot let it lapse."""
        task = asyncio.ensure_future(handler(job, context))
        keeper = asyncio.create_task(self._keep_lease(context, task))
        try:
            return await task
        except asyncio.CancelledError:
            current = asyncio.current_task()
            stopping = current is not None and current.cancelling() > 0
            if not stopping and keeper.done() and not keeper.cancelled() and keeper.result():
                raise LeaseLost(job.id) from None
            raise
        finally:
            keeper.cancel()
            await asyncio.gather(keeper, return_exceptions=True)

    async def _keep_lease(self, context: JobContext, task: "asyncio.Future[Any]") -> bool:
        """Renews every third of the lease; True after cancelling ``task`` on a lost lease."""
        while True:
            await asyncio.sleep(self._lease_seconds / 3)
            try:
                await context.heartbeat()
            except LeaseLost:
                task.cancel()
                return True
            except Exception as e:
                # A missed renewal is retried; two more fit before the lease lapses.
                self._log.warning(
                    "Could not renew the lease on job %s: %s", context.job_id, sanitize_for_log(e)
                )

    async def _process(self, job_id: str) -> None:
        job = await self._store.get(job_id)
        if job is None or job.is_terminal:
            return
        # A token per claim: two tasks of one worker must not share a lease either.
        owner = f"{self._owner}:{uuid.uuid4().hex}"
        claimed = await self._store.claim(job_id, owner, self._lease_seconds)
        if claimed is None:
            return
        try:
            await self._run_claimed(claimed, owner)
        except LeaseLost:
            self._log.warning("Lost the lease on job %s; another replica resumes it.", job_id)
        except asyncio.CancelledError:
            # Shutting down: another replica may resume the job at once, instead of
            # once the lease lapses.
            try:
                await asyncio.shield(self._store.release_lease(job_id, owner))
            except Exception as e:
                self._log.warning(
                    "Could not release the lease on job %s: %s", job_id, sanitize_for_log(e)
                )
            raise

    async def _transition_terminal(
        self, job_id: str, status: JobStatus, *, owner: str, **changes: Any
    ) -> None:
        """Persists a terminal transition while renewing the lease, retrying transient
        store errors so a brief store hiccup does not leave a finished job active."""

        async def write() -> Job:
            attempts = len(self._terminal_backoff) + 1
            for attempt in range(attempts):
                try:
                    return await self._store.transition(job_id, status, owner=owner, **changes)
                except LeaseLost:
                    raise
                except Exception as error:
                    if attempt == attempts - 1:
                        raise
                    self._log.warning(
                        "Retrying terminal %s transition for job %s: %s",
                        status.value,
                        job_id,
                        sanitize_for_log(error),
                    )
                    await asyncio.sleep(self._terminal_backoff[attempt])
            raise RuntimeError("Unreachable terminal transition retry state.")

        context = JobContext(self._store, job_id, owner, self._lease_seconds)
        task = asyncio.ensure_future(write())
        keeper = asyncio.create_task(self._keep_lease(context, task))
        try:
            await task
        except asyncio.CancelledError:
            current = asyncio.current_task()
            stopping = current is not None and current.cancelling() > 0
            if not stopping and keeper.done() and not keeper.cancelled() and keeper.result():
                raise LeaseLost(job_id) from None
            raise
        finally:
            keeper.cancel()
            await asyncio.gather(keeper, return_exceptions=True)

    async def _run_claimed(self, job: Job, owner: str) -> None:
        """Runs the handler and records the outcome, all under the lease ``owner`` holds.

        Every transition names ``owner``, so a lease that lapsed along the way raises
        LeaseLost here instead of ending a job another replica has resumed.
        """
        handler = self._handlers.get(job.type)
        if handler is None:
            # Claimed first, so a job another replica is running is left alone, and
            # one that was already in progress is failed too instead of staying
            # active, and holding its concurrency keys, for good.
            await self._transition_terminal(
                job.id,
                JobStatus.FAILED,
                owner=owner,
                error=JobError(code="unsupported-job-type", title="No handler for this job type"),
            )
            self._audit.log("job.failed", job_id=job.id, type=job.type, code="unsupported-job-type")
            return

        self._log.info("Started job %s (%s).", job.id, job.type)
        context = JobContext(self._store, job.id, owner, self._lease_seconds)
        try:
            result = await self._run_leased(handler, job, context)
        except LeaseLost:
            raise
        except JobCancelled:
            await self._transition_terminal(job.id, JobStatus.CANCELLED, owner=owner)
            self._audit.log("job.cancelled", job_id=job.id, type=job.type)
            return
        except JobFailed as e:
            self._log.error("Job %s failed: %s", job.id, e.error.code)
            await self._transition_terminal(job.id, JobStatus.FAILED, owner=owner, error=e.error)
            self._audit.log("job.failed", job_id=job.id, type=job.type, code=e.error.code)
            return
        except Exception as e:
            self._log.error("Job %s failed: %s", job.id, sanitize_for_log(e), exc_info=True)
            await self._transition_terminal(
                job.id,
                JobStatus.FAILED,
                owner=owner,
                # The API never returns exception text; the log above holds it.
                error=JobError(
                    code="job-failed",
                    title="The job failed",
                    detail="The service log holds the cause, under this job's ID.",
                ),
            )
            self._audit.log("job.failed", job_id=job.id, type=job.type)
            return
        await self._transition_terminal(
            job.id,
            JobStatus.COMPLETED,
            owner=owner,
            result=result,
            progress=JobProgress(percent=100, message="Completed"),
        )
        self._audit.log("job.completed", job_id=job.id, type=job.type)
