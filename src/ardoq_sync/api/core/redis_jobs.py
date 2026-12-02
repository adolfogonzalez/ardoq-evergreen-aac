"""Durable job store and queue in Redis, shared by every API replica.

Each job is one JSON value. Changes use optimistic transactions (WATCH, then
MULTI/EXEC) and the same transition rules as the in-memory store, so two
replicas can never both move a job. A worker owns a running job through a
lease key that ``JobWorker`` renews while the handler runs; when the lease
lapses, the recovery sweep re-queues the job and the first replica to claim it
resumes the handler. A change that names a lease token is applied only while
that token holds the lease, so the worker that lost it cannot end the job or
free its locks under the replica that resumed it.

A new job is stored, locked and queued in one transaction, so a replica that
stops right after creating it cannot leave it locked but never queued. Active
jobs are kept in a set of their own: the recovery sweep reads that set, not the
bounded index the job list is served from.

Terminal jobs expire after the retention period; the index of job IDs is
pruned to the same window. A job that is not terminal, and the locks it holds,
expire ``ACTIVE_TTL_SECONDS`` after its last change, so nothing can hold a lock
for good.
"""

import asyncio
import json
import logging
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Dict, List, Optional, Sequence, TypeVar

from pydantic import ValidationError as ModelError
from redis.exceptions import WatchError

from ardoq_sync.api.core.jobs import (
    QUEUE_POLL_SECONDS,
    Job,
    JobConflict,
    JobProgress,
    JobStatus,
    LeaseLost,
    apply_cancel_request,
    apply_transition,
    new_job,
)
from ardoq_sync.api.problems import ApiProblem

PREFIX = "ardoq-sync:jobs:"
INDEX_KEY = PREFIX + "index"
QUEUE_KEY = PREFIX + "queue"
# IDs of the jobs that are not terminal; what the recovery sweep reads.
ACTIVE_SET_KEY = PREFIX + "active-jobs"
DEFAULT_RETENTION_SECONDS = 30 * 86_400
# Renewed on every change to an active job. Far longer than any run, so it only
# ever frees what every replica has stopped looking after.
ACTIVE_TTL_SECONDS = 7 * 86_400
MAX_LISTED_JOBS = 1_000
# More jobs than this are parsed in a worker thread.
PARSE_INLINE_JOBS = 50
ORPHAN_AFTER_SECONDS = 60
MAX_TRANSACTION_ATTEMPTS = 20

T = TypeVar("T")
_log = logging.getLogger(__name__)


def _text(value: Any) -> str:
    return value.decode("utf-8") if isinstance(value, bytes) else str(value)


def _job_key(job_id: str) -> str:
    return f"{PREFIX}job:{job_id}"


def _lease_key(job_id: str) -> str:
    return f"{PREFIX}lease:{job_id}"


def _active_key(concurrency_key: str) -> str:
    return f"{PREFIX}active:{concurrency_key}"


def _dump(job: Job) -> str:
    # concurrency_keys is excluded from API output, so it is stored beside the job.
    return json.dumps(
        {"job": job.model_dump(mode="json"), "concurrency_keys": list(job.concurrency_keys)},
        separators=(",", ":"),
    )


def _load(raw: Any) -> Job:
    data = json.loads(raw)
    job = Job.model_validate(data["job"])
    keys = data.get("concurrency_keys")
    if keys is None:
        # A record that holds a single "concurrency_key" holds that one key.
        keys = [data["concurrency_key"]] if data.get("concurrency_key") else []
    return job.model_copy(update={"concurrency_keys": tuple(keys)})


def _readable(job_id: str, raw: Any) -> Optional[Job]:
    """The stored job, or None for one written in a shape this release cannot read:
    one such record must not stop the listing or the recovery sweep of every other."""
    try:
        return _load(raw)
    except (ValueError, KeyError, TypeError, ModelError) as e:
        _log.error("Job %s in Redis is unreadable and is skipped: %s", job_id, type(e).__name__)
        return None


class RedisJobStore:
    # create queues the job in its own transaction.
    queues_on_create = True

    def __init__(
        self,
        redis: Any,
        retention_seconds: int = DEFAULT_RETENTION_SECONDS,
        orphan_after_seconds: int = ORPHAN_AFTER_SECONDS,
        active_ttl_seconds: int = ACTIVE_TTL_SECONDS,
    ) -> None:
        self._redis = redis
        self._retention = retention_seconds
        self._orphan_after = orphan_after_seconds
        self._active_ttl = active_ttl_seconds

    async def _transaction(self, keys: List[str], body: Callable[[Any], Awaitable[T]]) -> T:
        """Runs ``body`` with ``keys`` watched, retrying when another client changed them."""
        for _ in range(MAX_TRANSACTION_ATTEMPTS):
            async with self._redis.pipeline(transaction=True) as pipe:
                try:
                    if keys:
                        await pipe.watch(*keys)
                    return await body(pipe)
                except WatchError:
                    continue
        raise ApiProblem(503, "job-store-busy", "Service busy", headers={"Retry-After": "1"})

    async def create(
        self,
        job_type: str,
        request: Dict[str, Any],
        requested_by: str,
        concurrency_keys: Sequence[str] = (),
    ) -> Job:
        job = new_job(job_type, request, requested_by, concurrency_keys)
        locks = [_active_key(key) for key in job.concurrency_keys]

        async def body(pipe: Any) -> Job:
            for key, lock in zip(job.concurrency_keys, locks, strict=True):
                holder = await pipe.get(lock)
                if holder is not None:
                    holder_id = _text(holder)
                    raw = await pipe.get(_job_key(holder_id))
                    # A missing, unreadable or finished holder is a stale guard; replace it.
                    holder_job = _readable(holder_id, raw) if raw is not None else None
                    if holder_job is not None and not holder_job.is_terminal:
                        raise JobConflict(holder_id, key)
            pipe.multi()
            pipe.set(_job_key(job.id), _dump(job), ex=self._active_ttl)
            pipe.zadd(INDEX_KEY, {job.id: job.created_at.timestamp()})
            pipe.sadd(ACTIVE_SET_KEY, job.id)
            for lock in locks:
                pipe.set(lock, job.id, ex=self._active_ttl)
            # Queued with the job: a replica that stops after this transaction leaves
            # a job a worker will find, not one that only holds its locks.
            pipe.rpush(QUEUE_KEY, job.id)
            await pipe.execute()
            return job

        return await self._transaction(locks, body)

    async def get(self, job_id: str) -> Optional[Job]:
        raw = await self._redis.get(_job_key(job_id))
        return _readable(job_id, raw) if raw is not None else None

    def _retention_cutoff(self) -> float:
        return datetime.now(timezone.utc).timestamp() - self._retention

    async def _recent_ids(self) -> List[str]:
        """The newest jobs still within the retention, read without a write: the
        index is pruned by ``prune``, on the recovery sweep, not on every listing."""
        ids = await self._redis.zrevrangebyscore(
            INDEX_KEY, "+inf", self._retention_cutoff(), start=0, num=MAX_LISTED_JOBS
        )
        return [_text(job_id) for job_id in ids]

    async def prune(self) -> None:
        """Drops from the index the jobs older than the retention."""
        await self._redis.zremrangebyscore(INDEX_KEY, "-inf", self._retention_cutoff())

    @staticmethod
    def _parsed(ids: Sequence[str], values: Sequence[Any]) -> List[Job]:
        found = (
            _readable(job_id, raw)
            for job_id, raw in zip(ids, values, strict=True)
            if raw is not None
        )
        return [job for job in found if job is not None]

    async def _read(self, ids: List[str]) -> List[Job]:
        """The jobs of ``ids`` that can be read. A long list is parsed in a worker
        thread: validating a thousand jobs on the event loop held every request."""
        if not ids:
            return []
        values = await self._redis.mget([_job_key(job_id) for job_id in ids])
        if len(ids) <= PARSE_INLINE_JOBS:
            return self._parsed(ids, values)
        return await asyncio.to_thread(self._parsed, ids, values)

    async def all(self) -> List[Job]:
        return await self._read(await self._recent_ids())

    async def active(self) -> List[Job]:
        ids = sorted(_text(job_id) for job_id in await self._redis.smembers(ACTIVE_SET_KEY))
        return [job for job in await self._read(ids) if not job.is_terminal]

    async def _modify(
        self, job_id: str, change: Callable[[Job], Optional[Job]], owner: Optional[str] = None
    ) -> Job:
        """Applies ``change`` atomically; it returns the new job, or None for no change.

        With ``owner`` the change is a worker's, and is applied only while that lease
        token holds the job's lease; otherwise LeaseLost is raised and nothing is
        written. The lease is watched, so a claim by another replica between this
        check and the write restarts the transaction.
        """

        async def body(pipe: Any) -> Job:
            raw = await pipe.get(_job_key(job_id))
            if raw is None:
                raise KeyError(job_id)
            if owner is not None:
                holder = await pipe.get(_lease_key(job_id))
                if holder is None or _text(holder) != owner:
                    raise LeaseLost(job_id)
            current = _readable(job_id, raw)
            if current is None:
                raise KeyError(job_id)
            updated = change(current)
            if updated is None:
                return current
            locks = [_active_key(key) for key in updated.concurrency_keys]
            if locks:
                await pipe.watch(*locks)
            held = [lock for lock in locks if _text(await pipe.get(lock) or b"") == job_id]
            pipe.multi()
            if updated.is_terminal:
                pipe.set(_job_key(job_id), _dump(updated), ex=self._retention)
                pipe.srem(ACTIVE_SET_KEY, job_id)
                pipe.delete(_lease_key(job_id), *held)
            else:
                pipe.set(_job_key(job_id), _dump(updated), ex=self._active_ttl)
                for lock in held:
                    pipe.expire(lock, self._active_ttl)
            await pipe.execute()
            return updated

        return await self._transaction([_job_key(job_id), _lease_key(job_id)], body)

    async def transition(
        self, job_id: str, status: JobStatus, *, owner: Optional[str] = None, **changes: Any
    ) -> Job:
        return await self._modify(
            job_id, lambda job: apply_transition(job, status, **changes), owner
        )

    async def update_progress(
        self, job_id: str, percent: int, message: Optional[str], owner: Optional[str] = None
    ) -> None:
        def change(job: Job) -> Optional[Job]:
            if job.status is not JobStatus.IN_PROGRESS:
                return None
            return job.model_copy(
                update={
                    "progress": JobProgress(percent=percent, message=message),
                    "updated_at": datetime.now(timezone.utc),
                }
            )

        await self._modify(job_id, change, owner)

    async def request_cancel(self, job_id: str) -> Job:
        return await self._modify(job_id, apply_cancel_request)

    async def is_cancel_requested(self, job_id: str) -> bool:
        job = await self.get(job_id)
        if job is None:
            raise KeyError(job_id)
        return job.cancel_requested

    async def claim(self, job_id: str, owner: str, lease_seconds: int) -> Optional[Job]:
        async def body(pipe: Any) -> Optional[Job]:
            raw = await pipe.get(_job_key(job_id))
            if raw is None:
                return None
            job = _readable(job_id, raw)
            if job is None:
                return None
            if job.status is JobStatus.PENDING:
                job = apply_transition(job, JobStatus.IN_PROGRESS)
                pipe.multi()
                pipe.set(_job_key(job_id), _dump(job), ex=self._active_ttl)
            elif job.status is JobStatus.IN_PROGRESS:
                holder = await pipe.get(_lease_key(job_id))
                if holder is not None and _text(holder) != owner:
                    return None
                pipe.multi()
            else:
                return None
            pipe.set(_lease_key(job_id), owner, px=lease_seconds * 1000)
            await pipe.execute()
            return job

        return await self._transaction([_job_key(job_id), _lease_key(job_id)], body)

    async def renew(self, job_id: str, owner: str, lease_seconds: int) -> bool:
        async def body(pipe: Any) -> bool:
            holder = await pipe.get(_lease_key(job_id))
            if holder is None or _text(holder) != owner:
                return False
            pipe.multi()
            pipe.set(_lease_key(job_id), owner, px=lease_seconds * 1000)
            await pipe.execute()
            return True

        return await self._transaction([_lease_key(job_id)], body)

    async def release_lease(self, job_id: str, owner: str) -> None:
        async def body(pipe: Any) -> None:
            holder = await pipe.get(_lease_key(job_id))
            if holder is None or _text(holder) != owner:
                return None
            pipe.multi()
            pipe.delete(_lease_key(job_id))
            await pipe.execute()
            return None

        await self._transaction([_lease_key(job_id)], body)

    async def orphans(self) -> List[str]:
        """Active jobs no worker is looking after, from the set of active jobs.

        An ID whose job has expired, or has ended without leaving the set, is
        dropped from it here, and the index of recent jobs is pruned: the recovery
        sweep is the one place that runs on a timer.
        """
        await self.prune()
        ids = sorted(_text(job_id) for job_id in await self._redis.smembers(ACTIVE_SET_KEY))
        if not ids:
            return []
        values = await self._redis.mget([_job_key(job_id) for job_id in ids])
        now = datetime.now(timezone.utc)
        orphaned: List[str] = []
        finished: List[str] = []
        leased: List[str] = []
        for job_id, raw in zip(ids, values, strict=True):
            # An unreadable job can never be resumed: it leaves the active set, and
            # its locks expire with their active TTL.
            job = _readable(job_id, raw) if raw is not None else None
            if job is None or job.is_terminal:
                finished.append(job_id)
            elif job.status is JobStatus.PENDING:
                if (now - job.created_at).total_seconds() >= self._orphan_after:
                    orphaned.append(job_id)
            else:
                leased.append(job_id)
        if leased:
            # One round trip for every lease, not one a job.
            pipe = self._redis.pipeline(transaction=False)
            for job_id in leased:
                pipe.exists(_lease_key(job_id))
            held = await pipe.execute()
            orphaned += [job_id for job_id, alive in zip(leased, held, strict=True) if not alive]
            orphaned.sort()
        if finished:
            await self._redis.srem(ACTIVE_SET_KEY, *finished)
        return orphaned

    async def ping(self) -> None:
        await self._redis.ping()


class RedisJobQueue:
    """A Redis list of job IDs; a job ID is queued at most once at a time."""

    def __init__(self, redis: Any, poll_seconds: float = QUEUE_POLL_SECONDS) -> None:
        self._redis = redis
        self._poll_seconds = poll_seconds

    async def put(self, job_id: str) -> None:
        async with self._redis.pipeline(transaction=True) as pipe:
            pipe.lrem(QUEUE_KEY, 0, job_id)
            pipe.rpush(QUEUE_KEY, job_id)
            await pipe.execute()

    async def get(self) -> Optional[str]:
        item = await self._redis.blpop([QUEUE_KEY], timeout=self._poll_seconds)
        return _text(item[1]) if item else None

    def task_done(self) -> None:
        """Redis removes the ID on pop; nothing to acknowledge."""
