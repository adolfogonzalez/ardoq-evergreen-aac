"""Job handlers: production handlers that run the sync job in Databricks, and stand-ins.

Production (ADR 0009, ADR 0011): each API job triggers one run of the
Databricks job that runs ``ardoq-sync --operation``, then follows it to the end. The job ID is the
run's idempotency token, so a replica that resumes the job reattaches to the
same run. A cancellation stops a run that has not started; a started run is
left to finish, because interrupting a purge or a push midway is worse than
completing it.

Development and tests use ``build_handlers``: stand-ins with the same progress
and cancellation behaviour that call nothing.
"""

import asyncio
import logging
from functools import partial
from typing import Any, Awaitable, Callable, Dict, List, Mapping, Optional, Tuple, TypeVar

from redis.exceptions import RedisError

from ardoq_sync.api.core.jobs import Job, JobCancelled, JobContext, JobFailed, JobHandler
from ardoq_sync.api.problems import ApiProblem
from ardoq_sync.api.service import source_catalog
from ardoq_sync.store.databricks_jobs import DatabricksJobsClient, RunState
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.security import sanitize_for_log

T = TypeVar("T")

JOB_SYNC_RUN = "sync_run"
JOB_SOURCE_RESYNC = "source_resync"
JOB_WORKSPACE_PURGE = "workspace_purge"
JOB_WORKSPACE_DELETION = "workspace_deletion"
JOB_WORKSPACE_ARCHIVE = "workspace_archive"
JOB_WORKSPACE_BACKUP = "workspace_backup"
JOB_WORKSPACE_RESTORE = "workspace_restore"
JOB_IRIUSRISK_MIGRATION = "iriusrisk_migration"
JOB_INTEL_ENRICHMENT = "intel_enrichment"

# API job type -> `ardoq-sync --operation` (ADR 0009, ADR 0011).
OPERATIONS: Mapping[str, str] = {
    JOB_SYNC_RUN: "sync",
    JOB_SOURCE_RESYNC: "resync",
    JOB_WORKSPACE_PURGE: "purge",
    JOB_WORKSPACE_DELETION: "delete",
    JOB_WORKSPACE_ARCHIVE: "archive",
    JOB_WORKSPACE_BACKUP: "backup",
    JOB_WORKSPACE_RESTORE: "restore",
    JOB_IRIUSRISK_MIGRATION: "iriusrisk_migrate",
    JOB_INTEL_ENRICHMENT: "intel_enrich",
}
CONFIRMED_JOB_TYPES = frozenset(
    {JOB_WORKSPACE_PURGE, JOB_WORKSPACE_DELETION, JOB_WORKSPACE_RESTORE}
)
# Request fields echoed in a completed job's result.
RESULT_FIELDS = ("source_ids", "workspace_id", "kind", "target", "environment", "providers")
JOB_PARAMETER_NAMES = (
    "operation",
    "sources",
    "workspace_id",
    "confirm",
    "backup_kind",
    "target",
    "providers",
    "environment",
    "request_id",
)
DEFAULT_POLL_SECONDS = 15.0
# Polls in a row that may fail before a job following a started run fails: the run
# keeps changing Ardoq, so failing the job early would release its locks under it.
MAX_CONSECUTIVE_POLL_FAILURES = 10
PROGRESS_QUEUED = 5
PROGRESS_RUNNING = 50

logger = logging.getLogger(__name__)


def _engine_source_names(source_ids: List[str]) -> str:
    names: List[str] = []
    for source_id in source_ids:
        source = source_catalog.by_id(source_id)
        if source is None:
            raise JobFailed("unknown-source", "Unknown source", detail=source_id[:64])
        names.append(source["source_name"])
    return ",".join(sorted(names))


def request_echo(job: Job) -> Dict[str, Any]:
    """The request fields a completed job reports, with ``source_ids`` as ``sources``."""
    return {
        "sources" if name == "source_ids" else name: job.request[name]
        for name in RESULT_FIELDS
        if job.request.get(name) is not None
    }


def job_parameters(job: Job) -> Dict[str, str]:
    """The Databricks job parameters for an API job; every parameter is always sent."""
    operation = OPERATIONS.get(job.type)
    if operation is None:
        raise JobFailed("unsupported-job-type", "No handler for this job type")
    parameters: Dict[str, str] = dict.fromkeys(JOB_PARAMETER_NAMES, "")
    parameters["operation"] = operation
    parameters["request_id"] = job.id
    request = job.request
    if request.get("source_ids"):
        parameters["sources"] = _engine_source_names(request["source_ids"])
    if "workspace_id" in request:
        parameters["workspace_id"] = request["workspace_id"]
        if job.type in CONFIRMED_JOB_TYPES:
            parameters["confirm"] = request["workspace_id"]
    if job.type == JOB_WORKSPACE_BACKUP:
        parameters["backup_kind"] = request.get("kind") or "auto"
    if job.type == JOB_WORKSPACE_RESTORE:
        parameters["target"] = request.get("target") or "latest"
        if request.get("environment") is not None:
            parameters["environment"] = str(int(request["environment"]))
    if job.type == JOB_INTEL_ENRICHMENT:
        parameters["providers"] = ",".join(request.get("providers") or [])
    return parameters


def _engine_detail(job: Job, state: RunState) -> str:
    """Where to read why the run ended. Databricks' own message can name clusters,
    paths and errors, so it is logged here, never returned."""
    if state.state_message:
        logger.warning(
            "Job %s: Databricks run %d ended: %s",
            job.id,
            state.run_id,
            sanitize_for_log(state.state_message, 500),
        )
    return f"Databricks run {state.run_id} holds the cause."


def _outcome(job: Job, state: RunState, cancel_requested: bool) -> Dict[str, Any]:
    if state.result_state == "SUCCESS":
        return {"databricks_run_id": state.run_id, **request_echo(job)}
    if state.result_state == "CANCELED":
        if cancel_requested:
            raise JobCancelled()
        raise JobFailed(
            "databricks-run-cancelled",
            "The Databricks run was cancelled outside the API",
            detail=_engine_detail(job, state),
        )
    if state.life_cycle_state == "SKIPPED" or (
        state.result_state == "MAXIMUM_CONCURRENT_RUNS_REACHED"
    ):
        raise JobFailed(
            "engine-busy",
            "Another run of the sync job was active",
            detail="Retry after the active run finishes.",
        )
    raise JobFailed(
        "databricks-run-failed",
        f"The Databricks run ended {state.result_state or state.life_cycle_state}",
        detail=_engine_detail(job, state),
    )


def _transient(error: BaseException) -> bool:
    """A failure a later poll may not meet: Databricks or the job store unavailable."""
    if isinstance(error, ApiProblem):
        return error.status == 503
    return isinstance(error, (APIError, RedisError))


class _Poller:
    """Counts the polls in a row that failed; a lost lease or a cancelled task is
    never retried."""

    def __init__(self, job_id: str) -> None:
        self._log = logging.getLogger(f"{__name__}._Poller")
        self.job_id = job_id
        self.failures = 0

    async def attempt(self, step: Callable[[], Awaitable[T]]) -> Optional[T]:
        """``step``'s result, or None after a transient failure the limit allows."""
        try:
            result = await step()
        except Exception as error:
            if not _transient(error):
                raise
            self.failures += 1
            if self.failures >= MAX_CONSECUTIVE_POLL_FAILURES:
                raise
            self._log.warning(
                "Job %s: poll %d of %d failed, retrying: %s",
                self.job_id,
                self.failures,
                MAX_CONSECUTIVE_POLL_FAILURES,
                sanitize_for_log(error),
            )
            return None
        self.failures = 0
        return result


def build_databricks_handlers(
    client: DatabricksJobsClient, poll_seconds: float = DEFAULT_POLL_SECONDS
) -> Mapping[str, JobHandler]:
    async def run(job: Job, ctx: JobContext) -> Dict[str, Any]:
        parameters = job_parameters(job)
        run_id = await asyncio.to_thread(client.run_now, parameters, job.id)
        logger.info("Job %s follows Databricks run %d.", job.id, run_id)
        cancel_sent = False
        poller = _Poller(job.id)

        async def observe() -> Tuple[RunState, bool]:
            state = await asyncio.to_thread(client.get_run, run_id)
            # The persisted request, not cancel_sent: a resumed handler starts with
            # cancel_sent False even when the replica before it sent the cancel.
            return state, await ctx.cancel_requested()

        async def cancel() -> bool:
            await asyncio.to_thread(client.cancel_run, run_id)
            return True

        while True:
            observed = await poller.attempt(observe)
            if observed is None:
                await asyncio.sleep(poll_seconds)
                continue
            state, cancel_requested = observed
            if state.is_terminal:
                return _outcome(job, state, cancel_requested)
            message = "Running in Databricks" if state.has_started else "Queued in Databricks"
            if cancel_requested:
                if not state.has_started and not cancel_sent:
                    cancel_sent = bool(await poller.attempt(cancel))
                # A queued run whose cancel failed is cancelled on the next poll.
                if cancel_sent or not state.has_started:
                    message = "Cancelling the Databricks run"
                else:
                    message = "Running; a started run is not cancelled and will finish"
            percent = PROGRESS_RUNNING if state.has_started else PROGRESS_QUEUED
            await poller.attempt(partial(ctx.progress, percent, message))
            await asyncio.sleep(poll_seconds)

    return dict.fromkeys(OPERATIONS, run)


def build_handlers(step_seconds: float = 0.5) -> Mapping[str, JobHandler]:
    """Stand-ins for development and tests; they report progress and call nothing."""

    async def sync_run(job: Job, ctx: JobContext) -> Dict[str, Any]:
        source_ids = list(job.request.get("source_ids") or ["all"])
        extracted = 0
        for index, source_id in enumerate(source_ids, start=1):
            await ctx.raise_if_cancelled()
            await asyncio.sleep(step_seconds)
            extracted += 250
            await ctx.progress(int(index * 100 / len(source_ids)) - 1, f"Synced {source_id}")
        return {
            "databricks_run_id": 1,
            "sources": source_ids,
            "items_extracted": extracted,
            "upserts": extracted,
            "deletes": 0,
        }

    async def workspace_purge(job: Job, ctx: JobContext) -> Dict[str, Any]:
        workspace_id = job.request["workspace_id"]
        await ctx.raise_if_cancelled()
        await asyncio.sleep(step_seconds)
        await ctx.progress(50, "Archived workspace and rendered ledger")
        # Last safe point: once deletion starts it runs to completion.
        await ctx.raise_if_cancelled()
        await asyncio.sleep(step_seconds)
        return {
            "databricks_run_id": 1,
            "workspace_id": workspace_id,
            "archived": True,
            "components_deleted": 0,
        }

    async def operation(job: Job, ctx: JobContext) -> Dict[str, Any]:
        await ctx.raise_if_cancelled()
        await asyncio.sleep(step_seconds)
        await ctx.progress(50, f"Ran {OPERATIONS[job.type]}")
        return {"databricks_run_id": 1, **request_echo(job)}

    handlers: Dict[str, JobHandler] = dict.fromkeys(OPERATIONS, operation)
    handlers.update({JOB_SYNC_RUN: sync_run, JOB_WORKSPACE_PURGE: workspace_purge})
    return handlers
