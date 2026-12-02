"""Resource representations shared by handlers."""

from typing import Any, Dict, Optional

from ardoq_sync.api.core.jobs import Job
from ardoq_sync.api.gateway.principal import Principal
from ardoq_sync.api.service.authorization import SCOPE_ADMIN, SCOPE_OPERATE
from ardoq_sync.utils.security import REDACTED

API_PREFIX = "/api/v1"
# Scopes that see who asked for any job and what they asked for.
JOB_DETAIL_SCOPES = frozenset({SCOPE_OPERATE, SCOPE_ADMIN})
_ECHOED_RESULT_KEYS = frozenset(
    {"sources", "source_ids", "workspace_id", "kind", "target", "environment", "providers"}
)


def job_location(job_id: str) -> str:
    return f"{API_PREFIX}/jobs/{job_id}"


def sees_job_details(job: Job, viewer: Optional[Principal]) -> bool:
    """Whether ``viewer`` may see the job's requester and request: it asked for the
    job, or operates the platform. None is the requester itself."""
    return (
        viewer is None
        or job.requested_by == viewer.subject
        or bool(JOB_DETAIL_SCOPES & viewer.scopes)
    )


def job_record(job: Job, viewer: Optional[Principal] = None) -> Dict[str, Any]:
    """The job as the API returns it. A reader who neither asked for it nor operates
    the platform sees its status and outcome, not who asked or for what."""
    record = job.model_dump(mode="python")
    if not sees_job_details(job, viewer):
        record["requested_by"] = REDACTED
        record["request"] = {}
        if isinstance(record.get("result"), dict):
            record["result"] = {
                k: v for k, v in record["result"].items() if k not in _ECHOED_RESULT_KEYS
            }
    record["status"] = job.status.value
    links = {"self": job_location(job.id)}
    if not job.is_terminal:
        links["cancel"] = f"{job_location(job.id)}/cancellation"
    record["links"] = links
    return record
