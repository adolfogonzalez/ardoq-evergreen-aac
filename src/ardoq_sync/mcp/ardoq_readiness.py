"""What the use-case readiness tool reads (ADR 0031): what each use case of the
catalogue needs, and how much of it the newest readiness result found in each
environment. It reads the API's data source, which in production reads
``v_evidence_ardoq_readiness``; nothing here calls Ardoq."""

import asyncio
from typing import Any, Dict, List, Optional, Tuple

from ardoq_sync.api.core.querying import Filter, Op, SortKey
from ardoq_sync.api.service.data import DataSource
from ardoq_sync.architecture.ardoq_blueprint import environment_named, use_case_entry
from ardoq_sync.architecture.ardoq_judgement import STATUS_PRESENT, STATUSES
from ardoq_sync.architecture.ardoq_use_cases import USE_CASES
from ardoq_sync.mcp.gold_queries import page
from ardoq_sync.mcp.protocol import ToolError

NOT_PRESENT: Tuple[str, ...] = tuple(status for status in STATUSES if status != STATUS_PRESENT)
# The order the API lists checks in by default, so both name the same first page.
CHECK_ORDER: Tuple[SortKey, ...] = (
    SortKey("environment"),
    SortKey("workspace_role"),
    SortKey("kind"),
    SortKey("name"),
    SortKey("id"),
)


def catalogue(use_case: Optional[str]) -> List[Dict[str, Any]]:
    """Every use case of the catalogue, or the one asked for. An ID the catalogue
    does not hold is refused rather than answered with nothing."""
    if use_case is None:
        return [use_case_entry(entry) for entry in USE_CASES]
    for entry in USE_CASES:
        if entry.id == use_case:
            return [use_case_entry(entry)]
    raise ToolError(
        f"Unknown use case: {use_case}. The catalogue holds {USE_CASES[0].id} to "
        f"{USE_CASES[-1].id}."
    )


async def readiness(
    data: DataSource, use_case: Optional[str], environment: Optional[str], limit: int
) -> Dict[str, Any]:
    """The use cases asked for and, from the newest readiness result, the checks
    they need counted by environment and status, with up to ``limit`` of those not
    present. ``result.summary`` counts every check of the result. ``environment``
    is a name or a label of the API's environment list (PROD, UAT, QA, DEV)."""
    entries = catalogue(use_case)
    if environment is not None:
        environment = environment_named(environment)
    result = await data.ardoq_readiness()
    if result is None:
        return {
            "use_cases": entries,
            "result": None,
            "environments": {},
            "not_present": {"items": [], "has_more": False},
        }
    evidence_id = str(result["evidence_id"])
    filters = [Filter("status", Op.IN, NOT_PRESENT)]
    if environment is not None:
        filters.append(Filter("environment", Op.EQ, environment))
    counts, found = await asyncio.gather(
        data.ardoq_readiness_counts(evidence_id, use_case),
        data.ardoq_readiness_checks(evidence_id, use_case).fetch(page(filters, limit, CHECK_ORDER)),
    )
    if environment is not None:
        counts = {name: summary for name, summary in counts.items() if name == environment}
    return {
        "use_cases": entries,
        "result": result,
        "environments": counts,
        "not_present": {"items": found[:limit], "has_more": len(found) > limit},
    }
