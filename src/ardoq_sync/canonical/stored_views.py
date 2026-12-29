"""The Gold views whose rows are stored, in one list (ADR 0083).

**To store another view, add it to ``STORED_VIEWS`` and nothing else.** Its rows
are then written by each pass of Task 5 and its readers are served them
(``ardoq_sync.canonical.stored_rows``). Give in ``older`` what each column that
says how sure a row is says of a row of an older pass, in a word the column
already has. A view with no such column needs one that names the run of the row
(``batch_id`` or ``last_seen_batch_id``). Give in ``live`` a column that reads
the clock: a stored age would stand still.

Store a view that many readers wait for or that later views read, and one that
holds rows of a stored view against tables as they are now: it would set the
rows of an older pass beside those of the newest batch. A stored view costs one
statement each pass and shows what that pass read.
"""

from typing import Tuple

from ardoq_sync.canonical import application_build_sql as build
from ardoq_sync.canonical import architecture_decisions_sql as decisions
from ardoq_sync.canonical import architecture_findings_sql as findings
from ardoq_sync.canonical import data_flow_views as flows
from ardoq_sync.canonical import hosting_exposure_sql as exposure
from ardoq_sync.canonical import hosting_exposure_views as hosting
from ardoq_sync.canonical import impact_coverage_sql as impact
from ardoq_sync.canonical import scorecard_capability_sql as scorecard
from ardoq_sync.canonical.application_build_views import (
    VIEW_APPLICATION_BUILD_COVERAGE_CURRENT,
    VIEW_APPLICATION_COMPONENTS_CURRENT,
    VIEW_APPLICATION_INSTALLED_SOFTWARE_CURRENT,
    VIEW_APPLICATION_REPOSITORIES_CURRENT,
    VIEW_APPLICATION_TECHNOLOGIES_CURRENT,
)
from ardoq_sync.canonical.gold_reconciliation import (
    VIEW_ENTITY_CURRENT,
    VIEW_RELATIONSHIPS_CURRENT,
)
from ardoq_sync.canonical.impact_coverage_views import (
    VIEW_RECOVERY_OBJECTIVES_CURRENT,
    VIEW_REVIEW_COVERAGE_CURRENT,
    VIEW_UNATTRIBUTED_RESOURCES_CURRENT,
)
from ardoq_sync.canonical.stored_rows import StoredView, older_rows

_BUILD_NOT_READ = f"'{build.NOT_READ}'"
_TECHNOLOGY_OLDER = {
    "version_comparison": f"'{build.SIDE_NOT_READ}'",
    "catalogue_status": _BUILD_NOT_READ,
}
_EXPOSURE_NOT_READ = f"'{exposure.NOT_READ}'"
_FLOWS_NOT_READ = f"'{flows.NOT_READ}'"

STORED_VIEWS: Tuple[StoredView, ...] = (
    # Nearly every view reads these two. Their own readers, the engine among
    # them, are served the query: they have no column that could say of a row
    # that it is of an older pass.
    StoredView(VIEW_ENTITY_CURRENT, served=False),
    StoredView(VIEW_RELATIONSHIPS_CURRENT, served=False),
    StoredView(flows.VIEW_DATA_FLOWS_CURRENT),
    StoredView(
        flows.VIEW_APPLICATION_FLOW_COVERAGE_CURRENT,
        older={"recorded_status": _FLOWS_NOT_READ, "observation_status": _FLOWS_NOT_READ},
    ),
    StoredView(
        VIEW_APPLICATION_COMPONENTS_CURRENT, older={"technology_catalog_status": _BUILD_NOT_READ}
    ),
    StoredView(VIEW_APPLICATION_TECHNOLOGIES_CURRENT, older=_TECHNOLOGY_OLDER),
    StoredView(VIEW_APPLICATION_INSTALLED_SOFTWARE_CURRENT, older=_TECHNOLOGY_OLDER),
    StoredView(
        VIEW_APPLICATION_REPOSITORIES_CURRENT,
        older={
            "link_status": _BUILD_NOT_READ,
            "dependency_status": _BUILD_NOT_READ,
            "dependency_status_reason": older_rows(),
        },
    ),
    StoredView(VIEW_APPLICATION_BUILD_COVERAGE_CURRENT, older={"build_status": _BUILD_NOT_READ}),
    StoredView(hosting.VIEW_HOSTING_CURRENT),
    StoredView(
        hosting.VIEW_INTERNET_EXPOSURE_CURRENT,
        older={"exposure_status": _EXPOSURE_NOT_READ, "exposure_reason": older_rows()},
    ),
    StoredView(
        hosting.VIEW_IDENTITY_PRIVILEGE_CURRENT,
        # What this column says when the permissions were not read.
        older={
            "high_privilege": f"'{exposure.NOT_REPORTED}'",
            "privilege_reason": older_rows(),
        },
    ),
    StoredView(
        hosting.VIEW_APPLICATION_HOSTING_EXPOSURE_CURRENT,
        older={"hosting_status": _EXPOSURE_NOT_READ, "exposure_status": _EXPOSURE_NOT_READ},
    ),
    StoredView(findings.VIEW_ARCHITECTURE_FINDINGS_CURRENT),
    StoredView(findings.VIEW_ARCHITECTURE_FINDING_RESOURCES_CURRENT),
    StoredView(
        findings.VIEW_ARCHITECTURE_EVALUATIONS_CURRENT,
        older={
            "evaluation_status": f"'{findings.NOT_READ}'",
            "evaluation_reason": older_rows(),
        },
    ),
    StoredView(decisions.VIEW_APPLICATION_DECISIONS_CURRENT),
    StoredView(scorecard.VIEW_APPLICATION_SCORECARDS_CURRENT),
    StoredView(scorecard.VIEW_APPLICATION_SCORECARD_FINDINGS_CURRENT),
    StoredView(scorecard.VIEW_APPLICATION_PRODUCT_CAPABILITIES_CURRENT),
    StoredView(VIEW_RECOVERY_OBJECTIVES_CURRENT),
    # It holds the resources of the newest batch against the hosting view.
    StoredView(
        VIEW_UNATTRIBUTED_RESOURCES_CURRENT,
        older={"application_link": f"'{impact.NOT_READ}'"},
    ),
    # Last: every other view is an answer it rests on, so a pass that stopped
    # anywhere before it leaves each area of a review not read.
    StoredView(
        VIEW_REVIEW_COVERAGE_CURRENT,
        older={
            "coverage_status": f"'{impact.NOT_READ}'",
            "answered_by": impact.EMPTY_LIST,
            "not_reported": impact.EMPTY_LIST,
            "not_read": f"array({older_rows()})",
        },
        live={"data_age_days": impact.age_in_days("r.oldest_read_at")},
    ),
)
