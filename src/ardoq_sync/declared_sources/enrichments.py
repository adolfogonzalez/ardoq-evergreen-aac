"""What a declared source reads beyond its listings.

A mapping file says where records are listed and nothing else (ADR 0041). The
few things a source needs that a listing cannot give are written here, in code,
one function for each, named by the source it serves, so the reader stays one
reader and a mapping file stays free of logic. Each runs after the source's tree
is read whole, behind a flag of its own, and fails the source when it cannot
finish: a tree is never returned half enriched.
"""

import logging
from typing import Any, Callable, List, Mapping, Tuple

from ardoq_sync.connectors.terraform_governance import (
    TerraformGovernanceReader,
    stamp_governance,
)
from ardoq_sync.connectors.terraform_state import (
    NO_EXTRA_TYPES,
    VSPHERE_TYPES,
    TerraformStateReader,
    stamp_cloud_identities,
)
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.feature_flags import (
    FF_FEATURE_TERRAFORM_GOVERNANCE,
    FF_FEATURE_TERRAFORM_STATE_LINKS,
    FF_FEATURE_VMWARE_PLATFORM_PROPERTIES,
)

# The source's nodes, its session, its base URL, the run's flags and its logger.
Enrichment = Callable[[List[ResourceNode], Any, str, Any, logging.Logger], None]


def terraform_cloud_identities(
    nodes: List[ResourceNode], session: Any, base_url: str, flags: Any, log: logging.Logger
) -> None:
    """Which cloud resource each managed resource is, read from state (ADR 0042)."""
    if flags is None or not flags.is_enabled(FF_FEATURE_TERRAFORM_STATE_LINKS, default=False):
        return
    # A vSphere virtual machine's ID is read only with vCenter's platform
    # properties on (ADR 0053).
    vsphere = flags.is_enabled(FF_FEATURE_VMWARE_PLATFORM_PROPERTIES, default=False)
    extra = VSPHERE_TYPES if vsphere else NO_EXTRA_TYPES
    stamp_cloud_identities(nodes, TerraformStateReader(session, base_url, log, extra), log)


def terraform_cloud_governance(
    nodes: List[ResourceNode], session: Any, base_url: str, flags: Any, log: logging.Logger
) -> None:
    """Each workspace's drift, last run, module and provider versions and the
    workspaces it depends on (ADR 0043)."""
    if flags is None or not flags.is_enabled(FF_FEATURE_TERRAFORM_GOVERNANCE, default=False):
        return
    stamp_governance(nodes, TerraformGovernanceReader(session, base_url, log), log)


ENRICHMENTS: Mapping[str, Tuple[Enrichment, ...]] = {
    "TerraformCloud": (terraform_cloud_identities, terraform_cloud_governance),
}
