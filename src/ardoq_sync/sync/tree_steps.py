"""The steps of the tree stage, in the order they run (ADR 0066).

``TREE_STEPS`` is the one place that says what is done to a source's tree
beyond reading, copying and pushing it, and in which order. The runner
(``ardoq_sync.sync.manager_trees``) goes down the list once for each phase of
a tree's turn (``ardoq_sync.sync.tree_step.Phase``) and runs the steps of that
phase that apply to the source.

To add a step: write a ``TreeStep`` in a module of its own, add it to the list
below at the place its inputs are ready, and test it. The order is a contract:
a step reads what the steps before it wrote, and
``tests/test_tree_steps.py`` holds the list by name.
"""

from typing import Dict, Sequence, Tuple

from ardoq_sync.sync.cmdb_steps import (
    CmdbCoverage,
    CmdbUnsettled,
    CorrectedNames,
    SoftwareInventory,
    Vendors,
)
from ardoq_sync.sync.merged_steps import FoldedRecords, FoldedRecordsSettled
from ardoq_sync.sync.tree_stamps import (
    AdmittedResources,
    CloudFooting,
    CodeCoverage,
    DataStores,
    Designs,
    ExposureCriticality,
    Messaging,
    RoleResources,
    RunnerLinks,
)
from ardoq_sync.sync.tree_step import TreeStep

TREE_STEPS: Tuple[TreeStep, ...] = (
    # Once a tree is read. Code coverage first: it reads the HCP Terraform
    # tree ahead of every push, and a source's read ahead of the CMDB
    # comparison is pushed from that one read.
    CodeCoverage(),
    DataStores(),
    Messaging(),
    # After the two above, whose fields a configuration item is compared on.
    CmdbCoverage(),
    # Each of these reads the trees pushed before its own, which the push
    # order puts ahead of it (``ardoq_sync.sync.push_order``).
    CloudFooting(),
    RoleResources(),
    RunnerLinks(),
    AdmittedResources(),
    ExposureCriticality(),
    # Last of the stamps: the comparison of the designs reads what every
    # stamp above wrote on the running estate.
    Designs(),
    # Inside the push, before the Bronze copy.
    CorrectedNames(),
    # After the Bronze copy. The vendors first: a tree that was not compared
    # keeps what Ardoq holds for them too.
    Vendors(),
    CmdbUnsettled(),
    # Last before the push: what a step above wrote on a record that stands
    # behind another source's component goes to that component. It is also the
    # last to read ahead, and takes the trees the steps above have read.
    FoldedRecords(),
    # Once the tree is in Ardoq.
    SoftwareInventory(),
    FoldedRecordsSettled(),
)


def step_names(steps: Sequence[TreeStep]) -> Dict[str, TreeStep]:
    """The steps by name; a step without a name of its own is a registry
    written wrongly, and the module refuses to load."""
    named: Dict[str, TreeStep] = {}
    for step in steps:
        if not step.name or step.name in named:
            raise ValueError(f"A tree step has no name of its own: {step.name!r}")
        named[step.name] = step
    return named


TREE_STEPS_BY_NAME = step_names(TREE_STEPS)
