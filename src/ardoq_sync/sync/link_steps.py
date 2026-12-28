"""The links between trees, as an ordered list of steps (ADR 0066).

Once every tree is pushed, the run joins them: an architecture element to its
repository, a CI to what it names, a role to what runs as it. Each kind of
link is a ``LinkStep``, and ``LINK_STEPS`` lists them in the order they run.
The sync manager runs the list and names none of them, so adding a kind of
link is adding a function here and one line to the list.

A step returns how many references it could not resolve; the run adds them up.
Whether a step has anything to do is its reconciler's own decision (its
feature flag, the trees pushed this run), as it was before the list existed.
"""

from dataclasses import dataclass
from typing import Callable, Dict, Sequence, Tuple

from ardoq_sync.sync.aws_iam_links import AwsIamLinks
from ardoq_sync.sync.gcp_identity_links import GcpIdentityLinks
from ardoq_sync.sync.kubernetes_links import KubernetesLinks
from ardoq_sync.sync.link_reconciler import CrossWorkspaceLinkReconciler
from ardoq_sync.sync.manager_handoff import SyncRunState
from ardoq_sync.sync.merged_links import MergedLinks
from ardoq_sync.sync.oci_identity_links import OciIdentityLinks
from ardoq_sync.sync.servicenow_links import ServiceNowLinks
from ardoq_sync.sync.terraform_links import TerraformLinks
from ardoq_sync.sync.tree_step import TreeRun


def link_reconciler(state: SyncRunState) -> CrossWorkspaceLinkReconciler:
    """Built per step from the run's client, flags and healthy connectors, so
    its messages go to the run's logger and a failed source never prunes live
    links."""
    pushed = {(n.source, n.id): n for nodes in state.pushed_trees.values() for n in nodes}
    with state.results_lock:
        failed = state.failed_sources | state.failed_trees | state.push_failures
    failed |= state.withheld_this_run | state.lifecycle.tripped_sources
    healthy = [c for c in state.connectors if c.source_name not in failed]
    return CrossWorkspaceLinkReconciler(
        state.ardoq,
        state.flags,
        healthy,
        state.log,
        pushed,
        MergedLinks(state) if state.merged.moves_links else None,
        state.configured,
    )


@dataclass(frozen=True)
class LinkStep:
    """One kind of link between trees: its name and what reconciles it."""

    name: str
    links: Callable[[TreeRun], int]

    def reconcile(self, run: TreeRun) -> int:
        """Reconciles this kind of link and returns the references left unresolved."""
        return self.links(run)


def _repository(run: TreeRun) -> int:
    """Architecture elements to the GitHub repositories they declare."""
    return link_reconciler(run.state).reconcile_repository_links()


def _threat_model(run: TreeRun) -> int:
    """Architecture elements to the IriusRisk components that model them."""
    return link_reconciler(run.state).reconcile_threat_model_links()


def _runtime(run: TreeRun) -> int:
    """Runtime-bound architecture nodes to the discovered resources they are."""
    return link_reconciler(run.state).reconcile_runtime_links(
        run.state.runtime_bindings, run.state.runtime_index
    )


def _threat_engine(run: TreeRun) -> int:
    """IriusRisk threats to the cloud resources this run matched to them."""
    return link_reconciler(run.state).reconcile_threat_engine_links(
        run.state.threat_matches, run.state.threat_unread
    )


def _servicenow(run: TreeRun) -> int:
    """ServiceNow's CIs, applications and products to what they name."""
    # Not to the designs: a running workspace holds no reference into theirs.
    return ServiceNowLinks(link_reconciler(run.state)).reconcile(
        run.design.without_designs(run.state.pushed_trees),
        run.state.runtime_index,
        run.state.kept_nodes,
    )


def _terraform(run: TreeRun) -> int:
    """HCP Terraform's managed resources to the cloud resources they are."""
    return TerraformLinks(link_reconciler(run.state)).reconcile(
        run.state.pushed_trees, run.state.runtime_index
    )


def _kubernetes(run: TreeRun) -> int:
    """Kubernetes clusters to the cloud resources they run on."""
    return KubernetesLinks(link_reconciler(run.state)).reconcile(
        run.state.pushed_trees, run.state.runtime_index
    )


def _aws_iam(run: TreeRun) -> int:
    """AWS IAM roles to the resources that run as them."""
    return AwsIamLinks(link_reconciler(run.state)).reconcile(run.state.pushed_trees)


def _gcp_identity(run: TreeRun) -> int:
    """Google Cloud service accounts to the resources that run as them."""
    return GcpIdentityLinks(link_reconciler(run.state)).reconcile(run.state.pushed_trees)


def _oci_identity(run: TreeRun) -> int:
    """Oracle Cloud dynamic groups to the resources they admit."""
    return OciIdentityLinks(link_reconciler(run.state)).reconcile(run.state.pushed_trees)


def _design(run: TreeRun) -> int:
    """The architects' design elements to what they design."""
    return run.design.reconcile(
        link_reconciler(run.state), run.state.pushed_trees, run.state.runtime_index
    )


def _merged_record(run: TreeRun) -> int:
    """The components that stand for the records of several sources to what was
    said of the records behind them."""
    if not run.state.merged.active:
        return 0
    unresolved = MergedLinks(run.state).reconcile()
    run.state.merged.close()
    return unresolved


# The order the links were always reconciled in: the run's log and audit trail
# are read in it, and ``tests/test_link_steps.py`` pins it by name.
LINK_STEPS: Tuple[LinkStep, ...] = (
    LinkStep("repository", _repository),
    LinkStep("threat_model", _threat_model),
    LinkStep("runtime", _runtime),
    LinkStep("threat_engine", _threat_engine),
    LinkStep("servicenow", _servicenow),
    LinkStep("terraform", _terraform),
    LinkStep("kubernetes", _kubernetes),
    LinkStep("aws_iam", _aws_iam),
    LinkStep("gcp_identity", _gcp_identity),
    LinkStep("oci_identity", _oci_identity),
    LinkStep("design", _design),
    # Last: it makes the links the steps above asked for of a record that stands
    # behind another source's component.
    LinkStep("merged_record", _merged_record),
)


def link_step_names(steps: Sequence[LinkStep]) -> Dict[str, LinkStep]:
    """``steps`` by name; refuses a step without a name and two of one name."""
    by_name: Dict[str, LinkStep] = {}
    for step in steps:
        if not step.name or step.name in by_name:
            raise ValueError(f"link step name {step.name!r} is empty or used twice")
        by_name[step.name] = step
    return by_name


LINK_STEPS_BY_NAME = link_step_names(LINK_STEPS)


def reconcile_links(steps: Sequence[LinkStep], run: TreeRun) -> None:
    """Runs ``steps`` in order and adds what each left unresolved to the run's count."""
    for step in steps:
        run.state.unresolved_links += step.reconcile(run)
