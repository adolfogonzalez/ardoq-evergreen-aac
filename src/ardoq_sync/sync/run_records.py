"""What a run records about the trees it pushes, besides pushing them: the canonical
model's records of a tree, how complete each source's nodes are, and the content of
the policy and data quality evidence the sync signs; and how a run's state is
joined with what an operator's command saved while the run was in flight."""

from dataclasses import asdict
from typing import Any, Collection, Dict, List, Mapping, Optional, Sequence, Tuple

from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.contract import BindsRuntime, StatesPolicy
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.mapper import ArdoqModelMapper
from ardoq_sync.sync.node_quality import SourceQuality
from ardoq_sync.utils.json_types import is_json_array, is_json_object


def canonical_records(connector: SourceConnector, nodes: Sequence[ResourceNode]) -> List[Any]:
    """The tree's nodes as records for the canonical model. An architecture
    element also carries its runtime binding and declared links, which its
    connector keeps beside the tree, so the match rules can join it."""
    found: Any = connector.last_canonical_bindings if isinstance(connector, BindsRuntime) else None
    bindings: Mapping[str, Any] = found if is_json_object(found) else {}
    records: List[Any] = []
    for node in nodes:
        record = asdict(node)
        extra = bindings.get(node.id)
        if is_json_object(extra):
            record.update(extra)
        records.append(record)
    return records


def link_view(node: ResourceNode) -> ResourceNode:
    """``node`` as link reconciliation reads it once it is pushed: its identity,
    its type and its fields, which are shared with ``node`` and not copied. What
    only the push needed is left out, so a run that holds every pushed tree until
    its links are reconciled does not hold their descriptions, connections,
    relationships and policy inputs as well."""
    return ResourceNode(
        id=node.id,
        name=node.name,
        depth=node.depth,
        source=node.source,
        parent_id=node.parent_id,
        resource_type=node.resource_type,
        c4_level=node.c4_level,
        extra_fields=node.extra_fields,
    )


def score_nodes(source: str, nodes: Sequence[ResourceNode]) -> SourceQuality:
    """The source's own pushed nodes, scored as their data quality fields say;
    threat-intelligence nodes added to the tree are not the source's."""
    quality = SourceQuality(source)
    for node in nodes:
        if node.source == source and (scored := ArdoqModelMapper.node_quality(node)):
            quality.add(scored)
    return quality


def policy_evidence(connector: SourceConnector, run_id: Optional[str]) -> Optional[Dict[str, Any]]:
    """An architecture source's policy results, or None when it evaluated none."""
    if not isinstance(connector, StatesPolicy):
        return None
    report = connector.last_policy_report
    if report is None:
        return None
    content: Dict[str, Any] = {"runId": run_id, **report.to_dict()}
    risk_summary = connector.last_risk_summary
    if is_json_object(risk_summary):
        content["riskPolicy"] = risk_summary
    risk_violations = connector.last_risk_violations
    if is_json_array(risk_violations):
        # Recorded, not enforced, at sync time; the pull-request gate fails on them.
        content["riskPolicyViolations"] = risk_violations
    return content


def data_quality_evidence(
    run_id: Optional[str],
    qualities: Mapping[str, SourceQuality],
    unresolved_links: int,
    merged_record: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """How complete each pushed source's nodes were, the cross-workspace link
    declarations the run could not resolve and, while records are merged
    (ADR 0086), how many stand behind another source's component."""
    content: Dict[str, Any] = {
        "runId": run_id,
        "sources": [qualities[source].to_dict() for source in sorted(qualities)],
        "unresolvedLinks": unresolved_links,
    }
    if merged_record is not None:
        content["mergedRecord"] = dict(merged_record)
    return content


def run_results(
    sources: Sequence[str],
    extracted: Mapping[str, int],
    changes: Mapping[str, Tuple[int, int]],
    stale_items: Mapping[str, Mapping[str, Any]],
    tripped: Collection[str],
) -> List[Dict[str, Any]]:
    """Per source: items read, changes found (upserts, deletes), stale items, breaker."""
    return [
        {
            "source_id": source,
            "extracted": extracted.get(source, 0),
            "upserts": changes.get(source, (0, 0))[0],
            "deletes": changes.get(source, (0, 0))[1],
            "stale": len(stale_items.get(source) or {}),
            "breaker_tripped": source in tripped,
        }
        for source in sorted(sources)
    ]


def run_problem(
    sources: Collection[str],
    failed: Collection[str],
    push_failures: Collection[str],
    targeted: bool,
    publishes: bool = True,
) -> Optional[str]:
    """Why a run that finished must still report failure, or None.

    Ardoq refusing a push leaves the model behind its sources, so it always fails
    the run. A source failing does too when every source failed, or when the run
    was asked for named sources: there is nothing else it did. A scheduled run of
    many sources that loses one still finishes, and names it. Where the run
    does not publish to Ardoq, a tree that could not be kept as read fails it
    in the same way, and the message names no push.
    """
    if push_failures and not publishes:
        return f"Not kept as read: {', '.join(sorted(push_failures))}."
    if push_failures:
        return f"Not pushed to Ardoq: {', '.join(sorted(push_failures))}."
    if sources and set(sources) <= set(failed):
        return "Every source failed."
    if targeted and failed:
        return f"Requested source(s) failed: {', '.join(sorted(failed))}."
    return None


# State an operator's command writes (accept_orphans, an archive, a restore's mark)
# while a sync may be running: each is a mapping.
OPERATOR_STATE_KEYS = (
    "aligner_orphans",
    "aligner_withheld",
    "lifecycle_withheld",
    "archives",
    "stale_items",
    "restores_in_progress",
)


def _merged_entry(run: Any, disk: Any, base: Any) -> Any:
    """One entry three ways: ``base`` as the run loaded it, ``run`` as the run left
    it and ``disk`` as it is saved now. Whoever changed it keeps the change; when
    both did, what the operator added or changed is kept beside the run's own."""
    if disk == base:
        return run
    if run == base:
        return disk
    if disk is None and base is not None:
        return None
    if is_json_object(run) and is_json_object(disk):
        before: Mapping[str, Any] = base if is_json_object(base) else {}
        added = {key: value for key, value in disk.items() if before.get(key) != value}
        return {**added, **run}
    return run


def merge_operator_state(
    state: Dict[str, Any], loaded: Mapping[str, Any], on_disk: Mapping[str, Any]
) -> List[str]:
    """Carries into ``state``, a run's state about to be saved, what changed under
    OPERATOR_STATE_KEYS between ``loaded`` (a copy of those keys as the run read
    them) and ``on_disk`` (the state file now). Returns the keys that were joined.

    A run reads the state when it starts and saves it when it ends; saved whole, it
    would undo an acceptance or an archive record written in between.
    """
    joined: List[str] = []
    for key in OPERATOR_STATE_KEYS:
        base, disk = loaded.get(key), on_disk.get(key)
        if disk == base:
            continue
        before: Mapping[str, Any] = base if is_json_object(base) else {}
        saved: Mapping[str, Any] = disk if is_json_object(disk) else {}
        current = state.get(key)
        ours: Dict[str, Any] = dict(current) if is_json_object(current) else {}
        for entry in sorted(set(before) | set(saved)):
            merged = _merged_entry(ours.get(entry), saved.get(entry), before.get(entry))
            if merged is None:
                ours.pop(entry, None)
            else:
                ours[entry] = merged
        state[key] = ours
        joined.append(key)
    return joined
