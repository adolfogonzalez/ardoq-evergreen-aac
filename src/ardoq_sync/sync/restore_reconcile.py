"""A restore's target state made to fit what Ardoq holds now (ADR 0012).

A restore that created components in an earlier phase, or one run a second time,
finds them in Ardoq under IDs Ardoq minted then, not the IDs the backup holds.
The functions here match each backed-up record that has no live record of its ID
to an unclaimed live record of the same structure, so the restore updates it
instead of creating it again.
"""

from typing import AbstractSet, Any, Dict, List, Mapping, Optional, Set, Tuple

from ardoq_sync.utils.json_types import is_json_array, is_json_object

# What Ardoq accepts when a component or a reference is written (the batch request
# schema in Ardoq's published OpenAPI document). The rest of a backed-up record is
# maintained by Ardoq: _id, _version, _meta, type, componentKey.
COMPONENT_FIELDS = (
    "name",
    "typeId",
    "parent",
    "description",
    "customFields",
    "color",
    "icon",
    "image",
    "shape",
)
VISUAL_FIELDS = ("color", "icon", "image", "shape")
REFERENCE_FIELDS = ("source", "target", "type", "description", "displayText", "customFields")
# An update cannot change a component's type or a reference's.
COMPONENT_UPDATE_FIELDS = tuple(name for name in COMPONENT_FIELDS if name != "typeId")
REFERENCE_UPDATE_FIELDS = tuple(name for name in REFERENCE_FIELDS if name != "type")


def index_by_id(records: Any) -> Dict[str, Dict[str, Any]]:
    """Indexes Ardoq records by ``_id``, skipping malformed entries."""
    if not is_json_array(records):
        return {}
    return {
        record["_id"]: record for record in records if is_json_object(record) and record.get("_id")
    }


def parents_first(components: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """``components`` ordered so that a parent to be created precedes its children."""
    by_id = {component["_id"]: component for component in components}
    ordered: List[Dict[str, Any]] = []
    placed: Set[str] = set()
    for component in components:
        chain: List[Dict[str, Any]] = []
        # Also stops a parent cycle in a damaged backup from looping.
        climbing: Set[str] = set()
        current: Optional[Dict[str, Any]] = component
        while (
            current is not None and current["_id"] not in placed and current["_id"] not in climbing
        ):
            climbing.add(current["_id"])
            chain.append(current)
            current = by_id.get(current.get("parent"))
        for ancestor in reversed(chain):
            placed.add(ancestor["_id"])
            ordered.append(ancestor)
    return ordered


def projected_custom_equal(candidate_fields: Any, wanted_fields: Any) -> bool:
    wanted = dict(wanted_fields) if is_json_object(wanted_fields) else {}
    live = dict(candidate_fields) if is_json_object(candidate_fields) else {}
    return {k: v for k, v in live.items() if k in wanted} == wanted


def reconcile_restored_state(
    target_state: Dict[str, Any],
    live_components: List[Dict[str, Any]],
    live_references: Optional[List[Dict[str, Any]]] = None,
    clearable_for: Optional[Any] = None,
) -> Dict[str, Any]:
    """Reconciles backed-up component and reference IDs with newly minted live IDs
    from an earlier phased restore, matching unclaimed live records by structural
    identity and projected custom fields so a resumed or repeated restore is idempotent."""
    raw_components = target_state.get("components")
    raw_references = target_state.get("references")
    if not is_json_array(raw_components):
        return target_state

    live_by_id = index_by_id(live_components)
    usable_targets = [
        dict(comp)
        for comp in raw_components
        if is_json_object(comp) and comp.get("_id") and comp.get("name")
    ]
    matched_ids = {str(comp["_id"]) for comp in usable_targets if comp["_id"] in live_by_id}
    missing = [comp for comp in usable_targets if str(comp["_id"]) not in matched_ids]

    id_map: Dict[str, str] = {}
    if missing and live_components:
        buckets: Dict[Tuple[Optional[str], str, str], List[Dict[str, Any]]] = {}
        for live in sorted(live_components, key=lambda item: str(item.get("_id") or "")):
            live_id = live.get("_id")
            if not isinstance(live_id, str) or live_id in matched_ids:
                continue
            parent = live.get("parent")
            parent_key = parent if isinstance(parent, str) else None
            key = (parent_key, str(live.get("typeId") or ""), str(live.get("name") or ""))
            buckets.setdefault(key, []).append(live)

        claimed: Set[str] = set()
        for comp in parents_first(missing):
            old_id = str(comp["_id"])
            raw_parent = comp.get("parent")
            expected_parent = (
                id_map.get(raw_parent, raw_parent) if isinstance(raw_parent, str) else None
            )
            key = (expected_parent, str(comp.get("typeId") or ""), str(comp.get("name") or ""))
            candidates = [
                c
                for c in buckets.get(key, ())
                if str(c["_id"]) not in claimed
                and c.get("description") == comp.get("description")
                and projected_custom_equal(c.get("customFields"), comp.get("customFields"))
            ]
            if not candidates:
                continue
            # Of siblings alike in all that, the one that also looks the same.
            chosen = next(
                (
                    c
                    for c in candidates
                    if all(c.get(name) == comp.get(name) for name in VISUAL_FIELDS)
                ),
                candidates[0],
            )
            chosen_id = str(chosen["_id"])
            claimed.add(chosen_id)
            id_map[old_id] = chosen_id

    model_loaded = False
    model: Any = None
    reconciled_components: List[Any] = []
    for item in raw_components:
        if not is_json_object(item):
            reconciled_components.append(item)
            continue
        updated = dict(item)
        cid = updated.get("_id")
        if isinstance(cid, str) and cid in id_map:
            updated["_id"] = id_map[cid]
        parent = updated.get("parent")
        if isinstance(parent, str) and parent in id_map:
            updated["parent"] = id_map[parent]
        live_comp = live_by_id.get(str(updated.get("_id") or ""))
        if live_comp is not None and writable_component_matches(updated, live_comp):
            extra_custom = extra_live_custom_keys(updated, live_comp)
            if extra_custom and clearable_for is not None and not model_loaded:
                model = clearable_for()
                model_loaded = True
            writable: AbstractSet[str] = (
                model.writable(str(live_comp.get("typeId")))
                if model is not None and hasattr(model, "writable")
                else frozenset()
            )
            if not (extra_custom & writable):
                updated = dict(live_comp)
        reconciled_components.append(updated)

    reconciled_references: List[Any] = []
    if is_json_array(raw_references):
        live_refs = live_references or []
        live_refs_by_id = index_by_id(live_refs)
        rewritten_refs: List[Any] = []
        for ref in raw_references:
            if not is_json_object(ref):
                rewritten_refs.append(ref)
                continue
            updated_ref = dict(ref)
            for end in ("source", "target"):
                val = updated_ref.get(end)
                if isinstance(val, str) and val in id_map:
                    updated_ref[end] = id_map[val]
            rewritten_refs.append(updated_ref)

        matched_ref_ids = {
            str(r["_id"])
            for r in rewritten_refs
            if is_json_object(r) and isinstance(r.get("_id"), str) and r["_id"] in live_refs_by_id
        }
        ref_buckets: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = {}
        for live_ref in sorted(live_refs, key=lambda item: str(item.get("_id") or "")):
            rid = live_ref.get("_id")
            if not isinstance(rid, str) or rid in matched_ref_ids:
                continue
            rkey = (
                str(live_ref.get("source") or ""),
                str(live_ref.get("target") or ""),
                str(live_ref.get("type") or ""),
            )
            ref_buckets.setdefault(rkey, []).append(live_ref)

        claimed_refs: Set[str] = set()
        for ref in rewritten_refs:
            if not is_json_object(ref):
                reconciled_references.append(ref)
                continue
            updated_ref = dict(ref)
            rid = updated_ref.get("_id")
            if not isinstance(rid, str) or rid not in matched_ref_ids:
                rkey = (
                    str(updated_ref.get("source") or ""),
                    str(updated_ref.get("target") or ""),
                    str(updated_ref.get("type") or ""),
                )
                ref_candidates = [
                    lr for lr in ref_buckets.get(rkey, ()) if str(lr["_id"]) not in claimed_refs
                ]
                chosen_ref = next(
                    (
                        lr
                        for lr in ref_candidates
                        if lr.get("description") == updated_ref.get("description")
                        and lr.get("displayText") == updated_ref.get("displayText")
                        and projected_custom_equal(
                            lr.get("customFields"), updated_ref.get("customFields")
                        )
                    ),
                    None,
                )
                if chosen_ref is not None:
                    new_rid = str(chosen_ref["_id"])
                    claimed_refs.add(new_rid)
                    updated_ref["_id"] = new_rid
                    live_refs_by_id[new_rid] = chosen_ref
            live_match = live_refs_by_id.get(str(updated_ref.get("_id") or ""))
            if live_match is not None and writable_reference_matches(updated_ref, live_match):
                updated_ref = dict(live_match)
            reconciled_references.append(updated_ref)

    return {
        **target_state,
        "components": reconciled_components,
        "references": reconciled_references if is_json_array(raw_references) else [],
    }


def writable_component_matches(wanted: Mapping[str, Any], live: Mapping[str, Any]) -> bool:
    if live.get("typeId") != wanted.get("typeId"):
        return False
    for name in COMPONENT_UPDATE_FIELDS:
        if name == "customFields":
            continue
        if (wanted.get(name) if name in wanted else None) != live.get(name):
            return False
    return projected_custom_equal(live.get("customFields"), wanted.get("customFields"))


def extra_live_custom_keys(wanted: Mapping[str, Any], live: Mapping[str, Any]) -> Set[str]:
    backed = wanted.get("customFields")
    backed_keys: Set[str] = set(backed) if is_json_object(backed) else set()
    current = live.get("customFields")
    if not is_json_object(current):
        return set()
    return {k for k, v in current.items() if k not in backed_keys and v is not None}


def writable_reference_matches(wanted: Mapping[str, Any], live: Mapping[str, Any]) -> bool:
    if live.get("type") != wanted.get("type"):
        return False
    for name in REFERENCE_UPDATE_FIELDS:
        if name == "customFields":
            continue
        if (wanted.get(name) if name in wanted else None) != live.get(name):
            return False
    wanted_custom = (
        dict(wanted["customFields"]) if is_json_object(wanted.get("customFields")) else {}
    )
    live_custom = dict(live["customFields"]) if is_json_object(live.get("customFields")) else {}
    return live_custom == wanted_custom
