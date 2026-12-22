"""The business criticality of the application a judged cloud resource belongs
to, so that an exposure report can be ranked by it (ADR 0049).

A cloud resource names its application by dog-tag; the Business Application that
holds that key is ServiceNow's, and so is its criticality. This step copies the
one onto the other, from the ServiceNow tree this run pushed before the cloud
trees. It reads nothing itself.

The value is never assumed. A resource keeps no criticality when the run holds no
ServiceNow tree, when no Business Application holds its key, when two hold it,
when the one that holds it states none, or when the resource names several
applications that do not all state the same.
"""

from typing import Dict, List, Mapping, Sequence

from ardoq_sync.architecture.network_exposure_catalogue import (
    EXPOSURE_APPLICATION_CRITICALITY,
    INTERNET_EXPOSURE,
    NETWORK_EXPOSURE_SOURCES,
)
from ardoq_sync.csdm import BUSINESS_APPLICATION_TYPE
from ardoq_sync.models import CRITICALITY_KEYS, ResourceNode
from ardoq_sync.source_descriptors import SERVICENOW_SOURCE
from ardoq_sync.utils.dog_tag import APM_PATTERN, DOG_TAG_APM_ALL_FIELD, DOG_TAG_APM_FIELD
from ardoq_sync.utils.json_types import is_json_array

# A criticality is a short label; a longer value is not one and is left out.
MAX_CRITICALITY_LENGTH = 64


def _text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _keys(node: ResourceNode) -> List[str]:
    """Every application key the node carries, as the dog-tag links read them:
    its first and the full list, once each."""
    every: object = node.extra_fields.get(DOG_TAG_APM_ALL_FIELD)
    listed = [_text(value) for value in every] if is_json_array(every) else []
    keys = [_text(node.extra_fields.get(DOG_TAG_APM_FIELD)), *listed]
    return list(dict.fromkeys(key for key in keys if key))


def application_criticalities(applications: Sequence[ResourceNode]) -> Dict[str, str]:
    """The criticality each Business Application of ``applications`` states, by
    each APMnnnnn key it holds. A key two applications hold names neither, as
    with the dog-tag links: which of them is meant is for a steward to say."""
    stated: Dict[str, str] = {}
    holders: Dict[str, int] = {}
    for node in applications:
        if node.resource_type != BUSINESS_APPLICATION_TYPE:
            continue
        criticality = _text(node.extra_fields.get(CRITICALITY_KEYS[0]))
        for key in _keys(node):
            if not APM_PATTERN.match(key):
                continue
            holders[key] = holders.get(key, 0) + 1
            if criticality and len(criticality) <= MAX_CRITICALITY_LENGTH:
                stated[key] = criticality
    return {key: value for key, value in stated.items() if holders[key] == 1}


def _criticality_of(node: ResourceNode, known: Mapping[str, str]) -> str:
    """The one criticality every application the node names states; nothing when
    it names none, when one of them states none, or when they differ."""
    found = {known.get(key, "") for key in _keys(node)}
    return found.pop() if len(found) == 1 else ""


def stamp_exposure_criticality(
    source: str,
    nodes: Sequence[ResourceNode],
    pushed_trees: Mapping[str, Sequence[ResourceNode]],
    enabled: bool,
) -> int:
    """Gives each judged resource of a cloud tree its application's criticality
    and returns how many were given one. ``pushed_trees`` are the trees pushed
    earlier in the run, by source. With ``enabled`` False, or for a source whose
    resources are not judged, no node changes."""
    if not enabled or source not in NETWORK_EXPOSURE_SOURCES:
        return 0
    known = application_criticalities(pushed_trees.get(SERVICENOW_SOURCE, ()))
    stamped = 0
    for node in nodes:
        # A value the source's own record held under this name is not ServiceNow's.
        node.extra_fields.pop(EXPOSURE_APPLICATION_CRITICALITY, None)
        if INTERNET_EXPOSURE not in node.extra_fields:
            continue
        criticality = _criticality_of(node, known)
        if criticality:
            node.extra_fields[EXPOSURE_APPLICATION_CRITICALITY] = criticality
            stamped += 1
    return stamped
