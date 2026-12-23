"""The custom fields an Ardoq workspace's model lets each component type carry.

Ardoq's workspace context (``GET /api/v2/workspaces/{id}/context``) lists the
workspace's custom fields by API key, each saying whether it is calculated or
read-only, and for every component type the API keys of the fields it may carry.
The mapper publishes a field only where the component's type has it and the API
may write it, and clears the sync's own fields a source no longer supplies
(ADR 0024). Nothing here reads configuration or the network.
"""

from dataclasses import dataclass
from typing import Dict, FrozenSet, Mapping, Optional, Set

from ardoq_sync.utils.json_types import is_json_array, is_json_object


@dataclass(frozen=True)
class WorkspaceFields:
    """The writable custom fields of each component type of one workspace, by the
    type's ID and by its name, since a registry may name a type either way."""

    by_type: Mapping[str, FrozenSet[str]]

    def writable(self, type_id: str) -> FrozenSet[str]:
        """The fields a component of ``type_id`` may be given; none for a type the
        workspace's model does not hold."""
        return self.by_type.get(type_id, frozenset())


def _writable_keys(fields: object) -> Set[str]:
    """The API keys of the fields a request may set: neither calculated nor read-only."""
    keys: Set[str] = set()
    for field in fields if is_json_array(fields) else ():
        if not is_json_object(field):
            continue
        key = field.get("apiKey")
        if (
            isinstance(key, str)
            and key
            and not field.get("calculated")
            and not field.get("readOnly")
        ):
            keys.add(key)
    return keys


def workspace_fields(context: object) -> Optional[WorkspaceFields]:
    """The writable fields of each component type in a workspace context, or None
    when ``context`` lacks the documented ``customFields`` and ``componentTypes``
    lists, so no field can be checked."""
    if not is_json_object(context):
        return None
    fields, types = context.get("customFields"), context.get("componentTypes")
    if not (is_json_array(fields) and is_json_array(types)):
        return None
    writable = _writable_keys(fields)
    by_type: Dict[str, FrozenSet[str]] = {}
    for entry in types:
        if not is_json_object(entry):
            continue
        keys = entry.get("customFields")
        if not is_json_array(keys):
            continue
        allowed = frozenset(key for key in keys if isinstance(key, str) and key in writable)
        for identity in (entry.get("typeId"), entry.get("name")):
            if isinstance(identity, (str, int)) and not isinstance(identity, bool) and identity:
                by_type[str(identity)] = allowed
    return WorkspaceFields(by_type)
