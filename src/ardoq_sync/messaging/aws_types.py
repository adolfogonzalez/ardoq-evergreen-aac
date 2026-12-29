"""Which AWS resource types the messaging internals list through Cloud Control,
and how a type that is listed once for each resource above it is asked for
(ADR 0062). The rules file names the types; nothing here makes a request."""

from dataclasses import dataclass
from typing import Any, Collection, Dict, FrozenSet, List, Mapping, NamedTuple, Sequence, Tuple

from ardoq_sync.messaging.rules import ListBy, MessagingRules
from ardoq_sync.utils.json_types import is_json_object

SOURCE = "AWS"
# Bounds the listings of one nested type: one is made for each resource above it.
MAX_PARENTS = 2000
# Bounds the reads of one region in one run: each resource of a messaging type
# is read again by its identifier, one request each.
MAX_DETAIL_READS = 5000
# A nested type stops being asked for after this many resources above it did
# not answer: a reader that is refused is refused for each.
MAX_PARENT_FAILURES = 3


# Set on a listed resource whose own read answered with no properties: it is
# gone since the listing, or its answer could not be read.
DETAIL_UNREAD_KEY = "MessagingDetailUnread"
# Set beside it where the answer was that the resource is no longer there.
DETAIL_GONE_KEY = "DetailGone"


@dataclass
class ReadBudget:
    """The reads a region has left this run."""

    left: int

    def take(self, wanted: int) -> int:
        """As many of ``wanted`` reads as are left, which are then spent."""
        taken = max(0, min(wanted, self.left))
        self.left -= taken
        return taken


class ParentModels(NamedTuple):
    """The resource models a nested type is listed with, one for each resource
    above it, and why the type may not be read whole: more resources held it
    than the bound (``cut``), or some lacked the properties a model names
    (``unnamed`` of them), so their children could not be asked for."""

    models: List[Dict[str, str]]
    cut: bool
    unnamed: int


def cloud_control_type(resource_type: str) -> str:
    """``AWS-Kinesis-Stream``, as a node is typed, as Cloud Control names it."""
    return resource_type.replace("-", "::")


def node_type(type_name: str) -> str:
    """``AWS::Kinesis::Stream`` as a node is typed."""
    return type_name.replace("::", "-")


class AwsMessagingTypes:
    """The Cloud Control types the rules name, apart from those the inventory
    lists whatever the flag says."""

    def __init__(self, rules: MessagingRules, already_listed: Collection[str]) -> None:
        listed: List[str] = []
        nested: List[Tuple[str, ListBy]] = []
        self._prefixes: Dict[str, str] = {}
        for kind in rules.kinds(SOURCE):
            type_name = cloud_control_type(kind.resource_type)
            if kind.identifier_prefix:
                self._prefixes[type_name] = kind.identifier_prefix
            if type_name in already_listed:
                continue
            if kind.list_by is None:
                listed.append(type_name)
            else:
                nested.append((type_name, kind.list_by))
        # Listed across the region in one listing each.
        self.listed: Tuple[str, ...] = tuple(listed)
        # Listed once for each resource of the types above them.
        self.nested: Tuple[Tuple[str, ListBy], ...] = tuple(nested)
        self.all: FrozenSet[str] = frozenset((*listed, *(name for name, _ in nested)))

    def identified(self, type_name: str, listed: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """``listed`` without what is not yet a resource of ``type_name``: one
        listed under an identifier of another shape than the type's, as a
        subscription nobody confirmed is, which cannot be read by it."""
        prefix = self._prefixes.get(type_name, "")
        return [
            resource
            for resource in listed
            if not prefix or str(resource.get("Identifier") or "").startswith(prefix)
        ]

    @staticmethod
    def models(list_by: ListBy, results: Sequence[Mapping[str, Any]]) -> ParentModels:
        """The resource model to list a nested type with, for each resource read
        of the types above it: the properties of that resource the model names.
        With them, whether there were more resources than the bound and how many
        lacked what the model names, so that the type is not taken for read
        whole while what is under any of them was not asked for."""
        parents = {cloud_control_type(parent) for parent in list_by.parents}
        models: List[Dict[str, str]] = []
        unnamed = 0
        for resource in results:
            if resource.get("TypeName") not in parents:
                continue
            properties = resource.get("Properties")
            model: Dict[str, str] = {}
            for name, source in list_by.model.items():
                value = properties.get(source) if is_json_object(properties) else None
                if isinstance(value, str) and value:
                    model[name] = value
            if len(model) != len(list_by.model):
                # Kept as listed, without its own read: what is under it is
                # there, and cannot be asked for this run.
                unnamed += 1
                continue
            if len(models) >= MAX_PARENTS:
                return ParentModels(models, True, unnamed)
            models.append(model)
        return ParentModels(models, False, unnamed)
