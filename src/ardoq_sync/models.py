import hashlib
from collections import Counter
from dataclasses import dataclass, field
from enum import Enum
from typing import (
    Any,
    Callable,
    Dict,
    FrozenSet,
    List,
    Mapping,
    Optional,
    Protocol,
    Sequence,
    Set,
    Tuple,
    Union,
)

from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.text import words_within

DEFAULT_REF_TYPE_CONTAINS = "Contains"
DEFAULT_REF_TYPE_CONNECTS = "Connects"
DEFAULT_REF_TYPE_USES = "Uses"
DEFAULT_REF_TYPE_FLOWS_TO = "Flows To"

MAX_HIERARCHY_DEPTH = 100
# Bound for a name this module builds; names from a source are never shortened.
MAX_QUALIFIED_NAME_LENGTH = 250
# How many hex digits of a node ID's digest tell two names apart (``with_digest``).
NAME_DIGEST_HEX = 8


class FacetJoiner(Protocol):
    """How a facet shows a node of which something was kept: from what was
    kept of the part, read on ``kept_day``, and what the node says of it this
    run, the fields to keep and the fields to show. Without ``only`` the node's
    part was not read whole, and what was kept of it all joins what it says;
    with ``only`` it was, and only what was kept of its references to those
    nodes, which no read could name this run, joins it."""

    def __call__(
        self,
        node: "ResourceNode",
        kept: Mapping[str, Any],
        kept_day: str,
        read: Mapping[str, Any],
        only: Optional[FrozenSet[str]] = None,
        /,
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]: ...


# A facet's joiner, made once a run from the whole tree.
FacetJoin = Callable[[Sequence["ResourceNode"]], FacetJoiner]


@dataclass(frozen=True)
class CarriedFacet:
    """A part of a component that its source may fail to read while the
    component itself is listed, and that is then shown as it was last read
    (sync/carried_facets.py).

    resource_type: the nodes that have the part.
    unread_field: an extra field the connector sets on a node whose part it
    could not read this run; it is taken off before the node goes anywhere.
    since_field: the extra field that then says the day the part was read.
    fields: the extra fields that belong to the part.
    connection_prefix: a connection to a node whose ID starts so belongs to it.
    reference_type: when set, the part's references are the node's
    relationships of that type to such nodes, not its connections.
    unnamed_field: when set, an extra field the connector sets on a node no
    read of the part could name this run; every node keeps its references to
    it as last kept, and the field is taken off as the other is.
    join: when set, how a node of which something was kept is shown when it
    carries the marker, or was read whole while it kept references to nodes
    no read could name: the fields it returns to show replace the part's
    fields on the node, and those to keep are kept, rather than the kept
    fields filling in what the node lacks.
    """

    name: str
    resource_type: str
    unread_field: str
    since_field: str
    fields: Tuple[str, ...]
    connection_prefix: str
    reference_type: Optional[Union[int, str]] = None
    unnamed_field: Optional[str] = None
    join: Optional[FacetJoin] = None


class C4Level(str, Enum):
    CONTEXT = "Context"
    CONTAINER = "Container"
    COMPONENT = "Component"
    CODE = "Code"
    DEPLOYMENT_NODE = "DeploymentNode"
    INFRASTRUCTURE_NODE = "InfrastructureNode"


_C4_LEVEL_VALUES = frozenset(level.value for level in C4Level)

# Where a record carries each attribute, at its top level or in its extra_fields,
# as connectors and manifest fields name it. The sync and the canonical model read
# the same keys, so both agree on a record's region, criticality and sensitivity.
# The region a node's fields name: a cloud region or location, a VMware datacenter
# (a read record names it, a node holds the name), or the region of the runtime
# resource an architecture element is bound to.
REGION_KEYS = ("region", "location", "datacenter_name", "datacenter", "runtime_region")
# The fields an owner's address is read from, the first holding one winning; the
# sync's mapper and the canonical model read the same ones.
OWNER_EMAIL_KEYS = (
    "owner_email",
    "ownerEmail",
    "Owner",
    "OwnerEmail",
    "tags.Owner",
    "tags.owner_email",
)
CRITICALITY_KEYS = ("application_criticality", "applicationCriticality", "Application_Criticality")
SENSITIVITY_KEYS = (
    "data_sensitivity",
    "dataSensitivity",
    "Data_Sensitivity",
    "data_classification",
)

# The field a FINOS CALM element carries its unique-id in. The attribute registry
# publishes it as CALM_Unique_ID, which the aligner renames components by (ADR 0029).
CALM_UNIQUE_ID_FIELD = "calm_unique_id"
# An Architecture-as-Code element's tree node ID is this prefix and its element ID;
# a CALM element's element ID is its unique-id.
ELEMENT_NODE_ID_PREFIX = "architecture-as-code-"

# Node types an architecture repository publishes about other things than its
# estate: its risk register, reference patterns and technology catalogue.
RISK_REGISTER_TYPE = "Risk Register"
RISK_TYPE = "Risk"
PATTERN_TYPE = "Reference Pattern"
PATTERN_BUILDING_BLOCK_TYPE = "Pattern Building Block"
TECHNOLOGY_CATALOGUE_TYPE = "Technology Catalogue"
TECHNOLOGY_STANDARD_TYPE = "Technology Standard"
ARCHITECTURE_METADATA_TYPES = frozenset(
    {
        RISK_REGISTER_TYPE,
        RISK_TYPE,
        PATTERN_TYPE,
        PATTERN_BUILDING_BLOCK_TYPE,
        TECHNOLOGY_CATALOGUE_TYPE,
        TECHNOLOGY_STANDARD_TYPE,
    }
)

PATTERN_CONFORMANCE_VALUES = ("Compliant", "Non-Compliant", "Exempt")
# ResourceNode pattern attributes, which ATTRIBUTE_REGISTRY may map to Ardoq fields.
PATTERN_FIELD_NAMES = (
    "pattern_id",
    "pattern_role",
    "pattern_conformance",
    "pattern_resiliency_score",
    "pattern_rto_minutes",
)
MAX_RESILIENCY_SCORE = 100
PATTERN_NODE_ID_PREFIX = "architecture-as-code-pattern-"
_PATTERN_DIGEST_LENGTH = 16
# A declared technology the technology catalogue does not list.
UNCATALOGUED = "uncatalogued"
# Catalogue statuses from best to worst; an element carries the worst of its
# technologies' (ardoq_sync.architecture.c4.worst_catalog_status).
TECHNOLOGY_CATALOG_STATUSES = ("approved", UNCATALOGUED, "deprecated", "prohibited")
TECHNOLOGY_NODE_ID_PREFIX = "architecture-as-code-technology-"


def technology_node_id(name: Optional[str] = None) -> str:
    """Node id of the published technology catalogue, or of one technology in it.

    Names are unique in a catalogue without regard to case, and may hold spaces, so
    the id is a digest of the lower-cased name.
    """
    key = "catalogue" if name is None else f"technology/{name.lower()}"
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:_PATTERN_DIGEST_LENGTH]
    return f"{TECHNOLOGY_NODE_ID_PREFIX}{digest}"


def pattern_node_id(pattern_id: str, role: Optional[str] = None) -> str:
    """Node id of a published reference pattern, or of one of its building blocks.

    A digest keeps the id within the 128-character batch id limit for any pattern id
    and role; neither may contain "/", so the joined key is unambiguous.
    """
    key = pattern_id if role is None else f"{pattern_id}/{role}"
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:_PATTERN_DIGEST_LENGTH]
    return f"{PATTERN_NODE_ID_PREFIX}{digest}"


@dataclass
class ResourceNode:
    """
    Source-neutral resource node that ArdoqModelMapper turns into batch operations.

    depth: 0 root (account, subscription, project), 1 region or group, 2+ resources.
    c4_level: set by architecture sources; operational inventory leaves it None.
    pattern_id, pattern_role, pattern_conformance: set by architecture sources for
    elements bound to a reference pattern; every other connector leaves them None.
    pattern_resiliency_score, pattern_rto_minutes: the solution's resiliency score
    and effective RTO, set on the solution node only.
    technology_catalog_status: set by architecture sources on an element that declares
    technologies when the repository has a catalogue; the worst status among them.
    policy_violations: set by architecture sources when the policies were evaluated:
    the element's findings that no exception waived, each "<severity> <rule>:
    <message>"; an empty list when it has none, None when nothing was evaluated.
    """

    id: str  # Stable external ID; also the batchId.
    name: str
    depth: int
    source: str
    parent_id: Optional[str] = None
    description: str = ""
    resource_type: str = ""
    c4_level: Optional[str] = None
    extra_fields: Dict[str, Any] = field(default_factory=dict[str, Any])
    connections: List[str] = field(default_factory=list[str])
    relationships: List[Tuple[str, Union[int, str]]] = field(
        default_factory=list[Tuple[str, Union[int, str]]]
    )
    # Threat-intel enrichment inputs; not published as Ardoq fields.
    technologies: List[Dict[str, str]] = field(default_factory=list[Dict[str, str]])
    known_vulnerabilities: List[str] = field(default_factory=list[str])
    # Governance inputs for the policy engine; not published as Ardoq fields.
    nfr_requirements: Dict[str, Any] = field(default_factory=dict[str, Any])
    security_interfaces: List[Dict[str, Any]] = field(default_factory=list[Dict[str, Any]])
    pattern_id: Optional[str] = None
    pattern_role: Optional[str] = None
    pattern_conformance: Optional[str] = None
    pattern_resiliency_score: Optional[int] = None
    pattern_rto_minutes: Optional[int] = None
    technology_catalog_status: Optional[str] = None
    policy_violations: Optional[List[str]] = None

    def __post_init__(self) -> None:
        self.validate_depth()
        self.validate_pattern_fields()
        if (
            self.technology_catalog_status is not None
            and self.technology_catalog_status not in TECHNOLOGY_CATALOG_STATUSES
        ):
            raise ValueError(
                f"Node {self.id!r} technology_catalog_status must be one of "
                f"{list(TECHNOLOGY_CATALOG_STATUSES)}."
            )
        if self.policy_violations is not None and not all(self.policy_violations):
            raise ValueError(f"Node {self.id!r} policy_violations must be non-empty strings.")
        if self.c4_level is not None:
            # Stored as the plain string so raw Bronze JSON stays enum-free.
            value = self.c4_level.value if isinstance(self.c4_level, C4Level) else self.c4_level
            if value not in _C4_LEVEL_VALUES:
                raise ValueError(
                    f"Node {self.id!r} has unknown c4_level {self.c4_level!r}; "
                    f"expected one of {sorted(_C4_LEVEL_VALUES)}."
                )
            self.c4_level = value

    def pattern_fields(self) -> Dict[str, Union[str, int]]:
        """The pattern attributes that are set, keyed by attribute name."""
        return {
            name: value
            for name in PATTERN_FIELD_NAMES
            if (value := getattr(self, name)) is not None
        }

    def validate_pattern_fields(self) -> None:
        for name in ("pattern_id", "pattern_role"):
            value = getattr(self, name)
            if value is not None and (not isinstance(value, str) or not value):
                raise ValueError(f"Node {self.id!r} {name} must be a non-empty string.")
        if self.pattern_role is not None and self.pattern_id is None:
            raise ValueError(f"Node {self.id!r} has a pattern_role but no pattern_id.")
        if (
            self.pattern_conformance is not None
            and self.pattern_conformance not in PATTERN_CONFORMANCE_VALUES
        ):
            raise ValueError(
                f"Node {self.id!r} pattern_conformance must be one of "
                f"{list(PATTERN_CONFORMANCE_VALUES)}."
            )
        if self.pattern_conformance is not None and self.pattern_id is None:
            raise ValueError(f"Node {self.id!r} has a pattern_conformance but no pattern_id.")
        for name, high in (
            ("pattern_resiliency_score", MAX_RESILIENCY_SCORE),
            ("pattern_rto_minutes", None),
        ):
            value = getattr(self, name)
            if value is None:
                continue
            # bool is an int subclass; True must not pass as a score of 1.
            if (
                not isinstance(value, int)
                or isinstance(value, bool)
                or value < 0
                or (high is not None and value > high)
            ):
                raise ValueError(f"Node {self.id!r} {name} is not a valid value: {value!r}.")
            if self.pattern_id is None:
                raise ValueError(f"Node {self.id!r} has a {name} but no pattern_id.")

    def validate_depth(self) -> None:
        # An exact type check: bool is an int subclass, so True would pass as depth 1.
        if type(self.depth) is not int or not 0 <= self.depth <= MAX_HIERARCHY_DEPTH:
            raise ValueError(
                f"Node {self.id!r} depth must be an integer from 0 to "
                f"{MAX_HIERARCHY_DEPTH}, got {self.depth!r}."
            )


def qualify_duplicate_names(
    nodes: List[ResourceNode], told_apart: Optional[Callable[[str, str], str]] = None
) -> int:
    """Renames, in place, nodes of one tree that share a name; returns how many.

    Ardoq finds the component an upsert addresses by its name within the workspace,
    so two nodes with one name would be written to a single component, the second
    taking over the first's parent and fields. A node of such a group that has a
    parent in the tree becomes "<name> (<parent's name>)". One whose name is still
    not its own after that (two roots, two children of one parent, a name another
    node already has) also gets a digest of its ID, never its position, so the same
    tree always yields the same names. Nodes that repeat one ID are the same node
    and keep their name.

    A name depends on what else the tree holds, so a namesake that comes or goes
    changes it; the run then renames the component in place
    (``sync/pushed_names.py``, ADR 0069). ``told_apart`` is ``with_digest``, or
    the digest of an earlier release for the run that works out what that
    release named the tree.
    """
    digest = with_digest if told_apart is None else told_apart
    ids_by_name: Dict[str, Set[str]] = {}
    for node in nodes:
        ids_by_name.setdefault(node.name, set()).add(node.id)
    shared = {name for name, ids in ids_by_name.items() if len(ids) > 1}
    if not shared:
        return 0

    by_id = {node.id: node for node in nodes}
    taken = set(ids_by_name) - shared
    renamed = 0
    # Shallowest first, so a parent has its final name before its children use it.
    for depth in sorted({node.depth for node in nodes if node.name in shared}):
        level = [node for node in nodes if node.depth == depth and node.name in shared]
        proposed = {node.id: _qualified_name(node, by_id) for node in level}
        clashes = Counter(proposed[node_id] for node_id in set(proposed))
        for node in level:
            name = proposed[node.id]
            if clashes[name] > 1 or name in taken or len(name) > MAX_QUALIFIED_NAME_LENGTH:
                name = digest(name, node.id)
            if name != node.name:
                node.name = name
                renamed += 1
        taken.update(node.name for node in level)
    return renamed


# What is left of a name for its own words once a digest follows it.
_DIGEST_ROOM = MAX_QUALIFIED_NAME_LENGTH - NAME_DIGEST_HEX - 3


def _id_digest(node_id: str) -> str:
    return hashlib.sha256(node_id.encode("utf-8")).hexdigest()[:NAME_DIGEST_HEX]


def with_digest(name: str, node_id: str) -> str:
    """``name`` made distinct by a digest of ``node_id``, within the length limit; the
    same node always gets the same name. A name too long for the limit is cut
    between two words, never inside one: masking replaces a host name, an
    address or an identifier only whole (ADR 0061, ADR 0069). One whose first
    word alone is too long has no place between two words to be cut at: that
    word is cut at the limit, as every name once was, so that the name can
    still be read."""
    kept = words_within(name, _DIGEST_ROOM) or name[:_DIGEST_ROOM]
    return f"{kept} [{_id_digest(node_id)}]"


def digest_cut_inside_a_word(name: str, node_id: str) -> str:
    """``with_digest`` as releases before the cut between words made it: the
    name cut at the limit, whatever stood there. Kept to say what such a
    release named a node, so that its component is renamed in place
    (``sync/cut_name_rename.py``)."""
    return f"{name[:_DIGEST_ROOM]} [{_id_digest(node_id)}]"


def source_qualified_names(node: ResourceNode) -> Tuple[str, str]:
    """The names a node is pushed under when a component that is not its
    source's holds its own: ``<name> (<source>)``, and that name with a digest
    of the node's ID for when it is taken or too long."""
    name = f"{node.name} ({node.source})"
    return name, with_digest(name, node.id)


def _qualified_name(node: ResourceNode, by_id: Dict[str, ResourceNode]) -> str:
    parent = by_id.get(node.parent_id) if node.parent_id else None
    return f"{node.name} ({parent.name})" if parent is not None else node.name


# On a record Bronze keeps of a component a run found gone under a root that
# listed its kind whole: the day it was found. Ardoq deletes the component
# after the grace period; until then Bronze keeps the record, so a later run
# can still place it, and nothing reads the record as part of the estate
# (``is_found_gone``).
FOUND_GONE_FIELD = "found_gone_since"


def is_found_gone(record: object) -> bool:
    """Whether ``record`` is one Bronze keeps of a component a run found gone
    (``lost_records``): it is not part of the estate."""
    extra: object = record.get("extra_fields") if is_json_object(record) else None
    return is_json_object(extra) and FOUND_GONE_FIELD in extra
