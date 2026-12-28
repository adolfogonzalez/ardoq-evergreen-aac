"""FINOS CALM architecture documents: their closed keys and the model they assemble.

CALM 1.2 and 1.3 are read (ADR 0029). Every object has a closed key list, nodes and
relationships included, which CALM itself leaves open: enterprise data travels in
decorators (calm_decorators.py). ``unique-id`` is one namespace across a source, and
every reference must resolve; ``assemble`` checks both once all documents are read.

URIs are resolved by the ``CalmReferences`` the loader passes in, offline. This
module reads no file and knows nothing of C4; calm_projection.py maps the model.
"""

import re
from collections import Counter
from dataclasses import dataclass, field
from typing import (
    Any,
    Dict,
    Iterable,
    List,
    Mapping,
    Optional,
    Protocol,
    Sequence,
    Set,
    Tuple,
    Union,
)

from ardoq_sync.architecture.c4 import (
    ELEMENT_ID_PATTERN,
    LABEL_PATTERN,
    C4Error,
)
from ardoq_sync.architecture.c4 import (
    closed_object as closed,
)
from ardoq_sync.architecture.calm_controls import (
    SCOPE_ARCHITECTURE,
    SCOPE_FLOW,
    SCOPE_NODE,
    SCOPE_RELATIONSHIP,
    CalmControl,
    ControlReferences,
    parse_controls,
)
from ardoq_sync.utils.json_types import is_json_array, is_json_object

CALM_RELEASES: Mapping[str, str] = {
    "https://calm.finos.org/release/1.2/meta/calm.json": "1.2",
    "https://calm.finos.org/release/1.3/meta/calm.json": "1.3",
}
CALM_1_3 = "1.3"

NODE_TYPES = (
    "actor",
    "ecosystem",
    "system",
    "service",
    "database",
    "network",
    "ldap",
    "webclient",
    "data-asset",
)
PROTOCOLS = (
    "HTTP",
    "HTTPS",
    "FTP",
    "SFTP",
    "JDBC",
    "WebSocket",
    "SocketIO",
    "LDAP",
    "AMQP",
    "TLS",
    "mTLS",
    "TCP",
)
CONNECTS = "connects"
INTERACTS = "interacts"
DEPLOYED_IN = "deployed-in"
COMPOSED_OF = "composed-of"
OPTIONS = "options"
RELATIONSHIP_KINDS = (CONNECTS, INTERACTS, DEPLOYED_IN, COMPOSED_OF)
SOURCE_TO_DESTINATION = "source-to-destination"
DESTINATION_TO_SOURCE = "destination-to-source"

MAX_NODES = 10000
MAX_RELATIONSHIPS = 50000
MAX_FLOWS = 1000
MAX_TRANSITIONS = 1000
MAX_ADRS = 1000
# Messages of all flows: an interaction becomes one message for each node it reaches.
MAX_FLOW_MESSAGES = 100000
MAX_INTERFACES = 100
MAX_MEMBERS = 10000
MAX_NAME_LENGTH = 256
MAX_TEXT_LENGTH = 4000
MAX_URI_LENGTH = 2048
_CUSTOM_NODE_TYPE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$")
HTTPS_URI = re.compile(rf"^https://[^\s\x00-\x1f\x7f]{{1,{MAX_URI_LENGTH - len('https://')}}}$")
# How much of a raw string an error message repeats.
_SHOWN_LENGTH = 200
_HOST = re.compile(r"^[A-Za-z0-9._:\[\]-]{1,253}$")

_DOCUMENT_KEYS = frozenset(
    {"$schema", "$id", "nodes", "relationships", "flows", "controls", "metadata", "adrs"}
)
_NODE_KEYS = frozenset(
    {
        "unique-id",
        "node-type",
        "name",
        "description",
        "details",
        "interfaces",
        "controls",
        "metadata",
    }
)
_DETAILS_KEYS = frozenset({"detailed-architecture", "required-pattern"})
# CALM closes a definition interface to these three keys; its protocol is read from
# config or set by a security decorator.
_DEFINITION_INTERFACE_KEYS = frozenset({"unique-id", "definition-url", "config"})
_OPEN_INTERFACE_KEYS = frozenset(
    {
        "unique-id",
        "type",
        "name",
        "description",
        "host",
        "port",
        "path",
        "image",
        "audience",
        "url",
        "protocol",
    }
)
_RELATIONSHIP_KEYS = frozenset(
    {"unique-id", "description", "relationship-type", "protocol", "metadata", "controls"}
)
_FLOW_KEYS = frozenset(
    {"unique-id", "name", "description", "transitions", "requirement-url", "controls", "metadata"}
)
_TRANSITION_KEYS = frozenset(
    {"relationship-unique-id", "sequence-number", "description", "direction"}
)
_ENDPOINT_KEYS = frozenset({"node", "interfaces"})
_MEMBERS_KEYS = {
    INTERACTS: frozenset({"actor", "nodes"}),
    DEPLOYED_IN: frozenset({"container", "nodes"}),
    COMPOSED_OF: frozenset({"container", "nodes"}),
    CONNECTS: frozenset({"source", "destination"}),
}


class CalmReferences(ControlReferences, Protocol):
    """Offline resolution of a CALM document's URIs."""

    def document_file(self, url: str, where: str) -> str:
        """The file inside the source's root that ``url`` names, relative to the root."""
        ...


@dataclass(frozen=True)
class CalmInterface:
    unique_id: str
    node_id: str
    protocol: Optional[str] = None
    # The specification a definition-url resolved to, relative to the source's root.
    spec_path: Optional[str] = None


@dataclass(frozen=True)
class CalmNode:
    unique_id: str
    node_type: str
    name: str
    description: str
    document: str
    interfaces: Tuple[CalmInterface, ...] = ()
    controls: Tuple[CalmControl, ...] = ()

    @property
    def is_standard_type(self) -> bool:
        return self.node_type in NODE_TYPES


@dataclass(frozen=True)
class CalmRelationship:
    """``source`` is the connects source, the interacts actor or the container;
    ``targets`` the destination or the member nodes."""

    unique_id: str
    kind: str
    source: str
    targets: Tuple[str, ...]
    document: str
    protocol: Optional[str] = None
    description: str = ""
    source_interfaces: Tuple[str, ...] = ()
    target_interfaces: Tuple[str, ...] = ()


@dataclass(frozen=True)
class FlowMessage:
    sequence: int
    relationship_id: str
    source: str
    target: str
    description: str


@dataclass(frozen=True)
class CalmFlow:
    unique_id: str
    name: str
    description: str
    document: str
    messages: Tuple[FlowMessage, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.unique_id,
            "name": self.name,
            "description": self.description,
            "messages": [
                {
                    "sequence": m.sequence,
                    "relationship_id": m.relationship_id,
                    "source": m.source,
                    "target": m.target,
                    "description": m.description,
                }
                for m in self.messages
            ],
        }


@dataclass(frozen=True)
class CalmDecorator:
    unique_id: str
    type: str
    targets: Tuple[str, ...]
    applies_to: Tuple[str, ...]
    data: Mapping[str, Any]
    path: str
    # Whether its type is one of the ardoq-sync types this platform reads.
    read: bool = True


@dataclass(frozen=True)
class _Transition:
    relationship_id: str
    sequence: int
    description: str
    reverse: bool


@dataclass(frozen=True)
class _Flow:
    unique_id: str
    name: str
    description: str
    transitions: Tuple[_Transition, ...]


@dataclass
class CalmDocument:
    """One architecture document, structurally valid; references not yet checked."""

    path: str
    version: str
    nodes: List[CalmNode] = field(default_factory=list[CalmNode])
    relationships: List[CalmRelationship] = field(default_factory=list[CalmRelationship])
    controls: List[CalmControl] = field(default_factory=list[CalmControl])
    flows: List[_Flow] = field(default_factory=list[_Flow])
    flow_controls: List[CalmControl] = field(default_factory=list[CalmControl])


@dataclass(frozen=True)
class DeclaredConnection:
    """A connection between two nodes that no flow of the architecture crosses:
    the reference it is published as, and its protocol where it states one."""

    source: str
    target: str
    reference_type: Union[int, str]
    protocol: Optional[str] = None


@dataclass
class CalmModel:
    """What a CALM source holds beyond the schema version 2 manifest it becomes."""

    version: str
    nodes: Dict[str, CalmNode]
    relationships: Dict[str, CalmRelationship]
    flows: List[CalmFlow] = field(default_factory=list[CalmFlow])
    controls: List[CalmControl] = field(default_factory=list[CalmControl])
    connections_without_flow: Tuple[DeclaredConnection, ...] = ()
    # Real path of every file a URI resolved to -> its (size, modification time) as
    # read.
    referenced_files: Mapping[str, Tuple[int, int]] = field(
        default_factory=dict[str, Tuple[int, int]]
    )

    @property
    def ccc_control_ids(self) -> Tuple[str, ...]:
        return tuple(sorted({cid for control in self.controls for cid in control.ccc_control_ids}))

    @property
    def aigf_control_ids(self) -> Tuple[str, ...]:
        """The FINOS AIGF mitigations the source's controls cite (ADR 0030)."""
        return tuple(sorted({cid for control in self.controls for cid in control.aigf_control_ids}))


def shown(raw: Any) -> str:
    """A raw value as an error message repeats it: a string cut to 200 characters and
    quoted, None or a boolean as itself, anything else by its type alone, so a message
    never echoes a large number or a nested document."""
    if isinstance(raw, str):
        return repr(raw[:_SHOWN_LENGTH])
    if raw is None or isinstance(raw, bool):
        return repr(raw)
    return f"<{type(raw).__name__}>"


def release_of(document: Any, where: str) -> str:
    """The CALM release a document's ``$schema`` pins; anything else fails."""
    schema = document.get("$schema") if is_json_object(document) else None
    if not isinstance(schema, str) or schema not in CALM_RELEASES:
        raise C4Error(
            f"{where}: $schema {shown(schema)} is not a pinned CALM release; expected one of "
            f"{sorted(CALM_RELEASES)}."
        )
    return CALM_RELEASES[schema]


_DECORATOR_HINT = " Enterprise data goes in a decorator in decorators/."


def unique_id(raw: Any, where: str) -> str:
    if not isinstance(raw, str) or not ELEMENT_ID_PATTERN.fullmatch(raw):
        raise C4Error(
            f"{where}.unique-id {shown(raw)} is not valid; use up to 100 letters, digits, dots, "
            "underscores or hyphens, starting with a letter or digit."
        )
    return raw


def text(raw: Any, where: str, limit: int = MAX_TEXT_LENGTH, required: bool = True) -> str:
    if raw is None and not required:
        return ""
    if not isinstance(raw, str) or (required and not raw.strip()) or len(raw) > limit:
        raise C4Error(f"{where} must be a non-empty string of at most {limit} characters.")
    return raw


def identifier_uri(raw: Any, where: str) -> str:
    """An ``https`` URI or a relative path used as a label; never resolved."""
    if isinstance(raw, str) and HTTPS_URI.fullmatch(raw):
        return raw
    if (
        isinstance(raw, str)
        and 0 < len(raw) <= MAX_URI_LENGTH
        and "\\" not in raw
        and not raw.startswith("/")
        and "://" not in raw
        and not any(part in ("", ".", "..") for part in raw.split("/"))
        and not re.search(r"[\s\x00-\x1f\x7f]", raw)
    ):
        return raw
    raise C4Error(f"{where} must be an https URI or a relative path.")


def _id_list(raw: Any, where: str, limit: int = MAX_MEMBERS, minimum: int = 1) -> Tuple[str, ...]:
    if not is_json_array(raw) or not minimum <= len(raw) <= limit:
        raise C4Error(f"{where} must be a list of {minimum}-{limit} unique-ids.")
    ids = tuple(unique_id(item, f"{where}[{index}]") for index, item in enumerate(raw))
    if len(set(ids)) != len(ids):
        raise C4Error(f"{where} names a unique-id twice.")
    return ids


def _protocol(raw: Any, where: str) -> Optional[str]:
    if raw is None:
        return None
    if raw not in PROTOCOLS:
        raise C4Error(f"{where}.protocol must be one of {list(PROTOCOLS)}.")
    return str(raw)


def _interface(raw: Any, node_id: str, where: str, references: CalmReferences) -> CalmInterface:
    if is_json_object(raw) and "definition-url" in raw:
        record = closed(raw, _DEFINITION_INTERFACE_KEYS, where)
        interface_id = unique_id(record.get("unique-id"), where)
        url = text(record.get("definition-url"), f"{where}.definition-url", MAX_URI_LENGTH)
        config = record.get("config")
        if not is_json_object(config):
            raise C4Error(f"{where}.config must be an object.")
        protocol = _protocol(config.get("protocol"), f"{where}.config")
        spec = references.document_file(url, f"{where}.definition-url")
        return CalmInterface(interface_id, node_id, protocol=protocol, spec_path=spec)
    record = closed(raw, _OPEN_INTERFACE_KEYS, where)
    interface_id = unique_id(record.get("unique-id"), where)
    if "type" in record and (
        not isinstance(record["type"], str) or not LABEL_PATTERN.fullmatch(record["type"])
    ):
        raise C4Error(f"{where}.type must be a short label of letters and digits.")
    for key in ("name", "description", "audience"):
        if key in record:
            text(
                record[key],
                f"{where}.{key}",
                MAX_NAME_LENGTH if key in ("name", "audience") else MAX_TEXT_LENGTH,
            )
    if "host" in record and not (
        isinstance(record["host"], str) and _HOST.fullmatch(record["host"])
    ):
        raise C4Error(f"{where}.host must be a host name or address.")
    port = record.get("port")
    if port is not None and (type(port) is not int or not 1 <= port <= 65535):
        raise C4Error(f"{where}.port must be an integer from 1 to 65535.")
    for key in ("url", "path", "image"):
        if key in record:
            # Endpoint or image descriptions, never dereferenced.
            text(record[key], f"{where}.{key}", MAX_URI_LENGTH)
    return CalmInterface(interface_id, node_id, protocol=_protocol(record.get("protocol"), where))


def _node(raw: Any, path: str, index: int, references: CalmReferences) -> CalmNode:
    where = f"{path} nodes[{index}]"
    record = closed(raw, _NODE_KEYS, where, _DECORATOR_HINT)
    node_id = unique_id(record.get("unique-id"), where)
    where = f"{path} node {node_id!r}"
    node_type = record.get("node-type")
    if not isinstance(node_type, str) or not (
        node_type in NODE_TYPES or _CUSTOM_NODE_TYPE.fullmatch(node_type)
    ):
        raise C4Error(
            f"{where}.node-type must be one of {list(NODE_TYPES)} or a label of up to 64 "
            "letters, digits, spaces, dots, underscores or hyphens."
        )
    if "details" in record:
        details = closed(record["details"], _DETAILS_KEYS, f"{where}.details")
        for key in sorted(details):
            references.document_file(
                text(details[key], f"{where}.details.{key}", MAX_URI_LENGTH),
                f"{where}.details.{key}",
            )
    interfaces: Tuple[CalmInterface, ...] = ()
    if "interfaces" in record:
        raw_interfaces = record["interfaces"]
        if not is_json_array(raw_interfaces) or len(raw_interfaces) > MAX_INTERFACES:
            raise C4Error(f"{where}.interfaces must be a list of at most {MAX_INTERFACES}.")
        interfaces = tuple(
            _interface(item, node_id, f"{where}.interfaces[{n}]", references)
            for n, item in enumerate(raw_interfaces)
        )
    controls: Tuple[CalmControl, ...] = ()
    if "controls" in record:
        controls = tuple(
            parse_controls(record["controls"], SCOPE_NODE, node_id, f"{where}.controls", references)
        )
    if "description" not in record:
        raise C4Error(f"{where}.description is required.")
    return CalmNode(
        unique_id=node_id,
        node_type=node_type,
        name=text(record.get("name"), f"{where}.name", MAX_NAME_LENGTH),
        description=text(record.get("description"), f"{where}.description", required=False),
        document=path,
        interfaces=interfaces,
        controls=controls,
    )


def _endpoint(raw: Any, where: str) -> Tuple[str, Tuple[str, ...]]:
    record = closed(raw, _ENDPOINT_KEYS, where)
    node = unique_id(record.get("node"), f"{where}.node")
    interfaces: Tuple[str, ...] = ()
    if "interfaces" in record:
        interfaces = _id_list(record["interfaces"], f"{where}.interfaces", MAX_INTERFACES)
    return node, interfaces


def _relationship(
    raw: Any, path: str, index: int, references: CalmReferences
) -> Tuple[CalmRelationship, List[CalmControl]]:
    where = f"{path} relationships[{index}]"
    record = closed(raw, _RELATIONSHIP_KEYS, where, _DECORATOR_HINT)
    relationship_id = unique_id(record.get("unique-id"), where)
    where = f"{path} relationship {relationship_id!r}"
    kinds = record.get("relationship-type")
    if not is_json_object(kinds) or len(kinds) != 1:
        raise C4Error(f"{where}.relationship-type must hold exactly one relationship.")
    (kind,) = kinds
    if kind == OPTIONS:
        raise C4Error(
            f"{where} is an options relationship: a published architecture has made the "
            "decision a pattern leaves open."
        )
    if kind not in _MEMBERS_KEYS:
        raise C4Error(f"{where}.relationship-type must be one of {list(RELATIONSHIP_KINDS)}.")
    body = closed(kinds[kind], _MEMBERS_KEYS[kind], f"{where}.{kind}")
    source_interfaces: Tuple[str, ...] = ()
    target_interfaces: Tuple[str, ...] = ()
    if kind == CONNECTS:
        source, source_interfaces = _endpoint(body.get("source"), f"{where}.connects.source")
        target, target_interfaces = _endpoint(
            body.get("destination"), f"{where}.connects.destination"
        )
        targets: Tuple[str, ...] = (target,)
    else:
        holder = "actor" if kind == INTERACTS else "container"
        source = unique_id(body.get(holder), f"{where}.{kind}.{holder}")
        targets = _id_list(body.get("nodes"), f"{where}.{kind}.nodes")
    controls: List[CalmControl] = []
    if "controls" in record:
        controls = parse_controls(
            record["controls"], SCOPE_RELATIONSHIP, relationship_id, f"{where}.controls", references
        )
    relationship = CalmRelationship(
        unique_id=relationship_id,
        kind=kind,
        source=source,
        targets=targets,
        document=path,
        protocol=_protocol(record.get("protocol"), where),
        description=text(record.get("description"), f"{where}.description", required=False),
        source_interfaces=source_interfaces,
        target_interfaces=target_interfaces,
    )
    return relationship, controls


def _transition(raw: Any, where: str) -> _Transition:
    record = closed(raw, _TRANSITION_KEYS, where)
    sequence = record.get("sequence-number")
    if type(sequence) is not int or sequence < 1:
        raise C4Error(f"{where}.sequence-number must be a positive integer.")
    direction = record.get("direction", SOURCE_TO_DESTINATION)
    if direction not in (SOURCE_TO_DESTINATION, DESTINATION_TO_SOURCE):
        raise C4Error(
            f"{where}.direction must be {SOURCE_TO_DESTINATION} or {DESTINATION_TO_SOURCE}."
        )
    return _Transition(
        relationship_id=unique_id(
            record.get("relationship-unique-id"), f"{where}.relationship-unique-id"
        ),
        sequence=sequence,
        description=text(record.get("description"), f"{where}.description", MAX_NAME_LENGTH),
        reverse=direction == DESTINATION_TO_SOURCE,
    )


def _flow(
    raw: Any, path: str, index: int, references: CalmReferences
) -> Tuple[_Flow, List[CalmControl]]:
    where = f"{path} flows[{index}]"
    record = closed(raw, _FLOW_KEYS, where)
    flow_id = unique_id(record.get("unique-id"), where)
    where = f"{path} flow {flow_id!r}"
    transitions = record.get("transitions")
    if not is_json_array(transitions) or not 1 <= len(transitions) <= MAX_TRANSITIONS:
        raise C4Error(f"{where}.transitions must be a list of 1-{MAX_TRANSITIONS} transitions.")
    parsed = tuple(
        _transition(item, f"{where}.transitions[{n}]") for n, item in enumerate(transitions)
    )
    repeated = sorted(s for s, n in Counter(t.sequence for t in parsed).items() if n > 1)
    if repeated:
        raise C4Error(f"{where} repeats sequence-number {repeated}.")
    if "requirement-url" in record:
        url = text(record["requirement-url"], f"{where}.requirement-url", MAX_URI_LENGTH)
        references.requirement_control_id(url, f"{where}.requirement-url")
    controls: List[CalmControl] = []
    if "controls" in record:
        controls = parse_controls(
            record["controls"], SCOPE_FLOW, flow_id, f"{where}.controls", references
        )
    flow = _Flow(
        unique_id=flow_id,
        name=text(record.get("name"), f"{where}.name", MAX_NAME_LENGTH),
        description=text(record.get("description"), f"{where}.description"),
        transitions=tuple(sorted(parsed, key=lambda t: t.sequence)),
    )
    return flow, controls


def _list(document: Dict[str, Any], key: str, limit: int, where: str) -> List[Any]:
    value = document.get(key, [])
    if not is_json_array(value) or len(value) > limit:
        raise C4Error(f"{where}.{key} must be a list of at most {limit} entries.")
    return value


def parse_architecture(document: Any, path: str, references: CalmReferences) -> CalmDocument:
    """One architecture document, checked against CALM's closed key lists."""
    version = release_of(document, path)
    record = closed(document, _DOCUMENT_KEYS, path)
    if "$id" in record:
        identifier_uri(record["$id"], f"{path}.$id")
    for index, adr in enumerate(_list(record, "adrs", MAX_ADRS, path)):
        identifier_uri(adr, f"{path}.adrs[{index}]")
    if "metadata" in record and not (
        is_json_object(record["metadata"]) or is_json_array(record["metadata"])
    ):
        raise C4Error(f"{path}.metadata must be an object or a list.")
    if not is_json_array(record.get("nodes")):
        raise C4Error(f"{path}.nodes must be a list.")
    parsed = CalmDocument(path=path, version=version)
    for index, raw in enumerate(_list(record, "nodes", MAX_NODES, path)):
        parsed.nodes.append(_node(raw, path, index, references))
    for index, raw in enumerate(_list(record, "relationships", MAX_RELATIONSHIPS, path)):
        relationship, controls = _relationship(raw, path, index, references)
        parsed.relationships.append(relationship)
        parsed.controls.extend(controls)
    for index, raw in enumerate(_list(record, "flows", MAX_FLOWS, path)):
        flow, controls = _flow(raw, path, index, references)
        parsed.flows.append(flow)
        parsed.flow_controls.extend(controls)
    if "controls" in record:
        parsed.controls.extend(
            parse_controls(
                record["controls"], SCOPE_ARCHITECTURE, None, f"{path}.controls", references
            )
        )
    return parsed


class _Namespace:
    """Every unique-id of a source and where it was declared."""

    def __init__(self) -> None:
        self.where: Dict[str, str] = {}

    def add(self, identifier: str, what: str, where: str) -> None:
        if identifier in self.where:
            raise C4Error(
                f"Duplicate unique-id {identifier!r}: {what} in {where} and "
                f"{self.where[identifier]}."
            )
        self.where[identifier] = f"{what} in {where}"


def _check_relationship(
    relationship: CalmRelationship,
    nodes: Mapping[str, CalmNode],
    interfaces: Mapping[str, str],
    container_of: Dict[str, str],
) -> None:
    where = f"{relationship.document} relationship {relationship.unique_id!r}"
    for node_id in (relationship.source, *relationship.targets):
        if node_id not in nodes:
            raise C4Error(f"{where} names unknown node {node_id!r}.")
    if (
        relationship.kind in (DEPLOYED_IN, COMPOSED_OF)
        and relationship.source in relationship.targets
    ):
        raise C4Error(f"{where} puts node {relationship.source!r} inside itself.")
    if relationship.kind == CONNECTS:
        for node_id, named in (
            (relationship.source, relationship.source_interfaces),
            (relationship.targets[0], relationship.target_interfaces),
        ):
            for interface_id in named:
                if interfaces.get(interface_id) != node_id:
                    raise C4Error(
                        f"{where} names interface {interface_id!r}, which node {node_id!r} "
                        "does not declare."
                    )
    if relationship.kind == COMPOSED_OF:
        for member in relationship.targets:
            held = container_of.get(member)
            if held is not None and held != relationship.source:
                raise C4Error(
                    f"Node {member!r} is composed into two containers, {held!r} and "
                    f"{relationship.source!r}."
                )
            container_of[member] = relationship.source


def _check_containment(container_of: Mapping[str, str]) -> None:
    """Fails when composed-of relationships form a cycle; each node is walked once."""
    settled: Set[str] = set()
    for start in sorted(container_of):
        walked: Set[str] = set()
        current: Optional[str] = start
        while current is not None and current not in settled:
            if current in walked:
                raise C4Error(f"composed-of relationships form a cycle at node {current!r}.")
            walked.add(current)
            current = container_of.get(current)
        settled |= walked


def _flow_messages(
    flow: _Flow, path: str, relationships: Mapping[str, CalmRelationship], budget: int
) -> Tuple[FlowMessage, ...]:
    """The flow's messages in sequence order; more than ``budget`` fails."""
    messages: List[FlowMessage] = []
    for transition in flow.transitions:
        relationship = relationships.get(transition.relationship_id)
        where = f"{path} flow {flow.unique_id!r} transition {transition.sequence}"
        if relationship is None:
            raise C4Error(f"{where} names unknown relationship {transition.relationship_id!r}.")
        if relationship.kind not in (CONNECTS, INTERACTS):
            raise C4Error(
                f"{where} names {relationship.kind} relationship {relationship.unique_id!r}; a "
                "transition needs a connects or interacts relationship."
            )
        if len(messages) + len(relationship.targets) > budget:
            raise C4Error(
                f"The flows of the CALM source make more than {MAX_FLOW_MESSAGES} messages in "
                f"all, at {where}."
            )
        for target in relationship.targets:
            source, destination = relationship.source, target
            if transition.reverse:
                source, destination = destination, source
            messages.append(
                FlowMessage(
                    transition.sequence,
                    relationship.unique_id,
                    source,
                    destination,
                    transition.description,
                )
            )
    return tuple(messages)


def assemble(
    documents: Sequence[CalmDocument],
    decorators: Iterable[CalmDecorator] = (),
    referenced_files: Optional[Mapping[str, Tuple[int, int]]] = None,
) -> CalmModel:
    """The model of one source: identifiers unique, every reference resolved."""
    if not documents:
        raise C4Error("The CALM source holds no architecture document.")
    versions = sorted({document.version for document in documents})
    if len(versions) > 1:
        raise C4Error(
            f"The architecture documents declare different CALM releases {versions}; use one."
        )
    namespace = _Namespace()
    nodes: Dict[str, CalmNode] = {}
    interfaces: Dict[str, str] = {}
    relationships: Dict[str, CalmRelationship] = {}
    for document in documents:
        for node in document.nodes:
            namespace.add(node.unique_id, "node", document.path)
            nodes[node.unique_id] = node
            for interface in node.interfaces:
                namespace.add(interface.unique_id, "interface", document.path)
                interfaces[interface.unique_id] = node.unique_id
    if len(nodes) > MAX_NODES:
        raise C4Error(f"The CALM source declares more than {MAX_NODES} nodes in all.")
    for document in documents:
        for relationship in document.relationships:
            namespace.add(relationship.unique_id, "relationship", document.path)
            relationships[relationship.unique_id] = relationship
    if len(relationships) > MAX_RELATIONSHIPS:
        raise C4Error(
            f"The CALM source declares more than {MAX_RELATIONSHIPS} relationships in all."
        )
    container_of: Dict[str, str] = {}
    for relationship_id in sorted(relationships):
        _check_relationship(relationships[relationship_id], nodes, interfaces, container_of)
    _check_containment(container_of)
    if sum(len(document.flows) for document in documents) > MAX_FLOWS:
        raise C4Error(f"The CALM source declares more than {MAX_FLOWS} flows in all.")
    flows: List[CalmFlow] = []
    budget = MAX_FLOW_MESSAGES
    for document in documents:
        for flow in document.flows:
            namespace.add(flow.unique_id, "flow", document.path)
            messages = _flow_messages(flow, document.path, relationships, budget)
            budget -= len(messages)
            flows.append(
                CalmFlow(flow.unique_id, flow.name, flow.description, document.path, messages)
            )
    for decorator in decorators:
        namespace.add(decorator.unique_id, "decorator", decorator.path)
    controls = [
        control
        for document in documents
        for control in (
            *(c for node in document.nodes for c in node.controls),
            *document.controls,
            *document.flow_controls,
        )
    ]
    return CalmModel(
        version=versions[0],
        nodes=nodes,
        relationships=relationships,
        flows=sorted(flows, key=lambda flow: flow.unique_id),
        controls=controls,
        referenced_files=dict(sorted((referenced_files or {}).items())),
    )


NODE = "node"
RELATIONSHIP = "relationship"
FLOW = "flow"


def declared_ids(documents: Sequence[CalmDocument]) -> Dict[str, Tuple[str, str]]:
    """Node, relationship or flow unique-id -> (the path of the document declaring it,
    NODE, RELATIONSHIP or FLOW). A unique-id is declared once across a source
    (``assemble``)."""
    declared: Dict[str, Tuple[str, str]] = {}
    for document in documents:
        declared.update((node.unique_id, (document.path, NODE)) for node in document.nodes)
        declared.update(
            (r.unique_id, (document.path, RELATIONSHIP)) for r in document.relationships
        )
        declared.update((f.unique_id, (document.path, FLOW)) for f in document.flows)
    return declared
