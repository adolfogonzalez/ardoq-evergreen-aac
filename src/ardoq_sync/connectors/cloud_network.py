"""The network of one cloud's tree, in one vocabulary for every cloud (ADR 0060).

A connector hands this module what its source says of each resource's place in
the network, as plain leaves (``cloud_network_azure`` and its siblings), and
``Model.finish`` works out the rest inside the one tree: which network a subnet
belongs to, which subnet a resource sits in, which networks are peered, where a
subnet's default route leads and which rule sets govern it. It stamps the
fields of ``cloud_network_catalogue`` on the nodes and ties them with named
references. Nothing here makes a request.

Metadata only: names, address ranges, counts and states. A rule is counted,
never kept, and no address of a single host is read. Every list is bounded,
and what was cut or not read is said on the root of the tree, never hidden.
"""

import functools
import hashlib
import ipaddress
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import (
    Any,
    Callable,
    Dict,
    FrozenSet,
    Iterable,
    List,
    Mapping,
    Optional,
    ParamSpec,
    Sequence,
    Set,
    Tuple,
)

from ardoq_sync.architecture import cloud_network_catalogue as names
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.setting_parsers import ReferenceType
from ardoq_sync.utils.json_types import is_json_array, is_mapping
from ardoq_sync.utils.text import bounded as bounded_text

# The key a connector keeps a resource's leaves under on the record it built.
LEAVES = "network"
# Bounds for what one resource may name, against a payload that never ends.
MAX_KEYS = 200
MAX_ROUTES = 500
MAX_PAIRS = 200
# The subnets of one network that become components beside it, where a source
# returns them inside the network's own document, as Azure does. Azure allows
# a virtual network 3,000 subnets, so a network within the provider's limit is
# never cut; one that returns more is cut here and says so.
MAX_SUBNETS_PER_NETWORK = 3000
# Bounds for what a field shows.
MAX_SHOWN = 20
MAX_TEXT = 256
MAX_FIELD_CHARS = 1000
CHILD_DIGEST_CHARS = 12
DEFAULT_DESTINATIONS = ("0.0.0.0/0",)
# Where a node's own statement of its environment is looked for: its tags or
# labels, under either name, whatever the case.
_TAG_MAPS = ("tags", "labels")
_ENVIRONMENT_TAGS = ("environment", "env")
# The name a network takes in another's list when the tree does not hold it and
# its source gave it none.
UNNAMED_PEER = "another network"
# Whether a list a reader took through ``bounded`` held more than it kept,
# since ``saying_cut`` last began a record.
_list_cut: ContextVar[bool] = ContextVar("cloud_network_list_cut", default=False)
_P = ParamSpec("_P")


def bounded(value: object, limit: int = MAX_KEYS) -> Sequence[Any]:
    """The first ``limit`` entries of a list a source returned, or none when it
    is no list. A list that held more is remembered, for ``saying_cut``."""
    if not is_json_array(value):
        return ()
    if len(value) > limit:
        _list_cut.set(True)
    return value[:limit]


def saying_cut(reader: Callable[_P, Dict[str, Any]]) -> Callable[_P, Dict[str, Any]]:
    """``reader``, whose leaves then say ``cut`` when a list it took through
    ``bounded`` was longer than it kept, so that no list is cut in silence."""

    @functools.wraps(reader)
    def read(*args: _P.args, **kwargs: _P.kwargs) -> Dict[str, Any]:
        token = _list_cut.set(False)
        try:
            leaves = reader(*args, **kwargs)
            if leaves and _list_cut.get():
                leaves["cut"] = True
            return leaves
        finally:
            _list_cut.reset(token)

    return read


def reference_types(settings: EngineSettings) -> Dict[str, ReferenceType]:
    """The type each reference of the model is sent with, as ``settings`` hold
    it: the reference's name to a type's numeric ID or its label."""
    return {
        name: getattr(settings, setting)
        for name, setting in names.NETWORK_REFERENCE_SETTINGS.items()
    }


# What a root says of a network whose subnets were not read whole, other than
# by the bound.
UNREAD_SUBNETS = "subnets of a network whose document could not be read whole"


def key_of(value: object) -> str:
    """``value`` as a key: lower case, without surrounding space; nothing when it
    is not text."""
    return value.strip().lower() if isinstance(value, str) else ""


def _text(value: object) -> str:
    return bounded_text(value, MAX_TEXT)


def _keys(values: object, limit: int = MAX_KEYS) -> Tuple[str, ...]:
    if isinstance(values, str):
        values = [values]
    if not is_json_array(values):
        return ()
    return tuple(dict.fromkeys(key for key in (key_of(v) for v in values[:limit]) if key))


def _over(values: object, limit: int = MAX_KEYS) -> bool:
    return is_json_array(values) and len(values) > limit


def _count(value: object) -> Optional[int]:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _one_of(value: object, allowed: Sequence[str]) -> str:
    return value if isinstance(value, str) and value in allowed else ""


@dataclass(frozen=True)
class Route:
    """One route: where it leads, as a next hop of the catalogue, and the
    resource it leads through when the source names one. ``priority`` is the
    source's own order among routes to one destination, lowest first, where it
    states one; ``tagged`` says the route applies only to the resources that
    carry a tag of it, and so is not the route of the whole subnet."""

    destination: str
    hop: str
    via: str = ""
    priority: Optional[int] = None
    tagged: bool = False


@dataclass(frozen=True)
class Peer:
    """One peering of a network: the peer's key and name, and what the source
    says of the peering's state and of whose account the peer is in."""

    network: str
    name: str = ""
    state: str = ""
    scope: str = ""


@dataclass(frozen=True)
class Part:
    """What a source says of one resource's place in the network.

    ``kind``: what it is, for a component of the network; empty for a workload.
    ``keys``: the names other resources know it by. ``network``, ``subnets``:
    where it sits. ``owner``: on an interface, the resource it belongs to, which
    then sits where the interface does. ``route_table`` and ``rule_sets``: what
    a subnet names as its own; ``serves``: the subnets a route table, a gateway
    or a rule set says it applies to; ``main_for``: the network whose subnets
    use this route table unless they name another; ``governs``: the network a
    rule set applies to as a whole. ``joins``: the networks a
    peering joins; ``peer_gateway``: the other end of a peering that names a
    gateway and not a network. ``attaches``: the hubs, gateways or networks it
    is attached to; ``pairs``: attachments between two other resources that
    this record states. ``counts_for``: the resource this record is one more
    of, such as a zone's record set. ``cut``: a list of it was longer than read.
    """

    kind: str = ""
    keys: Tuple[str, ...] = ()
    ranges: Tuple[str, ...] = ()
    network: str = ""
    subnets: Tuple[str, ...] = ()
    owner: str = ""
    attachment: bool = False
    route_table: str = ""
    rule_sets: Tuple[str, ...] = ()
    serves: Tuple[str, ...] = ()
    main_for: str = ""
    governs: str = ""
    peers: Tuple[Peer, ...] = ()
    joins: Tuple[str, ...] = ()
    peer_gateway: str = ""
    attaches: Tuple[str, ...] = ()
    pairs: Tuple[Tuple[str, str], ...] = ()
    routes: Tuple[Route, ...] = ()
    route_count: Optional[int] = None
    default_hop: str = ""
    gateway: str = ""
    scheme: str = ""
    service: str = ""
    state: str = ""
    scope: str = ""
    inbound: Optional[int] = None
    outbound: Optional[int] = None
    dns_name: str = ""
    visibility: str = ""
    records: Optional[int] = None
    counts_for: str = ""
    sharing: str = ""
    cut: bool = False


def single_host(destination: str) -> bool:
    """Whether ``destination`` is the address of one host: a bare address, or a
    range that holds one. A name, such as a service's or a prefix list's, is not."""
    try:
        return ipaddress.ip_network(destination.strip(), strict=False).num_addresses == 1
    except ValueError:
        return False


def without_hosts(routes: Iterable[Mapping[str, Any]]) -> List[Mapping[str, Any]]:
    """``routes`` less those that lead to one host. A reader drops them before
    it keeps a record, so the address is in no record; it counts the routes
    from the source's own list, and so the count still holds them."""
    return [route for route in routes if not single_host(str(route.get("destination") or ""))]


def _routes(values: object) -> Tuple[Tuple[Route, ...], bool, int]:
    """The routes in ``values``, whether there were more than the bound, and
    how many led to one host: those are counted and never kept."""
    if not is_json_array(values):
        return (), False, 0
    found: List[Route] = []
    hosts = 0
    for value in values[:MAX_ROUTES]:
        if not is_mapping(value):
            continue
        destination = _text(value.get("destination"))
        hop = _one_of(value.get("hop"), names.NEXT_HOPS) or names.HOP_OTHER
        if not destination:
            continue
        if single_host(destination):
            hosts += 1
            continue
        found.append(
            Route(
                destination,
                hop,
                key_of(value.get("via")),
                _count(value.get("priority")),
                value.get("tagged") is True,
            )
        )
    return tuple(found), len(values) > MAX_ROUTES, hosts


def _peers(values: object) -> Tuple[Tuple[Peer, ...], bool]:
    if not is_json_array(values):
        return (), False
    found: List[Peer] = []
    for value in values[:MAX_KEYS]:
        if not is_mapping(value):
            continue
        network = key_of(value.get("network"))
        if network:
            found.append(
                Peer(
                    network,
                    _text(value.get("name")),
                    _one_of(value.get("state"), names.CONNECTION_STATES),
                    _one_of(value.get("scope"), names.PEERING_SCOPES),
                )
            )
    return tuple(found), len(values) > MAX_KEYS


def _pairs(values: object) -> Tuple[Tuple[Tuple[str, str], ...], bool]:
    if not is_json_array(values):
        return (), False
    found: List[Tuple[str, str]] = []
    for value in values[:MAX_PAIRS]:
        if is_json_array(value) and len(value) == 2:
            start, end = key_of(value[0]), key_of(value[1])
            if start and end:
                found.append((start, end))
    return tuple(found), len(values) > MAX_PAIRS


def part_of(leaves: object, own_keys: Iterable[object] = ()) -> Optional[Part]:
    """The part in ``leaves``, as a connector kept them on a record, with
    ``own_keys`` among the names the resource is known by. None when the record
    holds no leaves: it has no place in the network that anybody read."""
    if not is_mapping(leaves) or not leaves:
        return None
    routes, routes_cut, host_routes = _routes(leaves.get("routes"))
    route_count = _count(leaves.get("route_count"))
    if route_count is None and host_routes:
        # The routes to one host are of the count though none is shown.
        route_count = len(routes) + host_routes
    peers, peers_cut = _peers(leaves.get("peers"))
    pairs, pairs_cut = _pairs(leaves.get("pairs"))
    listed = ("ranges", "subnets", "rule_sets", "serves", "joins", "attaches")
    keys = dict.fromkeys(
        key for key in (*(key_of(k) for k in own_keys), *_keys(leaves.get("keys"))) if key
    )
    ranges = leaves.get("ranges")
    return Part(
        kind=_one_of(leaves.get("kind"), names.NETWORK_KINDS),
        keys=tuple(keys),
        ranges=tuple(
            dict.fromkeys(
                text
                for text in (_text(r) for r in (ranges if is_json_array(ranges) else ())[:MAX_KEYS])
                if text
            )
        ),
        network=key_of(leaves.get("network")),
        subnets=_keys(leaves.get("subnets")),
        owner=key_of(leaves.get("owner")),
        attachment=leaves.get("attachment") is True,
        route_table=key_of(leaves.get("route_table")),
        rule_sets=_keys(leaves.get("rule_sets")),
        serves=_keys(leaves.get("serves")),
        main_for=key_of(leaves.get("main_for")),
        governs=key_of(leaves.get("governs")),
        peers=peers,
        joins=_keys(leaves.get("joins")),
        peer_gateway=key_of(leaves.get("peer_gateway")),
        attaches=_keys(leaves.get("attaches")),
        pairs=pairs,
        routes=routes,
        route_count=route_count,
        default_hop=_one_of(leaves.get("default_hop"), names.NEXT_HOPS),
        gateway=_one_of(leaves.get("gateway"), names.GATEWAY_TYPES),
        scheme=_one_of(leaves.get("scheme"), names.LOAD_BALANCER_SCHEMES),
        service=_text(leaves.get("service")),
        state=_one_of(leaves.get("state"), names.CONNECTION_STATES),
        scope=_one_of(leaves.get("scope"), names.PEERING_SCOPES),
        inbound=_count(leaves.get("inbound")),
        outbound=_count(leaves.get("outbound")),
        dns_name=_text(leaves.get("dns_name")),
        visibility=_one_of(leaves.get("visibility"), names.DNS_VISIBILITIES),
        records=_count(leaves.get("records")),
        counts_for=key_of(leaves.get("counts_for")),
        sharing=_one_of(leaves.get("sharing"), names.SHARINGS),
        cut=(
            leaves.get("cut") is True
            or routes_cut
            or peers_cut
            or pairs_cut
            or any(_over(leaves.get(name)) for name in listed)
        ),
    )


def shown(values: Iterable[str]) -> str:
    """``values`` as one field: the first of them in order, each whole, and how
    many more. One the field has no room for is left out whole and counted: a
    part of an address would reach a masked environment as it stands, since
    masking finds an address only whole (ADR 0061)."""
    unique = list(dict.fromkeys(value for value in values if value))
    kept = min(len(unique), MAX_SHOWN)
    while True:
        text = ", ".join(unique[:kept])
        if len(unique) > kept:
            text = f"{text} (+{len(unique) - kept} more)".lstrip()
        if kept == 0 or len(text) <= MAX_FIELD_CHARS:
            return text
        kept -= 1


def environment_of(node: ResourceNode) -> str:
    """The environment ``node`` states in its own tags or labels, lower case;
    nothing when it states none."""
    for holder in _TAG_MAPS:
        tags = node.extra_fields.get(holder)
        if not is_mapping(tags):
            continue
        for key, value in tags.items():
            if str(key).lower() in _ENVIRONMENT_TAGS:
                text = key_of(value)
                if text:
                    return text[:MAX_TEXT]
    return ""


def worst_state(states: Iterable[str]) -> str:
    """The state furthest from connected among ``states``."""
    order = (
        names.STATE_DISCONNECTED,
        names.STATE_PENDING,
        names.NOT_REPORTED,
        names.STATE_CONNECTED,
    )
    found = {state or names.NOT_REPORTED for state in states}
    return next((state for state in order if state in found), "")


@dataclass
class _Links:
    """What was worked out between the nodes of one tree."""

    networks_of: Dict[str, str] = field(default_factory=dict[str, str])
    subnets_in: Dict[str, List[str]] = field(default_factory=dict[str, List[str]])
    placed: Dict[str, Dict[str, None]] = field(default_factory=dict[str, Dict[str, None]])
    sits_in: Dict[str, Dict[str, None]] = field(default_factory=dict[str, Dict[str, None]])
    tables: Dict[str, str] = field(default_factory=dict[str, str])
    rules: Dict[str, Dict[str, None]] = field(default_factory=dict[str, Dict[str, None]])
    peers: Dict[str, Dict[str, Peer]] = field(default_factory=dict[str, Dict[str, Peer]])
    records: Dict[str, int] = field(default_factory=dict[str, int])
    loose_routes: Dict[str, List[Route]] = field(default_factory=dict[str, List[Route]])
    loose_counts: Dict[str, int] = field(default_factory=dict[str, int])


class Model:
    """One tree's network. A connector notes each resource's leaves as it builds
    the node, says what it could not read, and calls ``finish`` once."""

    def __init__(self, on: bool, references: Optional[Mapping[str, ReferenceType]] = None) -> None:
        self.on = on
        # The type each reference is sent with, by the reference's own name;
        # one not named here is sent by that name.
        self._references: Mapping[str, ReferenceType] = references or {}
        self._parts: Dict[str, Part] = {}
        self._children: Dict[str, List[Mapping[str, Any]]] = {}
        self._unread: Dict[str, None] = {}
        self._truncated: Dict[str, None] = {}
        # The references this read may have missed between two resources it
        # did read, by name; and whether the tree was finished at all.
        self._unstated: Dict[str, None] = {}
        self._finished = False
        self._cut_types: Dict[str, None] = {}

    @property
    def cut_types(self) -> FrozenSet[str]:
        """The resource types of the nodes a network holds in its own document
        that were cut at the bound: more of them exist than the tree states, so
        one the tree lacks is not gone."""
        return frozenset(self._cut_types)

    def stated_whole(self) -> Tuple[ReferenceType, ...]:
        """The types of the network's references this tree stated whole, as they
        are sent: a reference of one of them between two resources of the tree
        that the tree does not state no longer holds. None until the tree is
        finished, and none of a reference a gap in the read may have hidden."""
        if not self.on or not self._finished:
            return ()
        return tuple(
            self._references.get(name, name)
            for name in names.NETWORK_REFERENCE_SETTINGS
            if name not in self._unstated
        )

    def _leave_unstated(self, between: Optional[Iterable[str]]) -> None:
        for name in names.NETWORK_REFERENCE_SETTINGS if between is None else between:
            self._unstated[name] = None

    def note(self, node_id: str, leaves: object, *own_keys: object) -> None:
        """Keeps what a source says of the node ``node_id``."""
        if not self.on:
            return
        part = part_of(leaves, own_keys)
        if part is None:
            return
        self._parts[node_id] = part
        if not is_mapping(leaves):
            return
        children = leaves.get("children")
        kept: List[Mapping[str, Any]] = []
        if is_json_array(children) and children:
            kept = [c for c in children[:MAX_SUBNETS_PER_NETWORK] if is_mapping(c)]
            self._children[node_id] = kept
        over = is_json_array(children) and len(children) > MAX_SUBNETS_PER_NETWORK
        if over or leaves.get("children_cut") is True:
            if over or leaves.get("children_over") is True:
                self._truncated[f"{names.KIND_SUBNET} of a network"] = None
            else:
                # Not cut at a bound: the network's document, or its list of
                # subnets, could not be read whole. ``cut`` is no guide: it says
                # any list of the network was, its peerings among them.
                self._unread[UNREAD_SUBNETS] = None
            self._leave_unstated(None)
            # The types of what the network holds, and those it says it holds
            # where it holds none the tree could keep.
            said = leaves.get("children_types")
            for kind in (
                *(child.get("type") for child in kept),
                *(said[:MAX_KEYS] if is_json_array(said) else ()),
            ):
                if isinstance(kind, str) and kind:
                    self._cut_types[kind[:MAX_TEXT]] = None

    def unread(self, what: str, between: Optional[Iterable[str]] = None) -> None:
        """Says that ``what`` of the network could not be read this run.
        ``between`` names the references that listing states between two other
        resources, which are then not stated whole; without it any may be."""
        if self.on and what:
            self._unread[what[:MAX_TEXT]] = None
            self._leave_unstated(between)

    def truncated(self, what: str, between: Optional[Iterable[str]] = None) -> None:
        """Says that the listing of ``what`` was cut at its bound; ``between``
        is as for ``unread``."""
        if self.on and what:
            self._truncated[what[:MAX_TEXT]] = None
            self._leave_unstated(between)

    def finish(self, nodes: List[ResourceNode], root_id: str) -> int:
        """Adds the nodes a network holds inside its own document, stamps the
        fields and ties the nodes of ``nodes``; returns how many components of
        the network the tree holds. With the model off it does nothing."""
        if not self.on:
            return 0
        self._add_children(nodes)
        tree = _Tree(nodes, self._parts, self._references)
        tree.stamp()
        cut = sum(1 for part in tree.parts.values() if part.cut)
        if cut:
            self._truncated[f"lists of {cut} resources"] = None
            self._leave_unstated(None)
        self._finished = True
        root = next((node for node in nodes if node.id == root_id), None)
        if root is not None:
            # A workload's own word of its subnet is not a read of the network.
            self._stamp_root(root, any(part.kind for part in tree.parts.values()))
        return sum(1 for part in tree.parts.values() if part.kind)

    def _stamp_root(self, root: ResourceNode, anything: bool) -> None:
        missing = [*self._unread, *(f"{what} (cut short)" for what in self._truncated)]
        if not anything:
            status = names.NOT_REPORTED
        elif missing:
            status = names.READ_PARTLY
        else:
            status = names.READ_REPORTED
        root.extra_fields[names.READ_STATUS] = status
        if missing:
            root.extra_fields[names.UNREAD] = shown(sorted(missing))

    def _add_children(self, nodes: List[ResourceNode]) -> None:
        """A subnet an Azure network holds in its own document becomes a node
        beside the network, named after both."""
        by_id = {node.id: node for node in nodes}
        for parent_id, children in self._children.items():
            parent = by_id.get(parent_id)
            if parent is None:
                continue
            for child in children:
                child_key = key_of(child.get("id"))
                name = _text(child.get("name"))
                part = part_of(child.get("leaves"), (child_key,))
                if not child_key or not name or part is None:
                    continue
                digest = hashlib.sha256(child_key.encode("utf-8")).hexdigest()[:CHILD_DIGEST_CHARS]
                node_id = f"{parent.id}#{digest}"
                if node_id in by_id:
                    continue
                kind = str(child.get("type") or "")[:MAX_TEXT]
                node = ResourceNode(
                    id=node_id,
                    name=f"{parent.name}/{name}",
                    depth=parent.depth,
                    source=parent.source,
                    parent_id=parent.parent_id,
                    description=f"{parent.source} {part.kind or 'network part'} of {parent.name}",
                    resource_type=kind,
                    extra_fields={
                        key: parent.extra_fields[key]
                        for key in ("location", "region")
                        if key in parent.extra_fields
                    },
                )
                nodes.append(node)
                by_id[node_id] = node
                self._parts[node_id] = part


class _Tree:
    """One tree's nodes and the parts read of them, indexed by key."""

    def __init__(
        self,
        nodes: Sequence[ResourceNode],
        parts: Mapping[str, Part],
        references: Mapping[str, ReferenceType],
    ) -> None:
        self.references = references
        self.nodes = {node.id: node for node in nodes if node.id in parts}
        self.parts = {node_id: parts[node_id] for node_id in self.nodes}
        self.by_key: Dict[str, str] = {}
        ambiguous: Set[str] = set()
        for node_id, part in self.parts.items():
            for key in part.keys:
                if self.by_key.setdefault(key, node_id) != node_id:
                    ambiguous.add(key)
        # A key two resources answer to names neither.
        for key in ambiguous:
            del self.by_key[key]
        self.links = _Links()

    def find(self, key: str) -> Optional[str]:
        return self.by_key.get(key) if key else None

    def of_kind(self, key: str, *kinds: str) -> Optional[str]:
        found = self.find(key)
        return found if found is not None and self.parts[found].kind in kinds else None

    def name(self, node_id: str) -> str:
        return self.nodes[node_id].name

    def stamp(self) -> None:
        self._place()
        self._route()
        self._peer()
        for node_id in self.nodes:
            self._stamp(node_id)

    # --- working out ---------------------------------------------------------

    def _place(self) -> None:
        """Which network each component belongs to, and what sits in each subnet."""
        links = self.links
        for node_id, part in self.parts.items():
            network = self.of_kind(part.network, names.KIND_NETWORK)
            if network is not None and network != node_id:
                links.networks_of[node_id] = network
                if part.kind == names.KIND_SUBNET:
                    links.subnets_in.setdefault(network, []).append(node_id)
            target = self.find(part.counts_for)
            if target is not None:
                links.records[target] = links.records.get(target, 0) + 1
        for node_id, part in self.parts.items():
            holder = node_id
            if part.attachment:
                owner = self.find(part.owner)
                holder = owner if owner is not None else node_id
            for key in part.subnets:
                subnet = self.of_kind(key, names.KIND_SUBNET)
                if subnet is None:
                    continue
                links.placed.setdefault(subnet, {})[holder] = None
                for sitter in (node_id, holder):
                    links.sits_in.setdefault(sitter, {})[subnet] = None
                    if sitter not in links.networks_of and subnet in links.networks_of:
                        links.networks_of[sitter] = links.networks_of[subnet]

    def _route(self) -> None:
        """The route table and the rule sets of each subnet, from either side."""
        links = self.links
        mains: Dict[str, str] = {}
        for node_id, part in self.parts.items():
            if part.kind == names.KIND_ROUTE_TABLE:
                main = self.of_kind(part.main_for, names.KIND_NETWORK)
                if main is not None:
                    mains.setdefault(main, node_id)
            for key in part.serves:
                subnet = self.of_kind(key, names.KIND_SUBNET)
                if subnet is None:
                    continue
                if part.kind == names.KIND_ROUTE_TABLE:
                    links.tables.setdefault(subnet, node_id)
                elif part.kind in (names.KIND_RULE_SET, names.KIND_FIREWALL):
                    links.rules.setdefault(subnet, {})[node_id] = None
            if part.kind == names.KIND_ROUTE:
                network = links.networks_of.get(node_id)
                if network is not None:
                    links.loose_routes.setdefault(network, []).extend(part.routes)
                    links.loose_counts[network] = links.loose_counts.get(network, 0) + (
                        part.route_count if part.route_count is not None else len(part.routes)
                    )
        for node_id, part in self.parts.items():
            if part.kind != names.KIND_SUBNET:
                continue
            own = self.of_kind(part.route_table, names.KIND_ROUTE_TABLE)
            if own is not None:
                links.tables[node_id] = own
            elif node_id not in links.tables:
                main = mains.get(links.networks_of.get(node_id, ""))
                if main is not None:
                    links.tables[node_id] = main
            for key in part.rule_sets:
                rule_set = self.of_kind(key, names.KIND_RULE_SET, names.KIND_FIREWALL)
                if rule_set is not None:
                    links.rules.setdefault(node_id, {})[rule_set] = None

    def _joined(self, node_id: str) -> List[str]:
        """The networks of this tree a peering joins, its own first."""
        return self._ends(node_id)[0]

    def _ends(self, node_id: str) -> Tuple[List[str], List[Peer]]:
        """The networks of this tree a peering joins, its own first, and the
        ends the tree does not hold: a network of another account, region or
        tenancy, by the key its source gave and with the peering's own state
        and scope."""
        part = self.parts[node_id]
        found: Dict[str, None] = {}
        outside: Dict[str, Peer] = {}
        own = self.links.networks_of.get(node_id)
        if own is not None:
            found[own] = None
        for key in part.joins:
            network = self.of_kind(key, names.KIND_NETWORK)
            if network is not None:
                found[network] = None
            else:
                outside[key] = Peer(key, key, part.state, part.scope)
        if part.peer_gateway:
            other = self.of_kind(part.peer_gateway, names.KIND_PEERING)
            if other is not None and other in self.links.networks_of:
                found[self.links.networks_of[other]] = None
            else:
                # The other end is a gateway, which names no network.
                outside[part.peer_gateway] = Peer(part.peer_gateway, "", part.state, part.scope)
        return list(found), list(outside.values())

    def _peer(self) -> None:
        """Which networks are peered, from a network's own list and from the
        peerings that are resources of their own."""
        peers = self.links.peers
        for node_id, part in self.parts.items():
            if part.kind == names.KIND_NETWORK:
                for peer in part.peers:
                    target = self.of_kind(peer.network, names.KIND_NETWORK)
                    peers.setdefault(node_id, {})[target or peer.network] = peer
            elif part.kind == names.KIND_PEERING:
                joined, outside = self._ends(node_id)
                for network in joined:
                    for other in joined:
                        if other != network:
                            peers.setdefault(network, {}).setdefault(
                                other, Peer(other, "", part.state, part.scope)
                            )
                    for peer in outside:
                        peers.setdefault(network, {}).setdefault(peer.network, peer)

    def _crossing(self, node_id: str, others: Iterable[str]) -> Tuple[str, List[str]]:
        """Whether a network and those it is joined to state different
        environments, and the names of those that do. A peer outside the tree,
        or one that states no environment, leaves it not known unless another
        peer settles it."""
        own = environment_of(self.nodes[node_id])
        crossing: List[str] = []
        known = bool(own)
        for other in others:
            theirs = environment_of(self.nodes[other]) if other in self.nodes else ""
            if not own or not theirs:
                known = False
            elif theirs != own:
                crossing.append(f"{self.name(other)} ({theirs})")
        if crossing:
            return names.CROSSES, crossing
        return (names.SAME_ENVIRONMENT if known else names.NOT_KNOWN), []

    def _default_hop(self, routes: Sequence[Route]) -> str:
        """Where the default route among ``routes`` leads: the one the source
        would choose, which is the one of lowest priority that applies to every
        resource. A route for tagged resources alone is taken only when there is
        no other. Between routes the source ranks alike the hop's own name
        decides, so the order a listing came in never does."""
        defaults = [route for route in routes if route.destination in DEFAULT_DESTINATIONS]
        if not defaults:
            return ""
        return min(
            defaults,
            key=lambda route: (
                route.tagged,
                route.priority if route.priority is not None else 0,
                route.hop,
            ),
        ).hop

    # --- stamping ------------------------------------------------------------

    def _link(self, node_id: str, target: Optional[str], reference: str) -> None:
        if target is None or target == node_id or target not in self.nodes:
            return
        pair = (target, self.references.get(reference, reference))
        relationships = self.nodes[node_id].relationships
        if pair not in relationships:
            relationships.append(pair)

    def _stamp(self, node_id: str) -> None:
        part = self.parts[node_id]
        node = self.nodes[node_id]
        links = self.links
        fields: Dict[str, Any] = {}
        if part.kind:
            fields[names.NETWORK_KIND] = part.kind
        network = links.networks_of.get(node_id)
        if network is not None:
            fields[names.NETWORK_NAME] = self.name(network)
        subnets = list(links.sits_in.get(node_id, {}))
        if subnets:
            fields[names.SUBNETS] = shown(sorted(self.name(subnet) for subnet in subnets))
        for subnet in subnets:
            self._link(node_id, subnet, names.REFERENCE_LOCATED_IN)
        if not subnets and part.kind != names.KIND_NETWORK:
            self._link(node_id, network, names.REFERENCE_LOCATED_IN)
        for key in part.attaches:
            self._link(node_id, self.find(key), names.REFERENCE_ATTACHED_TO)
        for start, end in part.pairs:
            first = self.find(start)
            if first is not None:
                self._link(first, self.find(end), names.REFERENCE_ATTACHED_TO)
        for key in part.rule_sets:
            self._link(
                node_id,
                self.of_kind(key, names.KIND_RULE_SET, names.KIND_FIREWALL),
                names.REFERENCE_GOVERNED_BY,
            )
        for field_name, value in (
            (names.GATEWAY_TYPE, part.gateway),
            (names.LOAD_BALANCER_SCHEME, part.scheme),
            (names.PRIVATE_SERVICE, part.service),
            (names.DNS_ZONE_NAME, part.dns_name),
            (names.SHARING, part.sharing),
        ):
            if value:
                fields[field_name] = value
        if part.inbound is not None:
            fields[names.INBOUND_RULE_COUNT] = part.inbound
        if part.outbound is not None:
            fields[names.OUTBOUND_RULE_COUNT] = part.outbound
        if part.state:
            fields[names.CONNECTION_STATE] = part.state
        stampers = {
            names.KIND_NETWORK: self._network,
            names.KIND_SUBNET: self._subnet,
            names.KIND_ROUTE_TABLE: self._routes_of,
            names.KIND_ROUTE: self._routes_of,
            names.KIND_PEERING: self._peering,
            names.KIND_RULE_SET: self._rule_set,
            names.KIND_FIREWALL: self._rule_set,
            names.KIND_DNS_ZONE: self._zone,
            names.KIND_GATEWAY: self._gateway,
            names.KIND_PRIVATE_ENDPOINT: self._gateway,
        }
        stamper = stampers.get(part.kind)
        if stamper is not None:
            stamper(node_id, part, fields)
        if part.ranges and names.ADDRESS_RANGES not in fields:
            fields[names.ADDRESS_RANGES] = shown(part.ranges)
        node.extra_fields.update(fields)

    def _network(self, node_id: str, part: Part, fields: Dict[str, Any]) -> None:
        links = self.links
        subnets = links.subnets_in.get(node_id, [])
        fields[names.SUBNET_COUNT] = len(subnets)
        placed: Dict[str, None] = {}
        ranges: Dict[str, None] = dict.fromkeys(part.ranges)
        for subnet in subnets:
            placed.update(links.placed.get(subnet, {}))
            if not part.ranges:
                ranges.update(dict.fromkeys(self.parts[subnet].ranges))
        fields[names.WORKLOAD_COUNT] = len(placed)
        if ranges:
            fields[names.ADDRESS_RANGES] = shown(ranges)
        if node_id in links.loose_counts:
            fields[names.ROUTE_COUNT] = links.loose_counts[node_id]
            fields[names.DEFAULT_ROUTE] = (
                self._default_hop(links.loose_routes.get(node_id, ())) or names.HOP_NONE
            )
        peers = links.peers.get(node_id, {})
        if not peers:
            return
        # A peering that is gone or refused joins nothing: it is listed with
        # its state, and no reference or crossing is drawn from it.
        live = {
            target: peer for target, peer in peers.items() if peer.state != names.STATE_DISCONNECTED
        }
        in_tree = [target for target in live if target in self.nodes]
        labels: List[str] = []
        for target, peer in peers.items():
            label = self.name(target) if target in self.nodes else (peer.name or UNNAMED_PEER)
            labels.append(f"{label} ({peer.state or names.NOT_REPORTED})")
            if target not in in_tree:
                continue
            theirs = links.peers.get(target, {}).get(node_id)
            if node_id <= target or theirs is None or theirs.state == names.STATE_DISCONNECTED:
                self._link(node_id, target, names.REFERENCE_PEERS_WITH)
        fields[names.PEER_NETWORKS] = shown(sorted(labels))
        fields[names.CONNECTION_STATE] = worst_state(peer.state for peer in peers.values())
        scopes = {peer.scope for peer in peers.values()}
        if names.SCOPE_OTHER in scopes:
            fields[names.PEERING_SCOPE] = names.SCOPE_OTHER
        elif scopes == {names.SCOPE_SAME}:
            fields[names.PEERING_SCOPE] = names.SCOPE_SAME
        else:
            fields[names.PEERING_SCOPE] = names.NOT_REPORTED
        crossing, who = self._crossing(node_id, in_tree)
        if crossing == names.SAME_ENVIRONMENT and (not live or len(in_tree) < len(live)):
            crossing = names.NOT_KNOWN
        fields[names.ENVIRONMENT_CROSSING] = crossing
        if who:
            fields[names.CROSS_ENVIRONMENT_PEERS] = shown(sorted(who))

    def _subnet(self, node_id: str, part: Part, fields: Dict[str, Any]) -> None:
        links = self.links
        fields[names.WORKLOAD_COUNT] = len(links.placed.get(node_id, {}))
        table = links.tables.get(node_id)
        # A route somebody wrote comes first; without one, what the subnet's
        # source says applies; and "None" is said only of routes that were read.
        hop, read = "", False
        if table is not None:
            fields[names.ROUTE_TABLE] = self.name(table)
            self._link(node_id, table, names.REFERENCE_ROUTES_THROUGH)
            served = self.parts[table]
            read = bool(served.routes) or served.route_count is not None
            hop = self._default_hop(served.routes) if read else names.NOT_REPORTED
        else:
            network = links.networks_of.get(node_id) or ""
            read = network in links.loose_counts
            hop = self._default_hop(links.loose_routes.get(network, ()))
        if hop == names.GATEWAY_INTERNET and part.default_hop == names.GATEWAY_NAT:
            # What a subnet's table sends to the internet leaves through the
            # subnet's own NAT gateway.
            hop = names.GATEWAY_NAT
        hop = hop or part.default_hop or (names.HOP_NONE if read else "")
        fields[names.DEFAULT_ROUTE] = hop or names.NOT_REPORTED
        rule_sets = links.rules.get(node_id, {})
        if rule_sets:
            fields[names.RULE_SETS] = shown(sorted(self.name(found) for found in rule_sets))
        for rule_set in rule_sets:
            self._link(node_id, rule_set, names.REFERENCE_GOVERNED_BY)

    def _routes_of(self, node_id: str, part: Part, fields: Dict[str, Any]) -> None:
        count = part.route_count if part.route_count is not None else len(part.routes)
        if part.routes or part.route_count is not None:
            fields[names.ROUTE_COUNT] = count
            routes = shown(f"{route.destination} -> {route.hop}" for route in part.routes)
            if routes:
                # A table of routes to single hosts shows none: its count says so.
                fields[names.ROUTES] = routes
            fields[names.DEFAULT_ROUTE] = (
                self._default_hop(part.routes) or part.default_hop or names.HOP_NONE
            )
        elif part.kind == names.KIND_ROUTE_TABLE:
            # The source returned the table and not its routes.
            fields[names.DEFAULT_ROUTE] = names.NOT_REPORTED
        for route in part.routes:
            self._link(node_id, self.find(route.via), names.REFERENCE_ROUTES_THROUGH)

    def _peering(self, node_id: str, part: Part, fields: Dict[str, Any]) -> None:
        joined, outside = self._ends(node_id)
        fields[names.CONNECTION_STATE] = part.state or names.NOT_REPORTED
        fields[names.PEERING_SCOPE] = part.scope or names.NOT_REPORTED
        if joined or outside:
            fields[names.PEER_NETWORKS] = shown(
                sorted(
                    [
                        *(self.name(found) for found in joined),
                        *(peer.name or UNNAMED_PEER for peer in outside),
                    ]
                )
            )
        own = self.links.networks_of.get(node_id)
        for network in joined:
            if network != own:
                self._link(node_id, network, names.REFERENCE_ATTACHED_TO)
        if len(joined) >= 2 and part.state != names.STATE_DISCONNECTED:
            crossing, who = self._crossing(joined[0], joined[1:])
            fields[names.ENVIRONMENT_CROSSING] = crossing
            if who:
                fields[names.CROSS_ENVIRONMENT_PEERS] = shown(sorted(who))
        else:
            fields[names.ENVIRONMENT_CROSSING] = names.NOT_KNOWN

    def _rule_set(self, node_id: str, part: Part, fields: Dict[str, Any]) -> None:
        # A rule set of a whole network governs the network itself.
        network = self.of_kind(part.governs, names.KIND_NETWORK)
        if network is not None:
            self._link(network, node_id, names.REFERENCE_GOVERNED_BY)

    def _zone(self, node_id: str, part: Part, fields: Dict[str, Any]) -> None:
        fields[names.DNS_VISIBILITY] = part.visibility or names.NOT_REPORTED
        records = part.records if part.records is not None else self.links.records.get(node_id)
        if records is not None:
            fields[names.DNS_RECORD_COUNT] = records

    def _gateway(self, node_id: str, part: Part, fields: Dict[str, Any]) -> None:
        for key in part.serves:
            subnet = self.of_kind(key, names.KIND_SUBNET)
            if subnet is not None:
                self._link(subnet, node_id, names.REFERENCE_ROUTES_THROUGH)
