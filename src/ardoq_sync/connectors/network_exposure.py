"""Whether the internet can reach a resource, and through what (ADR 0049).

A connector hands this module what its source says of each resource's network,
as plain leaves (``network_exposure_sources``), and ``assess`` works out the rest
inside the one tree: which public addresses and entry points lead to a resource,
which rule sets govern it, and whether any of them lets the whole internet in.
Nothing here makes a request, and no address is kept, but one: a resource is
named by its name and a rule by its ports, and a public address resource keeps
the address its provider gives it, for the curated views alone (ADR 0076).

The answer is read, never assumed. NOT_EXPOSED needs evidence: the resource
states it has no public endpoint; or its attachments were all read, none is
public and no entry point of the tree is open with targets nobody read; or it is
reached and every rule set that governs it was read whole and none lets the
whole internet in. Anything not read, read in part or not understood is UNKNOWN.
"""

import ipaddress
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from ardoq_sync.architecture.network_exposure_catalogue import (
    APPLICATION_INTERNET_EXPOSURE,
    EXPOSED,
    EXPOSURE_ENTRY_POINTS,
    EXPOSURE_OPEN_PORTS,
    EXPOSURE_PATH,
    EXPOSURE_PUBLIC_ADDRESS,
    EXPOSURE_ROLE,
    EXPOSURE_SOURCE_RANGE,
    INTERNET_DEPTH,
    INTERNET_EXPOSURE,
    INTERNET_NODE_NAME,
    INTERNET_RESOURCE_TYPE,
    NOT_EXPOSED,
    ROLE_ATTACHMENT,
    ROLE_ENTRY_POINT,
    ROLE_INTERNET,
    ROLE_PUBLIC_ADDRESS,
    ROLE_RESOURCE,
    ROLE_RULE_SET,
    UNKNOWN,
)
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.dog_tag import DOG_TAG_APM_KEYS
from ardoq_sync.utils.json_types import is_json_array, is_mapping
from ardoq_sync.utils.text import words_within

# The key a connector keeps a resource's leaves under on the record it built.
LEAVES = "exposure"
ANY_IPV4 = "0.0.0.0/0"
ANY_IPV6 = "::/0"
ALL_PORTS = "all"
MAX_TEXT = 256
# The longest text an IPv6 address is written in.
MAX_ADDRESS = 45
MAX_PORTS = 20
MAX_ENTRY_POINTS = 10
# Bounds for what one resource may name, against a payload that never ends.
MAX_KEYS = 200
MAX_RULES = 200
_INTERNET_SUFFIX = "#internet"


@dataclass(frozen=True)
class Rule:
    """One ingress rule open to the whole internet: the ports it opens, such as
    ``tcp/443`` or ``all``, and the source it opens them to."""

    ports: str
    source: str


@dataclass(frozen=True)
class Facts:
    """What a source says of one resource's network.

    ``read``: the source said anything at all. ``keys``: the names other
    resources know it by. ``public``: it states it has (True) or has not (False)
    an endpoint open to the internet. ``addressed``: it holds a public address,
    so its rules decide; on an attachment, the resource it belongs to does.
    ``closed``: its attachments were read, so with no public address it is not
    exposed; ``needs`` names the attachments that must be read for that to hold,
    and ``expects`` says how many it has where it cannot name them.
    ``fronts``: what traffic to it is passed on to. ``proxy``: it answers the
    internet itself and calls what it fronts, whatever rules govern that.
    ``targets_unread``: it passes traffic on to something nobody read.
    ``groups``: the networks it sits in. ``ruled_by`` and ``governs`` tie it to
    rule sets from either side. ``rules_complete``: False when rules that may
    govern it, or a rule set's own rules, were not read whole. ``unplaced``: a
    rule set that does not say what it governs. ``address``: on a public address,
    the address itself, when its provider gave one.
    """

    role: str = ROLE_RESOURCE
    read: bool = False
    keys: Tuple[str, ...] = ()
    public: Optional[bool] = None
    addressed: bool = False
    closed: bool = False
    needs: Tuple[str, ...] = ()
    expects: int = 0
    label: str = ""
    fronts: Tuple[str, ...] = ()
    proxy: bool = False
    targets_unread: bool = False
    groups: Tuple[str, ...] = ()
    ruled_by: Tuple[str, ...] = ()
    governs: Tuple[str, ...] = ()
    rules: Tuple[Rule, ...] = ()
    rules_complete: bool = True
    unplaced: bool = False
    address: str = ""


def public_address(value: object) -> str:
    """``value`` as the one IP address it is, in its usual form; nothing when it
    is anything else, so that no other text is ever kept as an address. An
    address with a zone (``fe80::1%eth0``) is refused: what follows the mark is
    any text, and no public address has one."""
    if not isinstance(value, str) or len(value) > MAX_ADDRESS or "%" in value:
        return ""
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return ""


def key_of(value: object) -> str:
    """``value`` as a key: lower case, without surrounding space; nothing when it
    is not text."""
    return value.strip().lower() if isinstance(value, str) else ""


def _keys(values: object) -> Tuple[str, ...]:
    if not is_json_array(values):
        return ()
    found = dict.fromkeys(key for key in (key_of(value) for value in values[:MAX_KEYS]) if key)
    return tuple(found)


def _over(values: object) -> bool:
    """Whether ``values`` names more than is kept of it."""
    return is_json_array(values) and len(values) > MAX_KEYS


def _rules(values: object) -> Tuple[Tuple[Rule, ...], bool]:
    """The rules open to the whole internet, and whether every entry was one: an
    entry of any other shape or source is a rule nobody understood."""
    if not is_json_array(values):
        return (), values is None
    rules: List[Rule] = []
    understood = len(values) <= MAX_RULES
    for value in values[:MAX_RULES]:
        ports, source = (value.get("ports"), value.get("source")) if is_mapping(value) else ("", "")
        if isinstance(ports, str) and ports and source in (ANY_IPV4, ANY_IPV6):
            rules.append(Rule(ports[:MAX_TEXT], str(source)))
        else:
            understood = False
    return tuple(rules), understood


def facts_of(leaves: object, own_keys: Iterable[object] = ()) -> Optional[Facts]:
    """The facts in ``leaves``, as a connector kept them on a record, with
    ``own_keys`` among the names the resource is known by. None when the record
    holds no leaves: nothing was read of it."""
    if not is_mapping(leaves):
        return None
    public = leaves.get("public")
    role = leaves.get("role")
    label = leaves.get("label")
    keys = dict.fromkeys(
        key for key in (*(key_of(k) for k in own_keys), *_keys(leaves.get("keys"))) if key
    )
    # A list cut short is not read whole: it can open a resource, never close one.
    fronts, needs = leaves.get("fronts"), leaves.get("needs")
    groups, ruled_by = leaves.get("groups"), leaves.get("ruled_by")
    rules, understood = _rules(leaves.get("rules"))
    expects = leaves.get("expects")
    return Facts(
        role=role if isinstance(role, str) and role else ROLE_RESOURCE,
        read=bool(leaves),
        keys=tuple(keys),
        public=public if isinstance(public, bool) else None,
        addressed=leaves.get("addressed") is True,
        closed=leaves.get("closed") is True and not _over(needs),
        needs=_keys(needs),
        expects=expects if isinstance(expects, int) and not isinstance(expects, bool) else 0,
        label=label[:MAX_TEXT] if isinstance(label, str) else "",
        fronts=_keys(fronts),
        proxy=leaves.get("proxy") is True,
        targets_unread=leaves.get("targets_unread") is True or _over(fronts),
        groups=_keys(groups),
        ruled_by=_keys(ruled_by),
        governs=_keys(leaves.get("governs")),
        rules=rules,
        rules_complete=leaves.get("rules_complete") is not False
        and understood
        and not (_over(groups) or _over(ruled_by)),
        unplaced=leaves.get("unplaced") is True,
        address=public_address(leaves.get("address")),
    )


@dataclass
class _Reach:
    """How the internet gets to one resource: the named ways in, whether one of
    them is a proxy, and the rule sets met."""

    paths: List[str] = field(default_factory=list[str])
    entries: List[str] = field(default_factory=list[str])
    proxied: bool = False
    rule_sets: Tuple[str, ...] = ()
    complete: bool = True


@dataclass(frozen=True)
class _Opened:
    """What a group of rule sets opens to the whole internet, worked out once."""

    ports: str = ""
    source: str = ""


class _Tree:
    """One tree's resources and the facts read of them, indexed by key."""

    def __init__(
        self,
        nodes: Sequence[ResourceNode],
        facts: Mapping[str, Facts],
        entry_points_read: bool = True,
    ) -> None:
        self.nodes = {node.id: node for node in nodes if node.id in facts}
        self.facts = {node_id: facts[node_id] for node_id in self.nodes}
        self.by_key: Dict[str, str] = {}
        ambiguous: Set[str] = set()
        for node_id, known in self.facts.items():
            for key in known.keys:
                if self.by_key.setdefault(key, node_id) != node_id:
                    ambiguous.add(key)
        # A key two resources answer to names neither.
        for key in ambiguous:
            del self.by_key[key]
        # The attachments that pass traffic on to a resource, by that resource.
        self.attachments: Dict[str, List[str]] = {}
        # What fronts a resource: public addresses and entry points.
        self.fronted_by: Dict[str, List[str]] = {}
        # The rule sets that say they govern a key.
        self.governing: Dict[str, List[str]] = {}
        # A rule set that does not say what it governs may govern anything.
        self.unplaced = False
        for node_id, known in self.facts.items():
            if known.role == ROLE_RULE_SET:
                self.unplaced = self.unplaced or known.unplaced
                for key in known.governs:
                    self.governing.setdefault(key, []).append(node_id)
            for key in known.fronts:
                target = self.by_key.get(key)
                if target is None or target == node_id:
                    continue
                if known.role == ROLE_ATTACHMENT:
                    self.attachments.setdefault(target, []).append(node_id)
                else:
                    self.fronted_by.setdefault(target, []).append(node_id)
        self._member_rules: Dict[Tuple[object, ...], Tuple[Tuple[str, ...], bool]] = {}
        self._opened: Dict[Tuple[str, ...], _Opened] = {}
        self.open_door = not entry_points_read or any(
            self._is_open_door(node_id) for node_id in self.facts
        )

    def _is_open_door(self, node_id: str) -> bool:
        """Whether ``node_id`` may let the internet in to resources nobody tied it
        to: a public entry point whose targets were not read, or a public address
        attached to something that was not read or is not in the tree."""
        known = self.facts[node_id]
        if known.role == ROLE_PUBLIC_ADDRESS:
            targets = [self.by_key.get(key) for key in known.fronts]
            return known.targets_unread or any(
                target is None or not self.facts[target].read for target in targets
            )
        if known.role == ROLE_ATTACHMENT:
            # An interface with a public address whose resource nobody tied to it.
            return known.addressed and (
                known.targets_unread or any(key not in self.by_key for key in known.fronts)
            )
        if known.role != ROLE_ENTRY_POINT or not known.targets_unread or known.public is False:
            return False
        return self.is_public(node_id) or not known.closed

    def members(self, node_id: str) -> List[str]:
        """The resource and the attachments it is reached through."""
        return [node_id, *self.attachments.get(node_id, [])]

    def addressed(self, node_id: str) -> bool:
        """Whether the resource or one of its attachments holds a public address."""
        return any(self.facts[member].addressed for member in self.members(node_id))

    def attachments_read(self, node_id: str) -> bool:
        """Whether every attachment the resource names, or counts, was read and
        says it is this resource's. One that is missing may hold a public address
        or sit behind rules nobody weighed."""
        known = self.facts[node_id]
        attached = self.attachments.get(node_id, ())
        if len(attached) < known.expects:
            return False
        for need in known.needs:
            target = self.by_key.get(need)
            if target is None:
                return False
            needed = self.facts[target]
            # It counts when it was read whole and says it is this resource's.
            if not (needed.role == ROLE_ATTACHMENT and needed.closed and target in attached):
                return False
        return True

    def closed(self, node_id: str) -> bool:
        """Whether everything the resource is attached through was read, so that
        with no public address and no open door nothing leads to it."""
        known = self.facts[node_id]
        return known.closed and not self.open_door and self.attachments_read(node_id)

    def governed_whole(self, node_id: str) -> bool:
        """Whether each way in to the resource meets rules that were read whole:
        every member that holds a public address, or that something public
        fronts, is governed by a rule set of its own. The rules of one interface
        say nothing of another's."""
        if self.unplaced or not self.attachments_read(node_id):
            return False
        for member in self.members(node_id):
            if not (self.facts[member].addressed or self.fronted_by.get(member)):
                continue
            found, whole = self._rules_of_member(member)
            if not found or not whole:
                return False
        return True

    def _rules_of_member(self, member: str) -> Tuple[Tuple[str, ...], bool]:
        known = self.facts[member]
        own = tuple(key for key in known.keys if key in self.governing)
        signature = (own, known.groups, known.ruled_by, known.rules_complete)
        cached = self._member_rules.get(signature)
        if cached is not None:
            return cached
        found: Dict[str, None] = {}
        complete = known.rules_complete
        for key in (*own, *known.groups):
            for rule_set in self.governing.get(key, ()):
                found[rule_set] = None
        names = list(known.ruled_by)
        # A network the resource sits in may name its rule sets itself.
        for group in known.groups:
            holder = self.by_key.get(group)
            if holder is not None:
                names.extend(self.facts[holder].ruled_by)
        for name in names:
            named = self.by_key.get(name)
            if named is None or self.facts[named].role != ROLE_RULE_SET:
                # A rule set named and not read: its rules are unknown.
                complete = False
                continue
            found[named] = None
        # A rule set may itself say that not all it opens could be read.
        complete = complete and all(self.facts[rule_set].rules_complete for rule_set in found)
        result = (tuple(found), complete)
        self._member_rules[signature] = result
        return result

    def rule_sets(self, node_id: str) -> Tuple[Tuple[str, ...], bool]:
        """The rule sets that govern ``node_id``, and whether all of them that
        could were read whole."""
        members = self.members(node_id)
        if len(members) == 1:
            found, complete = self._rules_of_member(node_id)
            return found, complete and not self.unplaced
        merged: Dict[str, None] = {}
        complete = not self.unplaced
        for member in members:
            found, whole = self._rules_of_member(member)
            merged.update(dict.fromkeys(found))
            complete = complete and whole
        return tuple(merged), complete

    def opened(self, rule_sets: Tuple[str, ...]) -> _Opened:
        """The ports ``rule_sets`` open to the whole internet, and the source."""
        cached = self._opened.get(rule_sets)
        if cached is None:
            rules = [rule for rule_set in rule_sets for rule in self.facts[rule_set].rules]
            cached = _Opened(_ports(rules), _source(rules)) if rules else _Opened()
            self._opened[rule_sets] = cached
        return cached

    def is_public(self, node_id: str) -> bool:
        """Whether an entry point or a public address is open to the internet: it
        says so, or a public address leads to it."""
        known = self.facts[node_id]
        if known.public is True or known.addressed:
            return True
        return any(
            self.facts[front].role == ROLE_PUBLIC_ADDRESS
            for front in self.fronted_by.get(node_id, ())
        )

    def reach(self, node_id: str) -> _Reach:
        found = _Reach()
        name = self.nodes[node_id].name
        for member in self.members(node_id):
            for front in self.fronted_by.get(member, ()):
                fronting = self.facts[front]
                through_entry = fronting.role == ROLE_ENTRY_POINT and self.is_public(front)
                if fronting.role == ROLE_PUBLIC_ADDRESS or through_entry:
                    entry = self.nodes[front].name
                    found.entries.append(entry)
                    found.paths.append(f"{INTERNET_NODE_NAME} -> {entry} -> {name}")
                    found.proxied = found.proxied or (through_entry and fronting.proxy)
        found.rule_sets, found.complete = self.rule_sets(node_id)
        return found


def _ports(rules: Sequence[Rule]) -> str:
    ports = sorted(dict.fromkeys(rule.ports for rule in rules))
    if ALL_PORTS in ports:
        return ALL_PORTS
    shown = ports[:MAX_PORTS]
    more = len(ports) - len(shown)
    return ", ".join(shown) + (f" and {more} more" if more else "")


def _source(rules: Sequence[Rule]) -> str:
    sources = {rule.source for rule in rules}
    return ANY_IPV4 if ANY_IPV4 in sources else (ANY_IPV6 if ANY_IPV6 in sources else "")


def _stamp_rules(fields: Dict[str, Any], opened: _Opened) -> None:
    if opened.ports:
        fields[EXPOSURE_OPEN_PORTS] = opened.ports
        fields[EXPOSURE_SOURCE_RANGE] = opened.source


def _state(tree: _Tree, node_id: str, found: _Reach, addressed: bool) -> str:
    known = tree.facts[node_id]
    if known.public is True or found.proxied:
        # It answers the internet itself, or a public proxy calls it.
        return EXPOSED
    if found.paths or addressed:
        governed = bool(found.rule_sets)
        if known.role == ROLE_ENTRY_POINT and not governed and found.complete:
            # An entry point with a public address and no rule set takes what comes.
            return EXPOSED
        if tree.opened(found.rule_sets).ports:
            return EXPOSED
        closed = governed and found.complete and tree.governed_whole(node_id)
        return NOT_EXPOSED if closed else UNKNOWN
    if known.public is False or tree.closed(node_id):
        return NOT_EXPOSED
    return UNKNOWN


def _judge(tree: _Tree, node_id: str) -> str:
    """Stamps one resource or entry point with what was found; returns its state."""
    known = tree.facts[node_id]
    node = tree.nodes[node_id]
    fields = node.extra_fields
    found = tree.reach(node_id)
    addressed = tree.addressed(node_id)
    state = _state(tree, node_id, found, addressed)
    fields[INTERNET_EXPOSURE] = state
    if found.paths or addressed or known.public is True:
        _stamp_rules(fields, tree.opened(found.rule_sets))
    if state == EXPOSED:
        direct = f"{INTERNET_NODE_NAME} -> {node.name}"
        if known.label:
            direct = f"{direct} ({known.label})"
        # Its own endpoint first; else the named ways in; else its own address.
        paths = [direct] if known.public is True or not found.paths else sorted(found.paths)
        # Cut between words: the path is masked as text (ADR 0061).
        fields[EXPOSURE_PATH] = words_within(paths[0], MAX_TEXT)
        entries = sorted(dict.fromkeys(found.entries))[:MAX_ENTRY_POINTS]
        if entries:
            fields[EXPOSURE_ENTRY_POINTS] = entries
    return state


class _Links:
    """Adds connections once each, without searching a node's list for each."""

    def __init__(self) -> None:
        self._seen: Dict[str, Set[str]] = {}

    def add(self, source: ResourceNode, target_id: str) -> None:
        if target_id == source.id:
            return
        seen = self._seen.get(source.id)
        if seen is None:
            seen = self._seen[source.id] = set(source.connections)
        if target_id not in seen:
            seen.add(target_id)
            source.connections.append(target_id)


def _ends(tree: _Tree, target: str) -> List[str]:
    """Where traffic to ``target`` ends up: through an attachment, the resource
    it belongs to."""
    if tree.facts[target].role != ROLE_ATTACHMENT:
        return [target]
    return [tree.by_key[key] for key in tree.facts[target].fronts if key in tree.by_key]


def _connect(tree: _Tree, internet: ResourceNode, states: Mapping[str, str]) -> None:
    """The way in as ``connects`` references: the internet to each public address
    and open endpoint, and each of those to what it leads to."""
    links = _Links()
    for node_id, known in tree.facts.items():
        node = tree.nodes[node_id]
        exposed = states.get(node_id) == EXPOSED
        if known.role == ROLE_PUBLIC_ADDRESS:
            if known.fronts or known.targets_unread:
                links.add(internet, node_id)
        elif known.role in (ROLE_ENTRY_POINT, ROLE_RESOURCE) and exposed:
            if known.public is True or tree.addressed(node_id):
                links.add(internet, node_id)
        if known.role == ROLE_PUBLIC_ADDRESS or (known.role == ROLE_ENTRY_POINT and exposed):
            for target in [tree.by_key[key] for key in known.fronts if key in tree.by_key]:
                for end in _ends(tree, target):
                    links.add(node, end)


def _application(node: ResourceNode) -> str:
    value = node.extra_fields.get(DOG_TAG_APM_KEYS[0])
    return value if isinstance(value, str) else ""


def _roll_up(tree: _Tree, states: Mapping[str, str]) -> None:
    """On each resource that names an application, the worst state among the
    resources of this tree that name the same one."""
    worst: Dict[str, str] = {}
    order = {EXPOSED: 2, UNKNOWN: 1, NOT_EXPOSED: 0}
    for node_id, state in states.items():
        application = _application(tree.nodes[node_id])
        if application and order[state] >= order[worst.get(application, NOT_EXPOSED)]:
            worst[application] = state
    for node_id in states:
        application = _application(tree.nodes[node_id])
        if application:
            tree.nodes[node_id].extra_fields[APPLICATION_INTERNET_EXPOSURE] = worst[application]


def assess(
    nodes: Sequence[ResourceNode],
    facts: Mapping[str, Facts],
    root_id: str,
    source: str,
    entry_points_read: bool = True,
) -> List[ResourceNode]:
    """Says on each resource of ``facts`` whether the internet reaches it, and
    returns the nodes to add to the tree: one that stands for the internet, when
    anything is reached from it. ``facts`` holds every resource of the tree, with
    empty facts for one nothing was read of, which is UNKNOWN. ``entry_points_read``
    is False when a kind of entry point could not be listed: then no resource is
    NOT_EXPOSED for want of a public address alone."""
    tree = _Tree(nodes, facts, entry_points_read)
    states: Dict[str, str] = {}
    for node_id, known in tree.facts.items():
        fields = tree.nodes[node_id].extra_fields
        fields[EXPOSURE_ROLE] = known.role
        if known.role in (ROLE_RESOURCE, ROLE_ENTRY_POINT):
            states[node_id] = _judge(tree, node_id)
        elif known.role == ROLE_RULE_SET:
            _stamp_rules(fields, tree.opened((node_id,)))
        elif known.role == ROLE_PUBLIC_ADDRESS:
            # In use whatever it is attached to; closed only when attached to nothing.
            in_use = bool(known.fronts) or known.targets_unread
            fields[INTERNET_EXPOSURE] = EXPOSED if in_use else NOT_EXPOSED
            if known.address:
                fields[EXPOSURE_PUBLIC_ADDRESS] = known.address
    _roll_up(tree, states)
    internet = ResourceNode(
        id=f"{root_id}{_INTERNET_SUFFIX}",
        name=INTERNET_NODE_NAME,
        depth=INTERNET_DEPTH,
        source=source,
        parent_id=root_id,
        description="Everything outside the estate that can reach a public address.",
        resource_type=INTERNET_RESOURCE_TYPE,
        extra_fields={EXPOSURE_ROLE: ROLE_INTERNET},
    )
    _connect(tree, internet, states)
    return [internet] if internet.connections else []


class Assessment:
    """Collects what a connector reads of each resource while it builds a tree,
    and judges the tree once it is whole. Off, it keeps and says nothing."""

    def __init__(self, on: bool) -> None:
        self.on = on
        self._facts: Dict[str, Facts] = {}
        self._entry_points_read = True

    def entry_points_unread(self) -> None:
        """Says that a kind of entry point could not be listed for this tree."""
        self._entry_points_read = False

    def note(self, node_id: str, leaves: object, *own_keys: object) -> None:
        """Keeps the leaves read of the resource ``node_id``; a resource without
        any is kept too, as one nothing is known of."""
        if self.on:
            self._facts[node_id] = facts_of(leaves, own_keys) or Facts(
                keys=tuple(key for key in (key_of(k) for k in own_keys) if key)
            )

    def finish(self, nodes: List[ResourceNode], root_id: str, source: str) -> int:
        """Judges ``nodes``, adds the internet's node to them when anything is
        reached from it, and returns how many resources the internet reaches."""
        if not self.on:
            return 0
        nodes.extend(assess(nodes, self._facts, root_id, source, self._entry_points_read))
        self._facts = {}
        self._entry_points_read = True
        return exposed_count(nodes)


def exposed_count(nodes: Iterable[ResourceNode]) -> int:
    """How many of ``nodes`` the internet reaches."""
    return sum(1 for node in nodes if node.extra_fields.get(INTERNET_EXPOSURE) == EXPOSED)
