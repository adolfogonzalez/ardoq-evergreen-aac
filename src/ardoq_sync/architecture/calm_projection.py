"""Projects a CALM model onto C4 and the schema version 2 manifest (ADR 0029).

Every node becomes one element whose ID is its ``unique-id``; its C4 level follows a
fixed table (``network`` an InfrastructureNode, a ``deployed-in`` container or a
custom-typed holder of runtime nodes a DeploymentNode, ``actor``, ``system`` and
``ecosystem`` Context, any other node a Container, Component or Code by its
``composed-of`` container), which a governance decorator may override.
``composed-of`` gives parents, ``deployed-in`` deployment mappings, ``connects`` and
``interacts`` ``Uses`` references, and each flow ``Flows To`` references between
the containers, or systems, its transitions connect. Interfaces stay declarations
on their node; they are never published as components.

The manifest is then checked by the same validator as any other, so the C4 parent
rules, NFRs, runtime bindings, risks and exceptions are not checked twice.
"""

from typing import Any, Dict, List, Mapping, Optional, Set, Tuple, Union

from ardoq_sync.architecture.c4 import FLOW_KEY, C4Error
from ardoq_sync.architecture.calm_controls import implied_nfr, merge_nfr
from ardoq_sync.architecture.calm_decorators import DecoratorEffects
from ardoq_sync.architecture.calm_model import (
    COMPOSED_OF,
    CONNECTS,
    DEPLOYED_IN,
    INTERACTS,
    CalmModel,
    DeclaredConnection,
)
from ardoq_sync.models import (
    CALM_UNIQUE_ID_FIELD,
    DEFAULT_REF_TYPE_FLOWS_TO,
    DEFAULT_REF_TYPE_USES,
    C4Level,
)
from ardoq_sync.utils.json_types import is_json_object

USES = DEFAULT_REF_TYPE_USES
FLOWS_TO = DEFAULT_REF_TYPE_FLOWS_TO
MTLS = "mTLS"

_CONTEXT = C4Level.CONTEXT.value
_CONTAINER = C4Level.CONTAINER.value
_COMPONENT = C4Level.COMPONENT.value
_CODE = C4Level.CODE.value
_DEPLOYMENT_NODE = C4Level.DEPLOYMENT_NODE.value
_INFRASTRUCTURE_NODE = C4Level.INFRASTRUCTURE_NODE.value
_RUNTIME_LEVELS = frozenset({_DEPLOYMENT_NODE, _INFRASTRUCTURE_NODE})
_CONTEXT_TYPES = frozenset({"actor", "system", "ecosystem"})
_CHILD_LEVEL: Mapping[str, str] = {
    _CONTEXT: _CONTAINER,
    _CONTAINER: _COMPONENT,
    _COMPONENT: _CODE,
    _CODE: _CODE,
}
DEFAULT_TYPES: Mapping[str, str] = {
    "actor": "Person",
    "system": "Software System",
    "ecosystem": "Ecosystem",
    "service": "Service",
    "database": "Database",
    "webclient": "Web Client",
    "network": "Network",
    "ldap": "Directory",
    "data-asset": "Data Asset",
}
# Component keys a decorator sets that the record carries as they are.
_PASSED_KEYS = (
    "external",
    "exposure",
    "repositories",
    "runtime",
    "implementsPattern",
    "technologies",
    "knownVulnerabilities",
    "threatModelComponents",
    "aiGovernance",
    "rotation",
)

Reference = Tuple[str, str, Any]


def _parents(model: CalmModel) -> Dict[str, str]:
    return {
        member: relationship.source
        for relationship in model.relationships.values()
        if relationship.kind == COMPOSED_OF
        for member in relationship.targets
    }


def _runtime_levels(
    model: CalmModel, parents: Mapping[str, str], overrides: Mapping[str, str]
) -> Dict[str, str]:
    """Node -> DeploymentNode or InfrastructureNode, for the nodes the table makes so."""
    hosts = {r.source for r in model.relationships.values() if r.kind == DEPLOYED_IN}
    levels: Dict[str, str] = {}
    for node_id, node in model.nodes.items():
        if node_id in overrides:
            continue
        if node.node_type == "network":
            levels[node_id] = _INFRASTRUCTURE_NODE
        elif node_id in hosts:
            levels[node_id] = _DEPLOYMENT_NODE
    runtime = [n for n in levels] + [
        n for n, level in overrides.items() if level in _RUNTIME_LEVELS
    ]
    # A custom-typed node holding runtime nodes is where they run: an environment
    # holding clusters, a region holding environments.
    for node_id in sorted(runtime):
        parent = parents.get(node_id)
        while (
            parent is not None
            and parent not in overrides
            and parent not in levels
            and not model.nodes[parent].is_standard_type
        ):
            levels[parent] = _DEPLOYMENT_NODE
            parent = parents.get(parent)
    return levels


def c4_levels(
    model: CalmModel, effects: DecoratorEffects, parents: Mapping[str, str]
) -> Dict[str, str]:
    """Every node's C4 level by the projection table and the decorators' overrides.

    The model has refused composed-of cycles, so every walk up ``parents`` ends."""
    overrides = {
        node_id: str(record["c4Level"])
        for node_id, record in effects.records.items()
        if isinstance(record.get("c4Level"), str)
    }
    levels: Dict[str, str] = {**_runtime_levels(model, parents, overrides), **overrides}
    for node_id in sorted(model.nodes):
        chain: List[str] = []
        current = node_id
        while current not in levels:
            parent = parents.get(current)
            if model.nodes[current].node_type in _CONTEXT_TYPES:
                levels[current] = _CONTEXT
            elif parent is None:
                levels[current] = _CONTAINER
            else:
                chain.append(current)
                current = parent
        for child in reversed(chain):
            levels[child] = _CHILD_LEVEL.get(levels[parents[child]], _CONTAINER)
    return levels


def _references(
    model: CalmModel,
    effects: DecoratorEffects,
    levels: Mapping[str, str],
    parents: Mapping[str, str],
    default_uses: Union[int, str] = USES,
    default_flows_to: Union[int, str] = FLOWS_TO,
) -> Dict[str, List[Dict[str, Any]]]:
    """Source element -> its references: one per (target, type), with the flow
    a decorator declares of the relationship or the flow it came from."""
    found: Set[Reference] = set()
    carried: Dict[Reference, Tuple[str, Dict[str, str]]] = {}

    def carry(reference: Reference, declared_on: str, protocol: Optional[str] = None) -> None:
        block = effects.flows.get(declared_on)
        if block is None:
            return
        if protocol and "protocol" not in block:
            # The architecture says the protocol itself; a decorator need not repeat it.
            block = {**block, "protocol": protocol}
        held = carried.get(reference)
        if held is not None and held[1] != block:
            raise C4Error(
                f"{held[0]!r} and {declared_on!r} are one reference from {reference[0]!r} to "
                f"{reference[1]!r} and are declared to carry different flows; keep one."
            )
        carried.setdefault(reference, (declared_on, block))

    for relationship_id in sorted(model.relationships):
        relationship = model.relationships[relationship_id]
        if relationship.kind not in (CONNECTS, INTERACTS):
            continue
        reference_type = effects.reference_types.get(relationship_id, default_uses)
        for target in relationship.targets:
            reference = (relationship.source, target, reference_type)
            found.add(reference)
            carry(reference, relationship_id, relationship.protocol)

    nearest: Dict[str, Dict[str, Optional[str]]] = {_CONTAINER: {}, _CONTEXT: {}}

    def ancestor(element_id: str, wanted: str) -> Optional[str]:
        """The element or its nearest ancestor at ``wanted``; each element is walked
        once, since every one passed on the way is answered too."""
        known = nearest[wanted]
        passed: List[str] = []
        current: Optional[str] = element_id
        while current is not None and current not in known and levels.get(current) != wanted:
            passed.append(current)
            current = parents.get(current)
        if current is None:
            answer: Optional[str] = None
        elif current in known:
            answer = known[current]
        else:
            answer = current
        for element in passed:
            known[element] = answer
        return answer

    def lift(element_id: str) -> str:
        return ancestor(element_id, _CONTAINER) or ancestor(element_id, _CONTEXT) or element_id

    for flow in model.flows:
        flow_type = effects.reference_types.get(flow.unique_id, default_flows_to)
        for message in flow.messages:
            source, target = lift(message.source), lift(message.target)
            if source != target:
                found.add((source, target, flow_type))
                crossed = model.relationships.get(message.relationship_id)
                carry(
                    (source, target, flow_type),
                    flow.unique_id,
                    crossed.protocol if crossed is not None else None,
                )
    by_source: Dict[str, List[Dict[str, Any]]] = {}
    for reference in sorted(found, key=lambda r: (r[0], r[1], str(r[2]))):
        source, target, reference_type = reference
        entry: Dict[str, Any] = {"target": target, "typeId": reference_type}
        if reference in carried:
            entry[FLOW_KEY] = dict(carried[reference][1])
        by_source.setdefault(source, []).append(entry)
    return by_source


def connections_without_flow(
    model: CalmModel, effects: DecoratorEffects, default_uses: Union[int, str] = USES
) -> Tuple[DeclaredConnection, ...]:
    """What the architecture declares to connect or interact and no flow covers:
    no transition of a flow crosses the relationship, and no decorator says what
    it carries. A list of flows alone would leave it out without a word (ADR 0083)."""
    crossed = {message.relationship_id for flow in model.flows for message in flow.messages}
    found = {
        DeclaredConnection(
            relationship.source,
            target,
            effects.reference_types.get(relationship_id, default_uses),
            relationship.protocol,
        )
        for relationship_id, relationship in model.relationships.items()
        if relationship.kind in (CONNECTS, INTERACTS)
        and relationship_id not in crossed
        and relationship_id not in effects.flows
        for target in relationship.targets
    }
    return tuple(
        sorted(found, key=lambda c: (c.source, c.target, str(c.reference_type), c.protocol or ""))
    )


def _interfaces(model: CalmModel, effects: DecoratorEffects) -> List[Dict[str, Any]]:
    """Every node interface as a declaration on its node."""
    connected: Dict[str, Dict[str, List[str]]] = {}
    for relationship_id in sorted(model.relationships):
        relationship = model.relationships[relationship_id]
        if relationship.kind == CONNECTS and relationship.protocol:
            for interface_id in relationship.target_interfaces:
                connected.setdefault(interface_id, {}).setdefault(relationship.protocol, []).append(
                    relationship_id
                )
    declarations: List[Dict[str, Any]] = []
    for node_id in sorted(model.nodes):
        exposure = effects.records.get(node_id, {}).get("exposure")
        for interface in model.nodes[node_id].interfaces:
            settings = effects.interface_settings.get(interface.unique_id, {})
            explicit_protocol = settings.get("protocol") or interface.protocol
            incoming = connected.get(interface.unique_id, {})
            if not explicit_protocol and len(incoming) > 1:
                conflicts = ", ".join(
                    f"{proto} ({'/'.join(rels)})" for proto, rels in sorted(incoming.items())
                )
                raise C4Error(
                    f"Interface {interface.unique_id!r} of node {node_id!r} receives conflicting "
                    f"connects protocols {conflicts}: declare protocol on the interface or in an "
                    "ardoq-sync/security decorator."
                )
            inferred_protocol = next(iter(incoming)) if len(incoming) == 1 else None
            protocol = explicit_protocol or inferred_protocol
            if not protocol:
                raise C4Error(
                    f"Interface {interface.unique_id!r} of node {node_id!r} has no protocol: "
                    "set it on the interface, on a connects relationship that names it as a "
                    "destination interface, or in an ardoq-sync/security decorator."
                )
            declaration: Dict[str, Any] = {
                "id": interface.unique_id,
                "elementId": node_id,
                "kind": settings.get("kind") or ("api" if interface.spec_path else "protocol"),
                "exposure": settings.get("exposure") or exposure or "internal",
                "protocol": protocol,
            }
            authentication = settings.get("authentication") or (MTLS if protocol == MTLS else None)
            if authentication:
                declaration["authentication"] = authentication
            if interface.spec_path:
                declaration["specPath"] = interface.spec_path
            if "tlp" in settings:
                declaration["tlp"] = settings["tlp"]
            declarations.append(declaration)
    return declarations


def _record(
    model: CalmModel,
    node_id: str,
    effects: DecoratorEffects,
    level: str,
    parent: Optional[str],
    references: List[Dict[str, Any]],
) -> Dict[str, Any]:
    node = model.nodes[node_id]
    where = f"{node.document} node {node_id!r}"
    decorated = effects.records.get(node_id, {})
    record: Dict[str, Any] = {
        "id": node_id,
        "name": node.name,
        "type": decorated.get("type", DEFAULT_TYPES.get(node.node_type, node.node_type)),
        "c4Level": level,
        "fields": {**effects.fields.get(node_id, {}), CALM_UNIQUE_ID_FIELD: node_id},
    }
    if node.description:
        record["description"] = node.description
    if parent is not None:
        record["parentId"] = parent
    if references:
        record["relationships"] = references
    for key in _PASSED_KEYS:
        if key in decorated:
            record[key] = decorated[key]
    declared = decorated.get("nfr")
    if declared is not None and not is_json_object(declared):
        raise C4Error(f"{where}: the governance decorator's nfr must be an object.")
    nfr = merge_nfr(declared, implied_nfr(node.controls, where), where)
    if nfr:
        record["nfr"] = nfr
    return record


def project(
    model: CalmModel,
    effects: DecoratorEffects,
    default_uses: Union[int, str] = USES,
    default_flows_to: Union[int, str] = FLOWS_TO,
) -> Dict[str, Any]:
    """The schema version 2 manifest of a CALM model and its decorators' effects."""
    parents = _parents(model)
    levels = c4_levels(model, effects, parents)
    references = _references(model, effects, levels, parents, default_uses, default_flows_to)
    manifest: Dict[str, Any] = {
        "schemaVersion": 2,
        "components": [
            _record(
                model,
                node_id,
                effects,
                levels[node_id],
                parents.get(node_id),
                references.get(node_id, []),
            )
            for node_id in sorted(model.nodes)
        ],
    }
    deployments: List[Dict[str, str]] = []
    mapped: Set[Tuple[str, str]] = set()
    for relationship_id in sorted(model.relationships):
        relationship = model.relationships[relationship_id]
        if relationship.kind != DEPLOYED_IN:
            continue
        for member in relationship.targets:
            if (member, relationship.source) not in mapped:
                mapped.add((member, relationship.source))
                deployments.append({"elementId": member, "nodeId": relationship.source})
    if deployments:
        manifest["deployments"] = deployments
    interfaces = _interfaces(model, effects)
    if interfaces:
        manifest["interfaces"] = interfaces
    if effects.risks:
        manifest["risks"] = list(effects.risks)
    if effects.policy_exceptions:
        manifest["policyExceptions"] = list(effects.policy_exceptions)
    return manifest
