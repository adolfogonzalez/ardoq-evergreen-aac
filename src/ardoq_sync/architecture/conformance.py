"""Pattern conformance: a solution's role bindings checked against its reference pattern.

Bindings are explicit (``implementsPattern.roleBindings``), so every check is a
lookup over indexes built once per model: linear in the solution's bindings,
relationships and deployment mappings, with no graph search. A relationship
declared by an element's descendant counts as the element's, and one aimed at a
descendant counts as aimed at the element, as the C4 diagrams roll relationships
up to the containing element.

Checks per solution:

- every bound role is declared by the pattern;
- each role's cardinality, counting only elements at an allowed C4 level;
- each required relationship between the elements bound to its two roles;
- each bound element's technologies against the role's allowed technologies;
- the infrastructure each bound element runs on against the role's resiliency
  profile (the pattern minimum tightened by the role's own profile), its tier
  included;
- every bound element belongs to the solution's software system (the subtree of
  its nearest Context ancestor), or is a runtime node that system runs on;
- the pattern's lifecycle status, and, with a technology catalogue, that every
  technology a role allows is approved.

Each result carries a resiliency score, the share of resiliency checks passed
(rounded down; waived checks count as failed because waivers are applied later),
and the effective RTO, the largest RTO stated by the nodes the elements run on.
"""

import logging
from typing import Any, Callable, Dict, FrozenSet, List, Mapping, Optional, Sequence, Set, Tuple

from ardoq_sync.architecture.c4 import PatternBinding
from ardoq_sync.architecture.patterns import (
    SEVERITY_ERROR,
    SEVERITY_WARNING,
    STATUS_APPROVED,
    STATUS_RETIRED,
    ConformanceResult,
    ConformanceViolation,
    ReferencePattern,
    ResiliencyProfile,
)
from ardoq_sync.models import MAX_HIERARCHY_DEPTH, C4Level
from ardoq_sync.utils.security import sanitize_for_log

# ConformanceViolation.rule values.
CHECK_PATTERN = "pattern"
CHECK_ROLE = "role"
CHECK_CARDINALITY = "cardinality"
CHECK_C4_LEVEL = "c4Level"
CHECK_RELATIONSHIP = "relationship"
CHECK_TECHNOLOGY = "technology"
CHECK_RESILIENCY = "resiliency"
CHECK_SCOPE = "scope"
CHECK_STATUS = "status"

_RUNTIME_LEVELS: FrozenSet[str] = frozenset(
    {C4Level.DEPLOYMENT_NODE.value, C4Level.INFRASTRUCTURE_NODE.value}
)
# Profile boolean -> the nfr key a runtime node states it with.
_PROFILE_CAPABILITIES: Tuple[Tuple[str, str], ...] = (
    ("multi_zone", "multiZone"),
    ("encryption_at_rest", "encryptionAtRest"),
    ("encryption_in_transit", "encryptionInTransit"),
    ("monitored", "monitored"),
)
_PROFILE_OBJECTIVES: Tuple[Tuple[str, str], ...] = (
    ("max_rto_minutes", "rtoMinutes"),
    ("max_rpo_minutes", "rpoMinutes"),
)
_BACKUP_RETENTION = "backupRetentionDays"


def _profile_capabilities(profile: ResiliencyProfile) -> Tuple[str, ...]:
    """The capabilities a resiliency profile requires a node to provide."""
    required = [key for attribute, key in _PROFILE_CAPABILITIES if getattr(profile, attribute)]
    if profile.min_backup_retention_days > 0:
        required.append(_BACKUP_RETENTION)
    return tuple(required)


# Runtime node id -> the capabilities it provides, inherited from its runtime parents.
CapabilityLookup = Callable[[str], Mapping[str, Any]]


def runtime_capabilities(
    node_id: str,
    parents: Mapping[str, Optional[str]],
    levels: Mapping[str, str],
    nfr: Mapping[str, Mapping[str, Any]],
) -> Dict[str, Any]:
    """A runtime node's NFRs, inherited down its runtime ancestors; nearer values win."""
    chain: List[str] = []
    current: Optional[str] = node_id
    for _ in range(MAX_HIERARCHY_DEPTH + 1):
        if current is None or levels.get(current) not in _RUNTIME_LEVELS:
            break
        chain.append(current)
        current = parents.get(current)
    merged: Dict[str, Any] = {}
    for ancestor in reversed(chain):
        merged.update(nfr.get(ancestor, {}))
    return merged


def parent_index(records: Sequence[Mapping[str, Any]]) -> Dict[str, Optional[str]]:
    return {str(r["id"]): (str(r["parentId"]) if r.get("parentId") else None) for r in records}


def deployment_index(deployments: Sequence[Any]) -> Dict[str, List[str]]:
    """Element id -> the runtime nodes its own deployment mappings name."""
    deployed_on: Dict[str, List[str]] = {}
    for mapping in deployments:
        deployed_on.setdefault(mapping.element_id, []).append(mapping.node_id)
    return deployed_on


def hosting_nodes(
    element_id: str,
    levels: Mapping[str, str],
    parents: Mapping[str, Optional[str]],
    deployed_on: Mapping[str, Sequence[str]],
    children: Optional[Mapping[str, Sequence[str]]] = None,
) -> Optional[List[str]]:
    """Nodes an element runs on: itself if it is a runtime node, its own deployment
    mappings, or its nearest deployed ancestor's (a component runs where its
    container does). A system has no deployment of its own: given ``children``, it runs
    wherever its containers and components do; without them it is None."""
    level = levels.get(element_id)
    if level in _RUNTIME_LEVELS:
        return [element_id]
    if level == C4Level.CONTEXT.value:
        if children is None:
            return None
        found: Set[str] = set()
        pending, seen = [element_id], {element_id}
        while pending:
            for child in children.get(pending.pop(), ()):
                if child in seen:
                    continue
                seen.add(child)
                found.update(deployed_on.get(child, ()))
                if levels.get(child) not in _RUNTIME_LEVELS:
                    pending.append(child)
        return sorted(found)
    if level not in (C4Level.CONTAINER.value, C4Level.COMPONENT.value, C4Level.CODE.value):
        return None
    current: Optional[str] = element_id
    for _ in range(MAX_HIERARCHY_DEPTH + 1):
        if current is None:
            break
        if current in deployed_on:
            return sorted(deployed_on[current])
        current = parents.get(current)
    return []


class PatternConformanceChecker:
    """Evaluates every ``implementsPattern`` in one parsed model."""

    def __init__(
        self,
        records: Sequence[Mapping[str, Any]],
        c4_levels: Mapping[str, str],
        technologies: Mapping[str, Sequence[Any]],
        deployments: Sequence[Any],
        patterns: Optional[Mapping[str, ReferencePattern]],
        capabilities: CapabilityLookup,
        blocked_statuses: Sequence[str] = (STATUS_RETIRED,),
        catalogue: Optional[Mapping[str, str]] = None,
    ) -> None:
        """``catalogue`` maps a lower-cased technology name to its catalogue status; None
        skips the approval check on the pattern's allowed technologies."""
        self._log = logging.getLogger(f"{__name__}.PatternConformanceChecker")
        self._blocked_statuses = frozenset(blocked_statuses)
        self._catalogue = catalogue
        self._levels = c4_levels
        self._technologies = technologies
        self._patterns = patterns
        self._capabilities = capabilities
        self._parents = parent_index(records)
        self._children: Dict[str, List[str]] = {}
        for element_id, parent in self._parents.items():
            if parent:
                self._children.setdefault(parent, []).append(element_id)
        self._relationships: Dict[str, List[Tuple[str, str]]] = {
            str(r["id"]): [
                (str(rel["target"]), str(rel["typeId"])) for rel in r.get("relationships", [])
            ]
            for r in records
        }
        self._deployed_on: Dict[str, List[str]] = {}
        for mapping in deployments:
            self._deployed_on.setdefault(mapping.element_id, []).append(mapping.node_id)
            # A deployment mapping with an explicit type is a typed reference too.
            if mapping.type_id is not None:
                self._relationships.setdefault(mapping.element_id, []).append(
                    (mapping.node_id, str(mapping.type_id))
                )
        self._has_runtime = any(level in _RUNTIME_LEVELS for level in c4_levels.values())
        self._subtree_cache: Dict[str, FrozenSet[str]] = {}

    def evaluate_all(self, bindings: Mapping[str, PatternBinding]) -> List[ConformanceResult]:
        return [self.evaluate(solution, bindings[solution]) for solution in sorted(bindings)]

    def evaluate(self, solution_id: str, binding: PatternBinding) -> ConformanceResult:
        pattern_id = binding.pattern_id
        violations: List[ConformanceViolation]
        score: Optional[int] = None
        effective_rto: Optional[int] = None
        checked: Tuple[str, ...] = ()
        if self._patterns is None:
            violations = [
                self._violation(
                    pattern_id,
                    solution_id,
                    CHECK_PATTERN,
                    f"{solution_id!r} implements {pattern_id!r}, but no reference pattern library "
                    "was supplied.",
                )
            ]
        elif pattern_id not in self._patterns:
            violations = [
                self._violation(
                    pattern_id,
                    solution_id,
                    CHECK_PATTERN,
                    f"{solution_id!r} implements {pattern_id!r}, which is not in the reference "
                    "pattern library.",
                )
            ]
        else:
            pattern = self._patterns[pattern_id]
            roles = binding.roles()
            resiliency, score, effective_rto, checked = self._check_resiliency(pattern, roles)
            violations = [
                *self._check_status(pattern, solution_id),
                *self._check_scope(pattern, binding, solution_id),
                *self._check_roles(pattern, roles, solution_id),
                *self._check_relationships(pattern, roles, solution_id),
                *self._check_technologies(pattern, roles),
                *self._check_catalogue(pattern, solution_id),
                *resiliency,
            ]
        result = ConformanceResult(
            pattern_id=pattern_id,
            solution_id=solution_id,
            is_conformant=not any(v.severity == SEVERITY_ERROR for v in violations),
            violations=violations,
            resiliency_score=score,
            effective_rto_minutes=effective_rto,
            checked_capabilities=checked,
        )
        self._log.info(
            "Pattern %s: solution %s %s with %d violation(s).",
            sanitize_for_log(pattern_id),
            sanitize_for_log(solution_id),
            "conforms" if result.is_conformant else "does not conform",
            len(violations),
        )
        return result

    @staticmethod
    def _violation(
        pattern_id: str,
        element_id: Optional[str],
        rule: str,
        message: str,
        severity: str = SEVERITY_ERROR,
        capabilities: Sequence[str] = (),
    ) -> ConformanceViolation:
        return ConformanceViolation(
            pattern_id=pattern_id,
            element_id=element_id,
            rule=rule,
            severity=severity,
            message=message,
            capabilities=tuple(capabilities),
        )

    def _check_status(
        self, pattern: ReferencePattern, solution_id: str
    ) -> List[ConformanceViolation]:
        if pattern.status in self._blocked_statuses:
            return [
                self._violation(
                    pattern.id,
                    solution_id,
                    CHECK_STATUS,
                    f"{solution_id!r} implements {pattern.id!r}, which is {pattern.status}.",
                )
            ]
        if pattern.status != STATUS_APPROVED:
            return [
                self._violation(
                    pattern.id,
                    solution_id,
                    CHECK_STATUS,
                    f"{solution_id!r} implements {pattern.id!r}, which is {pattern.status}, not "
                    "approved.",
                    SEVERITY_WARNING,
                )
            ]
        return []

    def _system_root(self, solution_id: str) -> str:
        """The nearest Context ancestor (or self); the topmost ancestor without one."""
        current = solution_id
        top = solution_id
        for _ in range(MAX_HIERARCHY_DEPTH + 1):
            if self._levels.get(current) == C4Level.CONTEXT.value:
                return current
            parent = self._parents.get(current)
            if parent is None:
                return top
            current = top = parent
        return top

    def _check_scope(
        self, pattern: ReferencePattern, binding: PatternBinding, solution_id: str
    ) -> List[ConformanceViolation]:
        system = self._system_root(solution_id)
        scope = self._subtree(system)
        hosts: Set[str] = set()
        for element_id in scope:
            for node_id in self._deployed_on.get(element_id, ()):
                current: Optional[str] = node_id
                # A node's runtime parents host it too.
                for _ in range(MAX_HIERARCHY_DEPTH + 1):
                    if current is None or self._levels.get(current) not in _RUNTIME_LEVELS:
                        break
                    hosts.add(current)
                    current = self._parents.get(current)
        return [
            self._violation(
                pattern.id,
                element_id,
                CHECK_SCOPE,
                f"{element_id!r} is bound to role {role!r} of {pattern.id!r} but is outside "
                f"{system!r}, the system {solution_id!r} belongs to, and is not a node it runs on.",
            )
            for element_id, role in binding.role_bindings
            if element_id not in scope and element_id not in hosts
        ]

    def _check_catalogue(
        self, pattern: ReferencePattern, solution_id: str
    ) -> List[ConformanceViolation]:
        if not self._catalogue:
            return []
        violations: List[ConformanceViolation] = []
        for role, block in pattern.building_blocks.items():
            for name in block.allowed_technologies:
                status = self._catalogue.get(name.casefold())
                if status != STATUS_APPROVED:
                    state = f"marks it {status}" if status else "does not list it"
                    violations.append(
                        self._violation(
                            pattern.id,
                            solution_id,
                            CHECK_TECHNOLOGY,
                            f"Role {role!r} of {pattern.id!r} allows {name!r}, but the technology "
                            f"catalogue {state}.",
                        )
                    )
        return violations

    def _check_roles(
        self, pattern: ReferencePattern, roles: Mapping[str, Tuple[str, ...]], solution_id: str
    ) -> List[ConformanceViolation]:
        violations: List[ConformanceViolation] = []
        for role in sorted(set(roles) - set(pattern.building_blocks)):
            for element_id in roles[role]:
                violations.append(
                    self._violation(
                        pattern.id,
                        element_id,
                        CHECK_ROLE,
                        f"{element_id!r} is bound to role {role!r}, which {pattern.id!r} does not "
                        "declare.",
                    )
                )
        for role, block in pattern.building_blocks.items():
            bound = roles.get(role, ())
            valid: List[str] = []
            for element_id in bound:
                level = self._levels.get(element_id)
                if level in block.allowed_c4_levels:
                    valid.append(element_id)
                else:
                    violations.append(
                        self._violation(
                            pattern.id,
                            element_id,
                            CHECK_C4_LEVEL,
                            f"{element_id!r} fills role {role!r} of {pattern.id!r} as "
                            f"{level or 'an element without a c4Level'}; the role allows "
                            f"{block.allowed_c4_levels}.",
                        )
                    )
            if len(valid) < block.min_count:
                violations.append(
                    self._violation(
                        pattern.id,
                        solution_id,
                        CHECK_CARDINALITY,
                        f"{solution_id!r} binds no {'/'.join(block.allowed_c4_levels)} element to "
                        f"role {role!r}, which {pattern.id!r} requires ({block.cardinality}).",
                    )
                )
            if block.max_count is not None and len(bound) > block.max_count:
                violations.append(
                    self._violation(
                        pattern.id,
                        solution_id,
                        CHECK_CARDINALITY,
                        f"{solution_id!r} binds {len(bound)} elements to role {role!r}; "
                        f"{pattern.id!r} allows {block.cardinality}.",
                    )
                )
        return violations

    def _subtree(self, element_id: str) -> FrozenSet[str]:
        """The element and its descendants, walked iteratively."""
        cached = self._subtree_cache.get(element_id)
        if cached is not None:
            return cached
        found: Set[str] = set()
        stack = [element_id]
        while stack:
            current = stack.pop()
            if current in found:
                continue
            found.add(current)
            stack.extend(self._children.get(current, ()))
        subtree = frozenset(found)
        self._subtree_cache[element_id] = subtree
        return subtree

    def _check_relationships(
        self, pattern: ReferencePattern, roles: Mapping[str, Tuple[str, ...]], solution_id: str
    ) -> List[ConformanceViolation]:
        violations: List[ConformanceViolation] = []
        for relationship in pattern.relationships:
            sources = roles.get(relationship.source_role, ())
            targets = roles.get(relationship.target_role, ())
            # An unbound role is a cardinality failure, or optional; not a missing link.
            if not relationship.required or not sources or not targets:
                continue
            reachable: Set[str] = set()
            for target in targets:
                reachable |= self._subtree(target)
            found = any(
                target in reachable and type_id == relationship.relationship_type
                for source in sources
                for member in self._subtree(source)
                for target, type_id in self._relationships.get(member, ())
            )
            if not found:
                violations.append(
                    self._violation(
                        pattern.id,
                        solution_id,
                        CHECK_RELATIONSHIP,
                        f"{pattern.id!r} requires a {relationship.relationship_type!r} "
                        f"relationship from role {relationship.source_role!r} {list(sources)} "
                        f"to role {relationship.target_role!r} {list(targets)}; none is declared.",
                    )
                )
        return violations

    def _check_technologies(
        self, pattern: ReferencePattern, roles: Mapping[str, Tuple[str, ...]]
    ) -> List[ConformanceViolation]:
        violations: List[ConformanceViolation] = []
        for role, block in pattern.building_blocks.items():
            if not block.allowed_technologies:
                continue
            allowed = {name.casefold() for name in block.allowed_technologies}
            for element_id in roles.get(role, ()):
                for technology in self._technologies.get(element_id, ()):
                    name = str(getattr(technology, "name", technology))
                    if name.casefold() not in allowed:
                        violations.append(
                            self._violation(
                                pattern.id,
                                element_id,
                                CHECK_TECHNOLOGY,
                                f"{element_id!r} uses {name!r}; role {role!r} of {pattern.id!r} "
                                f"allows {block.allowed_technologies}.",
                            )
                        )
        return violations

    def hosting_nodes(self, element_id: str) -> Optional[List[str]]:
        """Nodes the element runs on (``hosting_nodes``); None for a system-level element,
        which a pattern role names for its parts, not for a runtime of its own."""
        return hosting_nodes(element_id, self._levels, self._parents, self._deployed_on)

    def _check_resiliency(
        self, pattern: ReferencePattern, roles: Mapping[str, Tuple[str, ...]]
    ) -> Tuple[List[ConformanceViolation], Optional[int], Optional[int], Tuple[str, ...]]:
        """(violations, resiliency score, effective RTO, capabilities compared)."""
        # Without a deployment layer there is nothing to check against.
        if not self._has_runtime:
            return [], None, None, ()
        violations: List[ConformanceViolation] = []
        evaluated = passed = 0
        rtos: List[int] = []
        compared: Set[str] = set()
        for role in pattern.building_blocks:
            profile = pattern.profile_for(role)
            required = _profile_capabilities(profile)
            for element_id in roles.get(role, ()):
                nodes = self.hosting_nodes(element_id)
                if nodes is None:
                    continue
                compared.update(required)
                if not nodes:
                    evaluated += 1
                    violations.append(
                        self._violation(
                            pattern.id,
                            element_id,
                            CHECK_RESILIENCY,
                            f"{element_id!r} fills role {role!r} of {pattern.id!r} but is not "
                            "mapped to infrastructure in 04-deployment/.",
                            capabilities=required,
                        )
                    )
                    continue
                for node_id in nodes:
                    provided = self._capabilities(node_id)
                    rto = provided.get("rtoMinutes")
                    if isinstance(rto, int) and not isinstance(rto, bool):
                        rtos.append(rto)
                    checks, shortfalls, missing = self._profile_checks(profile, provided)
                    evaluated += checks
                    passed += checks - len(shortfalls)
                    if shortfalls:
                        violations.append(
                            self._violation(
                                pattern.id,
                                element_id,
                                CHECK_RESILIENCY,
                                f"{element_id!r} fills role {role!r} of {pattern.id!r} but "
                                f"{node_id!r} does not meet its resiliency profile: "
                                f"{'; '.join(shortfalls)}.",
                                capabilities=missing,
                            )
                        )
        score = (100 * passed) // evaluated if evaluated else None
        return violations, score, max(rtos) if rtos else None, tuple(sorted(compared))

    @staticmethod
    def _profile_checks(
        profile: ResiliencyProfile, provided: Mapping[str, Any]
    ) -> Tuple[int, List[str], List[str]]:
        """(checks evaluated, shortfalls, capabilities missing): the tier, one check per
        required capability, a positive retention, the RTO and the RPO. A node without
        a tier does not meet a role that requires one."""
        checks = 1
        shortfalls: List[str] = []
        missing: List[str] = []
        tier = provided.get("tier")
        if not isinstance(tier, int) or isinstance(tier, bool):
            shortfalls.append(f"tier is not stated (tier {profile.tier} or stricter required)")
        elif tier > profile.tier:
            shortfalls.append(f"tier {tier} is less strict than {profile.tier}")
        for attribute, key in _PROFILE_CAPABILITIES:
            if getattr(profile, attribute):
                checks += 1
                if provided.get(key) is not True:
                    shortfalls.append(f"{key} is not true")
                    missing.append(key)
        if profile.min_backup_retention_days > 0:
            checks += 1
            # Unstated retention is no backup, as nfr-resiliency reads it.
            retention = provided.get("backupRetentionDays", 0)
            if retention < profile.min_backup_retention_days:
                shortfalls.append(
                    f"backupRetentionDays {retention} is below {profile.min_backup_retention_days}"
                )
                missing.append(_BACKUP_RETENTION)
        for attribute, key in _PROFILE_OBJECTIVES:
            checks += 1
            limit = getattr(profile, attribute)
            value = provided.get(key)
            if value is None:
                shortfalls.append(f"{key} is not stated (at most {limit} required)")
            elif value > limit:
                shortfalls.append(f"{key} {value} exceeds {limit}")
        return checks, shortfalls, missing
