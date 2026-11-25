"""The architecture policy rules.

Each rule is a pure function of the parsed model and its configuration that
returns its violations and, when it did not apply, why. Elements bound to a
reference pattern (``implementsPattern``) that are tier 1 or named by a
critical-impact risk are always checked for multi-zone and encryption by
``nfr-resiliency``, whatever its configured tiers, ``requires`` or severity, and
those failures are waived only by an exception naming the element.
"""

import re
from typing import (
    TYPE_CHECKING,
    Any,
    Callable,
    Dict,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
)

from ardoq_sync.architecture.ai_policy import check_ai_governance
from ardoq_sync.architecture.aigf_controls import sorted_mitigations
from ardoq_sync.architecture.c4 import CatalogIndex, catalog_entry_for
from ardoq_sync.architecture.calm_controls import AUTHENTICATION, capability_ccc_controls
from ardoq_sync.architecture.conformance import (
    PatternConformanceChecker,
    deployment_index,
    hosting_nodes,
    parent_index,
    runtime_capabilities,
)
from ardoq_sync.architecture.patterns import ConformanceResult, ReferencePattern
from ardoq_sync.architecture.policy_config import (
    RULE_ADR,
    RULE_AI_GOVERNANCE,
    RULE_C4_STRUCTURE,
    RULE_INTERFACES,
    RULE_NAMING,
    RULE_PATTERN,
    RULE_RESILIENCY,
    RULE_ROTATION,
    RULE_TECHNOLOGY,
    SEVERITY_ERROR,
    SEVERITY_WARNING,
    RuleConfig,
    Violation,
)
from ardoq_sync.architecture.rotation_policy import check_workload_rotation
from ardoq_sync.models import C4Level

if TYPE_CHECKING:
    from ardoq_sync.architecture.manifest_parser import ParsedManifest

_CONTEXT = C4Level.CONTEXT.value
_CONTAINER = C4Level.CONTAINER.value
_RUNTIME_LEVELS = frozenset({C4Level.DEPLOYMENT_NODE.value, C4Level.INFRASTRUCTURE_NODE.value})
_KEBAB_CASE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
# Enforced for pattern-bound critical elements regardless of the rule's configuration.
_PROTECTED_CAPABILITIES = ("multiZone", "encryptionAtRest", "encryptionInTransit")
_PROTECTED_TIER = 1
_PROTECTED_RISK_IMPACT = "critical"
_MADR_STATUSES = ("proposed", "accepted", "rejected", "deprecated", "superseded")


class RuleModel:
    """Read-only indexes over a ParsedManifest shared by the rules."""

    def __init__(
        self,
        parsed: "ParsedManifest",
        patterns: Optional[Mapping[str, ReferencePattern]] = None,
    ) -> None:
        self.parsed = parsed
        self.patterns = patterns
        self.parents = parent_index(parsed.records)
        self.pattern_bound: Set[str] = set(parsed.pattern_bindings) | {
            element_id
            for binding in parsed.pattern_bindings.values()
            for element_id, _ in binding.role_bindings
        }
        # Filled by the pattern rule: each result with the violations it produced.
        self.pattern_results: List[Tuple[ConformanceResult, List[Violation]]] = []
        # Filled by the rules: the FINOS CCC controls of each capability they compared.
        self.ccc_checked: Set[str] = set()
        # Filled by the rules: the FINOS AIGF mitigations each check stood for.
        self.aigf_checked: Set[str] = set()
        self.records = {record["id"]: record for record in parsed.records}
        self.children: Dict[str, List[str]] = {}
        for record in parsed.records:
            parent = record.get("parentId")
            if parent:
                self.children.setdefault(parent, []).append(record["id"])
        self.files = parsed.repository.element_files if parsed.repository else {}

    def parent(self, element_id: str) -> Optional[str]:
        parent = self.records[element_id].get("parentId")
        return str(parent) if parent else None

    def level(self, element_id: str) -> Optional[str]:
        return self.parsed.c4_levels.get(element_id)

    def violation(
        self,
        config: RuleConfig,
        message: str,
        element_id: Optional[str] = None,
        severity: Optional[str] = None,
        element_waiver_only: bool = False,
        capabilities: Sequence[str] = (),
        mitigations: Sequence[str] = (),
    ) -> Violation:
        """A finding; ``capabilities`` are those it found missing and ``mitigations``
        the FINOS AIGF mitigations left unmet."""
        return Violation(
            rule=config.kind,
            severity=severity or config.severity,
            message=message,
            element_id=element_id,
            location=self.files.get(element_id) if element_id else None,
            element_waiver_only=element_waiver_only,
            ccc_control_ids=capability_ccc_controls(capabilities),
            aigf_control_ids=sorted_mitigations(mitigations),
        )

    def compared(self, capabilities: Sequence[str]) -> None:
        self.ccc_checked.update(capability_ccc_controls(capabilities))

    def evaluated(self, mitigations: Sequence[str]) -> None:
        self.aigf_checked.update(mitigations)


def _check_c4_structure(
    model: RuleModel, config: RuleConfig
) -> Tuple[List[Violation], Optional[str]]:
    if not model.parsed.c4_levels:
        return [], "no element declares a c4Level"
    violations: List[Violation] = []
    for element_id in sorted(model.records):
        parent = model.parent(element_id)
        if (
            config.params["requireContainerContext"]
            and model.level(element_id) == _CONTAINER
            and parent is None
        ):
            violations.append(
                model.violation(
                    config,
                    f"Container {element_id!r} has no Context (software system) parent.",
                    element_id,
                )
            )
        if parent in model.parsed.external:
            violations.append(
                model.violation(
                    config,
                    f"{element_id!r} is modelled inside external system {parent!r}; external "
                    "systems are black boxes and have no modelled children.",
                    element_id,
                )
            )
    return violations, None


def _check_naming(model: RuleModel, config: RuleConfig) -> Tuple[List[Violation], Optional[str]]:
    violations: List[Violation] = []
    siblings: Dict[Tuple[Optional[str], str], str] = {}
    for element_id in sorted(model.records):
        if not _KEBAB_CASE.fullmatch(element_id):
            violations.append(
                model.violation(
                    config,
                    f"Element id {element_id!r} is not lower-case kebab-case.",
                    element_id,
                )
            )
        key = (model.parent(element_id), str(model.records[element_id]["name"]).strip().lower())
        if key in siblings:
            violations.append(
                model.violation(
                    config,
                    f"{element_id!r} has the same name as sibling {siblings[key]!r}.",
                    element_id,
                )
            )
        else:
            siblings[key] = element_id
    return violations, None


def _check_technology(
    model: RuleModel, config: RuleConfig
) -> Tuple[List[Violation], Optional[str]]:
    repository = model.parsed.repository
    catalog = repository.technology_catalog if repository else []
    if not catalog:
        return [], "no technology catalogue in 10-standards/"
    violations: List[Violation] = []
    blocked = config.params["blockStatuses"]
    index = CatalogIndex.of(catalog)
    for element_id in sorted(model.parsed.technologies):
        for technology in model.parsed.technologies[element_id]:
            entry = catalog_entry_for(index, technology)
            if entry is None:
                if config.params["requireCatalogued"]:
                    violations.append(
                        model.violation(
                            config,
                            f"{element_id!r} uses {technology.name!r}, which is not in the "
                            "approved technology catalogue.",
                            element_id,
                        )
                    )
            elif entry.status in blocked:
                replacement = f"; use {entry.replacement!r}" if entry.replacement else ""
                violations.append(
                    model.violation(
                        config,
                        f"{element_id!r} uses {technology.name!r}, which the catalogue marks "
                        f"{entry.status}{replacement}.",
                        element_id,
                    )
                )
    return violations, None


def _check_interfaces(
    model: RuleModel, config: RuleConfig
) -> Tuple[List[Violation], Optional[str]]:
    exposures = config.params["exposures"]
    in_scope = sorted(
        {e for e, exposure in model.parsed.exposures.items() if exposure in exposures}
        | model.parsed.external
    )
    violations: List[Violation] = []
    for element_id in in_scope:
        declared = model.parsed.interfaces.get(element_id, [])
        reason = (
            "is external"
            if element_id in model.parsed.external
            else (f"is {model.parsed.exposures[element_id]}")
        )
        if not declared:
            violations.append(
                model.violation(
                    config,
                    f"{element_id!r} {reason} but documents no interfaces.",
                    element_id,
                )
            )
    for element_id in sorted(model.parsed.interfaces):
        for interface in model.parsed.interfaces[element_id]:
            if interface["exposure"] not in exposures:
                continue
            authentication = str(interface.get("authentication") or "").strip().lower()
            if config.params["requireAuthentication"]:
                model.compared((AUTHENTICATION,))
            if config.params["requireAuthentication"] and authentication in ("", "none"):
                violations.append(
                    model.violation(
                        config,
                        f"Interface {interface['id']!r} is {interface['exposure']} but names no "
                        "authentication protocol.",
                        element_id,
                        capabilities=(AUTHENTICATION,),
                    )
                )
            if (
                config.params["requireSpec"]
                and interface["kind"] in ("api", "event")
                and not interface.get("specPath")
            ):
                violations.append(
                    model.violation(
                        config,
                        f"Interface {interface['id']!r} is a {interface['exposure']} "
                        f"{interface['kind']} without an OpenAPI or AsyncAPI specPath.",
                        element_id,
                    )
                )
    return violations, None


def _effective_capabilities(model: RuleModel, node_id: str) -> Dict[str, Any]:
    return runtime_capabilities(node_id, model.parents, model.parsed.c4_levels, model.parsed.nfr)


def _critical_elements(model: RuleModel, config: RuleConfig) -> Dict[str, str]:
    """Element id -> why it is critical."""
    critical: Dict[str, str] = {}
    for element_id, nfr in model.parsed.nfr.items():
        if model.level(element_id) in _RUNTIME_LEVELS:
            continue
        if nfr.get("tier") in config.params["tiers"]:
            critical[element_id] = f"tier {nfr['tier']}"
    for risk in model.parsed.risks:
        if risk.impact in config.params["riskImpacts"]:
            for element_id in risk.component_ids:
                if model.level(element_id) not in _RUNTIME_LEVELS:
                    critical.setdefault(element_id, f"{risk.id} has {risk.impact} impact")
    return critical


def protected_elements(model: RuleModel) -> Dict[str, str]:
    """Pattern-bound elements that are tier 1 or named by a critical-impact risk, whatever
    the rule's configured tiers and impacts: element id -> why."""
    protected: Dict[str, str] = {}
    for element_id in sorted(model.pattern_bound):
        if model.level(element_id) in _RUNTIME_LEVELS:
            continue
        if model.parsed.nfr.get(element_id, {}).get("tier") == _PROTECTED_TIER:
            protected[element_id] = f"tier {_PROTECTED_TIER}, bound to a reference pattern"
    for risk in model.parsed.risks:
        if risk.impact != _PROTECTED_RISK_IMPACT:
            continue
        for element_id in risk.component_ids:
            if element_id in model.pattern_bound and model.level(element_id) not in _RUNTIME_LEVELS:
                protected.setdefault(
                    element_id, f"{risk.id} has critical impact, bound to a reference pattern"
                )
    return protected


def _check_resiliency(
    model: RuleModel, config: RuleConfig
) -> Tuple[List[Violation], Optional[str]]:
    # A model without a deployment layer cannot be checked; it is not a failure of one.
    if not any(level in _RUNTIME_LEVELS for level in model.parsed.c4_levels.values()):
        return [], "the model declares no deployment or infrastructure nodes"
    critical = _critical_elements(model, config) if config.enabled else {}
    protected = protected_elements(model)
    if not critical and not protected:
        return [], "no element is critical under this policy"
    deployed_on = deployment_index(model.parsed.deployments)
    violations: List[Violation] = []
    for element_id in sorted(set(critical) | set(protected)):
        why = critical.get(element_id) or protected[element_id]
        guarded = element_id in protected
        # A system runs where its containers do, a component where its container does:
        # 04-deployment/ maps only containers and components, so a system is never in it.
        nodes = (
            hosting_nodes(
                element_id, model.parsed.c4_levels, model.parents, deployed_on, model.children
            )
            or []
        )
        if not nodes:
            # Nothing can provide what it requires, so each requirement fails.
            required = (
                *(config.params["requires"] if element_id in critical else ()),
                *(_PROTECTED_CAPABILITIES if guarded else ()),
            )
            model.compared(required)
            violations.append(
                model.violation(
                    config,
                    f"{element_id!r} is critical ({why}) but neither it nor its containers "
                    "are mapped to infrastructure in 04-deployment/.",
                    element_id,
                    severity=SEVERITY_ERROR if guarded else None,
                    element_waiver_only=guarded,
                    capabilities=required,
                )
            )
            continue
        for node_id in nodes:
            violations.extend(
                _node_violations(
                    model,
                    config,
                    element_id,
                    why,
                    node_id,
                    configured=element_id in critical,
                    guarded=guarded,
                )
            )
    return violations, None


def _node_violations(
    model: RuleModel,
    config: RuleConfig,
    element_id: str,
    why: str,
    node_id: str,
    configured: bool,
    guarded: bool,
) -> List[Violation]:
    """Failures of one critical element's node: the configured requirements, and for a
    guarded element the protected capabilities, reported separately so a model-wide
    waiver can cover the former but never the latter."""
    provided = _effective_capabilities(model, node_id)
    model.compared(
        (
            *(config.params["requires"] if configured else ()),
            *(_PROTECTED_CAPABILITIES if guarded else ()),
        )
    )
    protected_missing = [
        capability
        for capability in _PROTECTED_CAPABILITIES
        if guarded and provided.get(capability) is not True
    ]
    missing = [
        capability
        for capability in (config.params["requires"] if configured else ())
        if capability not in protected_missing
        and (
            provided.get("backupRetentionDays", 0) < config.params["minBackupRetentionDays"]
            if capability == "backup"
            else provided.get(capability) is not True
        )
    ]
    violations: List[Violation] = []
    if protected_missing:
        violations.append(
            model.violation(
                config,
                f"{element_id!r} is critical ({why}) but {node_id!r} does not provide "
                f"{protected_missing}; only an unexpired exception naming {element_id!r} may "
                "waive this.",
                element_id,
                severity=SEVERITY_ERROR,
                element_waiver_only=True,
                capabilities=protected_missing,
            )
        )
    if missing:
        violations.append(
            model.violation(
                config,
                f"{element_id!r} is critical ({why}) but {node_id!r} does not provide {missing}.",
                element_id,
                capabilities=missing,
            )
        )
    if not configured or not config.params["checkRecoveryObjectives"]:
        return violations
    required = model.parsed.nfr.get(element_id, {})
    for objective in ("rtoMinutes", "rpoMinutes"):
        if objective not in required:
            continue
        if objective not in provided:
            violations.append(
                model.violation(
                    config,
                    f"{element_id!r} requires {objective} {required[objective]} but "
                    f"{node_id!r} states none.",
                    element_id,
                )
            )
        elif provided[objective] > required[objective]:
            violations.append(
                model.violation(
                    config,
                    f"{element_id!r} requires {objective} {required[objective]} but "
                    f"{node_id!r} provides {provided[objective]}.",
                    element_id,
                )
            )
    return violations


def _catalogue_statuses(model: RuleModel) -> Optional[Dict[str, str]]:
    """Lower-cased technology name -> catalogue status, or None without a catalogue."""
    repository = model.parsed.repository
    catalog = repository.technology_catalog if repository else []
    return {entry.name.lower(): entry.status for entry in catalog} or None


def _system_tier(model: RuleModel, element_id: str) -> Optional[int]:
    """The most critical (lowest) tier declared by a system or any of its descendants."""
    tiers: List[int] = []
    stack = [element_id]
    seen: Set[str] = set()
    while stack:
        current = stack.pop()
        if current in seen:
            continue
        seen.add(current)
        tier = model.parsed.nfr.get(current, {}).get("tier")
        if isinstance(tier, int):
            tiers.append(tier)
        stack.extend(model.children.get(current, ()))
    return min(tiers) if tiers else None


def _undeclared_critical_solutions(model: RuleModel, config: RuleConfig) -> List[Violation]:
    """Software systems of an enforced tier that declare no implementsPattern."""
    tiers = config.params["enforceOnTiers"]
    if not tiers:
        return []
    violations: List[Violation] = []
    for element_id in sorted(model.records):
        if (
            model.level(element_id) != _CONTEXT
            or element_id in model.parsed.external
            or element_id in model.parsed.pattern_bindings
        ):
            continue
        tier = _system_tier(model, element_id)
        if tier in tiers:
            violations.append(
                model.violation(
                    config,
                    f"[pattern] {element_id!r} is a tier {tier} system but implements no reference "
                    "pattern; declare implementsPattern.",
                    element_id,
                )
            )
    return violations


def _check_pattern_conformance(
    model: RuleModel, config: RuleConfig
) -> Tuple[List[Violation], Optional[str]]:
    bindings = model.parsed.pattern_bindings
    violations = _undeclared_critical_solutions(model, config)
    if not bindings:
        return violations, None if violations else "no element declares implementsPattern"
    checker = PatternConformanceChecker(
        records=model.parsed.records,
        c4_levels=model.parsed.c4_levels,
        technologies=model.parsed.technologies,
        deployments=model.parsed.deployments,
        patterns=model.patterns,
        capabilities=lambda node_id: _effective_capabilities(model, node_id),
        blocked_statuses=config.params["blockStatuses"],
        catalogue=_catalogue_statuses(model),
    )
    for result in checker.evaluate_all(bindings):
        model.compared(result.checked_capabilities)
        produced = [
            model.violation(
                config,
                f"[{item.rule}] {item.message}",
                item.element_id,
                # A checker warning (a deprecated pattern) stays a warning.
                severity=SEVERITY_WARNING if item.severity == SEVERITY_WARNING else None,
                capabilities=item.capabilities,
            )
            for item in result.violations
        ]
        model.pattern_results.append((result, produced))
        violations.extend(produced)
    return violations, None


def _check_adr(model: RuleModel, config: RuleConfig) -> Tuple[List[Violation], Optional[str]]:
    repository = model.parsed.repository
    if repository is None or not repository.decisions:
        return [], "no decision records in 09-decisions/"
    violations: List[Violation] = []
    for decision in repository.decisions:
        status = (decision.status or "").lower()
        if not status.startswith(_MADR_STATUSES):
            violations.append(
                Violation(
                    config.kind,
                    config.severity,
                    f"Decision {decision.doc_id} has status {decision.status!r}; expected one of "
                    f"{list(_MADR_STATUSES)}.",
                    location=decision.path,
                )
            )
        elif config.params["requireElements"] and status == "accepted" and not decision.element_ids:
            violations.append(
                Violation(
                    config.kind,
                    config.severity,
                    f"Accepted decision {decision.doc_id} names no elements it affects.",
                    location=decision.path,
                )
            )
    return violations, None


RULES: Dict[str, Callable[[RuleModel, RuleConfig], Tuple[List[Violation], Optional[str]]]] = {
    RULE_C4_STRUCTURE: _check_c4_structure,
    RULE_NAMING: _check_naming,
    RULE_TECHNOLOGY: _check_technology,
    RULE_INTERFACES: _check_interfaces,
    RULE_RESILIENCY: _check_resiliency,
    RULE_ADR: _check_adr,
    RULE_AI_GOVERNANCE: check_ai_governance,
    RULE_PATTERN: _check_pattern_conformance,
    RULE_ROTATION: check_workload_rotation,
}
