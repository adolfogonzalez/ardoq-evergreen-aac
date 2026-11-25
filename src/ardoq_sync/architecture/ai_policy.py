"""The ``ai-governance`` policy rule (ADR 0030).

Checks every element that declares ``aiGovernance`` against what its tier,
exposure, MCP servers, hosting nodes and grounding datasets require, and names
the FINOS AI Governance Framework mitigations each check stands for. It is a pure
function of the parsed model: it opens no file and no connection.
"""

import re
from typing import TYPE_CHECKING, Any, Dict, List, Mapping, Optional, Tuple

from ardoq_sync.architecture.ai_governance import APPROVED, UNACCEPTABLE, AiGovernance
from ardoq_sync.architecture.aigf_controls import (
    MI_AI_FIREWALL,
    MI_DATA_CLASSIFICATION,
    MI_DATA_LEAKAGE,
    MI_ENCRYPTION_AT_REST,
    MI_FILTERING,
    MI_HUMAN_IN_THE_LOOP,
    MI_MCP_SERVER_GOVERNANCE,
    MI_OBSERVABILITY,
)
from ardoq_sync.architecture.conformance import (
    deployment_index,
    hosting_nodes,
    runtime_capabilities,
)
from ardoq_sync.architecture.policy_config import RuleConfig, Violation
from ardoq_sync.models import SENSITIVITY_KEYS, C4Level

if TYPE_CHECKING:
    from ardoq_sync.architecture.policy_rules import RuleModel

GUARDRAIL_MITIGATIONS = (MI_FILTERING, MI_AI_FIREWALL)
GROUNDING_MITIGATIONS = (MI_DATA_LEAKAGE, MI_DATA_CLASSIFICATION)
# A hosting node's capability -> the mitigation its absence leaves unmet.
NODE_MITIGATIONS: Mapping[str, str] = {
    "encryptionAtRest": MI_ENCRYPTION_AT_REST,
    "monitored": MI_OBSERVABILITY,
}
_GUARDED_EXPOSURES = frozenset({"public", "partner"})
_RUNTIME_LEVELS = frozenset({C4Level.DEPLOYMENT_NODE.value, C4Level.INFRASTRUCTURE_NODE.value})
# A label is restricted when it holds either word, however it is joined to its
# neighbours ("top_secret", "restricted-pii"), unless "un", "non" or "not" negates that
# occurrence. The canonical model's predicate reads a label the same way.
_RESTRICTED = re.compile(
    r"(?<!un)(?<!non)(?<!not)(?<!un[ _-])(?<!non[ _-])(?<!not[ _-])"
    r"(?:restricted|secret)(?![a-z0-9])"
)
_MAX_SENSITIVITY_LENGTH = 100


def is_restricted(fields: Mapping[str, Any]) -> bool:
    """Whether a dataset's declared sensitivity is restricted or secret."""
    for key in SENSITIVITY_KEYS:
        value = fields.get(key)
        if isinstance(value, str) and value.strip():
            return bool(_RESTRICTED.search(value[:_MAX_SENSITIVITY_LENGTH].lower()))
    return False


def _exposed(model: "RuleModel", element_id: str) -> Optional[str]:
    if element_id in model.parsed.external:
        return "external"
    exposure = model.parsed.exposures.get(element_id)
    return exposure if exposure in _GUARDED_EXPOSURES else None


def _declaration_violations(
    model: "RuleModel", config: RuleConfig, element_id: str, declared: AiGovernance
) -> List[Violation]:
    violations: List[Violation] = []
    tier = declared.risk_tier
    exposed = _exposed(model, element_id)
    if tier in config.params["guardrailTiers"] or exposed:
        model.evaluated(GUARDRAIL_MITIGATIONS)
        if declared.guardrails_required is not True:
            why = f"its risk tier is {tier}" if not exposed else f"it is {exposed}"
            violations.append(
                model.violation(
                    config,
                    f"{element_id!r} does not require guardrails although {why}.",
                    element_id,
                    mitigations=GUARDRAIL_MITIGATIONS,
                )
            )
    if tier in config.params["humanInTheLoopTiers"]:
        model.evaluated((MI_HUMAN_IN_THE_LOOP,))
        if declared.human_in_the_loop is not True:
            violations.append(
                model.violation(
                    config,
                    f"{element_id!r} has no human in the loop although its risk tier is {tier}.",
                    element_id,
                    mitigations=(MI_HUMAN_IN_THE_LOOP,),
                )
            )
    if tier == UNACCEPTABLE and declared.approval_status == APPROVED:
        violations.append(
            model.violation(
                config,
                f"{element_id!r} is {APPROVED} although its risk tier is {UNACCEPTABLE}.",
                element_id,
            )
        )
    for server in declared.mcp_servers:
        model.evaluated((MI_MCP_SERVER_GOVERNANCE,))
        if not server.authenticated:
            violations.append(
                model.violation(
                    config,
                    f"{element_id!r} calls MCP server {server.name!r} with no authentication.",
                    element_id,
                    mitigations=(MI_MCP_SERVER_GOVERNANCE,),
                )
            )
    return violations


class _Hosting:
    """Where each element runs and what each node provides, resolved once a model:
    a dataset many AI elements are grounded on is looked up once."""

    def __init__(self, model: "RuleModel") -> None:
        self._model = model
        self._deployed_on = deployment_index(model.parsed.deployments)
        self._nodes: Dict[str, Tuple[str, ...]] = {}
        self._capabilities: Dict[str, Mapping[str, Any]] = {}
        self.has_runtime = any(
            level in _RUNTIME_LEVELS for level in model.parsed.c4_levels.values()
        )

    def nodes(self, element_id: str) -> Tuple[str, ...]:
        if element_id not in self._nodes:
            model = self._model
            found = hosting_nodes(
                element_id, model.parsed.c4_levels, model.parents, self._deployed_on, model.children
            )
            self._nodes[element_id] = tuple(sorted(set(found or ())))
        return self._nodes[element_id]

    def capabilities(self, node_id: str) -> Mapping[str, Any]:
        if node_id not in self._capabilities:
            model = self._model
            self._capabilities[node_id] = runtime_capabilities(
                node_id, model.parents, model.parsed.c4_levels, model.parsed.nfr
            )
        return self._capabilities[node_id]


def _hosting_violations(
    model: "RuleModel",
    config: RuleConfig,
    hosting: _Hosting,
    element_id: str,
    declared: AiGovernance,
) -> List[Violation]:
    """One finding per hosted element, node and capability the node lacks. In a model
    with a runtime layer, an element or dataset mapped to none of its nodes is a
    finding too: nothing shows what it runs on. A model with no runtime layer has
    nothing to check against."""
    violations: List[Violation] = []
    if not hosting.has_runtime:
        return violations
    mitigations = tuple(sorted(NODE_MITIGATIONS.values()))
    for hosted_id in (element_id, *declared.grounding_datasets):
        of = "" if hosted_id == element_id else f" of its grounding dataset {hosted_id!r}"
        model.compared(tuple(NODE_MITIGATIONS))
        model.evaluated(mitigations)
        nodes = hosting.nodes(hosted_id)
        if not nodes:
            subject = f"its grounding dataset {hosted_id!r}" if of else "it"
            violations.append(
                model.violation(
                    config,
                    f"{element_id!r} is AI-governed but {subject} is not mapped to "
                    "infrastructure, so nothing shows that what hosts it is encrypted "
                    "at rest and monitored.",
                    element_id,
                    capabilities=tuple(NODE_MITIGATIONS),
                    mitigations=mitigations,
                )
            )
        for node_id in nodes:
            provided = hosting.capabilities(node_id)
            for capability, mitigation in NODE_MITIGATIONS.items():
                if provided.get(capability) is not True:
                    violations.append(
                        model.violation(
                            config,
                            f"{element_id!r} is AI-governed but {node_id!r}, the node{of}, "
                            f"does not provide {capability}.",
                            element_id,
                            capabilities=(capability,),
                            mitigations=(mitigation,),
                        )
                    )
    return violations


def _grounding_violations(
    model: "RuleModel", config: RuleConfig, element_id: str, declared: AiGovernance
) -> List[Violation]:
    if element_id not in model.parsed.external:
        return []
    violations: List[Violation] = []
    for dataset_id in declared.grounding_datasets:
        model.evaluated(GROUNDING_MITIGATIONS)
        if is_restricted(model.records[dataset_id].get("fields") or {}):
            violations.append(
                model.violation(
                    config,
                    f"{element_id!r} is external and grounded on {dataset_id!r}, whose data "
                    "is restricted or secret.",
                    element_id,
                    mitigations=GROUNDING_MITIGATIONS,
                )
            )
    return violations


def check_ai_governance(
    model: "RuleModel", config: RuleConfig
) -> Tuple[List[Violation], Optional[str]]:
    governed = model.parsed.ai_governance
    if not governed:
        return [], "no element declares aiGovernance"
    hosting = _Hosting(model)
    violations: List[Violation] = []
    for element_id in sorted(governed):
        declared = governed[element_id]
        violations.extend(_declaration_violations(model, config, element_id, declared))
        violations.extend(_hosting_violations(model, config, hosting, element_id, declared))
        violations.extend(_grounding_violations(model, config, element_id, declared))
    return violations, None
