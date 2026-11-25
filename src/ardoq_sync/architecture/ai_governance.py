"""An architecture element's AI governance declaration (ADR 0030).

The schema version 2 component key ``aiGovernance``, and the ``data`` of the CALM
decorator ``ardoq-sync/ai-governance`` that is folded into it, hold the same
closed key list, validated here once for every kind of source: what AI system the
element is, the model product behind it, its risk tier and approval status,
whether guardrails and a human in the loop are required, the datasets it is
grounded on and the MCP servers it calls. Nothing here reads the network.
"""

from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Set, Tuple

from ardoq_sync.architecture.c4 import LABEL_PATTERN, C4Error, closed_object
from ardoq_sync.utils.dog_tag import TRMP_PATTERN
from ardoq_sync.utils.json_types import is_json_array

COMPONENT_KEY = "aiGovernance"
# The canonical binding an element's grounding datasets travel under.
GROUNDED_ON_KEY = "groundedOn"
AI_GOVERNANCE_KEYS = frozenset(
    {
        "aiSystemId",
        "modelProductTrmp",
        "aiRiskTier",
        "approvalStatus",
        "guardrailsRequired",
        "humanInTheLoop",
        "groundingDatasets",
        "mcpServers",
    }
)
_MCP_SERVER_KEYS = frozenset({"name", "authentication", "elementId"})
UNACCEPTABLE, HIGH, MEDIUM, LOW = "Unacceptable", "High", "Medium", "Low"
RISK_TIERS: Tuple[str, ...] = (UNACCEPTABLE, HIGH, MEDIUM, LOW)
APPROVED = "Approved"
APPROVAL_STATUSES: Tuple[str, ...] = (APPROVED, "Pending", "Rejected", "Unapproved")
MAX_GROUNDING_DATASETS = 100
MAX_MCP_SERVERS = 100
MAX_TEXT_LENGTH = 200
NO_AUTHENTICATION = "none"
# What an author writes of a server that asks its callers for nothing.
_UNAUTHENTICATED = frozenset(
    {NO_AUTHENTICATION, "no", "n/a", "na", "anonymous", "open", "public", "unauthenticated"}
)

RISK_TIER_FIELD = "ai_risk_tier"
APPROVAL_STATUS_FIELD = "ai_approval_status"
SYSTEM_ID_FIELD = "ai_system_id"
MODEL_FAMILY_FIELD = "ai_model_family"
HOSTING_TYPE_FIELD = "ai_hosting_type"
EXTERNAL_HOSTING = "EXTERNAL"


@dataclass(frozen=True)
class McpServer:
    name: str
    authentication: str
    element_id: Optional[str] = None

    @property
    def authenticated(self) -> bool:
        return self.authentication.strip().lower() not in _UNAUTHENTICATED

    def to_dict(self) -> Dict[str, Any]:
        found: Dict[str, Any] = {"name": self.name, "authentication": self.authentication}
        if self.element_id is not None:
            found["elementId"] = self.element_id
        return found


@dataclass(frozen=True)
class AiGovernance:
    """One element's declaration; a key it did not set is None or empty."""

    ai_system_id: Optional[str] = None
    model_product_trmp: Optional[str] = None
    risk_tier: Optional[str] = None
    approval_status: Optional[str] = None
    guardrails_required: Optional[bool] = None
    human_in_the_loop: Optional[bool] = None
    grounding_datasets: Tuple[str, ...] = ()
    mcp_servers: Tuple[McpServer, ...] = ()

    def fields(self, external: bool = False) -> Dict[str, str]:
        """What the element's Ardoq component and canonical record carry of it; an
        ``external`` element is an AI system a third party hosts."""
        found = {
            RISK_TIER_FIELD: self.risk_tier.upper() if self.risk_tier else None,
            APPROVAL_STATUS_FIELD: self.approval_status.upper() if self.approval_status else None,
            SYSTEM_ID_FIELD: self.ai_system_id,
            HOSTING_TYPE_FIELD: EXTERNAL_HOSTING if external else None,
        }
        return {name: value for name, value in found.items() if value}

    def to_dict(self) -> Dict[str, Any]:
        found: Dict[str, Any] = {
            "aiSystemId": self.ai_system_id,
            "modelProductTrmp": self.model_product_trmp,
            "aiRiskTier": self.risk_tier,
            "approvalStatus": self.approval_status,
            "guardrailsRequired": self.guardrails_required,
            "humanInTheLoop": self.human_in_the_loop,
        }
        found = {key: value for key, value in found.items() if value is not None}
        if self.grounding_datasets:
            found["groundingDatasets"] = list(self.grounding_datasets)
        if self.mcp_servers:
            found["mcpServers"] = [server.to_dict() for server in self.mcp_servers]
        return found


def _text(raw: Any, where: str) -> str:
    if not isinstance(raw, str) or not raw.strip() or len(raw) > MAX_TEXT_LENGTH:
        raise C4Error(f"{where} must be text of 1-{MAX_TEXT_LENGTH} characters.")
    return raw.strip()


def _choice(raw: Any, allowed: Tuple[str, ...], where: str) -> str:
    if not isinstance(raw, str) or raw not in allowed:
        raise C4Error(f"{where} must be one of {list(allowed)}.")
    return raw


def _flag(raw: Any, where: str) -> bool:
    if type(raw) is not bool:
        raise C4Error(f"{where} must be true or false.")
    return raw


def _element(raw: Any, element_ids: Set[str], where: str) -> str:
    if not isinstance(raw, str) or raw not in element_ids:
        raise C4Error(f"{where} must name a declared element.")
    return raw


def _datasets(raw: Any, element_ids: Set[str], element_id: str, where: str) -> Tuple[str, ...]:
    if not is_json_array(raw) or len(raw) > MAX_GROUNDING_DATASETS:
        raise C4Error(f"{where} must be a list of at most {MAX_GROUNDING_DATASETS} element IDs.")
    datasets = tuple(_element(item, element_ids, f"{where}[{n}]") for n, item in enumerate(raw))
    if len(set(datasets)) != len(datasets):
        raise C4Error(f"{where} names an element twice.")
    if element_id in datasets:
        raise C4Error(f"{where} names the element itself.")
    return datasets


def _servers(raw: Any, element_ids: Set[str], where: str) -> Tuple[McpServer, ...]:
    if not is_json_array(raw) or len(raw) > MAX_MCP_SERVERS:
        raise C4Error(f"{where} must be a list of at most {MAX_MCP_SERVERS} MCP servers.")
    servers: List[McpServer] = []
    names: Set[str] = set()
    for index, item in enumerate(raw):
        at = f"{where}[{index}]"
        entry = closed_object(item, _MCP_SERVER_KEYS, at)
        name = _text(entry.get("name"), f"{at}.name")
        if name in names:
            raise C4Error(f"{at}.name {name!r} is declared twice.")
        names.add(name)
        authentication = entry.get("authentication")
        if not isinstance(authentication, str) or not LABEL_PATTERN.fullmatch(authentication):
            raise C4Error(f"{at}.authentication must be a short label of letters and digits.")
        element_id = (
            _element(entry["elementId"], element_ids, f"{at}.elementId")
            if "elementId" in entry
            else None
        )
        servers.append(McpServer(name, authentication, element_id))
    return tuple(servers)


def parse_ai_governance(
    raw: Any, element_id: str, element_ids: Set[str], context: str
) -> AiGovernance:
    """Validates one element's ``aiGovernance``; raises C4Error naming the key."""
    where = f"{context}.{COMPONENT_KEY}"
    record = closed_object(raw, AI_GOVERNANCE_KEYS, where)
    if not record:
        raise C4Error(f"{where} must set at least one of {sorted(AI_GOVERNANCE_KEYS)}.")
    trmp = record.get("modelProductTrmp")
    if "modelProductTrmp" in record and (not isinstance(trmp, str) or not TRMP_PATTERN.match(trmp)):
        raise C4Error(f"{where}.modelProductTrmp must be a TRMPnnnnn key.")
    return AiGovernance(
        ai_system_id=(
            _text(record["aiSystemId"], f"{where}.aiSystemId") if "aiSystemId" in record else None
        ),
        model_product_trmp=trmp if isinstance(trmp, str) else None,
        risk_tier=(
            _choice(record["aiRiskTier"], RISK_TIERS, f"{where}.aiRiskTier")
            if "aiRiskTier" in record
            else None
        ),
        approval_status=(
            _choice(record["approvalStatus"], APPROVAL_STATUSES, f"{where}.approvalStatus")
            if "approvalStatus" in record
            else None
        ),
        guardrails_required=(
            _flag(record["guardrailsRequired"], f"{where}.guardrailsRequired")
            if "guardrailsRequired" in record
            else None
        ),
        human_in_the_loop=(
            _flag(record["humanInTheLoop"], f"{where}.humanInTheLoop")
            if "humanInTheLoop" in record
            else None
        ),
        grounding_datasets=(
            _datasets(
                record["groundingDatasets"], element_ids, element_id, f"{where}.groundingDatasets"
            )
            if "groundingDatasets" in record
            else ()
        ),
        mcp_servers=(
            _servers(record["mcpServers"], element_ids, f"{where}.mcpServers")
            if "mcpServers" in record
            else ()
        ),
    )


def check_declared_fields(
    declared: Mapping[str, Any], governance: Optional[AiGovernance], context: str
) -> None:
    """An element's free-form fields may not carry AI governance its declaration does
    not: a tier, status or system ID must agree with the declaration, whatever its
    case; a model family needs a declaration; the hosting type is derived."""
    if HOSTING_TYPE_FIELD in declared:
        raise C4Error(
            f"{context}.fields.{HOSTING_TYPE_FIELD} may not be set: it is {EXTERNAL_HOSTING} "
            f"for an external element that declares {COMPONENT_KEY}."
        )
    if governance is None and MODEL_FAMILY_FIELD in declared:
        raise C4Error(
            f"{context}.fields.{MODEL_FAMILY_FIELD} needs the element to declare {COMPONENT_KEY}."
        )
    backed = governance.fields() if governance is not None else {}
    for name in (RISK_TIER_FIELD, APPROVAL_STATUS_FIELD, SYSTEM_ID_FIELD):
        if name not in declared:
            continue
        value = backed.get(name)
        if value is None:
            raise C4Error(
                f"{context}.fields.{name} is set but its {COMPONENT_KEY} does not declare "
                "it; declare it there."
            )
        if str(declared[name]).strip().casefold() != value.casefold():
            raise C4Error(
                f"{context}.fields.{name} is {str(declared[name])[:100]!r} but its "
                f"{COMPONENT_KEY} says {value!r}; keep the declaration."
            )
