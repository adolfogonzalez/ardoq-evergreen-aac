"""The FINOS AI Governance Framework (AIGF) mitigation catalogue, pinned to one
release (ADR 0030).

A CALM control requirement, an ``ai-governance`` policy check and a drift finding
name a mitigation by the identifier the release's site shows (``MI-01`` to
``MI-25``). Nothing is fetched: a mitigation's page URL resolves here by string
comparison, and a control-requirement document inside a bundle names one by the
``control-id`` ``AIGF.MI-NN``. Titles are the release's own; nothing else of the
framework is copied. This module imports nothing of the policy engine.
"""

from types import MappingProxyType
from typing import Iterable, Mapping, NamedTuple, Optional, Tuple

from ardoq_sync.architecture.c4 import C4Error

AIGF_RELEASE = "v3"
AIGF_URI_PREFIX = "https://air-governance-framework.finos.org/mitigations/"
# How a control-requirement document names a mitigation, and how one is held on a
# parsed requirement, so an unrelated identifier that looks alike is never one.
AIGF_ID_PREFIX = "AIGF."
_PAGE_SUFFIX = ".html"

PREVENTATIVE = "preventative"
DETECTIVE = "detective"
APPROVED = "approved"
DRAFT = "draft"


class Mitigation(NamedTuple):
    mitigation_id: str
    title: str
    kind: str
    status: str
    slug: str

    @property
    def url(self) -> str:
        return f"{AIGF_URI_PREFIX}{self.slug}"


class _Row(NamedTuple):
    sequence: int
    title: str
    kind: str
    status: str
    slug: str


_ROWS: Tuple[_Row, ...] = (
    _Row(
        1,
        "AI Data Leakage Prevention and Detection",
        DETECTIVE,
        APPROVED,
        "mi-1_ai-data-leakage-prevention-and-detection",
    ),
    _Row(
        2,
        "Data Filtering From External Knowledge Bases",
        PREVENTATIVE,
        APPROVED,
        "mi-2_data-filtering-from-external-knowledge-bases",
    ),
    _Row(
        3,
        "User/App/Model Firewalling/Filtering",
        PREVENTATIVE,
        APPROVED,
        "mi-3_user-app-model-firewalling-filtering",
    ),
    _Row(4, "AI System Observability", DETECTIVE, APPROVED, "mi-4_ai-system-observability"),
    _Row(5, "System Acceptance Testing", PREVENTATIVE, APPROVED, "mi-5_system-acceptance-testing"),
    _Row(
        6,
        "Data Quality & Classification/Sensitivity",
        PREVENTATIVE,
        APPROVED,
        "mi-6_data-quality-classification-sensitivity",
    ),
    _Row(
        7,
        "Legal and Contractual Frameworks for AI Systems",
        PREVENTATIVE,
        APPROVED,
        "mi-7_legal-and-contractual-frameworks-for-ai-systems",
    ),
    _Row(
        8,
        "Quality of Service (QoS) and DDoS Prevention for AI Systems",
        PREVENTATIVE,
        APPROVED,
        "mi-8_quality-of-service-qos-and-ddos-prevention-for-ai-systems",
    ),
    _Row(
        9,
        "AI System Alerting and Denial of Wallet (DoW) / Spend Monitoring",
        DETECTIVE,
        APPROVED,
        "mi-9_ai-system-alerting-and-denial-of-wallet-dow-spend-monitoring",
    ),
    _Row(10, "AI Model Version Pinning", PREVENTATIVE, APPROVED, "mi-10_ai-model-version-pinning"),
    _Row(
        11,
        "Human Feedback Loop for AI Systems",
        DETECTIVE,
        APPROVED,
        "mi-11_human-feedback-loop-for-ai-systems",
    ),
    _Row(
        12,
        "Role-Based Access Control for AI Data",
        PREVENTATIVE,
        APPROVED,
        "mi-12_role-based-access-control-for-ai-data",
    ),
    _Row(
        13,
        "Providing Citations and Source Traceability for AI-Generated Information",
        DETECTIVE,
        APPROVED,
        "mi-13_providing-citations-and-source-traceability-for-ai-generated-information",
    ),
    _Row(
        14,
        "Encryption of AI Data at Rest",
        PREVENTATIVE,
        APPROVED,
        "mi-14_encryption-of-ai-data-at-rest",
    ),
    _Row(
        15,
        "Using Large Language Models for Automated Evaluation (LLM-as-a-Judge)",
        DETECTIVE,
        APPROVED,
        "mi-15_using-large-language-models-for-automated-evaluation-llm-as-a-judge-",
    ),
    _Row(
        16,
        "Preserving Source Data Access Controls in AI Systems",
        DETECTIVE,
        APPROVED,
        "mi-16_preserving-source-data-access-controls-in-ai-systems",
    ),
    _Row(
        17,
        "AI Firewall Implementation and Management",
        PREVENTATIVE,
        APPROVED,
        "mi-17_ai-firewall-implementation-and-management",
    ),
    _Row(
        18,
        "Agent Authority Least Privilege Framework",
        PREVENTATIVE,
        APPROVED,
        "mi-18_agent-authority-least-privilege-framework",
    ),
    _Row(
        19,
        "Tool Chain Validation and Sanitization",
        PREVENTATIVE,
        APPROVED,
        "mi-19_tool-chain-validation-and-sanitization",
    ),
    _Row(
        20,
        "MCP Server Security Governance",
        PREVENTATIVE,
        APPROVED,
        "mi-20_mcp-server-security-governance",
    ),
    _Row(
        21,
        "Agent Decision Audit and Explainability",
        DETECTIVE,
        APPROVED,
        "mi-21_agent-decision-audit-and-explainability",
    ),
    _Row(
        22,
        "Multi-Agent Isolation and Segmentation",
        PREVENTATIVE,
        APPROVED,
        "mi-22_multi-agent-isolation-and-segmentation",
    ),
    _Row(
        23,
        "Agentic System Credential Protection Framework",
        PREVENTATIVE,
        APPROVED,
        "mi-23_agentic-system-credential-protection-framework",
    ),
    _Row(
        24,
        "Human-in-the-Loop Action Approval Gate",
        PREVENTATIVE,
        DRAFT,
        "mi-24_human-in-the-loop-action-approval-gate",
    ),
    _Row(
        25,
        "Skill/Plugin Integrity and Governance",
        PREVENTATIVE,
        DRAFT,
        "mi-25_skill-plugin-integrity-and-governance",
    ),
)


def mitigation_id(sequence: int) -> str:
    return f"MI-{sequence:02d}"


AIGF_MITIGATIONS: Mapping[str, Mitigation] = MappingProxyType(
    {
        mitigation_id(row.sequence): Mitigation(
            mitigation_id(row.sequence), row.title, row.kind, row.status, row.slug
        )
        for row in _ROWS
    }
)
_BY_SLUG: Mapping[str, str] = MappingProxyType(
    {mitigation.slug: identifier for identifier, mitigation in AIGF_MITIGATIONS.items()}
)

# The mitigations the ai-governance rule gives evidence for, by what it checks.
MI_DATA_LEAKAGE = mitigation_id(1)
MI_FILTERING = mitigation_id(3)
MI_OBSERVABILITY = mitigation_id(4)
MI_DATA_CLASSIFICATION = mitigation_id(6)
MI_ENCRYPTION_AT_REST = mitigation_id(14)
MI_AI_FIREWALL = mitigation_id(17)
MI_MCP_SERVER_GOVERNANCE = mitigation_id(20)
MI_HUMAN_IN_THE_LOOP = mitigation_id(24)


# The catalogue's identifiers as prose and as a pattern, for the surfaces that
# describe or validate one without holding the list themselves.
AIGF_ID_RANGE = f"{mitigation_id(1)} to {mitigation_id(len(AIGF_MITIGATIONS))}"
AIGF_ID_PATTERN = "^(?:" + "|".join(sorted(AIGF_MITIGATIONS)) + ")$"


def qualified(identifier: str) -> str:
    """``MI-NN`` as a parsed requirement holds it: ``AIGF.MI-NN``."""
    return f"{AIGF_ID_PREFIX}{identifier}"


def unqualified(control_id: Optional[str]) -> Optional[str]:
    """The mitigation ``AIGF.MI-NN`` names, or None for any other control ID."""
    if not control_id or not control_id.startswith(AIGF_ID_PREFIX):
        return None
    identifier = control_id[len(AIGF_ID_PREFIX) :]
    return identifier if identifier in AIGF_MITIGATIONS else None


def aigf_control_from_uri(url: str, where: str) -> Optional[str]:
    """The mitigation, as ``AIGF.MI-NN``, whose page ``url`` is; None for a URL
    outside the pinned site. A URL under it that is no mitigation page of the
    release fails."""
    if not url.startswith(AIGF_URI_PREFIX):
        return None
    slug = url[len(AIGF_URI_PREFIX) :].removesuffix(_PAGE_SUFFIX)
    identifier = _BY_SLUG.get(slug)
    if identifier is None:
        raise C4Error(
            f"{where} {url[:200]!r} is not a mitigation page of the FINOS AI Governance "
            f"Framework {AIGF_RELEASE}."
        )
    return qualified(identifier)


def declared_aigf_control_id(control_id: str, where: str) -> str:
    """``control_id`` unchanged; one that starts ``AIGF.`` must name a mitigation of
    the pinned release."""
    if control_id.startswith(AIGF_ID_PREFIX) and unqualified(control_id) is None:
        raise C4Error(
            f"{where} {control_id[:200]!r} is not a mitigation of the FINOS AI Governance "
            f"Framework {AIGF_RELEASE} (MI-01 to MI-{len(AIGF_MITIGATIONS):02d})."
        )
    return control_id


def sorted_mitigations(identifiers: Iterable[str]) -> Tuple[str, ...]:
    """The distinct mitigations among ``identifiers``, in catalogue order."""
    return tuple(sorted({i for i in identifiers if i in AIGF_MITIGATIONS}))
