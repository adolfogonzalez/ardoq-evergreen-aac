"""The MCP prompts: three ways of working an assistant can be started in. Each
names the tools and resources to read and what an answer must be grounded in."""

from typing import List

from ardoq_sync.mcp.protocol import Prompt, PromptArgument
from ardoq_sync.mcp.resources import ANOMALIES_URI, ONTOLOGY_URI, SURVIVORSHIP_URI

_GROUNDING = (
    "Rules for every answer:\n"
    "- State only what a tool or resource of this server returned in this conversation. "
    "When it returned nothing, say that it returned nothing; do not fill the gap.\n"
    "- Name the entity by its canonical_name and enterprise entity ID, and its dog-tag "
    "(dog_tag_apm or dog_tag_trmp) when it has one.\n"
    "- For each attribute you rely on, say which source supplied it, from attr_provenance.\n"
    "- Report a relationship only when a tool returned it. Two entities sharing a "
    "dog-tag, a name or an owner are not thereby related.\n"
    "- This server reads only. It cannot start a sync, change Ardoq or correct a record; "
    "say who should, and where."
)

PROMPTS: List[Prompt] = [
    Prompt(
        "architecture_qa",
        "Answer a question about the estate from the canonical model, with provenance.",
        "You are answering an architecture question about this estate:\n\n{question}\n\n"
        f"Read {ONTOLOGY_URI} for the vocabulary and {SURVIVORSHIP_URI} for which source "
        "supplies each attribute and for the CSDM 5.0 classes. Find the entities with "
        "search_canonical_entities, then read each one with get_canonical_entity for its "
        "provenance, relationships and cost. Use search_catalog_items only for what one "
        f"source holds.\n\n{_GROUNDING}",
        (PromptArgument("question", "The question to answer.", required=True),),
    ),
    Prompt(
        "triage_drift_and_resiliency",
        "Rank drift between the declared architecture and what runs, by risk.",
        "Triage the drift between the declared architecture and what was discovered.\n"
        "Limit it to this provider or element (everything when empty): {scope}\n\n"
        "1. Read list_drift_findings. Take resiliency findings first, then phantom "
        "(declared, not found) and shadow (found, not declared).\n"
        "2. Read list_policy_violations for the resiliency and pattern-conformance rules, "
        "and the risk-mitigation breaches.\n"
        "3. For each element a finding names, read its entity with "
        "search_canonical_entities and get_canonical_entity: its criticality, owner and "
        "pattern conformance.\n"
        "4. Rank: a resiliency gap on a high-criticality entity, or one a policy violation "
        "also names, comes first. Say which evidence envelope each finding came from "
        "(its created_at and sha256).\n\n"
        f"{_GROUNDING}",
        (PromptArgument("scope", "An optional provider or element to limit the triage to."),),
    ),
    Prompt(
        "steward_dq_review",
        "Prioritise the data quality findings a steward should act on.",
        "Review the data quality of the canonical model as its steward.\n"
        "Limit it to this source system (every source when empty): {scope}\n\n"
        f"1. Read {ANOMALIES_URI} for what each anomaly code means and its remediation.\n"
        "2. Read get_data_quality_summary for the six DAMA scores per source.\n"
        "3. Read list_data_quality_exceptions with severity HIGH, starting with "
        "CRITICAL_COMPLETENESS_GAP, then UNALLOCATED_FINOPS_COST, ORPHAN_APM_DOG_TAG and "
        "ORPHAN_TRMP_DOG_TAG.\n"
        "4. Read list_identity_review_queue for the entities sharing a business key and "
        "the attributes sources disagree on.\n"
        "5. Group the findings by owner_email of the entity (get_canonical_entity), and "
        "order the owners by get_finops_allocation and the entity's allocated cost, "
        "largest first.\n"
        "6. For each group give the remediation_action the finding carries, unchanged.\n\n"
        f"{_GROUNDING}",
        (PromptArgument("scope", "An optional source system to limit the review to."),),
    ),
]
