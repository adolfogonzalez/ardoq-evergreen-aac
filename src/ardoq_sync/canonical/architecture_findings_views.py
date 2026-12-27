"""Policy violations and drift findings, as Gold views (ADR 0079).

Three views, built from the statements of
``ardoq_sync.canonical.architecture_findings_sql``:

- the findings: each violation of a policy and each difference between a
  design and what runs, of the newest batch of the architecture source, once
  for each application it is tied to and once where it is tied to none, with
  the reason. It holds no ID or name of a running resource and no text of its
  configuration, and is for every consumer;
- the resources of the findings: the provider's ID and the name of the running
  resource a finding names, and the declared and the observed value where the
  two differ. An ID of a resource holds the account it is in, and a value of its
  configuration can hold one too, so the view is for the exposure readers;
- the evaluations: each engine once, whatever the batch holds, with whether its
  results are in the batch, why not where they are not, and how many findings
  its envelope holds, how many are listed and how many are tied. A batch that
  is not of the newest run is not read.

The views read the records the sync staged from the signed envelopes; they read
no envelope and no file. Each finding names the envelope it came from by its ID
and its digest.

A view of findings without a row never says that nothing was found: the view
of the evaluations says whether an engine's results were read at all.

The views are refreshed with the other Gold views whatever the sync's feature
flags say. Statement text is built only from constants and validated names.
"""

from typing import Dict, Mapping, Tuple

from ardoq_sync.architecture_findings import (
    BASES,
    DRIFT_EVIDENCE_DAYS,
    DRIFT_KINDS,
    ENGINES,
    EVALUATED,
    FINDING_STATUSES,
    KIND_RISK_MITIGATION,
    MAX_FINDINGS_OF_A_KIND,
)
from ardoq_sync.canonical import architecture_findings_sql as sql
from ardoq_sync.canonical.architecture_findings_sql import (
    EVALUATION_WORDS,
    FINDING_SUBJECTS,
    NOT_READ,
    NOT_REPORTED,
    TIED,
    TIED_TO_SEVERAL,
    TIES,
    UNTIED,
    UNTIED_REASONS,
    VIEW_ARCHITECTURE_EVALUATIONS_CURRENT,
    VIEW_ARCHITECTURE_FINDING_RESOURCES_CURRENT,
    VIEW_ARCHITECTURE_FINDINGS_CURRENT,
)
from ardoq_sync.canonical.layout import CanonicalSchemas
from ardoq_sync.canonical.statements import validated_names
from ardoq_sync.store.uc_semantics import Relation, Semantics, semantics_for

__all__ = [
    "ARCHITECTURE_FINDINGS_DETAIL_VIEWS",
    "ARCHITECTURE_FINDINGS_SHARED_VIEWS",
    "ARCHITECTURE_FINDINGS_VIEWS",
    "EVALUATION_WORDS",
    "FINDING_SUBJECTS",
    "NOT_READ",
    "TIED",
    "TIED_TO_SEVERAL",
    "TIES",
    "UNTIED",
    "UNTIED_REASONS",
    "VIEW_ARCHITECTURE_EVALUATIONS_CURRENT",
    "VIEW_ARCHITECTURE_FINDINGS_CURRENT",
    "VIEW_ARCHITECTURE_FINDING_RESOURCES_CURRENT",
    "ArchitectureFindingsViews",
    "view_bodies",
]

# The findings first: the view of the evaluations counts them.
ARCHITECTURE_FINDINGS_VIEWS: Tuple[str, ...] = (
    VIEW_ARCHITECTURE_FINDINGS_CURRENT,
    VIEW_ARCHITECTURE_FINDING_RESOURCES_CURRENT,
    VIEW_ARCHITECTURE_EVALUATIONS_CURRENT,
)
# The view that holds the ID and the name of a running resource: for the
# exposure readers.
ARCHITECTURE_FINDINGS_DETAIL_VIEWS: Tuple[str, ...] = (VIEW_ARCHITECTURE_FINDING_RESOURCES_CURRENT,)
ARCHITECTURE_FINDINGS_SHARED_VIEWS: Tuple[str, ...] = tuple(
    name for name in ARCHITECTURE_FINDINGS_VIEWS if name not in ARCHITECTURE_FINDINGS_DETAIL_VIEWS
)

FINDINGS_COLUMNS: Tuple[str, ...] = (
    "application_enterprise_entity_id",
    "application_key",
    "finding_tie",
    "untied_reason",
    "finding_id",
    "finding_engine",
    "finding_kind",
    "finding_on",
    "subject_enterprise_entity_id",
    "element_id",
    "risk_id",
    "provider",
    "resource_type",
    "severity",
    "finding_status",
    "waived_until",
    "basis",
    "finding_detail",
    "source_system",
    "batch_id",
    "evaluated_at",
    "evidence_id",
    "evidence_sha256",
)
FINDING_RESOURCES_COLUMNS: Tuple[str, ...] = (
    "application_enterprise_entity_id",
    "application_key",
    "finding_tie",
    "finding_id",
    "finding_engine",
    "finding_kind",
    "element_id",
    "provider",
    "resource_id",
    "resource_name",
    "resource_type",
    "resource_enterprise_entity_id",
    "declared_value",
    "observed_value",
    "source_system",
    "batch_id",
)
EVALUATIONS_COLUMNS: Tuple[str, ...] = (
    "evaluation_engine",
    "evaluation_status",
    "evaluation_reason",
    "evaluation_scope",
    "rules_applied",
    "evaluated_at",
    "findings_in_evidence",
    "findings_listed",
    "findings_tied",
    "findings_untied",
    "evidence_id",
    "evidence_sha256",
    "evidence_signed",
    "source_system",
    "batch_id",
)
VIEW_COLUMNS: Mapping[str, Tuple[str, ...]] = {
    VIEW_ARCHITECTURE_FINDINGS_CURRENT: FINDINGS_COLUMNS,
    VIEW_ARCHITECTURE_FINDING_RESOURCES_CURRENT: FINDING_RESOURCES_COLUMNS,
    VIEW_ARCHITECTURE_EVALUATIONS_CURRENT: EVALUATIONS_COLUMNS,
}

_ENTITY = "Join to vw_canonical_entity_current on enterprise_entity_id."
_BATCH = "The run the row was read in: the newest batch of the architecture source."
_EVIDENCE = (
    "The signed envelope the row was read from, by its ID: the name of its file without the ending."
)
_DIGEST = (
    "The SHA-256 digest the signed envelope states of its content, which the run "
    "verified when it read the envelope back."
)

_COMMENTS: Mapping[str, str] = {
    "application_enterprise_entity_id": (
        f"The application the finding is tied to, or null where it is tied to none. {_ENTITY}"
    ),
    "application_key": "The application key (APMnnnnn) of that application, or null.",
    "finding_tie": (
        f"{TIED} when the finding is tied to this application alone; {TIED_TO_SEVERAL} when "
        f"it is tied to more than one, with a row for each; {UNTIED} when it is tied to none. "
        "The tie is by identifiers alone: the record of the element or the risk, or the "
        "ID the provider gives the resource, to its entity, and the entity to the application it "
        "is, is a component of or runs on, or whose key a part of the design states. "
        "No name is read."
    ),
    "untied_reason": (
        "Why the finding is tied to no application: it names nothing to tie, no record of "
        "the newest batch has the ID it names, the design binds the element or the resource "
        "otherwise than when the comparison was made, no cloud record carries the ID of the "
        "resource, or what it is on is part of no application. Null where it is tied."
    ),
    "finding_id": (
        "The ID of the record of the finding in the cleansed table of the architecture source: "
        "the same finding of a later batch has the same ID. It is a digest without a key over "
        "what the finding says, the ID of its resource among it."
    ),
    "finding_engine": f"What found it: {' or '.join(ENGINES)}.",
    "finding_kind": (
        "The rule of the policy that is violated, as the policy names it, or "
        f"{KIND_RISK_MITIGATION} for a risk left without the mitigation the risk policy asks; "
        f"of a drift finding one of {', '.join(DRIFT_KINDS)}."
    ),
    "finding_on": (
        f"What the finding is on: {', '.join(FINDING_SUBJECTS[:-1])}, or "
        f"{FINDING_SUBJECTS[-1]} for a finding on the design as a whole."
    ),
    "subject_enterprise_entity_id": (
        "The entity the finding is on, or null where no record of the newest batch has the ID "
        f"it names or the design binds it otherwise since. {_ENTITY}"
    ),
    "element_id": "The ID of the element in the design, or null.",
    "risk_id": "The ID of the risk in the risk register of the design, or null.",
    "provider": "The provider of the running resource the finding names, or null.",
    "resource_type": "The type of the running resource, where the comparison states it.",
    "resource_id": "The ID the provider knows the running resource by. It holds its account.",
    "resource_name": "The name of the running resource, where the comparison states it.",
    "resource_enterprise_entity_id": (
        "The entity of the running resource, where a cloud record of the newest read "
        f"carries the same ID; null otherwise. {_ENTITY}"
    ),
    "severity": (
        f"The severity as the engine states it, in its own words; {NOT_REPORTED} where it "
        "states none. Never ranked here."
    ),
    "finding_status": (
        f"One of {', '.join(FINDING_STATUSES)}. A waived violation is one an exception of the "
        "policy covers. Not observable and Not compared are no finding of a difference: the "
        "comparison could not see the property, or did not look at the binding the element has "
        "today."
    ),
    "waived_until": "The day the exception that waives the violation expires, or null.",
    "basis": (
        f"How the finding is known: {BASES[0]} from what the design states alone, {BASES[1]} "
        f"from what was seen to run alone, {BASES[2]} from the two compared."
    ),
    "finding_detail": (
        "One sentence saying what was found, cut to 500 characters. It shows no text of a "
        "configuration: the declared and the observed value are in "
        "vw_architecture_finding_resources_current."
    ),
    "declared_value": (
        "What the design states of the property, where the finding is of one, cut to 120 "
        "characters; redacted where the property is named as a credential is."
    ),
    "observed_value": (
        "What was seen of the property at the running resource, cut and redacted as the "
        "declared value is."
    ),
    "source_system": "The source the row was staged with.",
    "batch_id": _BATCH,
    "evaluated_at": (
        "When the engine made the evaluation the row is of, as its envelope states it. A "
        "drift comparison is made before the run that stages it."
    ),
    "evidence_id": _EVIDENCE,
    "evidence_sha256": _DIGEST,
}
_EVALUATION_COMMENTS: Mapping[str, str] = {
    "evaluation_engine": f"The engine: {' or '.join(ENGINES)}.",
    "evaluation_status": (
        f"{EVALUATED} when the results of the engine are in the newest batch; {NOT_READ} when "
        "they are not, or when the newest run did not read the designs. Then nothing may be "
        "concluded of any application, and a finding that is listed is of the older batch its "
        "batch_id names."
    ),
    "evaluation_reason": f"Why the results are not in the batch; null when {EVALUATED}.",
    "evaluation_scope": (
        "How much the engine evaluated: how many of the rules of the policy judged the design "
        "and which did not, or the providers whose inventories were compared and how many "
        "bindings of the design the comparison looked at."
    ),
    "rules_applied": (
        "How many rules of the policy judged the design: a rule that is switched off or that "
        "found nothing it applies to did not. With 0 no violation means nothing. Null for the "
        "drift comparison."
    ),
    "evaluated_at": "When the engine made the evaluation, as its envelope states it.",
    "findings_in_evidence": (
        "How many different findings the envelope holds in all, listed or not."
    ),
    "findings_listed": (
        f"How many of those are listed: at most {MAX_FINDINGS_OF_A_KIND} of a kind. Fewer "
        "than the envelope holds means the list is cut."
    ),
    "findings_tied": (
        "How many findings of the view of findings are tied to an application. The view also "
        "holds one, which the envelope does not, for each binding of the design the comparison "
        "did not look at."
    ),
    "findings_untied": "How many findings of the view of findings are tied to none.",
    "evidence_id": _EVIDENCE,
    "evidence_sha256": _DIGEST,
    "evidence_signed": (
        "Yes when the run holds a signing key and verified the signature of the envelope; "
        "No when it holds none and verified the digest alone."
    ),
    "source_system": "The source the results of the engine are staged with.",
    "batch_id": f"{_BATCH} Null when the source has no batch.",
}

VIEW_SEMANTICS: Mapping[str, Semantics] = {
    VIEW_ARCHITECTURE_FINDINGS_CURRENT: semantics_for(
        "Each policy violation and each drift finding of the newest batch of the "
        "architecture source, once for each application it is tied to and once where it is "
        "tied to none. Read vw_architecture_evaluations_current first: without an evaluated "
        "engine, no row here does not mean that nothing was found. Count findings as "
        f"distinct finding_id. At most {MAX_FINDINGS_OF_A_KIND} findings of a kind that an "
        "envelope holds are listed. A drift comparison more than "
        f"{DRIFT_EVIDENCE_DAYS} days older than the run is not listed. Metadata only.",
        FINDINGS_COLUMNS,
        _COMMENTS,
    ),
    VIEW_ARCHITECTURE_FINDING_RESOURCES_CURRENT: semantics_for(
        "The running resource each finding of vw_architecture_findings_current names, "
        "with the ID its provider knows it by and the values that differ, once for each "
        "application the finding is tied to. Join on finding_id. Holds identifiers of cloud "
        "accounts: for the exposure "
        "readers. Metadata only.",
        FINDING_RESOURCES_COLUMNS,
        _COMMENTS,
    ),
    VIEW_ARCHITECTURE_EVALUATIONS_CURRENT: semantics_for(
        "The policy engine and the drift comparison, one row each, always: whether the "
        "results of the engine are in the newest batch of the architecture source, why not where "
        "they are not, and how many findings its envelope holds, how many are listed and "
        "how many are tied to an application. Metadata only.",
        EVALUATIONS_COLUMNS,
        _EVALUATION_COMMENTS,
    ),
}


def view_bodies(catalog: str, schemas: CanonicalSchemas) -> Dict[str, str]:
    """Each view's body."""
    catalog, schemas = validated_names(catalog, schemas)
    return {
        VIEW_ARCHITECTURE_FINDINGS_CURRENT: sql.findings(catalog, schemas, FINDINGS_COLUMNS),
        VIEW_ARCHITECTURE_FINDING_RESOURCES_CURRENT: sql.findings(
            catalog, schemas, FINDING_RESOURCES_COLUMNS, resources_only=True
        ),
        VIEW_ARCHITECTURE_EVALUATIONS_CURRENT: sql.evaluations(
            catalog, schemas, EVALUATIONS_COLUMNS
        ),
    }


class ArchitectureFindingsViews:
    """The views as a set of derived views the Gold task refreshes. They own no
    table and record nothing of a batch."""

    def __init__(self, catalog: str, schemas: CanonicalSchemas) -> None:
        self._catalog, self._schemas = validated_names(catalog, schemas)

    def tables(self) -> Tuple[Tuple[Relation, str, Semantics], ...]:
        return ()

    def views(self) -> Tuple[Tuple[Relation, str, Semantics], ...]:
        bodies = view_bodies(self._catalog, self._schemas)
        return tuple(
            (Relation(self._catalog, self._schemas.gold, name), bodies[name], VIEW_SEMANTICS[name])
            for name in ARCHITECTURE_FINDINGS_VIEWS
        )

    def materialise(self) -> None:
        """Nothing: the views read the cleansed records as they are."""

    def evaluate(self, run_id: str) -> None:
        """Nothing: the views say nothing of a batch that is audited."""
