"""The architecture decisions, as a Gold view (ADR 0084).

One view, built from the statement of
``ardoq_sync.canonical.architecture_decisions_sql``: each decision ServiceNow or a
design holds, once for each application it is tied to with how, and once where
it is tied to none, with the reason. It says what a decision is called, where
it stands, who owns it and where to open it, and never what it says.

A view of decisions without a row never says that there is none: the area
``decisions`` of the review coverage says whether they were read.

The view is refreshed with the other Gold views whatever the sync's feature
flags say. Statement text is built only from constants and validated names.
"""

from typing import Dict, Mapping, Tuple

from ardoq_sync.architecture_decisions import MAX_NOT_FOUND, NOT_REPORTED, VERSION_STATES
from ardoq_sync.canonical import architecture_decisions_sql as sql
from ardoq_sync.canonical.architecture_decisions_sql import (
    BASIS_DECLARED,
    GOVERNS_APPLICATION,
    GOVERNS_PART,
    GOVERNS_RELATED,
    UNTIED,
    UNTIED_REASONS,
    VIEW_APPLICATION_DECISIONS_CURRENT,
)
from ardoq_sync.canonical.layout import CanonicalSchemas
from ardoq_sync.canonical.statements import validated_names
from ardoq_sync.store.uc_semantics import Relation, Semantics, semantics_for

ARCHITECTURE_DECISIONS_VIEWS: Tuple[str, ...] = (VIEW_APPLICATION_DECISIONS_CURRENT,)

DECISIONS_COLUMNS: Tuple[str, ...] = (
    "application_enterprise_entity_id",
    "application_key",
    "decision_tie",
    "governed_enterprise_entity_id",
    "governed_class",
    "governed_name",
    "untied_reason",
    "decision_enterprise_entity_id",
    "decision_number",
    "decision_title",
    "decision_state",
    "decision_version",
    "newer_version",
    "newer_version_state",
    "document_state",
    "decision_category",
    "owner_email",
    "decision_address",
    "decision_file",
    "changed_at",
    "targets_not_found",
    "targets_not_found_list",
    "basis",
    "source_system",
    "batch_id",
)

_ENTITY = "Join to vw_canonical_entity_current on enterprise_entity_id."

_COMMENTS: Mapping[str, str] = {
    "application_enterprise_entity_id": (
        f"The application the decision is tied to, or null where it is tied to none. {_ENTITY}"
    ),
    "application_key": "The application key (APMnnnnn) of that application, or null.",
    "decision_tie": (
        f"How the decision is tied to the application: {GOVERNS_APPLICATION}; {GOVERNS_PART}, "
        "which is a component of it, what it runs on or a part of the design that states its "
        f"key; or {GOVERNS_RELATED}, a thing that is no application and is in a relationship "
        f"with it. The nearest, where more than one holds. {UNTIED} where none does. "
        "The tie is by identifiers alone; no name or title is read."
    ),
    "governed_enterprise_entity_id": (
        f"What the decision governs that ties it, or null where it is tied to none. {_ENTITY}"
    ),
    "governed_class": (
        "The CSDM class of what the decision governs that ties it, or null where it has none."
    ),
    "governed_name": (
        "The name of what the decision governs that ties it, where that is a business "
        "capability or a technology product; null for anything else."
    ),
    "untied_reason": (
        f"Why the decision is tied to no application: {'; '.join(UNTIED_REASONS)}. Null where "
        "it is tied."
    ),
    "decision_enterprise_entity_id": f"The decision. {_ENTITY}",
    "decision_number": "The number the decision file of a design states; null of ServiceNow.",
    "decision_title": "What the decision is called, as its source states it.",
    "decision_state": (
        "The state of the version shown. Of ServiceNow, the approved version where there is "
        f"one and else the newest: {', '.join(VERSION_STATES.values())}, or the word of the "
        f"instance for a state of its own. Of a design, the status its file states. "
        f"{NOT_REPORTED} where the version was not returned or the file states none: never read "
        "it as approved."
    ),
    "decision_version": "The version shown, as ServiceNow numbers it; null of a design.",
    "newer_version": (
        "A version later than the approved one that is shown, or null: the decision is then "
        "being changed."
    ),
    "newer_version_state": "The state of that later version, or null.",
    "document_state": (
        "The state of the artifact that holds the versions, as ServiceNow displays it. An "
        "expired or cancelled artifact can hold an approved version. Null of a design."
    ),
    "decision_category": "The category ServiceNow gives the artifact, or null.",
    "owner_email": "The address of the owner ServiceNow states, or null.",
    "decision_address": "The address that opens the decision in ServiceNow; null of a design.",
    "decision_file": "The decision file in the repository of the design; null of ServiceNow.",
    "changed_at": (
        "When the artifact last changed, as ServiceNow states it, in UTC; null of a design."
    ),
    "targets_not_found": (
        "How many things ServiceNow relates the decision to that the run did not read; null "
        "where there is none."
    ),
    "targets_not_found_list": (
        f"At most {MAX_NOT_FOUND} of those, each as its table and its ID in ServiceNow."
    ),
    "basis": f"Always {BASIS_DECLARED}: a decision is what its source states.",
    "source_system": "The source that holds the decision: ServiceNow or the design.",
    "batch_id": "The run the row was read in: the newest batch of the source.",
}

VIEW_SEMANTICS: Mapping[str, Semantics] = {
    VIEW_APPLICATION_DECISIONS_CURRENT: semantics_for(
        "Each architecture decision ServiceNow or a design holds, once for each application it "
        "is tied to and once where it is tied to none, with where it stands and where to open "
        "it. It never holds what a decision says. No row does not mean that there is none: "
        "read the area decisions of vw_application_review_coverage_current first. Count "
        "decisions as distinct decision_enterprise_entity_id. Metadata only.",
        DECISIONS_COLUMNS,
        _COMMENTS,
    ),
}


def view_bodies(catalog: str, schemas: CanonicalSchemas) -> Dict[str, str]:
    """Each view's body."""
    catalog, schemas = validated_names(catalog, schemas)
    return {VIEW_APPLICATION_DECISIONS_CURRENT: sql.decisions(catalog, schemas, DECISIONS_COLUMNS)}


class ArchitectureDecisionsViews:
    """The view as a set of derived views the Gold task refreshes. It owns no
    table and records nothing of a batch."""

    def __init__(self, catalog: str, schemas: CanonicalSchemas) -> None:
        self._catalog, self._schemas = validated_names(catalog, schemas)

    def tables(self) -> Tuple[Tuple[Relation, str, Semantics], ...]:
        return ()

    def views(self) -> Tuple[Tuple[Relation, str, Semantics], ...]:
        bodies = view_bodies(self._catalog, self._schemas)
        return tuple(
            (Relation(self._catalog, self._schemas.gold, name), bodies[name], VIEW_SEMANTICS[name])
            for name in ARCHITECTURE_DECISIONS_VIEWS
        )

    def materialise(self) -> None:
        """Nothing: the view reads the cleansed records as they are."""

    def evaluate(self, run_id: str) -> None:
        """Nothing: the view says nothing of a batch that is audited."""
