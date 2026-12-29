"""How an application scored and what its products are set up to do, as Gold
views (ADR 0090).

Three views, built from the statements of
``ardoq_sync.canonical.scorecard_capability_sql``: the scorecard of each
application, each rule it fails, and each capability of the products it runs
on. They hold what the run gives Ardoq and make no judgement of their own.

No row never says that nothing is wrong: the areas ``scorecard`` and ``product
capabilities`` of the review coverage say whether the scoring ran and whether
the capabilities were looked for.

The views are refreshed with the other Gold views whatever the sync's feature
flags say. Statement text is built only from constants and validated names.
"""

from typing import Dict, Mapping, Tuple

from ardoq_sync.architecture.scorecard_fields import (
    ASSESSED_PERCENT,
    ASSESSED_RESOURCES,
    FAILING_RESOURCES,
    FAILING_SAMPLE,
    NIST_NOT_ASSESSED,
    NIST_TECHNIQUES_EVIDENCED,
    READ_MODEL_COLUMN_COMMENTS,
    REMEDIATION,
    RESOURCES,
    RULE_ID,
    RULE_OBJECTIVES,
    RULE_PILLAR,
    RULE_TECHNIQUE,
    RULE_WEIGHT,
    RULES_FAILED,
    RULES_NOT_ASSESSED,
    RULES_PASSED,
    SCORE_FIELDS,
    SCORED_AT,
    WAF_NOT_ASSESSED,
)
from ardoq_sync.canonical import scorecard_capability_sql as sql
from ardoq_sync.canonical.hosting_exposure_sql import NOT_REPORTED
from ardoq_sync.canonical.layout import CanonicalSchemas
from ardoq_sync.canonical.scorecard_capability_sql import (
    BASIS_COMPUTED,
    BASIS_OBSERVED,
    FINDING_FIELDS,
    IN_USE,
    MAX_WITHOUT,
    NOT_IN_USE,
    NOT_LOOKED_FOR,
    PARTLY_IN_USE,
    SCORECARD_FIELDS,
    TIED,
    TIED_TO_SEVERAL,
    UNTIED,
    VIEW_APPLICATION_PRODUCT_CAPABILITIES_CURRENT,
    VIEW_APPLICATION_SCORECARD_FINDINGS_CURRENT,
    VIEW_APPLICATION_SCORECARDS_CURRENT,
)
from ardoq_sync.canonical.statements import validated_names
from ardoq_sync.store.uc_semantics import Relation, Semantics, semantics_for

SCORECARD_CAPABILITY_VIEWS: Tuple[str, ...] = (
    VIEW_APPLICATION_SCORECARDS_CURRENT,
    VIEW_APPLICATION_SCORECARD_FINDINGS_CURRENT,
    VIEW_APPLICATION_PRODUCT_CAPABILITIES_CURRENT,
)
# The views that name running resources which lack a protection: for the exposure
# readers.
SCORECARD_CAPABILITY_DETAIL_VIEWS: Tuple[str, ...] = (
    VIEW_APPLICATION_SCORECARD_FINDINGS_CURRENT,
    VIEW_APPLICATION_PRODUCT_CAPABILITIES_CURRENT,
)
SCORECARD_CAPABILITY_SHARED_VIEWS: Tuple[str, ...] = tuple(
    name for name in SCORECARD_CAPABILITY_VIEWS if name not in SCORECARD_CAPABILITY_DETAIL_VIEWS
)

_APPLICATION = ("application_enterprise_entity_id", "application_key", "scorecard_tie")
_READ_IN = ("basis", "source_system", "batch_id")
SCORECARDS_COLUMNS: Tuple[str, ...] = (*_APPLICATION, *SCORECARD_FIELDS, *_READ_IN)
SCORECARD_FINDINGS_COLUMNS: Tuple[str, ...] = (*_APPLICATION, *FINDING_FIELDS, *_READ_IN)
PRODUCT_CAPABILITIES_COLUMNS: Tuple[str, ...] = (
    "application_enterprise_entity_id",
    "application_key",
    "provider",
    "resource_type",
    "capability",
    "capability_state",
    "resources_in_use",
    "resources_not_in_use",
    "resources_not_looked_for",
    "resources_without",
    "basis",
    "batch_id",
)
VIEW_COLUMNS: Mapping[str, Tuple[str, ...]] = {
    VIEW_APPLICATION_SCORECARDS_CURRENT: SCORECARDS_COLUMNS,
    VIEW_APPLICATION_SCORECARD_FINDINGS_CURRENT: SCORECARD_FINDINGS_COLUMNS,
    VIEW_APPLICATION_PRODUCT_CAPABILITIES_CURRENT: PRODUCT_CAPABILITIES_COLUMNS,
}

_ENTITY = "Join to vw_canonical_entity_current on enterprise_entity_id."
_SAID = READ_MODEL_COLUMN_COMMENTS

_SCORECARD_COMMENTS: Mapping[str, str] = {
    "application_enterprise_entity_id": (
        "The application the scorecard was made for, or null where no application holds "
        f"its key. {_ENTITY}"
    ),
    "application_key": "The application key (APMnnnnn) the scorecard was made for.",
    "scorecard_tie": (
        f"{TIED}; {TIED_TO_SEVERAL} when more than one application holds the key, so the "
        f"scorecard is of their resources together; or {UNTIED}. The tie is by the key alone; "
        "no name is read."
    ),
    **{name: _SAID[name] for name in SCORE_FIELDS},
    "waf_pillars_not_assessed": _SAID[WAF_NOT_ASSESSED],
    "nist_objectives_not_assessed": _SAID[NIST_NOT_ASSESSED],
    "nist_techniques_evidenced": _SAID[NIST_TECHNIQUES_EVIDENCED],
    "rules_passed": _SAID[RULES_PASSED],
    "rules_failed": _SAID[RULES_FAILED],
    "rules_not_assessed": _SAID[RULES_NOT_ASSESSED],
    "assessed_percent": _SAID[ASSESSED_PERCENT],
    "resources_scored": _SAID[RESOURCES],
    "scored_at": _SAID[SCORED_AT],
    "rule_id": _SAID[RULE_ID],
    "rule_title": "The rule the application fails, by its ID and title.",
    "waf_pillar": _SAID[RULE_PILLAR],
    "nist_technique": _SAID[RULE_TECHNIQUE],
    "nist_objectives": _SAID[RULE_OBJECTIVES],
    "rule_weight": _SAID[RULE_WEIGHT],
    "failing_resources": _SAID[FAILING_RESOURCES],
    "assessed_resources": _SAID[ASSESSED_RESOURCES],
    "failing_sample": _SAID[FAILING_SAMPLE],
    "remediation": _SAID[REMEDIATION],
    "basis": f"Always {BASIS_COMPUTED}: the rules worked it out from what the run read.",
    "source_system": "The source that holds the scorecards.",
    "batch_id": (
        "The run the scorecard was made in: the newest that scored. An older run than the "
        "newest means that the newest could not score."
    ),
}
_CAPABILITY_COMMENTS: Mapping[str, str] = {
    "application_enterprise_entity_id": f"The application the resources run. {_ENTITY}",
    "application_key": "The application key (APMnnnnn) of that application, or null.",
    "provider": f"The source that reports the resources, or {NOT_REPORTED} where none says.",
    "resource_type": (
        f"The type of the resources, as their source names it, in lower case, or {NOT_REPORTED}."
    ),
    "capability": (
        "The capability, by its ID in the product reference library, or null in the row of "
        "the resources whose capabilities nobody looked for."
    ),
    "capability_state": (
        f"{IN_USE} when every resource uses it, {NOT_IN_USE} when none does, {PARTLY_IN_USE} "
        f"when some do. {NOT_LOOKED_FOR} when the library describes no such product, none was "
        "configured or the document of the resource could not be read: never read that as not "
        "in use. The state is what the document of the resource shows, not what a policy above "
        "it enforces."
    ),
    "resources_in_use": "How many of the resources use the capability.",
    "resources_not_in_use": "How many of the resources do not use the capability.",
    "resources_not_looked_for": "How many resources of the type nobody looked at.",
    "resources_without": (
        f"At most {MAX_WITHOUT} different names of the resources that do not use the "
        "capability, or null. Two of one name show once; resources_not_in_use counts them all."
    ),
    "basis": (
        f"{BASIS_OBSERVED}: read from the document of each resource. {NOT_REPORTED} in the row "
        "of the resources nobody looked at."
    ),
    "batch_id": "The oldest run a resource of the row was read in.",
}

VIEW_SEMANTICS: Mapping[str, Semantics] = {
    VIEW_APPLICATION_SCORECARDS_CURRENT: semantics_for(
        "How each application scored in the newest scoring against the Azure Well-Architected "
        "Framework and the cyber resiliency objectives of NIST SP 800-160 Vol. 2. An empty "
        "score is not assessed, never zero. A score is no approval, and says nothing of what "
        "could not be judged: read assessed_percent with it. No row does not mean a good "
        "score: read the area scorecard of vw_application_review_coverage_current first. "
        "Metadata only.",
        SCORECARDS_COLUMNS,
        _SCORECARD_COMMENTS,
    ),
    VIEW_APPLICATION_SCORECARD_FINDINGS_CURRENT: semantics_for(
        "Each rule an application fails in the newest scoring, with how many resources fail "
        "it and what to change. No row does not mean that nothing fails: read "
        "vw_application_scorecards_current for how much was judged. Metadata only.",
        SCORECARD_FINDINGS_COLUMNS,
        _SCORECARD_COMMENTS,
    ),
    VIEW_APPLICATION_PRODUCT_CAPABILITIES_CURRENT: semantics_for(
        "What the products an application runs on are set up to do: a row for each kind of "
        "resource and capability, such as the versioning of its buckets, on whichever cloud, "
        "with how many resources use it. One more row for each kind counts the resources "
        "whose capabilities nobody looked for. Metadata only.",
        PRODUCT_CAPABILITIES_COLUMNS,
        _CAPABILITY_COMMENTS,
    ),
}


def view_bodies(catalog: str, schemas: CanonicalSchemas) -> Dict[str, str]:
    """Each view's body."""
    catalog, schemas = validated_names(catalog, schemas)
    return {
        VIEW_APPLICATION_SCORECARDS_CURRENT: sql.scorecards(catalog, schemas, SCORECARDS_COLUMNS),
        VIEW_APPLICATION_SCORECARD_FINDINGS_CURRENT: sql.findings(
            catalog, schemas, SCORECARD_FINDINGS_COLUMNS
        ),
        VIEW_APPLICATION_PRODUCT_CAPABILITIES_CURRENT: sql.capabilities(
            catalog, schemas, PRODUCT_CAPABILITIES_COLUMNS
        ),
    }


class ScorecardCapabilityViews:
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
            for name in SCORECARD_CAPABILITY_VIEWS
        )

    def materialise(self) -> None:
        """Nothing: the views read the cleansed records as they are."""

    def evaluate(self, run_id: str) -> None:
        """Nothing: the views say nothing of a batch that is audited."""
