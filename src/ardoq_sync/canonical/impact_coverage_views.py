"""What is affected when a thing goes down, and how far the curated data
answers a review, as Gold views (ADR 0077).

Seven views and the walk they read, built from the rules of ``ardoq_sync.impact_coverage.rules`` and
the statements of ``ardoq_sync.canonical.impact_coverage_sql``:

- the impact detail: for each thing, each thing its failure reaches, with the
  steps, the path and whether the row is sure or only possible;
- the impact of each application, once: how many things and applications its
  failure reaches, and whether the walk was cut off;
- the recovery objectives an architecture file declares;
- the running resources that carry no application key;
- each source, with whether the newest run read it and how old its reading is;
- the coverage: each application once for each area of a review, with one of
  five answers;
- each kind of link the sync makes between two sources once it has published
  them, with whether the curated data holds it.

Nothing is guessed. A failure travels only along a relationship whose type the
rules give a direction; a relationship of no known direction makes what is at
its other end possibly affected and is followed no further. Of an area the
coverage tells ``None found`` (read, and nothing there) from ``Not reported``
(read, and the source did not say) from ``Not read`` (a source that could
answer was not read in the newest run), and it is a status, never a score.

The walk of what a failure reaches is written to a table by Task 5, a step to
a statement (``ardoq_sync.canonical.impact_walk``): the views read its rows.

The views are refreshed with the other Gold views whatever the sync's feature
flags say. They hold no account, address or host name and are for every
consumer.
"""

from typing import Dict, Mapping, Optional, Sequence, Tuple

from ardoq_sync.canonical import impact_coverage_sql as sql
from ardoq_sync.canonical import impact_walk as walk
from ardoq_sync.canonical.impact_coverage_sql import (
    AFFECTED,
    ANSWERED,
    APPLICATION_LINKS,
    CERTAINTIES,
    COVERAGE_STATUSES,
    FOUND,
    IMPACT_STATUSES,
    KEY_OF_NO_APPLICATION,
    LINK_WORDS,
    LINKED_WITHOUT_KEY,
    NO_APPLICATION,
    NONE_FOUND,
    NOT_READ,
    NOT_REPORTED,
    ON_APPLICATION,
    ON_NODE,
    ON_OTHER,
    ON_PART,
    PARTLY_ANSWERED,
    POSSIBLY_AFFECTED,
    PROVIDED,
    PUBLISHES,
    PUBLISHES_NOWHERE,
    READ,
    REQUIRED,
    UNREADABLE,
    WALK_COMPLETE,
    WALK_STOPPED,
)
from ardoq_sync.canonical.layout import CanonicalSchemas
from ardoq_sync.canonical.statements import validated_names
from ardoq_sync.impact_coverage import rules as impact_rules
from ardoq_sync.impact_coverage.rules import (
    BASIS_DECLARED,
    BASIS_LINEAGE,
    BASIS_OBSERVED,
    EFFECT_AFFECTED,
    ImpactRules,
)
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.store.uc_semantics import Relation, Semantics, semantics_for
from ardoq_sync.utils.exceptions import IntegrationError
from ardoq_sync.utils.numbers import number_of

__all__ = [
    "AFFECTED",
    "ANSWERED",
    "APPLICATION_LINKS",
    "CERTAINTIES",
    "COVERAGE_STATUSES",
    "FOUND",
    "IMPACT_STATUSES",
    "NONE_FOUND",
    "NOT_READ",
    "NOT_REPORTED",
    "PARTLY_ANSWERED",
    "POSSIBLY_AFFECTED",
    "ImpactCoverageViews",
    "view_bodies",
    "view_semantics",
]

VIEW_IMPACT_CURRENT = "vw_impact_current"
VIEW_APPLICATION_IMPACT_CURRENT = "vw_application_impact_current"
VIEW_RECOVERY_OBJECTIVES_CURRENT = "vw_application_recovery_objectives_current"
VIEW_UNATTRIBUTED_RESOURCES_CURRENT = "vw_unattributed_resources_current"
VIEW_REVIEW_SOURCES_CURRENT = "vw_review_sources_current"
VIEW_REVIEW_COVERAGE_CURRENT = "vw_application_review_coverage_current"
VIEW_CROSS_SOURCE_LINKS_CURRENT = "vw_cross_source_links_current"
# The detail of impact and the objectives first: the summaries read them.
IMPACT_COVERAGE_VIEWS: Tuple[str, ...] = (
    VIEW_IMPACT_CURRENT,
    VIEW_APPLICATION_IMPACT_CURRENT,
    VIEW_RECOVERY_OBJECTIVES_CURRENT,
    VIEW_UNATTRIBUTED_RESOURCES_CURRENT,
    VIEW_REVIEW_SOURCES_CURRENT,
    VIEW_REVIEW_COVERAGE_CURRENT,
    VIEW_CROSS_SOURCE_LINKS_CURRENT,
)

IMPACT_COLUMNS: Tuple[str, ...] = (
    "failed_enterprise_entity_id",
    "affected_enterprise_entity_id",
    "impact_certainty",
    "steps",
    "via_enterprise_entity_id",
    "impact_path",
    "path_relationships",
    "relationship_type",
    "entity_type",
    "csdm_class",
    "owner_email",
    "application_criticality",
    "walk_status",
    "basis",
    "contributing_sources",
    "last_seen_batch_id",
)
APPLICATION_IMPACT_COLUMNS: Tuple[str, ...] = (
    "application_enterprise_entity_id",
    "application_key",
    "impact_status",
    "directly_affected",
    "indirectly_affected",
    "possibly_affected",
    "applications_affected",
    "applications_possibly_affected",
    "criticalities_affected",
    "walk_status",
    "sources_read",
    "sources_not_read",
    "basis",
    "last_seen_batch_id",
)
RECOVERY_OBJECTIVES_COLUMNS: Tuple[str, ...] = (
    "application_enterprise_entity_id",
    "element_enterprise_entity_id",
    "declared_on",
    "recovery_statement",
    "recovery_time_minutes",
    "recovery_point_minutes",
    "objective_reading",
    "recovery_time_declared",
    "recovery_point_declared",
    "service_tier",
    "basis",
    "source_system",
    "batch_id",
)
UNATTRIBUTED_RESOURCES_COLUMNS: Tuple[str, ...] = (
    "resource_enterprise_entity_id",
    "resource_type",
    "provider",
    "region",
    "application_link",
    "basis",
    "source_system",
    "batch_id",
)
REVIEW_SOURCES_COLUMNS: Tuple[str, ...] = (
    "source_system",
    "read_status",
    "last_read_batch_id",
    "last_read_at",
    "data_age_days",
    "records_read",
    "running_resources",
    "resources_without_application_key",
)
REVIEW_COVERAGE_COLUMNS: Tuple[str, ...] = (
    "application_enterprise_entity_id",
    "application_key",
    "review_area",
    "coverage_status",
    "answered_by",
    "not_reported",
    "not_read",
    "sources_read",
    "sources_not_read",
    "oldest_read_at",
    "data_age_days",
    "ardoq_publishing",
)
CROSS_SOURCE_LINKS_COLUMNS: Tuple[str, ...] = (
    "link_order",
    "link_kind",
    "link_between",
    "curated_status",
    "held_in",
    "gap",
)
# The three a review board asks its questions of: what a failure reaches, the
# recovery objectives declared, and what the data answers of each area.
IMPACT_COVERAGE_BOARD_VIEWS: Tuple[str, ...] = (
    VIEW_IMPACT_CURRENT,
    VIEW_RECOVERY_OBJECTIVES_CURRENT,
    VIEW_REVIEW_COVERAGE_CURRENT,
)

VIEW_COLUMNS: Mapping[str, Tuple[str, ...]] = {
    VIEW_IMPACT_CURRENT: IMPACT_COLUMNS,
    VIEW_APPLICATION_IMPACT_CURRENT: APPLICATION_IMPACT_COLUMNS,
    VIEW_RECOVERY_OBJECTIVES_CURRENT: RECOVERY_OBJECTIVES_COLUMNS,
    VIEW_UNATTRIBUTED_RESOURCES_CURRENT: UNATTRIBUTED_RESOURCES_COLUMNS,
    VIEW_REVIEW_SOURCES_CURRENT: REVIEW_SOURCES_COLUMNS,
    VIEW_REVIEW_COVERAGE_CURRENT: REVIEW_COVERAGE_COLUMNS,
    VIEW_CROSS_SOURCE_LINKS_CURRENT: CROSS_SOURCE_LINKS_COLUMNS,
}

_ENTITY = "Join to vw_canonical_entity_current on enterprise_entity_id."


def _listed(values: Sequence[str]) -> str:
    return ", ".join(values)


def _cut_off(rules: ImpactRules) -> str:
    return (
        f"{WALK_COMPLETE} only when every relationship of a known direction was "
        "followed to its end and the walk met nothing that is possibly affected. "
        f"{WALK_STOPPED}, with how many: the walk met that many {POSSIBLY_AFFECTED} "
        "things and followed nothing from them, so what lies past them is in no row "
        f"and no count; ask of each by itself. {sql.cut_at_steps(rules)} when "
        f"something lies past its last step; {sql.cut_at_bound(rules)} when one step "
        "found more than it keeps. In all three the rows are a part of the answer "
        f"and not the whole. {sql.WALK_OLDER}, with the run: the newest run, by its "
        "batches or the Gold log, wrote no walk, so the rows are as that earlier run "
        f"left them and say nothing of today; {sql.WALK_MISSING} when no run wrote "
        f"one. {sql.WALK_UNREAD}, of an application alone: nothing reaches it, and a "
        "source that can state a dependency was not read. Where several hold, an "
        "older walk is said before a bound, a bound before a step, a step before a "
        "stop."
    )


def _read_today() -> str:
    return (
        "A source is read when its newest batch is of the newest run. One the rules "
        "name that gave a batch only before that run, or never gave one, is not "
        "read: the views cannot see which sources a deployment has switched on, and "
        "take no silent source for one that is not in use."
    )


def _doubt(rules: ImpactRules) -> str:
    """The relationships whose direction a source leaves in doubt, as a reader
    of the view is told of them."""
    if not rules.doubted:
        return ""
    named = "; ".join(
        f"{doubt.relationship_type} of {_listed(doubt.sources)}" for doubt in rules.doubted
    )
    return (
        f"Also {POSSIBLY_AFFECTED}, both ways: {named} that the source states in its "
        "typed list in the newest run and no other source states. The CMDB writes "
        "a rack and what is in it from either end under one type, so which "
        "contains which is not known; a cluster and its members (Members, Member "
        "of) share the type and are doubted too."
    )


def _impact_comments(rules: ImpactRules) -> Dict[str, str]:
    sure = _listed(
        sorted(
            {*rules.types_with(EFFECT_AFFECTED, True), *rules.types_with(EFFECT_AFFECTED, False)}
        )
    )
    return {
        "failed_enterprise_entity_id": f"The thing that is taken to fail. {_ENTITY}",
        "affected_enterprise_entity_id": f"A thing its failure reaches. {_ENTITY}",
        "impact_certainty": (
            f"{AFFECTED} when every step of the path is a relationship whose type says "
            f"which way a failure travels ({sure}); {POSSIBLY_AFFECTED} when the last "
            "step is a relationship that states a connection and no direction, such as "
            f"{_listed(rules.undirected_types[:3])}, or one of a type the rules do not "
            f"hold. A {POSSIBLY_AFFECTED} thing is followed no further: ask of it by "
            f"itself. {_doubt(rules)}"
        ),
        "steps": (
            f"How many relationships lie between the two: 1 for what depends on the "
            f"thing directly, up to {rules.max_steps}. The fewest among the paths found."
        ),
        "via_enterprise_entity_id": (
            "The thing before the affected one on the path: the thing that fails "
            f"itself when steps is 1. {_ENTITY}"
        ),
        "impact_path": (
            "The path the failure takes, from the thing that fails to the affected "
            "one, by the enterprise IDs of the things on it. One path where there are "
            "several: the first in order among the shortest."
        ),
        "path_relationships": "The relationship type of each step of the path, in order.",
        "relationship_type": "The relationship type of the last step of the path.",
        "entity_type": "The type of the affected thing, as its source gives it.",
        "csdm_class": "The class of the affected thing: Business Application for an application.",
        "owner_email": (
            "The owner of the affected thing. Null when no source reports one: an owner "
            "is never guessed."
        ),
        "application_criticality": (
            f"The criticality of the affected thing, as its source rates it, or {NOT_REPORTED}."
        ),
        "walk_status": _cut_off(rules),
        "impact_status": (
            f"{FOUND} when the failure of the application reaches something; {NOT_READ} "
            "when it reaches nothing and a source that can state a dependency "
            f"({_listed(rules.dependency_sources)}) was not read in the newest run, "
            f"whether it was read before or never, and whatever the walk holds when "
            f"it is the walk of an older run; {NONE_FOUND} only when every one "
            "of them was read in the newest run, the walk is of that run and nothing "
            "depends on the application."
        ),
        "directly_affected": f"The things one step away that are {AFFECTED}.",
        "indirectly_affected": f"The things more than one step away that are {AFFECTED}.",
        "possibly_affected": (
            f"The things that are {POSSIBLY_AFFECTED}. Nothing is followed from them: "
            "what lies past them is in none of these counts."
        ),
        "applications_affected": f"The applications among the things that are {AFFECTED}.",
        "applications_possibly_affected": (
            f"The applications among the things that are {POSSIBLY_AFFECTED}."
        ),
        "criticalities_affected": (
            f"The criticality of each application that is {AFFECTED}, each rating once, "
            "in order: a list of ratings, and no measure of the whole."
        ),
    }


def _recovery_comments() -> Dict[str, str]:
    return {
        "element_enterprise_entity_id": (
            f"The element of the architecture file that states the objective. {_ENTITY}"
        ),
        "declared_on": (
            f"{ON_APPLICATION} when the application itself states it; {ON_PART} when a "
            f"part of it does; {ON_NODE} when a thing the application runs on does; "
            f"{ON_OTHER} when that thing is a part of another application. Null for "
            "an element of no application."
        ),
        "recovery_statement": (
            f"{REQUIRED} for what the application or a part of it is to meet; "
            f"{PROVIDED} for what a thing it runs on states, whatever that thing is, "
            "and for what a node states. Only the first is a target of the "
            "application, and what a part of another application is to meet is never "
            "one."
        ),
        "recovery_time_minutes": (
            "The minutes within which it is to be back, as declared. Null where the "
            "element states none."
        ),
        "recovery_point_minutes": (
            "The minutes of data that may be lost, as declared. Null where the element states none."
        ),
        "objective_reading": (
            f"{READ} when what the element declares was read as whole minutes; "
            f"{UNREADABLE} when it declares a recovery time or point that is no whole "
            "number of minutes, such as a number with a unit: the declaration is "
            "shown as written and counted as no objective."
        ),
        "recovery_time_declared": (
            "The recovery time as the file states it, where it is no whole number of "
            f"minutes: its first {sql.DECLARED_TEXT_LENGTH} characters. Null otherwise."
        ),
        "recovery_point_declared": (
            "The recovery point as the file states it, where it is no whole number of "
            f"minutes: its first {sql.DECLARED_TEXT_LENGTH} characters. Null otherwise."
        ),
        "service_tier": "The service tier declared with them. Null where none is.",
    }


def _source_comments() -> Dict[str, str]:
    return {
        "read_status": f"{READ} or {NOT_READ}. {_read_today()}",
        "last_read_batch_id": (
            "The newest batch of records the source gave. Null for a source that never gave one."
        ),
        "last_read_at": "When that batch was taken in. Null for a source that never gave one.",
        "data_age_days": (
            "The days since then on the day the view is read, both days taken in UTC "
            "whatever the time zone of the reader: the age of what the curated data holds of "
            "the source. In the coverage, of the source of the area that was read "
            "longest ago. Null where there is no reading."
        ),
        "records_read": "How many records that batch held. Null for a source that never gave one.",
        "running_resources": (
            "The running resources of the source in its newest batch. Null for a "
            "source that reports none."
        ),
        "resources_without_application_key": (
            "How many of them carry no application key: the rows of "
            "vw_unattributed_resources_current for the source."
        ),
        "application_link": (
            f"{KEY_OF_NO_APPLICATION} when the resource carries an application key that "
            f"no Business Application holds; {LINKED_WITHOUT_KEY} when it carries no "
            "key and a record or an architecture file states the application it runs "
            f"for; {NO_APPLICATION} when nothing ties it to one."
        ),
    }


def _coverage_comments() -> Dict[str, str]:
    return {
        "review_area": f"The area of the review, one of: {_listed(impact_rules.REVIEW_AREAS)}.",
        "coverage_status": (
            f"One of five answers, and never a score. {ANSWERED}: something was found "
            f"and nothing asked was left unread or unsaid. {PARTLY_ANSWERED}: something "
            "was found, and a part was not read or not reported; not_read and "
            f"not_reported say which. {NONE_FOUND}: every source the rules "
            "name for the area was read in the newest run, the views the area reads "
            f"say nothing was left unread, and nothing is there. {NOT_REPORTED}: the "
            "sources were read, hold the application and say nothing of this. "
            f"{NOT_READ}: a source of the area was not read in the newest run, whether "
            "it was read before or never; a source that is switched off or was never "
            f"connected gives this and never {NONE_FOUND}. For composition, "
            "technology, infrastructure, exposure and data flows the views of the "
            "build, of hosting and of flows are read, and what they say was not read "
            "is carried here, a repository that carries the key of the application and "
            "cannot be told to be its own among it."
        ),
        "answered_by": "What of the area was found, in order.",
        "not_reported": "What of the area was read and not said, in order.",
        "not_read": (
            "What of the area was not read, or was read and cannot be told to be of the "
            "application, in order."
        ),
        "sources_read": (
            "The sources that can answer and were read in the newest run, in order. "
            f"{_read_today()}"
        ),
        "sources_not_read": (
            "The sources the rules name for the area that gave no batch in the newest "
            "run, in order: those read only before it and those never read. Empty "
            f"whenever the status is {ANSWERED} or {NONE_FOUND}."
        ),
        "oldest_read_at": (
            "When the source of the area that was read longest ago was last read. Null "
            "where no source of the area ever was."
        ),
        "ardoq_publishing": (
            f"{PUBLISHES} or {PUBLISHES_NOWHERE}: the publishing target of the "
            "deployment (ADR 0072), as the job that builds the view is given it in "
            f"PUBLISH_TARGET, on every row alike; {NOT_REPORTED} where the job is given "
            "none. Nothing in the curated data depends on it."
        ),
        "link_order": "The place of the link in the order the sync makes them.",
        "link_kind": "The name of the kind of link.",
        "link_between": "What the link joins.",
        "curated_status": (
            "Whether the curated data holds the link, one of: "
            f"{_listed(tuple(LINK_WORDS.values()))}."
        ),
        "held_in": "The Gold view that holds it. Null where none does.",
        "gap": "What of the link the curated data does not hold, and why. Null where it holds all.",
    }


def _comments(rules: ImpactRules) -> Dict[str, str]:
    return {
        "application_enterprise_entity_id": (
            f"The Business Application. Null in a detail view for a row of none. {_ENTITY}"
        ),
        "application_key": "The application key of the application, where it has one.",
        "resource_enterprise_entity_id": f"The resource. {_ENTITY}",
        "resource_type": f"The type its source gives the resource, or {NOT_REPORTED}.",
        "provider": "The source the record of the resource is from.",
        "region": f"The region or zone the sources of the resource agree on, or {NOT_REPORTED}.",
        "basis": (
            f"What the row rests on: {BASIS_DECLARED}, when a person or a record says "
            f"so; {BASIS_OBSERVED}, when a source read it from what runs; "
            f"{BASIS_LINEAGE}, when a platform worked out that data moves. In the "
            "detail of impact, of the last step of the path; in the summary, every "
            f"basis its rows rest on, or {NOT_REPORTED} when it has none."
        ),
        "source_system": "The source the row was read from.",
        "batch_id": "The batch of that source the row was read from.",
        "contributing_sources": "The sources that state the last step of the path, in order.",
        "last_seen_batch_id": "The newest batch that stated it.",
        **_impact_comments(rules),
        **_recovery_comments(),
        **_source_comments(),
        **_coverage_comments(),
    }


def view_semantics(rules: ImpactRules) -> Mapping[str, Semantics]:
    """Each view's comment and those of its columns, from the rules."""
    comments = _comments(rules)
    texts: Mapping[str, str] = {
        VIEW_IMPACT_CURRENT: (
            "What is affected when a thing goes down: for each thing, a row for each "
            f"thing its failure reaches within {rules.max_steps} steps, with the steps, "
            "the path and how sure the row is. Filter on failed_enterprise_entity_id. A "
            f"failure travels only the way the type of a relationship says: {AFFECTED} "
            f"rows are sure, {POSSIBLY_AFFECTED} rows rest on a connection of no known "
            "direction and are never counted as affected. Each affected thing is one "
            "row, by its shortest path, and a cycle ends where it closes. Read "
            "walk_status before the rows: a walk that was cut off, or that stopped at "
            "things that are possibly affected, says so. The rows are the walk the "
            "newest run of the canonical model wrote."
        ),
        VIEW_APPLICATION_IMPACT_CURRENT: (
            "Each Business Application once, with how much its failure reaches: the "
            "things and the applications affected, those possibly affected, and whether "
            "the walk was cut off or stopped. The counts hold nothing that lies past a "
            f"{POSSIBLY_AFFECTED} thing. Read impact_status first: {NONE_FOUND} and "
            f"{NOT_READ} are two answers, and an application is never said to affect "
            "nothing because nothing was read. The rows are in vw_impact_current."
        ),
        VIEW_RECOVERY_OBJECTIVES_CURRENT: (
            "The recovery objectives an architecture file declares: within how many "
            "minutes a thing is to be back and how many minutes of data may be lost, a "
            "row for each element that states one. Declared targets only: nothing here "
            "says they are met."
        ),
        VIEW_UNATTRIBUTED_RESOURCES_CURRENT: (
            "The running resources no application key says whose they are, a row for "
            "each resource and source of its newest batch: those that carry no key, "
            "and those whose key no Business Application holds. What an application "
            "review cannot see. Holds no account, address or name."
        ),
        VIEW_REVIEW_SOURCES_CURRENT: (
            "Each source the rules of the review name, and each that ever gave a batch "
            "of records, with whether the newest run read it, how old its newest "
            "reading is and, for a source of running resources, how many of them carry "
            f"no application key. A source that never gave a batch has a row that says "
            f"{NOT_READ}."
        ),
        VIEW_REVIEW_COVERAGE_CURRENT: (
            "How far the curated data answers a review: each Business Application once "
            f"for each area ({_listed(impact_rules.REVIEW_AREAS)}), with one of five "
            f"answers: {_listed(COVERAGE_STATUSES)}. A status, never a score. "
            f"{NONE_FOUND} is given only when every source the rules name for the area "
            f"was read in the newest run; a source switched off or never connected "
            f"gives {NOT_READ}. "
            "Each row also says how old the data is and whether the deployment "
            "publishes to Ardoq."
        ),
        VIEW_CROSS_SOURCE_LINKS_CURRENT: (
            "Each kind of link the sync makes between two sources once it has "
            "published them, with whether the curated data holds it, where, and what "
            "it does not hold and why. A link that is not carried is known to Ardoq "
            "alone, and no view guesses it from a name."
        ),
    }
    return {
        name: semantics_for(texts[name], VIEW_COLUMNS[name], comments)
        for name in IMPACT_COVERAGE_VIEWS
    }


VIEW_SEMANTICS: Mapping[str, Semantics] = view_semantics(impact_rules.load_rules())


def view_bodies(
    catalog: str,
    schemas: CanonicalSchemas,
    rules: Optional[ImpactRules] = None,
    publishes_to_ardoq: Optional[bool] = None,
) -> Mapping[str, str]:
    """The seven views' bodies, from ``rules`` or the rules that ship.
    ``publishes_to_ardoq`` is what the settings of the job say of where the
    deployment publishes; None where they do not say."""
    catalog, schemas = validated_names(catalog, schemas)
    known = rules or impact_rules.load_rules()
    return {
        VIEW_IMPACT_CURRENT: walk.impact(catalog, schemas, known, IMPACT_COLUMNS),
        VIEW_APPLICATION_IMPACT_CURRENT: sql.application_impact(
            catalog, schemas, known, APPLICATION_IMPACT_COLUMNS, VIEW_IMPACT_CURRENT
        ),
        VIEW_RECOVERY_OBJECTIVES_CURRENT: sql.recovery(
            catalog, schemas, known, RECOVERY_OBJECTIVES_COLUMNS
        ),
        VIEW_UNATTRIBUTED_RESOURCES_CURRENT: sql.unattributed(
            catalog, schemas, known, UNATTRIBUTED_RESOURCES_COLUMNS
        ),
        VIEW_REVIEW_SOURCES_CURRENT: sql.sources(catalog, schemas, known, REVIEW_SOURCES_COLUMNS),
        VIEW_REVIEW_COVERAGE_CURRENT: sql.coverage(
            catalog,
            schemas,
            known,
            REVIEW_COVERAGE_COLUMNS,
            VIEW_RECOVERY_OBJECTIVES_CURRENT,
            publishes_to_ardoq,
        ),
        VIEW_CROSS_SOURCE_LINKS_CURRENT: sql.cross_source_links(known, CROSS_SOURCE_LINKS_COLUMNS),
    }


WALK_TABLE_SEMANTICS = semantics_for(
    "The walk of what the failure of each thing reaches, as the last run of the "
    "canonical model that wrote one left it: vw_impact_current serves its rows, and "
    "says so where that run is not the newest. Task 5 replaces every row in one "
    "statement once a walk is whole and of one run.",
    walk.WALK_COLUMN_NAMES,
    walk.WALK_COLUMN_COMMENTS,
)
WALK_BUILD_TABLE_SEMANTICS = semantics_for(
    "The walk a run of the canonical model is writing, a step to a statement. No "
    "view reads it: its rows replace those of the served walk when the last step is "
    "written.",
    walk.WALK_COLUMN_NAMES,
    walk.WALK_COLUMN_COMMENTS,
)


class ImpactCoverageViews:
    """The views as a set of derived views the Gold task refreshes, and the walk
    they read, which it writes. They record nothing of a batch."""

    def __init__(
        self,
        client: SqlWarehouseClient,
        catalog: str,
        schemas: CanonicalSchemas,
        publishes_to_ardoq: Optional[bool] = None,
        rules: Optional[ImpactRules] = None,
    ) -> None:
        self._client = client
        self._catalog, self._schemas = validated_names(catalog, schemas)
        self._publishes_to_ardoq = publishes_to_ardoq
        self._rules = rules

    def tables(self) -> Tuple[Tuple[Relation, str, Semantics], ...]:
        gold = self._schemas.gold
        return (
            (
                Relation(self._catalog, gold, sql.WALK_TABLE),
                walk.CREATE_WALK_TABLE,
                WALK_TABLE_SEMANTICS,
            ),
            (
                Relation(self._catalog, gold, sql.WALK_BUILD_TABLE),
                walk.CREATE_WALK_TABLE,
                WALK_BUILD_TABLE_SEMANTICS,
            ),
        )

    def views(self) -> Tuple[Tuple[Relation, str, Semantics], ...]:
        bodies = view_bodies(self._catalog, self._schemas, self._rules, self._publishes_to_ardoq)
        return tuple(
            (Relation(self._catalog, self._schemas.gold, name), bodies[name], VIEW_SEMANTICS[name])
            for name in IMPACT_COVERAGE_VIEWS
        )

    def materialise(self) -> None:
        """Nothing: the walk is written last of all, by ``write_late``."""

    # The stage Task 5 names when the walk could not be written.
    late_stage = "impact_walk"
    # The views that read the walk: their masked rows are written again once
    # the walk is, and when it could not be, so that they never call the walk
    # of an older run this run's.
    late_views = (VIEW_IMPACT_CURRENT, VIEW_APPLICATION_IMPACT_CURRENT)

    def write_late(self, run_id: str, reconciled_at: str) -> Tuple[str, ...]:
        """Writes the walk of the run from the relationships as the run leaves
        them: a statement for each step, a check that the working table is
        whole and of this run alone, and one statement that puts it in place of
        the served walk. Returns the views that read the walk. Raises
        IntegrationError: a walk that could not be written whole, or that
        another writer wrote into, leaves the served one as it was, which the
        views then call the walk of an older run, and the run says that it
        failed."""
        rules = self._rules or impact_rules.load_rules()
        of = walk.WalkPass(run_id, reconciled_at)
        *steps, serve = walk.walk_statements(self._catalog, self._schemas, rules, of)
        for statement in steps:
            self._client.execute(statement)
        rows = self._client.execute(walk.build_check(self._catalog, self._schemas, of))
        found = rows[0] if rows else []
        others, marks = (number_of(value) for value in (*found, None, None)[:2])
        if others != 0 or marks != 1:
            raise IntegrationError(
                "The walk this run built is not whole or not its own: the served walk is "
                "left as it was."
            )
        self._client.execute(serve)
        return self.late_views

    def evaluate(self, run_id: str) -> None:
        """Nothing: the views say nothing of a batch that is audited."""
