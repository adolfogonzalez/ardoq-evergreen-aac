"""The walk of what a failure reaches, written to a table one step at a time
(ADR 0077).

A walk of several steps cannot be one statement cheaply: each step reads the
one before it and everything reached so far, and an engine that writes a
common table expression out again at each place it is named reads the
relationships thousands of times for five steps. So Task 5 writes the walk
itself: one statement for each step, each reading the relationships once and
the rows the earlier statements wrote, into a working table that replaces the
served one in a single statement when the last step is done. A reader of
``vw_impact_current`` reads rows and walks nothing.

Every row carries the run that wrote it and the time its pass of the Gold
task began, and one row that is of no thing carries them where a walk reached
nothing. A run that fails part of the way
leaves the walk of the run before it, which the views then call the walk of
an older run and never a complete answer of today. A working table that
holds a row of another pass, or lacks its own, is of two writers at once and
is never served.

Statement text is built only from constants, the checked rules and validated
names: a value of a record is never part of it.
"""

import re
from dataclasses import dataclass
from typing import List, Mapping, Sequence, Tuple

from ardoq_sync.canonical.bronze_silver import validate_run_id
from ardoq_sync.canonical.cleanse_tables import (
    KIND_RECORDS,
    TOKEN_SOURCES,
    batch_log_table,
    clean_table,
    latest_source_batch_sql,
)
from ardoq_sync.canonical.gold_reconciliation import VIEW_RELATIONSHIPS_CURRENT
from ardoq_sync.canonical.hosting_exposure_views import VIEW_HOSTING_LINKS_CURRENT
from ardoq_sync.canonical.identity_resolution import XREF_TABLE
from ardoq_sync.canonical.impact_coverage_sql import (
    AFFECTED,
    NOT_REPORTED,
    POSSIBLY_AFFECTED,
    RECONCILED_COLUMN,
    RUN_COLUMN,
    WALK_BUILD_TABLE,
    WALK_COMPLETE,
    WALK_MISSING,
    WALK_OLDER,
    WALK_STOPPED,
    WALK_TABLE,
    among,
    checked,
    cut_at_bound,
    cut_at_steps,
    entities,
    literals,
    older_walk,
    walk_run,
)
from ardoq_sync.canonical.layout import SOURCE_TABLE_TOKENS, CanonicalSchemas
from ardoq_sync.canonical.relationships import (
    CMDB_RELATIONSHIPS_PATH,
    COLLIBRA_RELATIONSHIPS_PATH,
    SERVICENOW,
)
from ardoq_sync.canonical.statements import quoted
from ardoq_sync.impact_coverage.rules import (
    BASIS_DECLARED,
    BASIS_LINEAGE,
    BASIS_OBSERVED,
    EFFECT_AFFECTED,
    EFFECT_NONE,
    ImpactRules,
    ImpactRulesError,
)
from ardoq_sync.utils.exceptions import ValidationError

WALK_COLUMNS: Tuple[Tuple[str, str], ...] = (
    ("root_id", "STRING"),
    ("entity_id", "STRING"),
    ("via_id", "STRING"),
    ("steps", "INT"),
    ("impact_path", "STRING"),
    ("path_relationships", "STRING"),
    ("relationship_type", "STRING"),
    ("basis", "STRING"),
    ("contributing_sources", "ARRAY<STRING>"),
    ("last_seen_batch_id", "STRING"),
    ("found", "BIGINT"),
    ("impact_certainty", "STRING"),
)
WALK_TABLE_COLUMNS: Tuple[Tuple[str, str], ...] = (
    *WALK_COLUMNS,
    (RUN_COLUMN, "STRING"),
    (RECONCILED_COLUMN, "TIMESTAMP"),
)
WALK_COLUMN_NAMES: Tuple[str, ...] = tuple(name for name, _ in WALK_TABLE_COLUMNS)
CREATE_WALK_TABLE = (
    "CREATE TABLE IF NOT EXISTS IDENTIFIER(:table) ("
    + ", ".join(f"{name} {kind}" for name, kind in WALK_TABLE_COLUMNS)
    + ")"
)

WALK_COLUMN_COMMENTS: Mapping[str, str] = {
    "root_id": "The enterprise entity ID of the thing that fails.",
    "entity_id": (
        "The enterprise entity ID of a thing its failure reaches; the thing that fails "
        "itself on the row that marks a walk with more past its last step."
    ),
    "via_id": "The enterprise entity ID of the thing the row was reached through.",
    "steps": "How many relationships lead from the thing that fails to the thing of the row.",
    "impact_path": "The enterprise entity IDs along the path, in order.",
    "path_relationships": "The relationship types along the path, in order.",
    "relationship_type": "The type of the last relationship of the path.",
    "basis": "What the last relationship of the path rests on.",
    "contributing_sources": "The sources that state the last relationship of the path.",
    "last_seen_batch_id": "The newest batch that held the last relationship of the path.",
    "found": "How many things the step found for the thing that fails, before its bound.",
    "impact_certainty": (
        f"{AFFECTED} or {POSSIBLY_AFFECTED}; another word marks a walk with more past "
        "its last step, or the run of a walk, and is no row a reader is served."
    ),
    RUN_COLUMN: (
        "The run of the canonical model that wrote the row. Every row of the served "
        "walk carries one run; a view calls a walk of a run before the newest the "
        "walk of an older run."
    ),
    RECONCILED_COLUMN: (
        "When the pass of the Gold task that wrote the row began, as the Gold log "
        "holds it for that pass. Gold runs again as of one batch when nothing new was "
        "loaded; a view calls a walk of a pass before the newest logged the walk of "
        "an older run."
    ),
}

# The row that says a step past the last would have reached more.
_BEYOND = "Beyond the last step"
# The row of no thing that carries the run of a walk, so that a walk that
# reached nothing still says which run wrote it.
_OF_A_RUN = "The walk of a run"
_NO_EFFECT = "No effect"
_CARRIED = "relationship_type, basis, contributing_sources, last_seen_batch_id"
_WALKED: Tuple[str, ...] = tuple(name for name, _ in WALK_COLUMNS)
_STEP = ", ".join(_WALKED[:-2])
_ALL = ", ".join(_WALKED)


# Where a staged record keeps the relationships it states with a type of
# their own, [target record ID, type] each, by source: the lists a source can
# be doubted over.
TYPED_RELATIONSHIP_PATHS: Mapping[str, str] = {
    SERVICENOW: CMDB_RELATIONSHIPS_PATH,
    "Collibra": COLLIBRA_RELATIONSHIPS_PATH,
}


def _doubted_pairs(catalog: str, schemas: CanonicalSchemas, rules: ImpactRules) -> str:
    """The relationships whose direction a source leaves in doubt: each one a
    record of a doubted source states, in its typed list, with a doubted type.
    What a source states by its tree, a parent and its child, is not among
    them."""
    xref = quoted(catalog, schemas.silver_canonical, XREF_TABLE)
    selects: List[str] = []
    for doubt in rules.doubted:
        kind = literals([doubt.relationship_type])
        for source in checked(doubt.sources):
            path = TYPED_RELATIONSHIP_PATHS.get(source)
            if path is None:
                raise ImpactRulesError(
                    f"doubtedDirections names {source}, which states no typed relationship."
                )
            token = SOURCE_TABLE_TOKENS[source]
            table = clean_table(catalog, schemas, token)
            newest = latest_source_batch_sql(
                KIND_RECORDS, table, batch_log_table(catalog, schemas), TOKEN_SOURCES[token]
            )
            listed = (
                f"from_json(get_json_object(attributes_json, '{path}'), 'ARRAY<ARRAY<STRING>>')"
            )
            selects.append(
                f"SELECT {kind} AS relationship_type, '{source}' AS doubted_source, "  # noqa: S608
                "f.enterprise_entity_id AS source_id, t.enterprise_entity_id AS target_id "
                "FROM (SELECT source_system, source_record_id, "
                f"explode({listed}) AS relationship FROM {table} "
                f"WHERE _ingest_batch_id = {newest}) c "
                f"JOIN {xref} f ON f.source_system = c.source_system "
                "AND f.source_record_id = c.source_record_id "
                f"JOIN {xref} t ON t.source_system = c.source_system "
                "AND t.source_record_id = get(c.relationship, 0) "
                f"WHERE get(c.relationship, 1) = {kind}"
            )
    if not selects:
        return (
            "SELECT CAST(NULL AS STRING) AS relationship_type, CAST(NULL AS STRING) AS source_id, "
            "CAST(NULL AS STRING) AS target_id, 0 AS doubted_sources WHERE 1 = 0"
        )
    return (
        "SELECT relationship_type, source_id, target_id, "  # noqa: S608
        "count(DISTINCT doubted_source) AS doubted_sources "
        f"FROM ({' UNION ALL '.join(selects)}) _q GROUP BY relationship_type, source_id, target_id"
    )


def _effect(rules: ImpactRules, source_fails: bool) -> str:
    """What the failure of one end of a relationship does to the other, by its
    type. A type the rules do not hold states no direction, and neither does a
    relationship whose direction its sources leave in doubt."""
    affected = among("relationship_type", rules.types_with(EFFECT_AFFECTED, source_fails))
    nothing = among("relationship_type", rules.types_with(EFFECT_NONE, source_fails))
    return (
        f"CASE WHEN doubted THEN '{POSSIBLY_AFFECTED}' "
        f"WHEN {affected} THEN '{AFFECTED}' WHEN {nothing} THEN '{_NO_EFFECT}' "
        f"ELSE '{POSSIBLY_AFFECTED}' END"
    )


def _basis(rules: ImpactRules) -> str:
    """What a relationship rests on: lineage by its type, and otherwise observed
    when a source that reads what runs states it, declared when only people
    and records do."""
    observing = [source for source in SOURCE_TABLE_TOKENS if source not in rules.declared_sources]
    observed = " OR ".join(
        f"array_contains(contributing_sources, '{source}')" for source in checked(observing)
    )
    return (
        f"CASE WHEN {among('relationship_type', rules.lineage_types)} THEN '{BASIS_LINEAGE}' "
        f"WHEN {observed or '1 = 0'} THEN '{BASIS_OBSERVED}' ELSE '{BASIS_DECLARED}' END"
    )


def edges(catalog: str, schemas: CanonicalSchemas, rules: ImpactRules) -> str:
    """Every way a failure travels from one thing to another, once for each
    pair and certainty: the current relationships and the links the run stated
    between two sources, each read once and from either end."""
    relationship = quoted(catalog, schemas.gold, VIEW_RELATIONSHIPS_CURRENT)
    links = quoted(catalog, schemas.gold, VIEW_HOSTING_LINKS_CURRENT)
    # In doubt: a doubted source states the relationship in its typed list, and
    # no source but the doubted ones states it at all.
    stated = (
        "SELECT r.relationship_type, r.source_enterprise_entity_id AS source_id, "  # noqa: S608
        "r.target_enterprise_entity_id AS target_id, r.contributing_sources, "
        "r.last_seen_batch_id, coalesce(size(r.contributing_sources) <= q.doubted_sources, "
        f"false) AS doubted FROM {relationship} r "
        f"LEFT JOIN ({_doubted_pairs(catalog, schemas, rules)}) q "
        "ON q.relationship_type = r.relationship_type "
        "AND q.source_id = r.source_enterprise_entity_id "
        "AND q.target_id = r.target_enterprise_entity_id "
        # A link the run did not confirm has no other end and is no way at all.
        "UNION ALL SELECT link_type, from_enterprise_entity_id, to_enterprise_entity_id, "
        f"array(source_system), batch_id, false FROM {links} "
        "WHERE to_enterprise_entity_id IS NOT NULL"
    )
    directed = (
        "SELECT CASE WHEN d.forward THEN r.source_id ELSE r.target_id END AS from_id, "  # noqa: S608
        "CASE WHEN d.forward THEN r.target_id ELSE r.source_id END AS to_id, "
        f"CASE WHEN d.forward THEN {_effect(rules, True)} ELSE {_effect(rules, False)} END "
        f"AS effect, relationship_type, {_basis(rules)} AS basis, contributing_sources, "
        f"last_seen_batch_id FROM ({stated}) r "
        "CROSS JOIN (SELECT true AS forward UNION ALL SELECT false AS forward) d"
    )
    # Two relationships of one pair and certainty: one is shown, and always the
    # same one, whatever order the rows come in.
    order = (
        "relationship_type, basis, array_join(array_sort(contributing_sources), ','), "
        "last_seen_batch_id DESC"
    )
    return (
        f"SELECT from_id, to_id, effect, {_CARRIED} FROM ("  # noqa: S608
        f"SELECT from_id, to_id, effect, {_CARRIED}, row_number() OVER ("
        f"PARTITION BY from_id, to_id, effect ORDER BY {order}) AS choice "
        f"FROM ({directed}) _d WHERE from_id <> to_id AND effect <> '{_NO_EFFECT}') _e "
        "WHERE choice = 1"
    )


def _kept(candidates: str, bound: int, certainty: str, order: str = "entity_id") -> str:
    """The candidates of one step that the bound keeps, each with how many the
    step found for its root: more than the bound, and the walk was cut off."""
    return (
        f"SELECT {_STEP}, found, '{certainty}' AS impact_certainty FROM (SELECT {_STEP}, "  # noqa: S608
        f"row_number() OVER (PARTITION BY root_id ORDER BY {order}) AS place, "
        f"count(1) OVER (PARTITION BY root_id) AS found FROM ({candidates}) _c) _k "
        f"WHERE place <= {bound}"
    )


def _next(before: str, seen: str, ways: str, order: str) -> str:
    """What one more step reaches from the rows of ``before`` along ``ways``:
    each thing once for its root, by the first path in order, and never the
    root nor a thing an earlier step reached, so a cycle ends where it closes."""
    relationships = (
        "CASE WHEN p.steps = 0 THEN e.relationship_type "
        "ELSE concat(p.path_relationships, ' > ', e.relationship_type) END"
    )
    return (
        f"SELECT {_STEP} FROM (SELECT p.root_id, e.to_id AS entity_id, "  # noqa: S608
        "p.entity_id AS via_id, p.steps + 1 AS steps, "
        "concat(p.impact_path, ' > ', e.to_id) AS impact_path, "
        f"{relationships} AS path_relationships, e.relationship_type, e.basis, "
        "e.contributing_sources, e.last_seen_batch_id, row_number() OVER ("
        f"PARTITION BY p.root_id, e.to_id ORDER BY {order}) AS choice "
        f"FROM ({before}) p JOIN ({ways}) e ON e.from_id = p.entity_id "
        f"LEFT JOIN ({seen}) s ON s.root_id = p.root_id AND s.entity_id = e.to_id "
        "WHERE e.to_id <> p.root_id AND s.entity_id IS NULL) _n WHERE choice = 1"
    )


# The time a pass of the Gold task began, as the task writes it to its log:
# the ISO form of a time in UTC, digits and separators only.
_PASS_TIME = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?\+00:00"
)


@dataclass(frozen=True)
class WalkPass:
    """The pass of the Gold task a walk is written by: the run it is as of,
    and when it began. Both are checked, and are the only values of a pass
    that reach a statement."""

    run_id: str
    reconciled_at: str

    def __post_init__(self) -> None:
        validate_run_id(self.run_id)
        literals([self.run_id])
        if type(self.reconciled_at) is not str or not _PASS_TIME.fullmatch(self.reconciled_at):
            raise ValidationError("A walk needs the time its Gold pass began, in UTC.")

    @property
    def stamp(self) -> str:
        """The two columns that say which pass a row is of."""
        return (
            f"'{self.run_id}' AS {RUN_COLUMN}, "
            f"CAST('{self.reconciled_at}' AS TIMESTAMP) AS {RECONCILED_COLUMN}"
        )

    @property
    def own(self) -> str:
        """The condition a row of this pass meets, and no row of another."""
        return (
            f"{RUN_COLUMN} = '{self.run_id}' "
            f"AND {RECONCILED_COLUMN} = CAST('{self.reconciled_at}' AS TIMESTAMP)"
        )


def _written(table: str, rows: str, of: WalkPass, overwrite: bool = False) -> str:
    """The statement that writes ``rows`` to ``table`` as rows of the pass."""
    verb = "INSERT OVERWRITE" if overwrite else "INSERT INTO"
    return (
        f"{verb} {table} ({_ALL}, {RUN_COLUMN}, {RECONCILED_COLUMN}) "  # noqa: S608
        f"SELECT {_ALL}, {of.stamp} FROM ({rows}) _r"
    )


def build_check(catalog: str, schemas: CanonicalSchemas, of: WalkPass) -> str:
    """One row of the working table: how many of its rows are not of the
    pass, and how many times it holds the row that carries the pass. Anything
    but none and one is a table two writers wrote at once, another run or an
    earlier try of this one, or a table cut short."""
    build = quoted(catalog, schemas.gold, WALK_BUILD_TABLE)
    return (
        f"SELECT count(CASE WHEN {of.own} THEN NULL ELSE 1 END) AS others, "  # noqa: S608
        f"count(CASE WHEN {of.own} AND impact_certainty = '{_OF_A_RUN}' "
        f"THEN 1 END) AS marks FROM {build}"
    )


def walk_statements(
    catalog: str, schemas: CanonicalSchemas, rules: ImpactRules, of: WalkPass
) -> Tuple[str, ...]:
    """The statements that write the walk of the run, in order: what each
    thing reaches for sure, a step to a statement, the first with the row that
    carries the run; then what one relationship of no known direction reaches
    from it or from anything reached before the last step; then the mark of a
    walk with more past its last step; and last the one that puts the finished
    walk in place of the served one, which the writer runs only once
    ``build_check`` has found the working table whole and of this pass alone.
    Each reads the relationships at most twice, whatever the number of steps."""
    run = of
    build = quoted(catalog, schemas.gold, WALK_BUILD_TABLE)
    served = quoted(catalog, schemas.gold, WALK_TABLE)
    ways = edges(catalog, schemas, rules)
    sure = f"SELECT from_id, to_id, {_CARRIED} FROM ({ways}) _s WHERE effect = '{AFFECTED}'"  # noqa: S608
    unsure = (
        f"SELECT from_id, to_id, {_CARRIED} FROM ({ways}) _u "  # noqa: S608
        f"WHERE effect = '{POSSIBLY_AFFECTED}'"
    )
    reached = f"SELECT root_id, entity_id FROM {build} WHERE impact_certainty = '{AFFECTED}'"  # noqa: S608
    bound, depth = rules.max_entities_per_step, rules.max_steps
    first = (
        "SELECT from_id AS root_id, to_id AS entity_id, from_id AS via_id, 1 AS steps, "  # noqa: S608
        "concat(from_id, ' > ', to_id) AS impact_path, relationship_type AS path_relationships, "
        f"{_CARRIED} FROM ({sure}) _f"
    )
    nothing = ", ".join(f"CAST(NULL AS {kind}) AS {name}" for name, kind in WALK_COLUMNS[:-1])
    mark = f"SELECT {nothing}, '{_OF_A_RUN}' AS impact_certainty"  # noqa: S608
    statements: List[str] = [
        _written(build, f"{_kept(first, bound, AFFECTED)} UNION ALL {mark}", run, overwrite=True)
    ]
    for step in range(2, depth + 1):
        before = (
            f"SELECT {_STEP} FROM {build} "  # noqa: S608
            f"WHERE impact_certainty = '{AFFECTED}' AND steps = {step - 1}"
        )
        statements.append(
            _written(
                build, _kept(_next(before, reached, sure, "p.impact_path"), bound, AFFECTED), run
            )
        )
    held = "root_id, entity_id, steps, impact_path, path_relationships"
    bases = (
        "SELECT from_id AS root_id, from_id AS entity_id, 0 AS steps, from_id AS impact_path, "  # noqa: S608
        f"'' AS path_relationships FROM ({unsure}) _b GROUP BY from_id "
        f"UNION ALL SELECT {held} FROM {build} "
        f"WHERE impact_certainty = '{AFFECTED}' AND steps < {depth}"
    )
    possible = _next(bases, reached, unsure, "p.steps, p.impact_path")
    statements.append(
        _written(build, _kept(possible, bound, POSSIBLY_AFFECTED, "steps, entity_id"), run)
    )
    # What a step past the last would have reached: a thing the walk does not
    # hold, or one it holds as possibly affected that this step would have
    # reached for sure.
    empty = ", ".join(
        f"CAST(NULL AS {kind}) AS {name}" for name, kind in WALK_COLUMNS[2:-1] if name != "steps"
    )
    beyond = (
        f"SELECT p.root_id, p.root_id AS entity_id, {depth + 1} AS steps, {empty}, "  # noqa: S608
        f"'{_BEYOND}' AS impact_certainty FROM {build} p "
        f"JOIN ({ways}) e ON e.from_id = p.entity_id "
        f"LEFT JOIN ({reached}) s ON s.root_id = p.root_id AND s.entity_id = e.to_id "
        f"LEFT JOIN (SELECT root_id, entity_id FROM {build} "
        f"WHERE impact_certainty = '{POSSIBLY_AFFECTED}') q "
        "ON q.root_id = p.root_id AND q.entity_id = e.to_id "
        f"WHERE p.impact_certainty = '{AFFECTED}' AND p.steps = {depth} "
        "AND e.to_id <> p.root_id AND s.entity_id IS NULL "
        f"AND (q.entity_id IS NULL OR e.effect = '{AFFECTED}') GROUP BY p.root_id"
    )
    statements.append(_written(build, beyond, run))
    # Only the rows of this pass: a row another writer left is never served.
    statements.append(_written(served, f"SELECT {_ALL} FROM {build} WHERE {of.own}", of, True))  # noqa: S608
    return tuple(statements)


def walk_statuses(rules: ImpactRules) -> Tuple[str, ...]:
    """What a walk says of itself, from the least to the most that is missing."""
    return (
        WALK_COMPLETE,
        WALK_STOPPED,
        cut_at_steps(rules),
        cut_at_bound(rules),
        WALK_OLDER,
        WALK_MISSING,
    )


def impact(
    catalog: str, schemas: CanonicalSchemas, rules: ImpactRules, columns: Sequence[str]
) -> str:
    """What is affected when a thing fails: a row for each thing its failure
    reaches, with the steps, the path and how sure the row is, read from the
    walk Task 5 wrote."""
    walk = quoted(catalog, schemas.gold, WALK_TABLE)
    stopped = (
        f"count(CASE WHEN w.impact_certainty = '{POSSIBLY_AFFECTED}' THEN 1 END) "
        "OVER (PARTITION BY w.root_id)"
    )
    select: Mapping[str, str] = {
        "failed_enterprise_entity_id": "w.root_id",
        "affected_enterprise_entity_id": "w.entity_id",
        "impact_certainty": "w.impact_certainty",
        "steps": "w.steps",
        "via_enterprise_entity_id": "w.via_id",
        "impact_path": "w.impact_path",
        "path_relationships": "w.path_relationships",
        "relationship_type": "w.relationship_type",
        "entity_type": "e.entity_type",
        "csdm_class": "e.csdm_class",
        "owner_email": "e.owner_email",
        "application_criticality": f"coalesce(e.application_criticality, '{NOT_REPORTED}')",
        "walk_status": (
            # A walk of a run before the newest is no answer of today, whatever
            # it found: it says so before anything else.
            f"CASE WHEN k.older THEN {older_walk('k')} "
            f"WHEN f.capped = 1 THEN '{cut_at_bound(rules)}' "
            f"WHEN f.deeper = 1 THEN '{cut_at_steps(rules)}' "
            f"WHEN {stopped} > 0 THEN concat('{WALK_STOPPED}: ', CAST({stopped} AS STRING)) "
            f"ELSE '{WALK_COMPLETE}' END"
        ),
        "basis": "w.basis",
        "contributing_sources": "w.contributing_sources",
        "last_seen_batch_id": "w.last_seen_batch_id",
    }
    flags = (
        "SELECT root_id, "  # noqa: S608
        f"max(CASE WHEN found > {rules.max_entities_per_step} THEN 1 ELSE 0 END) AS capped, "
        f"max(CASE WHEN impact_certainty = '{_BEYOND}' THEN 1 ELSE 0 END) AS deeper "
        f"FROM {walk} GROUP BY root_id"
    )
    return (
        f"WITH {entities(catalog, schemas)}, flags AS ({flags}), "  # noqa: S608
        f"walked AS ({walk_run(catalog, schemas)}) "
        f"SELECT {', '.join(f'{select[name]} AS {name}' for name in columns)} FROM {walk} w "
        "CROSS JOIN walked k "
        # A relationship may outlive an end of it: neither end is then a thing.
        "JOIN entities r ON r.enterprise_entity_id = w.root_id "
        "JOIN entities e ON e.enterprise_entity_id = w.entity_id "
        "JOIN flags f ON f.root_id = w.root_id "
        f"WHERE w.impact_certainty IN ('{AFFECTED}', '{POSSIBLY_AFFECTED}')"
    )
