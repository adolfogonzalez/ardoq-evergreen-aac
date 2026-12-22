"""What changes a row of the placement or rotation ledger after it is written (ADR 0033).

Both ledgers are append-only but for three things, all here: the soak of an open
rotation, which each batch confirms or freezes; the enterprise IDs a row names,
which follow a merge to its survivor; and the retention, which removes what is
older than ``CANONICAL_ROTATION_RETENTION_DAYS`` and keeps what the compliance view
counts from. The batch statements tell which batches are placed and finished and
which rotations were recorded. ``recorded_moves`` tells where a batch moved each
application and which moves it has yet to write, ``parts`` how they are split;
``soaks`` tells which soaks a batch confirms and which it freezes. They read and write nothing.

Statement text is built only from constants; every value is a named parameter.
"""

from itertools import groupby
from typing import AbstractSet, Any, Dict, FrozenSet, List, Mapping, Sequence, Set, Tuple

from ardoq_sync.canonical import site_rotation_views as v
from ardoq_sync.canonical.ai_governance import sql_list
from ardoq_sync.canonical.redirects import REDIRECTS
from ardoq_sync.canonical.site_rotation_moves import (
    AT,
    NO_MOVE,
    RETAIN_AFTER,
    Member,
    Moved,
    Placed,
)
from ardoq_sync.utils.numbers import required_number

# The level of the moves a batch recorded for an application and the members they
# reached.
Told = Tuple[int, Set[Member]]
LEDGER_COLUMN_COMMENTS: Mapping[str, str] = {
    "placement_id": "The row: a digest of its batch, application, workload, site, zone and host.",
    "batch_id": "The sync run in which the placement or the rotation was observed.",
    "observed_at": "When that run started, in UTC.",
    "dog_tag_apm": "The application, by its APMnnnnn.",
    "app_enterprise_entity_id": "The Business Application entity of the application.",
    "workload_enterprise_entity_id": "The entity of the active workload.",
    "source_system": (
        "The source that said the workload is active, or for one kept where its own row of "
        "the run before placed it, the source of that row."
    ),
    "active_state": (
        "ACTIVE, or UNKNOWN for a workload whose state the run could not read, or that its "
        "source lists no more, and that was "
        "active in the run before: it keeps the source, site, zone and host of its own row "
        "of that run and confirms no soak."
    ),
    "site_id": "The region or datacenter the workload is active in.",
    "site_kind": "REGION when a cloud source supplied the state, DATACENTER otherwise.",
    "zone_id": (
        "The availability zone of a cloud workload, or the cluster of a VMware workload, "
        "as the source of its unit gives it. Empty for any other."
    ),
    "esxi_host_id": "The ESXi host of a VMware workload, by its ID. Empty for any other.",
    "esxi_host_name": "The ESXi host of a VMware workload, by its name. Empty for any other.",
    "stated_sites": (
        "Each source and site that gave a known state, active or not, for a workload of the "
        'application in the run, as {"sites": ["<source>|<site>", ...]}.'
    ),
    "reconciled_at": "When a merge last re-pointed the row to a surviving entity.",
    "original_workload_enterprise_entity_id": (
        "The entity of the workload when the row was written. A merge never re-points it, "
        "so a row of another entity is never the place a workload of unknown state keeps."
    ),
}

# The columns of a rotation row that the placement ledger does not share.
ROTATION_COLUMN_COMMENTS: Mapping[str, str] = {
    "rotation_id": (
        "The rotation: a digest of its application, kind, origin, destination and the earlier "
        "run it was told from, so a move is one row however many runs find it."
    ),
    "rotation_type": (
        "REGION_FAILOVER, DATACENTER_SWITCHOVER, ZONE_ROTATION or ESXI_HOST_ROTATION."
    ),
    "from_site": "The site the workloads of the application left, or stayed in for a zone or host.",
    "to_site": "The site they became active in.",
    "from_unit": "The zone or the host they left. Empty for a move between sites.",
    "to_unit": "The zone or the host they became active in. Empty for a move between sites.",
    "prior_batch_id": "The earlier run whose placement this one was compared with.",
    "active_workload_count": (
        "Workloads read active at the destination when the move was observed; one kept there "
        "while its state was unknown is not counted."
    ),
    "last_confirmed_at": (
        "The run that observed the move, then the last later run in which a workload of known "
        "state kept the destination active."
    ),
    "soak_duration_hours": (
        "Hours between the observation and the last confirmation. A run in which the "
        "application ran nowhere does not end it."
    ),
    "soak_batch_count": "The runs that observed the destination active, the first included.",
    "soak_frozen_at": "When the soak stopped growing. Empty while it may still grow.",
    "min_soak_hours": "The minimum soak that applied when the move was recorded.",
    "evidence_id": "The signed site_rotation envelope that recorded the move.",
    "evidence_sha256": "The SHA-256 digest of that envelope.",
    "soak_evidence_id": "The signed envelope that recorded the final soak.",
}
# A soak, as the envelope holds it once it is frozen.
SOAK_NAMES: Tuple[str, ...] = (
    "rotation_id",
    "dog_tag_apm",
    "observed_at",
    "last_confirmed_at",
    "soak_duration_hours",
    "soak_batch_count",
)
_SOAK_NOW = f"timestampdiff(SECOND, observed_at, {AT}) / 3600.0"
# Every rotation whose soak may still grow, with the soak the batch would make of
# it and whether the batch is later than its last confirmation.
OPEN_ROTATIONS = (
    "SELECT rotation_id, rotation_type, dog_tag_apm, to_site, to_unit, observed_at, "  # noqa: S608
    f"last_confirmed_at, soak_duration_hours, soak_batch_count, {_SOAK_NOW}, {AT}, "
    f"CASE WHEN last_confirmed_at < {AT} THEN 1 ELSE 0 END "
    "FROM IDENTIFIER(:rotations) WHERE soak_frozen_at IS NULL"
)
_LISTED = "array_contains(from_json(:{}, 'ARRAY<STRING>'), rotation_id)"
_HELD = f"{_LISTED.format('held')} AND last_confirmed_at < {AT}"
# A frozen row is never written again; a confirmation never moves a soak back. A
# soak the batch confirms and freezes is both, in one statement.
SOAK_FREEZE = (
    f"UPDATE IDENTIFIER(:rotations) SET soak_frozen_at = {AT}, "  # noqa: S608
    "soak_evidence_id = :evidence_id, "
    f"last_confirmed_at = CASE WHEN {_HELD} THEN {AT} ELSE last_confirmed_at END, "
    f"soak_duration_hours = CASE WHEN {_HELD} THEN {_SOAK_NOW} ELSE soak_duration_hours END, "
    f"soak_batch_count = CASE WHEN {_HELD} THEN soak_batch_count + 1 ELSE soak_batch_count END "
    f"WHERE soak_frozen_at IS NULL AND {_LISTED.format('ids')}"
)
SOAK_CONFIRM = (
    f"UPDATE IDENTIFIER(:rotations) SET last_confirmed_at = {AT}, "  # noqa: S608
    f"soak_duration_hours = {_SOAK_NOW}, soak_batch_count = soak_batch_count + 1 "
    f"WHERE soak_frozen_at IS NULL AND last_confirmed_at < {AT} AND {_LISTED.format('ids')}"
)


def _repoint(table: str, key: str, columns: Sequence[str]) -> str:
    joins = " ".join(
        f"LEFT JOIN ({REDIRECTS}) m{i} ON m{i}.retired_enterprise_id = f.{name}"
        for i, name in enumerate(columns)
    )
    return (
        f"MERGE INTO IDENTIFIER(:{table}) t USING (SELECT f.{key}, "  # noqa: S608
        + ", ".join(
            f"coalesce(m{i}.surviving_enterprise_id, f.{name}) AS {name}"
            for i, name in enumerate(columns)
        )
        + f" FROM IDENTIFIER(:{table}) f {joins} WHERE "
        + " OR ".join(f"m{i}.retired_enterprise_id IS NOT NULL" for i in range(len(columns)))
        + f") s ON t.{key} = s.{key} WHEN MATCHED THEN UPDATE SET "
        + ", ".join(f"{name} = s.{name}" for name in columns)
        + ", reconciled_at = CAST(:reconciled_at AS TIMESTAMP)"
    )


PLACEMENT_REPOINT = _repoint(
    "placement", "placement_id", ("app_enterprise_entity_id", "workload_enterprise_entity_id")
)
ROTATIONS_REPOINT = _repoint("rotations", "rotation_id", ("app_enterprise_entity_id",))
# Retention keeps what the compliance view counts days and soaks from while the
# application has a placement within it: its first placement, its newest move, its
# newest site rotation, each site rotation whose soak is longer than that of every
# later one, so the longest soak since any day is the one it was, and every soak
# that may still grow. An application with no placement within the retention
# before the batch goes whole, so one that returns starts a new baseline.
_SPAN = (
    "(SELECT dog_tag_apm, min(observed_at) AS first_at, max(observed_at) AS last_at "  # noqa: S608
    f"FROM IDENTIFIER(:placement) WHERE observed_at < {AT} GROUP BY dog_tag_apm)"
)
PLACEMENT_RETENTION = (
    "MERGE INTO IDENTIFIER(:placement) t USING (SELECT DISTINCT p.placement_id "  # noqa: S608
    f"FROM IDENTIFIER(:placement) p JOIN {_SPAN} s ON s.dog_tag_apm = p.dog_tag_apm "
    f"WHERE p.observed_at < {RETAIN_AFTER} "
    f"AND (p.observed_at > s.first_at OR s.last_at < {RETAIN_AFTER})) d "
    "ON t.placement_id = d.placement_id WHEN MATCHED THEN DELETE"
)
_SITE_MOVE = f"rotation_type IN ({sql_list(v.SITE_ROTATIONS)})"
# Of two rows at one time, the later named first, as the compliance view picks.
_ORDER = "ORDER BY observed_at DESC, rotation_type DESC, rotation_id DESC"
_BY_KIND = f"PARTITION BY dog_tag_apm, {_SITE_MOVE} {_ORDER}"
ROTATIONS_RETENTION = (
    "MERGE INTO IDENTIFIER(:rotations) t USING (SELECT r.rotation_id FROM (SELECT "  # noqa: S608
    f"rotation_id, dog_tag_apm, observed_at, soak_duration_hours, {_SITE_MOVE} AS site_move, "
    "soak_frozen_at IS NULL AS soaking, "
    f"row_number() OVER (PARTITION BY dog_tag_apm {_ORDER}) AS newest, "
    f"row_number() OVER ({_BY_KIND}) AS newest_of_kind, max(soak_duration_hours) "
    f"OVER ({_BY_KIND} ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING) AS later_soak "
    f"FROM IDENTIFIER(:rotations)) r LEFT JOIN {_SPAN} s ON s.dog_tag_apm = r.dog_tag_apm "
    f"WHERE r.observed_at < {RETAIN_AFTER} AND (coalesce(s.last_at < {RETAIN_AFTER}, true) "
    "OR (r.newest > 1 AND NOT r.soaking AND NOT (r.site_move AND (r.newest_of_kind = 1 "
    "OR r.soak_duration_hours > r.later_soak))))) d "
    "ON t.rotation_id = d.rotation_id WHEN MATCHED THEN DELETE"
)
# Whether the ledger holds the batch, and whether it holds a later one.
BATCH_STATE = (
    "SELECT coalesce(max(CASE WHEN batch_id = :run_id THEN 1 ELSE 0 END), 0), "  # noqa: S608
    f"coalesce(max(CASE WHEN observed_at > {AT} THEN 1 ELSE 0 END), 0) "
    "FROM IDENTIFIER(:placement)"
)
# The earlier batches placed since the last that Task 5 finished, oldest first: it
# logs a run once every stage of it is done.
PENDING = (
    "SELECT DISTINCT p.batch_id FROM IDENTIFIER(:placement) p "  # noqa: S608
    "LEFT JOIN IDENTIFIER(:log) l ON l.run_id = p.batch_id "
    f"WHERE p.observed_at < {AT} AND l.run_id IS NULL AND p.observed_at > coalesce(("
    "SELECT max(q.observed_at) FROM IDENTIFIER(:placement) q JOIN IDENTIFIER(:log) g "
    f"ON g.run_id = q.batch_id WHERE q.observed_at < {AT}), CAST('1970-01-01' AS TIMESTAMP)) "
    "ORDER BY p.batch_id"
)
# The rotations a batch may find again, and those of the batches it is told from. A
# move's ID names the batch it was told from, so one a batch finds again when it is
# reconciled again is already recorded.
RECORDED = (
    "SELECT rotation_id, batch_id, dog_tag_apm, rotation_type, from_site, from_unit, "  # noqa: S608
    "to_site, to_unit FROM IDENTIFIER(:rotations) WHERE batch_id >= :oldest_prior"
)
# Run once a batch is placed and before it is compared.
UPKEEP: Tuple[str, ...] = (
    PLACEMENT_REPOINT,
    ROTATIONS_REPOINT,
    PLACEMENT_RETENTION,
    ROTATIONS_RETENTION,
)


def destination(level: int, site: Any, unit: Any) -> Member:
    """The member of ``level`` at ``site`` and ``unit``."""
    return (str(site),) if level == 0 else (str(site), str(unit))


def moved_to(level: int, reached: AbstractSet[Member], cur: Placed, prev: Placed) -> Moved:
    """``level``, where the moves that reached ``reached`` took the application, and
    whether they were drains: their destinations, or after a drain every member it
    is still active in."""
    if reached <= prev.levels[level].keys():
        return level, frozenset(cur.levels[level]), True
    return level, frozenset(reached), False


def staged(
    level: int, rows: Sequence[Sequence[Any]], cur: Placed, prev: Placed
) -> FrozenSet[Member]:
    """The members of ``level`` a rotation recorded by ``prev``'s batch moved from,
    to a member the application is still active in: a drain of one of them is that
    rotation going on, as a staged failover's drain is. ``rows`` are rows of
    ``RECORDED`` for the application."""
    return frozenset(
        destination(level, row[4], row[5])
        for row in rows
        if str(row[1]) == prev.batch
        and v.ROTATION_LEVELS[str(row[3])] == level
        and destination(level, row[6], row[7]) in cur.levels[level]
    )


def told(rows: Sequence[Sequence[Any]], run_id: str) -> Dict[str, Told]:
    """The moves batch ``run_id`` recorded, by application, from ``RECORDED`` rows:
    their level and the members they reached. A batch moves an application at one
    level."""
    out: Dict[str, Told] = {}
    for row in rows:
        if str(row[1]) == run_id:
            level = v.ROTATION_LEVELS[str(row[3])]
            out.setdefault(str(row[2]), (level, set()))[1].add(destination(level, row[6], row[7]))
    return out


def recorded_moves(
    found: Mapping[str, Tuple[int, List[Dict[str, Any]]]],
    near: Mapping[str, Sequence[Sequence[Any]]],
    run_id: str,
    cur: Mapping[str, Placed],
    prev: Mapping[str, Placed],
) -> Tuple[Dict[str, Moved], List[Dict[str, Any]]]:
    """Where batch ``run_id`` moved each application, and the moves it has yet to
    write. ``found`` are the moves it finds now, by application with their level;
    ``near`` the rows of ``RECORDED``, by application.

    The rows of an application are written together, so one the batch recorded a
    move for has them all: finished again, the batch writes it no other, and the
    move it recorded stands, for its soaks too, whatever a merge or a change of
    source since makes of the placement, another other end, another level or no
    move at all."""
    done = told([row for rows in near.values() for row in rows], run_id)
    recorded = {str(row[0]) for rows in near.values() for row in rows}
    levels: Dict[str, Moved] = {}
    new: List[Dict[str, Any]] = []
    for dog_tag in sorted(set(found) | set(done)):
        now, before = cur.get(dog_tag), prev.get(dog_tag)
        if now is None or before is None:
            continue
        if dog_tag in done:
            levels[dog_tag] = moved_to(*done[dog_tag], now, before)
            continue
        level, rows = found[dog_tag]
        targets = [destination(level, row["to_site"], row["to_unit"]) for row in rows]
        levels[dog_tag] = moved_to(level, set(targets), now, before)
        going = staged(level, near.get(dog_tag, []), now, before)
        for row, target in zip(rows, targets, strict=True):
            origin = destination(level, row["from_site"], row["from_unit"])
            drain = target in before.levels[level]
            if row["rotation_id"] not in recorded and not (drain and origin in going):
                new.append(row)
    return levels, new


def parts(
    new: Sequence[Dict[str, Any]], frozen: Sequence[Dict[str, Any]], size: int
) -> List[Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]]:
    """The moves and the frozen soaks of a batch, split so that one envelope and one
    statement carry about ``size`` rows of each. The moves of an application are
    never split, so they are written together or not at all: an application with
    more than ``size`` has a part of its own."""
    packs: List[List[Dict[str, Any]]] = []
    for _, group in groupby(new, key=lambda row: str(row["dog_tag_apm"])):
        rows = list(group)
        if packs and len(packs[-1]) + len(rows) <= size:
            packs[-1].extend(rows)
        else:
            packs.append(rows)
    ends = [list(frozen[i : i + size]) for i in range(0, len(frozen), size)]
    return [
        (packs[i] if i < len(packs) else [], ends[i] if i < len(ends) else [])
        for i in range(max(len(packs), len(ends)))
    ]


def soaks(
    open_rows: Sequence[Sequence[Any]], cur: Mapping[str, Placed], moved: Mapping[str, Moved]
) -> Tuple[List[Dict[str, Any]], List[str], List[str]]:
    """The soaks a batch freezes, with their final figures; the rotations it
    confirms; and those of the frozen it confirms first. ``open_rows`` are the rows
    of ``OPEN_ROTATIONS``; ``moved`` is where each application moved in the batch.

    A batch in which the application runs nowhere does nothing to its soaks. A
    soak is superseded by a move at a higher level, or at its own level to a
    destination other than its own: a drain moves to every member that remains, so
    at any level it supersedes no soak whose destination is still active. A
    soak that is not superseded is confirmed while a workload of known state keeps
    its destination active, left while only workloads of unknown state do or while
    the sources give no state at its site, and frozen once they see it is not
    active. A superseded soak is frozen, after the batch confirms it if a workload
    of known state keeps its destination active."""
    frozen: List[Dict[str, Any]] = []
    confirmed: List[str] = []
    held: List[str] = []
    for row in open_rows:
        rotation, kind, dog_tag, site, unit, at, last, hours, count, now_hours, now, due = row
        app = cur.get(str(dog_tag))
        if not int(due) or app is None:
            continue
        level = v.ROTATION_LEVELS[str(kind)]
        reached = destination(level, site, unit)
        active = reached in app.levels[level]
        sure = app.sure[level].get(reached, 0) > 0
        at_level, targets, drain = moved.get(str(dog_tag), (NO_MOVE, frozenset[Member](), False))
        superseded = (at_level < level and not (drain and active)) or (
            at_level == level and reached not in targets
        )
        if active and not superseded:
            if sure:
                confirmed.append(str(rotation))
            continue
        if not (superseded or str(site) in {stated for _, stated in app.stated}):
            continue
        if sure:
            held.append(str(rotation))
        final = (now, now_hours, int(count) + 1) if sure else (last, hours, int(count))
        figures = (
            str(rotation),
            str(dog_tag),
            str(at),
            str(final[0]),
            required_number(final[1], "soak hours"),
            final[2],
        )
        frozen.append(dict(zip(SOAK_NAMES, figures, strict=True)))
    return frozen, confirmed, held
