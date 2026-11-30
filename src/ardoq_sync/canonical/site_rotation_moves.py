"""How an application's placement is read and its moves told (ADR 0033).

An application's placement in a batch is three sets, each member with the
workloads it holds: its sites, its zones by site and its ESXi hosts by site. The
statements here read those sets, from the current entities for the batch being
placed and from the ledger for an earlier one. The functions tell the moves
between two placements and what a batch does to the soak of an earlier move; they
read and write nothing. A move is a change of one of the sets, and only of the
first that changed: a site move says nothing new about the zones under it.

Statement text is built only from constants; every value is a named parameter.
"""

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple

from ardoq_sync.canonical import site_rotation_views as v
from ardoq_sync.canonical.ai_governance import sql_list
from ardoq_sync.canonical.layout import ACTIVE
from ardoq_sync.csdm import BUSINESS_APPLICATION

PLACEMENT_NAMES: Tuple[str, ...] = (
    "placement_id",
    "batch_id",
    "observed_at",
    "dog_tag_apm",
    "app_enterprise_entity_id",
    "workload_enterprise_entity_id",
    "source_system",
    "site_id",
    "site_kind",
    "zone_id",
    "esxi_host_id",
    "esxi_host_name",
    "reconciled_at",
)

# A move, as the envelope holds it and as its row is inserted from it.
MOVE_NAMES: Tuple[str, ...] = (
    "rotation_id",
    "rotation_type",
    "dog_tag_apm",
    "app_enterprise_entity_id",
    "from_site",
    "to_site",
    "from_unit",
    "to_unit",
    "site_kind",
    "prior_batch_id",
    "active_workload_count",
    "min_soak_hours",
)
# A soak, as the envelope holds it once it is frozen.
SOAK_NAMES: Tuple[str, ...] = (
    "rotation_id",
    "dog_tag_apm",
    "observed_at",
    "last_confirmed_at",
    "soak_duration_hours",
    "soak_batch_count",
)
NO_MOVE = len(v.ROTATION_LEVELS)

LEDGER_COLUMN_COMMENTS: Mapping[str, str] = {
    "placement_id": "The row: a digest of its batch, application, workload, site, zone and host.",
    "batch_id": "The sync run in which the placement or the rotation was observed.",
    "observed_at": "When that run started, in UTC.",
    "dog_tag_apm": "The application, by its APMnnnnn.",
    "app_enterprise_entity_id": "The Business Application entity of the application.",
    "workload_enterprise_entity_id": "The entity of the active workload.",
    "source_system": "The source that said the workload is active.",
    "site_id": "The region or datacenter the workload is active in.",
    "site_kind": "REGION when a cloud source supplied the state, DATACENTER otherwise.",
    "zone_id": "The availability zone, or the cluster of a VMware workload. Empty without one.",
    "esxi_host_id": "The ESXi host of a VMware workload, by its ID. Empty for any other.",
    "esxi_host_name": "The ESXi host of a VMware workload, by its name. Empty for any other.",
    "reconciled_at": "When a merge last re-pointed the row to a surviving entity.",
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
    "active_workload_count": "Active workloads at the destination when the move was observed.",
    "last_confirmed_at": "The last run that still found the destination active.",
    "soak_duration_hours": (
        "Hours between the observation and the last confirmation: a lower bound of how long "
        "the application ran at the destination."
    ),
    "soak_batch_count": "The runs that observed the destination active, the first included.",
    "soak_frozen_at": "When the soak stopped growing. Empty while it may still grow.",
    "min_soak_hours": "The minimum soak that applied when the move was recorded.",
    "evidence_id": "The signed site_rotation envelope that recorded the move.",
    "evidence_sha256": "The SHA-256 digest of that envelope.",
    "soak_evidence_id": "The signed envelope that recorded the final soak.",
}

AT = "CAST(:observed_at AS TIMESTAMP)"
_SOURCE = f"w._attr_provenance['{v.ACTIVE_STATE}']"
_SLASH = f"instr(w.{v.HOSTING_UNIT}, '/')"
# A VMware unit is "<cluster>/<host> (<host id>)", or the host alone.
_HOST = (
    f"CASE WHEN {_SLASH} > 0 THEN substr(w.{v.HOSTING_UNIT}, {_SLASH} + 1) "
    f"ELSE w.{v.HOSTING_UNIT} END"
)
_HOST_PATTERN = "^(.*) [(]([^()]*)[)]$"
_PLACED: Mapping[str, str] = {
    "batch_id": ":run_id",
    "observed_at": AT,
    "dog_tag_apm": "w.dog_tag_apm",
    "app_enterprise_entity_id": "a.app_enterprise_entity_id",
    "workload_enterprise_entity_id": "w.enterprise_entity_id",
    "source_system": _SOURCE,
    "site_id": f"w.{v.HOSTING_SITE}",
    "site_kind": (
        f"CASE WHEN {_SOURCE} IN ({sql_list(v.REGION_SOURCES)}) "
        f"THEN '{v.REGION}' ELSE '{v.DATACENTER}' END"
    ),
    "zone_id": (
        f"CASE WHEN {_SOURCE} <> '{v.HOST_SOURCE}' THEN w.{v.HOSTING_UNIT} "
        f"WHEN {_SLASH} > 0 THEN substr(w.{v.HOSTING_UNIT}, 1, {_SLASH} - 1) END"
    ),
    "esxi_host_id": (
        f"CASE WHEN {_SOURCE} = '{v.HOST_SOURCE}' "
        f"THEN nullif(regexp_extract({_HOST}, '{_HOST_PATTERN}', 2), '') END"
    ),
    "esxi_host_name": (
        f"CASE WHEN {_SOURCE} = '{v.HOST_SOURCE}' "
        f"THEN nullif(regexp_extract({_HOST}, '{_HOST_PATTERN}', 1), '') END"
    ),
    "reconciled_at": "CAST(NULL AS TIMESTAMP)",
}
_APPLICATIONS = v.applications("IDENTIFIER(:canonical)")
# The current, active workloads of each application: never the application itself.
_WORKLOADS = (
    "SELECT "  # noqa: S608
    + ", ".join(f"{_PLACED[name]} AS {name}" for name in PLACEMENT_NAMES[1:])
    + f" FROM IDENTIFIER(:canonical) w JOIN ({_APPLICATIONS}) a "
    "ON a.dog_tag_apm = w.dog_tag_apm "
    f"WHERE w.record_status = '{ACTIVE}' AND w.{v.ACTIVE_STATE} = '{ACTIVE}' "
    f"AND w.{v.HOSTING_SITE} IS NOT NULL AND NOT (w.csdm_class <=> '{BUSINESS_APPLICATION}')"
)
_PLACEMENT_ID = (
    "sha2(concat_ws('|', p.batch_id, p.dog_tag_apm, p.workload_enterprise_entity_id, p.site_id, "
    "coalesce(p.zone_id, ''), coalesce(p.esxi_host_id, '')), 256)"
)
# A batch is appended once.
PLACEMENT_APPEND = (
    f"INSERT INTO IDENTIFIER(:placement) ({', '.join(PLACEMENT_NAMES)}) "  # noqa: S608
    f"SELECT {_PLACEMENT_ID}, p.* FROM ({_WORKLOADS}) p "
    "WHERE NOT EXISTS (SELECT 1 FROM IDENTIFIER(:placement) seen WHERE seen.batch_id = :run_id)"
)
# Whether the ledger holds the batch, and whether it holds a later one.
BATCH_STATE = (
    "SELECT coalesce(max(CASE WHEN batch_id = :run_id THEN 1 ELSE 0 END), 0), "  # noqa: S608
    f"coalesce(max(CASE WHEN observed_at > {AT} THEN 1 ELSE 0 END), 0) "
    "FROM IDENTIFIER(:placement)"
)


def _sets(source: str, where: str = "") -> str:
    """The active sets of each application among the rows of ``source``."""
    return (
        "SELECT p.dog_tag_apm, min(p.app_enterprise_entity_id), max(p.batch_id), p.site_id, "  # noqa: S608
        "min(p.site_kind), p.zone_id, p.esxi_host_id, "
        f"count(DISTINCT p.workload_enterprise_entity_id) FROM {source} p {where} "
        "GROUP BY p.dog_tag_apm, p.site_id, p.zone_id, p.esxi_host_id"
    )


SETS_NOW = _sets(f"({_WORKLOADS})")
SETS_OF_BATCH = _sets("IDENTIFIER(:placement)", "WHERE p.batch_id = :run_id")
_RETAIN_AFTER = "CAST(:rotation_retain_after AS TIMESTAMP)"
# The sets of each application in the last earlier batch that holds it. Retention
# runs first, so an application back after longer than it starts a new baseline.
SETS_BEFORE = _sets(
    "IDENTIFIER(:placement)",
    "JOIN (SELECT dog_tag_apm, max(observed_at) AS observed_at "  # noqa: S608
    f"FROM IDENTIFIER(:placement) WHERE observed_at < {AT} AND observed_at >= {_RETAIN_AFTER} "
    "GROUP BY dog_tag_apm) l ON l.dog_tag_apm = p.dog_tag_apm AND l.observed_at = p.observed_at",
)
# A move's ID names the batch it was told from, so one found again by a later batch,
# after a batch that wrote it failed before its placement, is already recorded.
RECORDED = "SELECT rotation_id FROM IDENTIFIER(:rotations) WHERE prior_batch_id >= :oldest_prior"  # noqa: S608
# Retention keeps what the compliance view counts days from while the application
# has a placement within it: its first placement, its newest site rotation and its
# newest move. An application with none within the retention goes whole.
_SPAN = (
    "(SELECT dog_tag_apm, min(observed_at) AS first_at, max(observed_at) AS last_at "
    "FROM IDENTIFIER(:placement) GROUP BY dog_tag_apm)"
)
PLACEMENT_RETENTION = (
    "MERGE INTO IDENTIFIER(:placement) t USING (SELECT DISTINCT p.placement_id "  # noqa: S608
    f"FROM IDENTIFIER(:placement) p JOIN {_SPAN} s ON s.dog_tag_apm = p.dog_tag_apm "
    f"WHERE p.observed_at < {_RETAIN_AFTER} "
    f"AND (p.observed_at > s.first_at OR s.last_at < {_RETAIN_AFTER})) d "
    "ON t.placement_id = d.placement_id WHEN MATCHED THEN DELETE"
)
_SITE_MOVE = f"rotation_type IN ({sql_list(v.SITE_ROTATIONS)})"
_NEWEST = (
    "row_number() OVER (PARTITION BY dog_tag_apm{} ORDER BY observed_at DESC, rotation_id DESC)"
)
ROTATIONS_RETENTION = (
    "MERGE INTO IDENTIFIER(:rotations) t USING (SELECT r.rotation_id FROM (SELECT "  # noqa: S608
    f"rotation_id, dog_tag_apm, observed_at, {_SITE_MOVE} AS site_move, "
    f"{_NEWEST.format('')} AS newest, {_NEWEST.format(', ' + _SITE_MOVE)} AS newest_of_kind "
    f"FROM IDENTIFIER(:rotations)) r LEFT JOIN {_SPAN} s ON s.dog_tag_apm = r.dog_tag_apm "
    f"WHERE r.observed_at < {_RETAIN_AFTER} AND (coalesce(s.last_at < {_RETAIN_AFTER}, true) "
    "OR (r.newest > 1 AND NOT (r.site_move AND r.newest_of_kind = 1)))) d "
    "ON t.rotation_id = d.rotation_id WHEN MATCHED THEN DELETE"
)
DECLARED_SOAK = (
    f"SELECT dog_tag_apm, min_soak_hours FROM ({_APPLICATIONS}) a "  # noqa: S608
    "WHERE min_soak_hours IS NOT NULL"
)

Member = Tuple[str, ...]
# The level an application moved at in a batch, and the destinations of that level.
Moved = Tuple[int, FrozenSet[Member]]


@dataclass
class Placed:
    """Where one application is active in one batch: its sites, its zones by site
    and its hosts by site, each with the workloads it holds."""

    entity: Optional[str] = None
    batch: str = ""
    levels: Tuple[Dict[Member, int], ...] = field(default_factory=lambda: ({}, {}, {}))
    kinds: Dict[str, str] = field(default_factory=lambda: {})


def placed(rows: Sequence[Sequence[Any]]) -> Dict[str, Placed]:
    """The applications of ``SETS_OF_BATCH`` or ``SETS_BEFORE`` rows."""
    out: Dict[str, Placed] = {}
    for dog_tag, entity, batch, site, kind, zone, host, workloads in rows:
        app = out.setdefault(str(dog_tag), Placed())
        app.entity = app.entity or (None if entity is None else str(entity))
        app.batch = max(app.batch, str(batch))
        app.kinds.setdefault(str(site), str(kind))
        members = ((str(site),), (str(site), zone), (str(site), host))
        for level, member in zip(app.levels, members, strict=True):
            if member[-1] is not None:
                key = tuple(map(str, member))
                level[key] = level.get(key, 0) + int(workloads)
    return out


def _most(members: Mapping[Member, int]) -> Member:
    return min(members, key=lambda member: (-members[member], member))


def changes(cur: Mapping[Member, int], prev: Mapping[Member, int]) -> List[Tuple[Member, Member]]:
    """The moves between two sets, as (from, to). A new member is a move to it, from
    the member that left with the most workloads, else from the earlier member with
    the most. With no new member, each that left is a move to the one with the most
    that remains. Either set empty is no move: there is nothing to compare."""
    if not cur or not prev:
        return []
    gone = {member: count for member, count in prev.items() if member not in cur}
    new = sorted(member for member in cur if member not in prev)
    if new:
        origin = _most(gone or prev)
        return [(origin, member) for member in new]
    return [(member, _most(cur)) for member in sorted(gone)]


def moves(
    dog_tag: str, cur: Placed, prev: Placed, min_soak_hours: int
) -> Tuple[Optional[int], List[Dict[str, Any]]]:
    """The first level at which ``cur`` differs from ``prev``, and its moves. A move
    is identified by what moved and the batch it was told from, not by the batch
    that found it."""
    for level, (now, before) in enumerate(zip(cur.levels, prev.levels, strict=True)):
        found = changes(now, before)
        if not found:
            continue
        out: List[Dict[str, Any]] = []
        for origin, target in found:
            kind = cur.kinds.get(target[0], v.DATACENTER)
            site_move = v.REGION_FAILOVER if kind == v.REGION else v.DATACENTER_SWITCHOVER
            rotation = (site_move, v.ZONE_ROTATION, v.ESXI_HOST_ROTATION)[level]
            units = (origin[1], target[1]) if level else (None, None)
            identity = (dog_tag, rotation, origin[0], units[0], target[0], units[1], prev.batch)
            digest = hashlib.sha256(json.dumps(identity).encode("utf-8")).hexdigest()
            where = (origin[0], target[0], *units, kind, prev.batch, now[target])
            values = (digest, rotation, dog_tag, cur.entity, *where, min_soak_hours)
            out.append(dict(zip(MOVE_NAMES, values, strict=True)))
        return level, out
    return None, []


def moved_to(level: int, rows: Sequence[Mapping[str, Any]]) -> Moved:
    """``level`` and the destinations of the moves ``rows`` hold."""
    if level == 0:
        return level, frozenset((str(row["to_site"]),) for row in rows)
    return level, frozenset((str(row["to_site"]), str(row["to_unit"])) for row in rows)


def soaks(
    open_rows: Sequence[Sequence[Any]], cur: Mapping[str, Placed], moved: Mapping[str, Moved]
) -> Tuple[List[Dict[str, Any]], List[str]]:
    """The soaks a batch freezes, with their final figures, and the rotations it
    confirms. ``open_rows`` are the rows not yet frozen that the batch is later
    than; ``moved`` is where each application newly moved in the batch. A soak is
    confirmed while its destination is still active and no move of its level or a
    higher one was recorded, other than another move to that same destination (a
    staged failover drains the origin after the destination took over); otherwise
    it is frozen."""
    frozen: List[Dict[str, Any]] = []
    confirmed: List[str] = []
    for rotation, kind, dog_tag, site, unit, at, last, hours, count in open_rows:
        level = v.ROTATION_LEVELS[str(kind)]
        member = (str(site),) if level == 0 else (str(site), str(unit))
        app = cur.get(str(dog_tag))
        active = app is not None and member in app.levels[level]
        at_level, targets = moved.get(str(dog_tag), (NO_MOVE, frozenset[Member]()))
        if active and (at_level > level or (at_level == level and member in targets)):
            confirmed.append(str(rotation))
            continue
        final = (str(rotation), str(dog_tag), str(at), str(last), float(hours), int(count))
        frozen.append(dict(zip(SOAK_NAMES, final, strict=True)))
    return frozen, confirmed
