"""How an application's placement is read and its moves told (ADR 0033).

An application's placement in a batch is three sets, each member with the
workloads it holds: its sites, its zones by site and its ESXi hosts by site; with
each source and site that gave a known state, active or not, for any of its
workloads. A workload whose state the batch could not read keeps the site, zone
and host of its own row in the ledger's newest earlier batch, where it was active,
for that batch only, so an unknown state is no move; one that has a row there a
merge re-pointed, or none of its own, keeps none. A change of the source that
reads a workload, which a merge or a source connected or lost brings about, is no
move either: a workload is carried from one batch to the other only as the same
source read it, and one the other batch holds as another source read it is no
reason a member was reached or left. The statements here append a batch's
placement to the ledger and read it back, for the batch and for the last earlier
one that held the application. The functions tell the moves between two
placements; they read and write nothing.

A move is a change of one of the sets, and only of the first that changed: a site
move says nothing new about the zones under it. A change that only the reach of
the sources explains is none: a member is reached when one of its workloads was
active before, or a source of its workloads gave a state at its site in the earlier
batch; it is left when one of its workloads is active now, or a source of its
workloads still gives a state there. A source's state counts only for a member
that holds a workload the other batch holds as no other source read it. A member
no source reached is a destination only when every earlier member was left.

Statement text is built only from constants; every value is a named parameter.
"""

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Sequence, Set, Tuple, cast

from ardoq_sync.canonical import site_rotation_views as v
from ardoq_sync.canonical.ai_governance import sql_list
from ardoq_sync.canonical.layout import ACTIVE
from ardoq_sync.canonical.redirects import REDIRECTS
from ardoq_sync.csdm import BUSINESS_APPLICATION, UNKNOWN

PLACEMENT_NAMES: Tuple[str, ...] = (
    "placement_id",
    "batch_id",
    "observed_at",
    "dog_tag_apm",
    "app_enterprise_entity_id",
    "workload_enterprise_entity_id",
    "source_system",
    "active_state",
    "site_id",
    "site_kind",
    "zone_id",
    "esxi_host_id",
    "esxi_host_name",
    "stated_sites",
    "reconciled_at",
    "original_workload_enterprise_entity_id",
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
NO_MOVE = len(v.ROTATION_LEVELS)

LEDGER_COLUMN_COMMENTS: Mapping[str, str] = {
    "placement_id": "The row: a digest of its batch, application, workload, site, zone and host.",
    "batch_id": "The sync run in which the placement or the rotation was observed.",
    "observed_at": "When that run started, in UTC.",
    "dog_tag_apm": "The application, by its APMnnnnn.",
    "app_enterprise_entity_id": "The Business Application entity of the application.",
    "workload_enterprise_entity_id": "The entity of the active workload.",
    "source_system": "The source that said the workload is active.",
    "active_state": (
        "ACTIVE, or UNKNOWN for a workload whose state the run could not read and that was "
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

AT = "CAST(:observed_at AS TIMESTAMP)"


def _source(alias: str, attribute: str = v.ACTIVE_STATE) -> str:
    return f"{alias}._attr_provenance['{attribute}']"


_SOURCE = _source("w")
# The zone and the host are read from the unit only as the source of the unit gives
# it: a rack or a host name another source supplied is no zone.
_UNIT = _source("w", v.HOSTING_UNIT)
_SLASH = f"instr(w.{v.HOSTING_UNIT}, '/')"
# A VMware unit is "<cluster>/<host> (<host id>)", or the host alone.
_HOST = (
    f"CASE WHEN {_SLASH} > 0 THEN substr(w.{v.HOSTING_UNIT}, {_SLASH} + 1) "
    f"ELSE w.{v.HOSTING_UNIT} END"
)
_HOST_PATTERN = "^(.*) [(]([^()]*)[)]$"
_NOW: Mapping[str, str] = {
    "batch_id": ":run_id",
    "observed_at": AT,
    "dog_tag_apm": "w.dog_tag_apm",
    "app_enterprise_entity_id": "a.app_enterprise_entity_id",
    "workload_enterprise_entity_id": "w.enterprise_entity_id",
    "source_system": _SOURCE,
    "active_state": f"w.{v.ACTIVE_STATE}",
    "site_id": f"w.{v.HOSTING_SITE}",
    "site_kind": (
        f"CASE WHEN {_SOURCE} IN ({sql_list(v.REGION_SOURCES)}) "
        f"THEN '{v.REGION}' ELSE '{v.DATACENTER}' END"
    ),
    # A machine of Ansible, IBM ACE or the CMDB is no zone: one added or replaced
    # is not a move.
    "zone_id": (
        f"CASE WHEN {_UNIT} IN ({sql_list(v.REGION_SOURCES)}) THEN w.{v.HOSTING_UNIT} "
        f"WHEN {_UNIT} = '{v.HOST_SOURCE}' AND {_SLASH} > 0 "
        f"THEN substr(w.{v.HOSTING_UNIT}, 1, {_SLASH} - 1) END"
    ),
    "esxi_host_id": (
        f"CASE WHEN {_UNIT} = '{v.HOST_SOURCE}' "
        f"THEN nullif(regexp_extract({_HOST}, '{_HOST_PATTERN}', 2), '') END"
    ),
    "esxi_host_name": (
        f"CASE WHEN {_UNIT} = '{v.HOST_SOURCE}' "
        f"THEN nullif(regexp_extract({_HOST}, '{_HOST_PATTERN}', 1), '') END"
    ),
    "stated_sites": """coalesce(c.stated_sites, '{"sites": []}')""",
    "reconciled_at": "CAST(NULL AS TIMESTAMP)",
    "original_workload_enterprise_entity_id": "w.enterprise_entity_id",
}
# Where a workload whose state is unknown is placed: where it was held.
_HELD_PLACE = ("source_system", "site_id", "site_kind", "zone_id", "esxi_host_id", "esxi_host_name")
_PLACED: Mapping[str, str] = {
    name: f"CASE WHEN w.{v.ACTIVE_STATE} = '{UNKNOWN}' THEN k.{name} ELSE {held} END"
    if name in _HELD_PLACE
    else held
    for name, held in _NOW.items()
}
_APPLICATIONS = v.applications("IDENTIFIER(:canonical)")
_WORKLOAD = (
    f"record_status = '{ACTIVE}' AND {{0}}.{v.HOSTING_SITE} IS NOT NULL "
    f"AND NOT ({{0}}.csdm_class <=> '{BUSINESS_APPLICATION}')"
)
# What the batch could see of each application: the sources and sites of its
# workloads with a known state.
_STATED = (
    "SELECT s.dog_tag_apm, to_json(named_struct('sites', array_sort(collect_set("  # noqa: S608
    f"concat_ws('|', coalesce({_source('s')}, ''), s.{v.HOSTING_SITE}))))) AS stated_sites "
    f"FROM IDENTIFIER(:canonical) s WHERE s.{_WORKLOAD.format('s')} "
    f"AND s.{v.ACTIVE_STATE} <> '{UNKNOWN}' AND s.dog_tag_apm IS NOT NULL GROUP BY s.dog_tag_apm"
)
RETAIN_AFTER = "CAST(:rotation_retain_after AS TIMESTAMP)"
# The rows of the last earlier batch that holds each application, within the
# retention, so an application back after longer than it starts a new baseline.
_BEFORE = (
    "SELECT b.* FROM IDENTIFIER(:placement) b JOIN (SELECT dog_tag_apm, "  # noqa: S608
    f"max(observed_at) AS observed_at FROM IDENTIFIER(:placement) WHERE observed_at < {AT} "
    f"AND observed_at >= {RETAIN_AFTER} GROUP BY dog_tag_apm) l "
    "ON l.dog_tag_apm = b.dog_tag_apm AND l.observed_at = b.observed_at"
)
# The workloads each application held active in that batch, when it is the newest
# the ledger holds, as the entities they are now: each that had one row there, its
# own, which no merge re-pointed and which names no entity a merge retired since.
_SURVIVOR = "coalesce(kr.surviving_enterprise_id, kb.workload_enterprise_entity_id)"
_HELD_BEFORE = (
    f"SELECT h.* FROM (SELECT kb.dog_tag_apm, {_SURVIVOR} AS workload, "  # noqa: S608
    + ", ".join(f"kb.{name}" for name in _HELD_PLACE)
    + f", count(1) OVER (PARTITION BY kb.dog_tag_apm, {_SURVIVOR}) AS n, "  # noqa: S608
    f"kb.original_workload_enterprise_entity_id <=> {_SURVIVOR} AS own "
    f"FROM ({_BEFORE}) kb LEFT JOIN ({REDIRECTS}) kr "
    "ON kr.retired_enterprise_id = kb.workload_enterprise_entity_id "
    f"WHERE kb.active_state = '{ACTIVE}' AND kb.observed_at = (SELECT max(observed_at) "
    f"FROM IDENTIFIER(:placement) WHERE observed_at < {AT})) h WHERE h.n = 1 AND h.own"
)
# The current, active workloads of each application, and those whose state is not
# known that it held active in that batch, where it held them: never the
# application itself.
_WORKLOADS = (
    "SELECT "  # noqa: S608
    + ", ".join(f"{_PLACED[name]} AS {name}" for name in PLACEMENT_NAMES[1:])
    + f" FROM IDENTIFIER(:canonical) w JOIN ({_APPLICATIONS}) a "
    f"ON a.dog_tag_apm = w.dog_tag_apm LEFT JOIN ({_STATED}) c "
    f"ON c.dog_tag_apm = w.dog_tag_apm LEFT JOIN ({_HELD_BEFORE}) k "
    "ON k.dog_tag_apm = w.dog_tag_apm AND k.workload = w.enterprise_entity_id "
    f"WHERE w.{_WORKLOAD.format('w')} AND (w.{v.ACTIVE_STATE} = '{ACTIVE}' "
    f"OR (w.{v.ACTIVE_STATE} = '{UNKNOWN}' AND k.workload IS NOT NULL))"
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
_OF_BATCH = "SELECT b.* FROM IDENTIFIER(:placement) b WHERE b.batch_id = :run_id"  # noqa: S608


def _sets(rows: str, other: str) -> str:
    """The active sets of each application among ``rows``, each member with its
    workloads, those of them ``other`` also holds as the same source read them,
    those whose state is known, those ``other`` holds as no other source read them,
    and the sources that placed them."""
    same = "q.s <=> p.source_system"
    return (
        "SELECT p.dog_tag_apm, min(p.app_enterprise_entity_id), max(p.batch_id), p.site_id, "  # noqa: S608
        "min(p.site_kind), p.zone_id, p.esxi_host_id, p.source_system, "
        "count(DISTINCT p.workload_enterprise_entity_id), "
        f"count(DISTINCT CASE WHEN {same} THEN q.w END), "
        f"count(DISTINCT CASE WHEN p.active_state = '{ACTIVE}' "
        "THEN p.workload_enterprise_entity_id END), "
        "count(DISTINCT p.workload_enterprise_entity_id) - "
        f"count(DISTINCT CASE WHEN NOT ({same}) THEN q.w END), max(p.stated_sites) "
        f"FROM ({rows}) p LEFT JOIN (SELECT DISTINCT dog_tag_apm, workload_enterprise_entity_id "
        f"AS w, source_system AS s FROM ({other}) o) q ON q.dog_tag_apm = p.dog_tag_apm "
        "AND q.w = p.workload_enterprise_entity_id "
        "GROUP BY p.dog_tag_apm, p.site_id, p.zone_id, p.esxi_host_id, p.source_system"
    )


SETS_OF_BATCH = _sets(_OF_BATCH, _BEFORE)
SETS_BEFORE = _sets(_BEFORE, _OF_BATCH)
DECLARED_SOAK = (
    f"SELECT dog_tag_apm, min_soak_hours FROM ({_APPLICATIONS}) a "  # noqa: S608
    "WHERE min_soak_hours IS NOT NULL"
)

Member = Tuple[str, ...]
# The level an application moved at in a batch, the destinations of that level, and
# whether the moves were drains.
Moved = Tuple[int, FrozenSet[Member], bool]
Levels = Tuple[Dict[Member, int], ...]


def _levels() -> Levels:
    return ({}, {}, {})


@dataclass
class Placed:
    """Where one application is active in one batch: its sites, its zones by site
    and its hosts by site, each with the workloads it holds, those of them the other
    batch compared also held as the same source read them, those whose state is
    known, those it holds as no other source read them, and the sources that placed
    them; and each source and site that gave a known state for any of its
    workloads."""

    entity: Optional[str] = None
    batch: str = ""
    levels: Levels = field(default_factory=_levels)
    carried: Levels = field(default_factory=_levels)
    sure: Levels = field(default_factory=_levels)
    clean: Levels = field(default_factory=_levels)
    sources: Tuple[Dict[Member, Set[str]], ...] = field(default_factory=lambda: ({}, {}, {}))
    kinds: Dict[str, str] = field(default_factory=lambda: {})
    stated: FrozenSet[Tuple[str, str]] = frozenset()


def _stated(value: Any) -> FrozenSet[Tuple[str, str]]:
    """The (source, site) pairs of a ``stated_sites`` value. A source's name holds no
    bar, so the first one ends it."""
    try:
        pairs: object = json.loads(str(value))["sites"]
    except (ValueError, TypeError, KeyError):
        return frozenset()
    listed: List[object] = list(cast(List[object], pairs)) if isinstance(pairs, list) else []
    return frozenset((source, site) for source, _, site in (str(p).partition("|") for p in listed))


def placed(rows: Sequence[Sequence[Any]]) -> Dict[str, Placed]:
    """The applications of ``SETS_OF_BATCH`` or ``SETS_BEFORE`` rows."""
    out: Dict[str, Placed] = {}
    for dog_tag, entity, batch, site, kind, zone, host, source, *counts, stated in rows:
        app = out.setdefault(str(dog_tag), Placed())
        app.entity = app.entity or (None if entity is None else str(entity))
        app.batch = max(app.batch, str(batch))
        # A site a cloud source places is a region, whichever row comes first.
        if app.kinds.get(str(site)) != v.REGION:
            app.kinds[str(site)] = str(kind)
        app.stated = app.stated or _stated(stated)
        members = ((str(site),), (str(site), zone), (str(site), host))
        for level, member in enumerate(members):
            if member[-1] is not None:
                key = tuple(map(str, member))
                for into, number in zip(
                    (app.levels, app.carried, app.sure, app.clean), counts, strict=True
                ):
                    into[level][key] = into[level].get(key, 0) + int(number)
                app.sources[level].setdefault(key, set()).add(str(source))
    return out


def _most(members: Mapping[Member, int]) -> Member:
    return min(members, key=lambda member: (-members[member], member))


def _seen(app: Placed, level: int, member: Member, other: Placed) -> bool:
    """Whether the move of ``member`` is more than a change in what the sources reach
    or in which source reads a workload: a workload ``app`` has there is active in
    ``other`` too as the same source read it, or one ``other`` holds as no other
    source read it is there and a source of them gave a state at its site in
    ``other``."""
    sources = app.sources[level].get(member, set[str]())
    return app.carried[level].get(member, 0) > 0 or (
        app.clean[level].get(member, 0) > 0
        and any((source, member[0]) in other.stated for source in sources)
    )


def changes(cur: Placed, prev: Placed, level: int) -> List[Tuple[Member, Member]]:
    """The moves between the sets of ``level``, as (from, to). Below the sites, only
    the sites active in both are compared. A member that left counts when it is
    seen to (``_seen``); a new member counts when it is seen to, or when every
    earlier member left and one that left counts. A new member is a move to it, from
    the member that left with the most workloads, else from the earlier member with
    the most. With no new member, each that left is a move to the earlier member with
    the most that remains. Either set empty is no move: there is nothing to compare."""
    shared = {member[0] for member in cur.levels[0]} & {member[0] for member in prev.levels[0]}
    now, before = (
        {member: n for member, n in app.levels[level].items() if not level or member[0] in shared}
        for app in (cur, prev)
    )
    if not now or not before:
        return []
    gone = {m: n for m, n in before.items() if m not in now and _seen(prev, level, m, cur)}
    kept = {m: n for m, n in now.items() if m in before}
    new = sorted(
        m
        for m in now
        if m not in before and (_seen(cur, level, m, prev) or bool(gone and not kept))
    )
    if new:
        origin = _most(gone or before)
        return [(origin, member) for member in new]
    return [(member, _most(kept)) for member in sorted(gone)]


def moves(
    dog_tag: str, cur: Placed, prev: Placed, min_soak_hours: int
) -> Tuple[Optional[int], List[Dict[str, Any]]]:
    """The first level at which ``cur`` differs from ``prev``, and its moves. A move
    is identified by what moved and the batch it was told from, not by the batch
    that found it."""
    for level in range(len(cur.levels)):
        found = changes(cur, prev, level)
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
            count = cur.levels[level][target]
            where = (origin[0], target[0], *units, kind, prev.batch, count)
            values = (digest, rotation, dog_tag, cur.entity, *where, min_soak_hours)
            out.append(dict(zip(MOVE_NAMES, values, strict=True)))
        return level, out
    return None, []
