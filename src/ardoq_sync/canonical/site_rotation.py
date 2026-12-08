"""The placement and rotation ledgers of the Gold schema (ADR 0033).

Each batch Task 5 appends where every application's active workloads run, compares
that with the last earlier batch that held the application and records each move:
between sites, else between zones, else between ESXi hosts. The placement is
written first, and each batch placed since the last Task 5 finished is finished,
oldest first and as of its own placement, before a later one is compared. A move
starts with a soak of nothing; every later batch that still finds its destination
active moves the soak forward, and the first that sees it is not, or that finds a
later move, freezes it for good.

A move is proof only when it is signed, so the moves and the frozen soaks of a
batch are written to a signed ``site_rotation`` envelope before any row is, and
each row names the envelope that holds it. Without the canonical signing key
neither ledger is written. The envelope and the rows hold identifiers, dog-tags,
site, zone and host names, times and soak figures, and nothing else.

Statement text is built only from constants; every value is a named parameter.
"""

import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional, Protocol, Tuple

from ardoq_sync.canonical import site_rotation_views as v
from ardoq_sync.canonical.gold_reconciliation import RECONCILIATION_LOG_TABLE
from ardoq_sync.canonical.identity_tables import CANONICAL_ENTITY_TABLE, HISTORY_TABLE
from ardoq_sync.canonical.layout import CanonicalSchemas
from ardoq_sync.canonical.redirects import redirects
from ardoq_sync.canonical.site_rotation_moves import (
    AT,
    DECLARED_SOAK,
    LEDGER_COLUMN_COMMENTS,
    MOVE_NAMES,
    PLACEMENT_APPEND,
    PLACEMENT_NAMES,
    SETS_BEFORE,
    SETS_OF_BATCH,
    Moved,
    moves,
    placed,
)
from ardoq_sync.canonical.site_rotation_upkeep import (
    BATCH_STATE,
    OPEN_ROTATIONS,
    PENDING,
    RECORDED,
    ROTATION_COLUMN_COMMENTS,
    SOAK_CONFIRM,
    SOAK_FREEZE,
    UPKEEP,
    destination,
    moved_to,
    soaks,
    staged,
    told,
)
from ardoq_sync.canonical.statements import Columns, bind, column_list, create_table, quoted
from ardoq_sync.setting_parsers import RotationBounds
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.store.uc_semantics import Relation, Semantics, semantics_for
from ardoq_sync.utils.exceptions import IntegrationError
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import sanitize_for_log

EVIDENCE_CATEGORY = "site_rotation"
EVIDENCE_SOURCE = "GoldSiteRotation"
CONTENT_SCHEMA = "ardoq-sync.site_rotation/v1"
# Rows one envelope or one statement carries: a busy batch is split, so neither a
# file nor a statement parameter grows with the estate.
CHUNK_ROWS = 500

_TYPES: Mapping[str, str] = {
    **dict.fromkeys(
        ("observed_at", "reconciled_at", "last_confirmed_at", "soak_frozen_at"), "TIMESTAMP"
    ),
    **dict.fromkeys(("active_workload_count", "min_soak_hours", "soak_batch_count"), "BIGINT"),
    "soak_duration_hours": "DOUBLE",
}


def _typed(names: str) -> Columns:
    return tuple((name, _TYPES.get(name, "STRING")) for name in names.split())


PLACEMENT_COLUMNS = _typed(" ".join(PLACEMENT_NAMES))
COLUMN_COMMENTS: Mapping[str, str] = {**LEDGER_COLUMN_COMMENTS, **ROTATION_COLUMN_COMMENTS}
# A move, as the envelope holds it and as its row is inserted from it.
MOVE_FIELDS = _typed(" ".join(MOVE_NAMES))
ROTATION_COLUMNS = _typed(
    "rotation_id rotation_type dog_tag_apm app_enterprise_entity_id from_site to_site from_unit "
    "to_unit site_kind batch_id prior_batch_id observed_at active_workload_count "
    "last_confirmed_at soak_duration_hours soak_batch_count soak_frozen_at min_soak_hours "
    "evidence_id evidence_sha256 soak_evidence_id reconciled_at"
)
CREATE_PLACEMENT = create_table(PLACEMENT_COLUMNS, frozenset({"placement_id", "batch_id"}))
CREATE_ROTATIONS = create_table(ROTATION_COLUMNS, frozenset({"rotation_id", "batch_id"}))
PLACEMENT_SEMANTICS = semantics_for(
    "Where the active workloads of each application ran in each sync run: one row for each run, "
    "application, workload, site and host. Append-only, kept for the rotation retention.",
    [name for name, _ in PLACEMENT_COLUMNS],
    COLUMN_COMMENTS,
)
ROTATIONS_SEMANTICS = semantics_for(
    "Each move of an application between sites, zones or ESXi hosts, with how long it then "
    "ran at its destination and the signed envelope that recorded it. Append-only apart "
    "from the soak, kept for the rotation retention.",
    [name for name, _ in ROTATION_COLUMNS],
    COLUMN_COMMENTS,
)

# The rotation view is the ledger without its upkeep column, with two flags after
# the minimum they are told from.
_AFTER = [name for name, _ in ROTATION_COLUMNS].index("min_soak_hours") + 1
_ROTATION_NAMES = tuple(name for name, _ in ROTATION_COLUMNS[:-1])
VIEW_COLUMNS: Mapping[str, Tuple[str, ...]] = {
    v.VIEW_PLACEMENT_CURRENT: PLACEMENT_NAMES[:-3],
    v.VIEW_ROTATIONS_CURRENT: (
        *_ROTATION_NAMES[:_AFTER],
        "soak_met",
        "soak_open",
        *_ROTATION_NAMES[_AFTER:],
    ),
    v.VIEW_COMPLIANCE: v.COMPLIANCE_COLUMNS,
}
# The compliance view counts the workloads of the latest run, not those of a move.
_COMPLIANCE_COMMENTS: Mapping[str, str] = {
    "active_workload_count": (
        "Its workloads placed in that run, those kept in place while their state was unknown "
        "included."
    ),
}
VIEW_SEMANTICS: Mapping[str, Semantics] = {
    name: semantics_for(
        v.VIEW_COMMENTS[name],
        columns,
        {
            **COLUMN_COMMENTS,
            **v.VIEW_COLUMN_COMMENTS,
            **(_COMPLIANCE_COMMENTS if name == v.VIEW_COMPLIANCE else {}),
        },
    )
    for name, columns in VIEW_COLUMNS.items()
}
ANY_STATE = f"SELECT 1 FROM IDENTIFIER(:canonical) WHERE {v.ACTIVE_STATE} IS NOT NULL LIMIT 1"  # noqa: S608
_MOVE_TYPE = ", ".join(f"{name}: {kind}" for name, kind in MOVE_FIELDS)
_INSERTED: Mapping[str, str] = {
    "batch_id": ":run_id",
    "observed_at": AT,
    "last_confirmed_at": AT,
    "soak_duration_hours": "CAST(0.0 AS DOUBLE)",
    "soak_batch_count": "CAST(1 AS BIGINT)",
    "soak_frozen_at": "CAST(NULL AS TIMESTAMP)",
    "evidence_id": ":evidence_id",
    "evidence_sha256": ":evidence_sha256",
    "soak_evidence_id": "CAST(NULL AS STRING)",
    "reconciled_at": "CAST(NULL AS TIMESTAMP)",
}
ROTATIONS_INSERT = (
    f"INSERT INTO IDENTIFIER(:rotations) ({column_list(ROTATION_COLUMNS)}) SELECT "  # noqa: S608
    + ", ".join(_INSERTED.get(name, f"s.r.{name}") for name, _ in ROTATION_COLUMNS)
    + f" FROM (SELECT explode(from_json(:rows, 'ARRAY<STRUCT<{_MOVE_TYPE}>>')) AS r) s "  # noqa: S608
    "WHERE NOT EXISTS (SELECT 1 FROM IDENTIFIER(:rotations) t "
    "WHERE t.rotation_id = s.r.rotation_id)"
)


class EvidenceStore(Protocol):
    """``DatabricksStore``: where an envelope is written once and read back."""

    def write_evidence(
        self, category: str, source: str, content: Dict[str, Any], signing_key: Optional[str] = None
    ) -> str: ...

    def read_evidence(self, path: str) -> str: ...


class SiteRotationLedger:
    """Task 5's placement and rotation ledgers, and the derived views over them."""

    def __init__(
        self,
        client: SqlWarehouseClient,
        catalog: str,
        schemas: CanonicalSchemas,
        store: Optional[EvidenceStore] = None,
        signing_key: Optional[str] = None,
        bounds: Optional[RotationBounds] = None,
    ) -> None:
        self._client = client
        self._catalog = catalog
        self._schemas = schemas
        self._store = store
        self._signing_key = signing_key
        self._bounds = bounds or RotationBounds()
        self._log = logging.getLogger(f"{__name__}.SiteRotationLedger")
        self._audit = AuditLogger("SiteRotationLedger")

    def tables(self) -> Tuple[Tuple[Relation, str, Semantics], ...]:
        gold = self._schemas.gold
        return (
            (
                Relation(self._catalog, gold, v.PLACEMENT_TABLE),
                CREATE_PLACEMENT,
                PLACEMENT_SEMANTICS,
            ),
            (
                Relation(self._catalog, gold, v.ROTATIONS_TABLE),
                CREATE_ROTATIONS,
                ROTATIONS_SEMANTICS,
            ),
        )

    def views(self) -> Tuple[Tuple[Relation, str, Semantics], ...]:
        """The three views in the order they are created, each with its body."""
        catalog, gold, canonical = self._catalog, self._schemas.gold, self._schemas.silver_canonical
        entity = quoted(catalog, canonical, CANONICAL_ENTITY_TABLE)
        placement = quoted(catalog, gold, v.PLACEMENT_TABLE)
        rotations = quoted(catalog, gold, v.ROTATIONS_TABLE)
        merged = redirects(quoted(catalog, canonical, HISTORY_TABLE), entity)
        limits = (self._bounds.sla_days, self._bounds.tier1_sla_days, self._bounds.min_soak_hours)
        bodies = {
            v.VIEW_PLACEMENT_CURRENT: v.placement_current_body(
                placement, merged, VIEW_COLUMNS[v.VIEW_PLACEMENT_CURRENT]
            ),
            v.VIEW_ROTATIONS_CURRENT: v.rotations_current_body(
                rotations, merged, VIEW_COLUMNS[v.VIEW_ROTATIONS_CURRENT]
            ),
            v.VIEW_COMPLIANCE: v.compliance_body(entity, placement, rotations, *limits),
        }
        return tuple(
            (Relation(catalog, gold, name), bodies[name], VIEW_SEMANTICS[name])
            for name in v.ROTATION_VIEWS
        )

    def materialise(self) -> None:
        """Nothing: the views read the ledgers as they are."""

    def evaluate(self, run_id: str) -> None:
        """Nothing: what a batch recorded is audited when it is reconciled."""

    def reconcile(self, run_id: str, now: datetime) -> None:
        """Records the placement, the moves and the soaks of batch ``run_id``. Raises
        IntegrationError for a warehouse or storage failure; whatever was written is
        left, and reconciling the batch again writes the rest and no row twice. An
        envelope an attempt that failed signed stays: the one a row names records it."""
        canonical = self._schemas.silver_canonical
        entity = quoted(self._catalog, canonical, CANONICAL_ENTITY_TABLE)
        if self._store is None or not self._signing_key:
            # With the feature off no source supplies a state, and nothing is missed.
            if not self._run(ANY_STATE, {"canonical": entity}):
                return
            self._log.error(
                "The placement and rotation ledgers were not written for run %s: a rotation "
                "is proof only when it is signed, and no canonical signing key or store is set.",
                sanitize_for_log(run_id, 64),
            )
            self._audit.log("canonical.rotation.skipped", run_id=run_id, reason="unsigned")
            return
        values = self._values(run_id, now)
        # Placement is read from the entities as they are now, so only the newest
        # batch can be placed: one replayed after a later one is left as it was.
        seen, later = self._run(BATCH_STATE, values)[0]
        if int(later) and not int(seen):
            self._audit.log("canonical.rotation.skipped", run_id=run_id, reason="late")
            return
        # First, so a batch that fails after it is still compared with.
        if not int(seen):
            self._run(PLACEMENT_APPEND, values)
        # As of the newest batch only: retention as of an earlier one removes rows
        # the later batches still count from.
        for statement in UPKEEP if not int(later) else ():
            self._run(statement, values)
        # An earlier batch whose moves may not all have been written is finished
        # as of its own placement, so this one is compared with all it recorded.
        for (earlier,) in self._run(PENDING, values):
            counts = self._record(self._values(str(earlier), now))
            self._audit.log("canonical.rotation.recorded", run_id=str(earlier), **counts)
        counts = self._record(values)
        self._audit.log("canonical.rotation.recorded", run_id=run_id, **counts)

    def _values(self, run_id: str, now: datetime) -> Dict[str, str]:
        """The parameters of the statements for batch ``run_id``, reconciled at ``now``."""
        gold, canonical = self._schemas.gold, self._schemas.silver_canonical
        observed = datetime.strptime(run_id[:16], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
        return {
            "placement": quoted(self._catalog, gold, v.PLACEMENT_TABLE),
            "rotations": quoted(self._catalog, gold, v.ROTATIONS_TABLE),
            "log": quoted(self._catalog, gold, RECONCILIATION_LOG_TABLE),
            "canonical": quoted(self._catalog, canonical, CANONICAL_ENTITY_TABLE),
            "history": quoted(self._catalog, canonical, HISTORY_TABLE),
            "run_id": run_id,
            "observed_at": observed.isoformat(),
            "reconciled_at": now.isoformat(),
            "rotation_retain_after": (
                now - timedelta(days=self._bounds.retention_days)
            ).isoformat(),
        }

    def _record(self, values: Mapping[str, str]) -> Dict[str, int]:
        """Writes the moves of the placed batch and the soaks it freezes or confirms."""
        cur = placed(self._run(SETS_OF_BATCH, values))
        if not cur:
            return dict.fromkeys(
                ("applications", "rotations", "envelopes", "frozen", "confirmed"), 0
            )
        prev = placed(self._run(SETS_BEFORE, values))
        declared = {str(r[0]): int(r[1]) for r in self._run(DECLARED_SOAK, values)} if prev else {}
        found: Dict[str, Tuple[int, List[Dict[str, Any]]]] = {}
        for dog_tag in sorted(set(cur) & set(prev)):
            soak = declared.get(dog_tag, self._bounds.min_soak_hours)
            level, rows = moves(dog_tag, cur[dog_tag], prev[dog_tag], soak)
            if level is not None:
                found[dog_tag] = (level, rows)
        oldest = min((prev[dog_tag].batch for dog_tag in found), default="")
        near: Dict[str, List[List[Any]]] = {}
        for hit in self._run(RECORDED, {**values, "oldest_prior": oldest}) if found else []:
            near.setdefault(str(hit[2]), []).append(hit)
        recorded = {str(hit[0]) for hits in near.values() for hit in hits}
        ends = told([hit for hits in near.values() for hit in hits], values["run_id"])
        levels: Dict[str, Moved] = {}
        new: List[Dict[str, Any]] = []
        for dog_tag, (level, rows) in found.items():
            now, before = cur[dog_tag], prev[dog_tag]
            levels[dog_tag] = moved_to(level, rows, now, before)
            going = staged(level, near.get(dog_tag, []), now, before)
            for row in rows:
                target = destination(level, row["to_site"], row["to_unit"])
                drain = target in before.levels[level]
                origin = destination(level, row["from_site"], row["from_unit"])
                end = (dog_tag, level, not drain, target if not drain else origin)
                if row["rotation_id"] in recorded or end in ends or (drain and origin in going):
                    continue
                new.append(row)
        frozen, confirmed, held = soaks(self._run(OPEN_ROTATIONS, values), cur, levels)
        # Every envelope first: a row is never written without the proof it names.
        size = max(len(new), len(frozen))
        parts = [
            (new[i : i + CHUNK_ROWS], frozen[i : i + CHUNK_ROWS])
            for i in range(0, size, CHUNK_ROWS)
        ]
        signed = [self._sign(values, *part) for part in parts]
        for (rotations, ended), (evidence_id, digest) in zip(parts, signed, strict=True):
            proof = {**values, "evidence_id": evidence_id, "evidence_sha256": digest}
            if rotations:
                self._run(ROTATIONS_INSERT, {**proof, "rows": json.dumps(rotations)})
            if ended:
                ending = [row["rotation_id"] for row in ended]
                kept = json.dumps([rotation for rotation in held if rotation in ending])
                self._run(SOAK_FREEZE, {**proof, "ids": json.dumps(ending), "held": kept})
        for i in range(0, len(confirmed), CHUNK_ROWS):
            ids = json.dumps(confirmed[i : i + CHUNK_ROWS])
            self._run(SOAK_CONFIRM, {**values, "ids": ids})
        return {
            "applications": len(cur),
            "rotations": len(new),
            "envelopes": len(parts),
            "frozen": len(frozen),
            "confirmed": len(confirmed),
        }

    def _run(self, statement: str, values: Mapping[str, str]) -> List[List[Any]]:
        return self._client.execute(statement, bind(statement, values))

    def _sign(
        self,
        values: Mapping[str, str],
        rotations: List[Dict[str, Any]],
        soaks: List[Dict[str, Any]],
    ) -> Tuple[str, str]:
        """Writes one envelope and returns its ID, which is its file's name, and the
        digest the file holds."""
        assert self._store is not None  # noqa: S101 - reconcile returned without one
        content: Dict[str, Any] = {
            "schema": CONTENT_SCHEMA,
            "batch_id": values["run_id"],
            "observed_at": values["observed_at"],
            "retention_days": self._bounds.retention_days,
            "rotations": rotations,
            "soak_confirmations": soaks,
        }
        path = self._store.write_evidence(
            EVIDENCE_CATEGORY, EVIDENCE_SOURCE, content, signing_key=self._signing_key
        )
        try:
            digest = json.loads(self._store.read_evidence(path))["sha256"]
        except (ValueError, KeyError, TypeError) as error:
            raise IntegrationError("The site rotation envelope could not be read back.") from error
        return path.rsplit("/", 1)[-1].removesuffix(".json"), str(digest)
