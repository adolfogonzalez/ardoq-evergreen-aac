"""Reads from the curated data which records are one thing, and the values the
merged record gives each such thing (ADR 0086).

The canonical job, or the last sync, matched the records and left the answer in
Gold. This reader takes it once a run, before any tree is pushed, or not at all:
a view that cannot be read, a batch the canonical tasks did not finish, one that
was replaced while it was read and one that is too old all give None, and the
run then folds nothing new. The views are named here because the sync never
imports the canonical model.
"""

import json
import logging
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.store.uc_semantics import Relation
from ardoq_sync.sync.fold_plan import SettledRecord
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.numbers import number_of
from ardoq_sync.utils.security import sanitize_for_log
from ardoq_sync.utils.timeutils import parse_iso_utc

VIEW_ENTITY_RECORDS = "vw_entity_records_current"
VIEW_ENTITIES = "vw_canonical_entity_current"
PAGE_ROWS = 20_000
# The rows of values in a page. Each names the source of every attribute, over a
# kilobyte, and a warehouse answers in line no more than 25 MiB.
VALUE_ROWS = 4_000
# Beyond this no estate the matching was built for: the read fails, and does not
# take part of a result for the whole.
MAX_RECORDS = 1_000_000
# A model older than this says nothing of the estate as it is.
MAX_AGE = timedelta(days=3)

# The attributes of the merged record a component is given. Not its name and its
# kind, which are the home's own, nor what the model works out or a design states.
MERGED_NUMBERS: Tuple[str, ...] = (
    "vr_open_vit_count",
    "vr_critical_vit_count",
    "vr_overdue_sla_count",
    "vr_max_risk_score",
    "rotation_max_interval_days",
    "rotation_min_soak_hours",
)
MERGED_TEXTS: Tuple[str, ...] = (
    "region",
    "owner_email",
    "application_criticality",
    "data_sensitivity",
    "dog_tag_apm",
    "dog_tag_trmp",
    "csdm_class",
    "csdm_lifecycle_stage",
    "csdm_lifecycle_status",
    "tbm_cost_pool",
    "tbm_tower",
    "tbm_sub_tower",
    "cost_center",
    "ai_risk_tier",
    "ai_approval_status",
    "ai_model_family",
    "ai_hosting_type",
    "asset_tag",
    "serial_number",
    "asset_lifecycle_state",
    "end_of_life_date",
    "end_of_support_date",
    "warranty_expiration_date",
    "license_compliance_status",
    "vr_remediation_status",
    "active_state",
    "hosting_site",
    "hosting_unit",
)
MERGED_ATTRIBUTES: Tuple[str, ...] = (*MERGED_TEXTS, *MERGED_NUMBERS)
# What the provenance says of a value no source supplied.
NOT_SUPPLIED = frozenset({"NONE", "DEFAULT_POLICY", "DERIVED"})

RECORDS_PAGE = (
    "SELECT source_system, source_record_id, enterprise_entity_id, batch_id, "  # noqa: S608
    "finished_batch_id, finished_at FROM IDENTIFIER(:view) "
    "WHERE source_system > :after_source "
    "OR (source_system = :after_source AND source_record_id > :after_record) "
    f"ORDER BY source_system, source_record_id LIMIT {PAGE_ROWS}"
)
VALUES_PAGE = (
    f"SELECT e.enterprise_entity_id, {', '.join(f'e.{a}' for a in MERGED_ATTRIBUTES)}, "  # noqa: S608
    "to_json(e._attr_provenance) FROM IDENTIFIER(:entities) e "
    "JOIN (SELECT enterprise_entity_id FROM IDENTIFIER(:view) "
    "GROUP BY enterprise_entity_id HAVING count(*) > 1) m "
    "ON m.enterprise_entity_id = e.enterprise_entity_id "
    "WHERE e.enterprise_entity_id > :after "
    f"ORDER BY e.enterprise_entity_id LIMIT {VALUE_ROWS}"
)
FINISHED = "SELECT max(finished_batch_id) FROM IDENTIFIER(:view)"  # noqa: S608


@dataclass(frozen=True)
class MergedValue:
    """A value of the merged record and the source that supplied it."""

    value: object
    source: str


Values = Mapping[str, MergedValue]


@dataclass(frozen=True)
class ModelRead:
    """What the last finished batch settled: every record with its entity, and by
    entity of more than one record the values its merged record holds."""

    records: Sequence[SettledRecord]
    values: Mapping[str, Values]


class ModelNotUsable(Exception):
    """The merged model was read and is not to be relied on; the text says why."""


class MergedModel:
    """The merged model as the last finished batch left it."""

    def __init__(
        self,
        client: Callable[[], SqlWarehouseClient],
        records: Optional[Relation],
        entities: Optional[Relation],
    ) -> None:
        """The two views are None when no catalog is configured."""
        self._log = logging.getLogger(f"{__name__}.MergedModel")
        self._audit = AuditLogger("MergedModel")
        self._client = client
        self._records = records
        self._entities = entities

    def read(self, now: datetime) -> Optional[ModelRead]:
        """What the model settled, or None with the reason logged."""
        try:
            if self._records is None or self._entities is None:
                raise ModelNotUsable("no Unity Catalog catalog is configured")
            records, batch = self._settled(self._records, now)
            values = self._values(self._records, self._entities)
            if self._client().execute(FINISHED, {"view": self._records.quoted}) != [[batch]]:
                raise ModelNotUsable("a new batch was finished while it was read")
            return ModelRead(records, values)
        except Exception as error:
            self._log.warning(
                "The merged record is not used in this run, so no component is newly folded "
                "or removed for it: %s",
                sanitize_for_log(error),
            )
            self._audit.log("merged_model.not_used", error=type(error).__name__)
            return None

    def _settled(self, view: Relation, now: datetime) -> Tuple[List[SettledRecord], str]:
        records: List[SettledRecord] = []
        finished: Optional[Sequence[Any]] = None
        after = ("", "")
        while True:
            rows = self._client().execute(
                RECORDS_PAGE,
                {"view": view.quoted, "after_source": after[0], "after_record": after[1]},
            )
            for row in rows:
                source, record_id, entity, batch = (str(value) for value in row[:4])
                if finished is None:
                    finished = row[4:6]
                    _require_usable(finished, now)
                if row[4:6] != finished:
                    raise ModelNotUsable("a new batch was finished while it was read")
                if batch > str(finished[0]):
                    raise ModelNotUsable("the canonical tasks of the newest batch did not finish")
                records.append(SettledRecord((source, record_id), entity))
            if len(records) > MAX_RECORDS:
                raise ModelNotUsable(f"it holds more than {MAX_RECORDS} records")
            if len(rows) < PAGE_ROWS:
                break
            after = records[-1].key
        if finished is None:
            raise ModelNotUsable("it holds no record")
        return records, str(finished[0])

    def _values(self, view: Relation, entities: Relation) -> Dict[str, Values]:
        values: Dict[str, Values] = {}
        after = ""
        while True:
            rows = self._client().execute(
                VALUES_PAGE, {"entities": entities.quoted, "view": view.quoted, "after": after}
            )
            for row in rows:
                values[str(row[0])] = _merged(row[1:-1], row[-1])
            if len(rows) < VALUE_ROWS:
                return values
            after = str(rows[-1][0])


def _require_usable(finished: Sequence[Any], now: datetime) -> None:
    batch, at = finished
    moment = parse_iso_utc(str(at)) if at is not None else None
    if batch is None or moment is None:
        raise ModelNotUsable("no batch of it is finished")
    if now - moment > MAX_AGE:
        raise ModelNotUsable(f"its last finished batch is older than {MAX_AGE.days} days")


def _merged(row: Sequence[object], provenance: object) -> Values:
    """The values of one entity a source supplied. One the model fell back to or
    worked out is no source's word, and the home keeps its own."""
    said: object = json.loads(provenance) if isinstance(provenance, str) else provenance
    if not is_json_object(said):
        raise ModelNotUsable("it does not say which source supplied a value")
    values: Dict[str, MergedValue] = {}
    for name, held in zip(MERGED_ATTRIBUTES, row, strict=True):
        source = said.get(name)
        if held is None or not isinstance(source, str) or source in NOT_SUPPLIED:
            continue
        value: object = held
        if name in MERGED_NUMBERS:
            number = number_of(held)
            if number is None:
                continue
            value = int(number)
        values[name] = MergedValue(value, source)
    return values
