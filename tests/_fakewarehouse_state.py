"""The in-memory tables and volume the DuckDB-backed stateful warehouse works on.

``FakeVolume`` stands in for ``DatabricksStore``: batch and staged files live
in memory and are read back by path, as ``read_files`` reads them.
"""

import hashlib
import json
from datetime import date, datetime, timezone
from decimal import Decimal
from typing import (
    Any,
    Callable,
    Dict,
    Iterable,
    Iterator,
    List,
    Mapping,
    Optional,
    Set,
    Tuple,
    cast,
)

from ardoq_sync.canonical import survivorship as task4
from ardoq_sync.canonical.statements import CHANGE_DATA_FEED_PROPERTY
from ardoq_sync.store.catalog_files import PUBLISH_DIRNAME
from ardoq_sync.store.stage_batches import STAGE_DIRNAME, StagedBatch

Row = Dict[str, Any]
VOLUME = "/Volumes/arch/inventory/sync"


class FakeVolume:
    """Batch and staged files in memory, under a /Volumes base path."""

    def __init__(self, base: str = VOLUME) -> None:
        self.dbfs_base_path = base
        self.files: Dict[str, List[Any]] = {}

    @staticmethod
    def _copy(rows: Iterable[Any]) -> List[Any]:
        return [json.loads(json.dumps(row, default=str)) for row in rows]

    def write_publish_batch(self, run_id: str, source_name: str, rows: Iterable[Any]) -> str:
        path = f"{self.dbfs_base_path}/{PUBLISH_DIRNAME}/{run_id}/{source_name}.jsonl"
        self.files[path] = self._copy(rows)
        return path

    def remove_publish_batch(self, run_id: str) -> None:
        prefix = f"{self.dbfs_base_path}/{PUBLISH_DIRNAME}/{run_id}/"
        for path in [p for p in self.files if p.startswith(prefix)]:
            del self.files[path]

    def write_stage_batch(self, batch_id: str, name: str, rows: Iterable[Any]) -> str:
        path = f"{self.dbfs_base_path}/{STAGE_DIRNAME}/{batch_id}/{name}.jsonl"
        self.files[path] = self._copy(rows)
        return path

    def list_stage_batches(self) -> List[StagedBatch]:
        prefix = f"{self.dbfs_base_path}/{STAGE_DIRNAME}/"
        found: List[StagedBatch] = []
        for path in self.files:
            if path.startswith(prefix):
                batch_id, filename = path[len(prefix) :].split("/")
                found.append(StagedBatch(batch_id, filename[: -len(".jsonl")], path))
        return sorted(found)

    def read_stage_batch(self, path: str) -> Iterator[Any]:
        yield from self.files[path]

    def remove_stage_batch(self, path: str) -> None:
        del self.files[path]

    def begin_stage_run(self, batch_id: str) -> None:
        """A run's files are staged together from here; kept as they are written."""

    def commit_stage_run(self, batch_id: str) -> None:
        """Nothing to publish: a file is where it is read from once written."""

    def abort_stage_run(self, batch_id: str) -> None:
        """Nothing of an interrupted run stays staged."""
        for batch in self.list_stage_batches():
            if batch.batch_id == batch_id:
                self.remove_stage_batch(batch.path)

    def staged(self) -> List[str]:
        return sorted(p for p in self.files if f"/{STAGE_DIRNAME}/" in p)


def get_json(document: Optional[str], path: str) -> Optional[str]:
    """``get_json_object``: the value at ``$.a.b`` as text, JSON text for objects."""
    if document is None:
        return None
    value: Any = json.loads(document)
    for key in path[2:].split("."):
        if not isinstance(value, dict) or key not in value:
            return None
        value = cast(Dict[str, Any], value)[key]
    if value is None:
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    return json.dumps(value, separators=(",", ":"))


def json_list(document: Optional[str], path: str) -> List[Any]:
    """``from_json(get_json_object(...), 'ARRAY<...>')``; null and non-arrays give none."""
    text = get_json(document, path)
    try:
        value: Any = json.loads(text) if text is not None else None
    except json.JSONDecodeError:
        return []
    if not isinstance(value, list):
        return []
    return list(cast(Iterable[Any], value))


def json_text(value: Any) -> Optional[str]:
    """An element of ``from_json(..., 'ARRAY<STRING>')``: text as it is, and any
    other value as the JSON text the document holds, which the sync writes compact."""
    if value is None:
        return None
    return value if isinstance(value, str) else json.dumps(value, separators=(",", ":"))


def struct_json(fields: Mapping[str, Any]) -> str:
    """``to_json(named_struct(...))``: the fields in their order, compact, without
    the null ones (Spark's ``ignoreNullFields``), and text as it is, not escaped
    to ASCII."""
    present = {name: value for name, value in fields.items() if value is not None}
    return json.dumps(present, separators=(",", ":"), ensure_ascii=False, default=str)


def result_cell(value: Any) -> Optional[str]:
    """A result cell as the SQL Statement API returns it in ``JSON_ARRAY`` format:
    null, or text. A boolean is ``true`` or ``false``, a number its digits, a
    timestamp its instant in UTC to the millisecond with a ``Z``, as a SQL warehouse
    wrote ``2026-11-02T06:00:00.000Z`` on 2026-12-20 (ADR 0058), and an array, map
    or struct its JSON."""
    if value is None:
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, Decimal):
        return format(value, "f")
    if isinstance(value, datetime):
        moment = value if value.tzinfo is None else value.astimezone(timezone.utc)
        return f"{moment:%Y-%m-%dT%H:%M:%S}.{moment.microsecond // 1000:03d}Z"
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, (list, tuple, dict)):
        return json.dumps(value, separators=(",", ":"), ensure_ascii=False, default=str)
    return str(value)


def stored_cell(value: Any) -> Any:
    """Normalizes a DuckDB Python value for in-memory ``warehouse.rows(table)``."""
    if isinstance(value, Decimal):
        return format(value, "f")
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, date):
        return value.isoformat()
    return value


def coalesce_text(*values: Optional[str]) -> Optional[str]:
    return next((v for v in values if v is not None), None)


def trimmed(value: Optional[str], case: Callable[[str], str]) -> Optional[str]:
    return None if value is None else case(value.strip(" "))


def nullif_trim(value: Optional[str]) -> Optional[str]:
    """``nullif(trim(value), '')``: Spark's trim strips spaces only."""
    if value is None:
        return None
    return value.strip(" ") or None


def levenshtein(a: str, b: str) -> int:
    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, 1):
        current = [i]
        for j, char_b in enumerate(b, 1):
            current.append(
                min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (char_a != char_b))
            )
        previous = current
    return previous[-1]


def run_day(run_id: str) -> date:
    return datetime.strptime(run_id[:8], "%Y%m%d").date()


def timestamp_of(value: Any) -> datetime:
    return datetime.fromisoformat(str(value))


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def split_column_defs(body: str) -> List[Tuple[str, str]]:
    """Parses ``col TYPE [NOT NULL], ...`` outside angle/round brackets."""
    defs: List[Tuple[str, str]] = []
    depth, part = 0, ""
    for char in body + ",":
        depth += {"<": 1, ">": -1, "(": 1, ")": -1}.get(char, 0)
        if char == "," and depth == 0:
            cleaned = part.strip()
            if cleaned:
                name, rest = cleaned.split(" ", 1)
                if rest.upper().endswith(" NOT NULL"):
                    rest = rest[: -len(" NOT NULL")].strip()
                defs.append((name.strip(), rest.strip()))
            part = ""
        else:
            part += char
    return defs


class _DirtyTableDict(Dict[str, List[Row]]):
    def __init__(self, dirty: Set[str]) -> None:
        super().__init__()
        self._dirty = dirty

    def __setitem__(self, key: str, value: List[Row]) -> None:
        self._dirty.add(key)
        super().__setitem__(key, value)


class WarehouseState:
    """The tables, views and semantics the statements change."""

    def __init__(self, plan: Optional[task4.SurvivorshipPlan] = None) -> None:
        self.plan = plan
        self.volume: Optional[FakeVolume] = None
        self._dirty_from_python: Set[str] = set()
        self.tables: Dict[str, List[Row]] = _DirtyTableDict(self._dirty_from_python)
        self.columns: Dict[str, List[str]] = {}
        self.change_data_feed: Dict[str, bool] = {}
        self.views: Dict[str, str] = {}
        self.metric_views: Dict[str, str] = {}
        self.semantics: Dict[str, str] = {}
        self.comments: List[str] = []
        self.constraints: Dict[str, List[str]] = {}
        self.executed: List[str] = []

    def rows(self, table: str) -> List[Row]:
        self._dirty_from_python.add(table)
        return self.tables.setdefault(table, [])

    def _columns_read(self, p: Mapping[str, str]) -> List[List[Any]]:
        """``information_schema.columns`` of one table, by schema and table name."""
        catalog = p["columns"].split(".", 1)[0]
        table = f"{catalog}.`{p['schema']}`.`{p['table_name']}`"
        return [[name.lower()] for name in self.columns.get(table, [])]

    def _cdf_check(self, p: Mapping[str, str]) -> List[List[Any]]:
        enabled = self.change_data_feed.get(p["table"], False)
        missing = f"Table does not have property: {CHANGE_DATA_FEED_PROPERTY}"
        return [[CHANGE_DATA_FEED_PROPERTY, "true" if enabled else missing]]
