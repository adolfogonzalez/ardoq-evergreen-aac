"""Declarative filtering, multi-field sorting, sparse fields and keyset cursor pagination.

Grammar (see docs/api/README.md):
    ?status[eq]=failed&created_at[gte]=2026-10-01T00:00:00Z&type[in]=sync_run,workspace_purge
    &sort=-created_at,id&fields=id,status&limit=50&cursor=<opaque>

Cursors are HMAC-signed and bound to the collection, the filters and the sort
that produced them, so they cannot be forged, replayed against a different
query, or taken from one collection to another.
"""

import base64
import functools
import hashlib
import hmac
import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import (
    Any,
    Dict,
    FrozenSet,
    List,
    Mapping,
    Optional,
    Protocol,
    Sequence,
    Set,
    Tuple,
    TypeGuard,
)

from starlette.datastructures import QueryParams

from ardoq_sync.api.envelope import CursorPagination, OffsetPagination
from ardoq_sync.api.problems import ApiProblem
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.numbers import ascii_int

COMMON_PARAMS = frozenset({"limit", "sort", "fields"})
MAX_SORT_KEYS = 5
MAX_IN_VALUES = 100
MAX_CURSOR_LENGTH = 2_048
CURSOR_VERSION = 1
_FILTER_PARAM = re.compile(r"^([a-z][a-z0-9_]{0,63})\[([a-z]{2,8})\]$")
_FIELD_NAME = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


class PaginationMode(Enum):
    CURSOR = "cursor"
    OFFSET = "offset"


class FieldType(Enum):
    STRING = "string"
    INTEGER = "integer"
    DATETIME = "datetime"
    BOOLEAN = "boolean"


class Op(Enum):
    EQ = "eq"
    NE = "ne"
    IN = "in"
    NIN = "nin"
    GT = "gt"
    GTE = "gte"
    LT = "lt"
    LTE = "lte"
    PREFIX = "prefix"
    CONTAINS = "contains"


_ORDERED_OPS = frozenset({Op.EQ, Op.NE, Op.IN, Op.NIN, Op.GT, Op.GTE, Op.LT, Op.LTE})
OPS_BY_TYPE: Dict[FieldType, FrozenSet[Op]] = {
    FieldType.STRING: frozenset({Op.EQ, Op.NE, Op.IN, Op.NIN, Op.PREFIX, Op.CONTAINS}),
    FieldType.INTEGER: _ORDERED_OPS,
    FieldType.DATETIME: _ORDERED_OPS,
    FieldType.BOOLEAN: frozenset({Op.EQ}),
}


@dataclass(frozen=True)
class FieldSpec:
    type: FieldType
    filterable: bool = True
    sortable: bool = False


@dataclass(frozen=True)
class SortKey:
    field: str
    descending: bool = False


@dataclass(frozen=True)
class Filter:
    field: str
    op: Op
    value: Any


@dataclass(frozen=True)
class ResourceQuerySpec:
    """What a collection allows clients to filter, sort and select."""

    fields: Mapping[str, FieldSpec]
    default_sort: Tuple[SortKey, ...]
    default_limit: int = 50
    max_limit: int = 200
    id_field: str = "id"
    pagination: PaginationMode = PaginationMode.CURSOR
    max_offset: int = 10_000

    @property
    def reserved_params(self) -> FrozenSet[str]:
        return COMMON_PARAMS | {self.pagination.value}


@dataclass(frozen=True)
class Query:
    filters: Tuple[Filter, ...]
    sort: Tuple[SortKey, ...]
    limit: int
    after: Optional[Tuple[Any, ...]] = None
    fields: Optional[FrozenSet[str]] = None
    fingerprint: str = field(default="", compare=False)
    offset: int = 0


def _invalid(detail: str, code: str = "invalid-query") -> ApiProblem:
    return ApiProblem(400, code, "Invalid query parameters", detail=detail)


def is_storable_text(value: str) -> bool:
    """Whether a store can compare ``value`` with its text: it holds no NUL,
    which Postgres text cannot, and no half of a surrogate pair, which is not a
    character and cannot be sent."""
    return "\x00" not in value and not any("\ud800" <= char <= "\udfff" for char in value)


def _coerce(value: str, field_type: FieldType, name: str) -> Any:
    if not is_storable_text(value):
        # Refused here as the caller's mistake; a store would refuse it later
        # as its own failure.
        raise _invalid(f"'{name}' holds a character that is not text.")
    try:
        if field_type is FieldType.INTEGER:
            return int(value)
        if field_type is FieldType.DATETIME:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                raise ValueError("timezone required")
            return parsed
        if field_type is FieldType.BOOLEAN:
            if value not in ("true", "false"):
                raise ValueError("expected true or false")
            return value == "true"
    except ValueError as e:
        raise _invalid(f"'{name}' has an invalid {field_type.value} value.") from e
    if len(value) > 256:
        raise _invalid(f"'{name}' value is too long.")
    return value


class CursorCodec:
    """Opaque, signed cursors: base64url(payload).base64url(hmac-sha256)."""

    def __init__(self, secret: bytes) -> None:
        self._secret = secret

    def _sign(self, payload: bytes) -> bytes:
        return hmac.new(self._secret, payload, hashlib.sha256).digest()

    def encode(self, values: Sequence[Any], query_fingerprint: str) -> str:
        payload = json.dumps(
            {"v": CURSOR_VERSION, "q": query_fingerprint, "a": [_to_json(v) for v in values]},
            separators=(",", ":"),
        ).encode("utf-8")
        return f"{_b64(payload)}.{_b64(self._sign(payload))}"

    def decode(self, cursor: str, query_fingerprint: str) -> List[Any]:
        if len(cursor) > MAX_CURSOR_LENGTH or cursor.count(".") != 1:
            raise _invalid("Malformed cursor.", "invalid-cursor")
        encoded, signature = cursor.split(".")
        try:
            payload, mac = _unb64(encoded), _unb64(signature)
        except ValueError as e:
            raise _invalid("Malformed cursor.", "invalid-cursor") from e
        if not hmac.compare_digest(self._sign(payload), mac):
            raise _invalid("Cursor signature is invalid.", "invalid-cursor")
        data = json.loads(payload)
        if data.get("v") != CURSOR_VERSION or data.get("q") != query_fingerprint:
            raise _invalid(
                "Cursor was issued for a different collection, filters or sort; restart "
                "without a cursor.",
                "cursor-mismatch",
            )
        return [_from_json(v) for v in data["a"]]


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _unb64(text: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9_-]*", text):
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _to_json(value: Any) -> Any:
    return {"$dt": value.isoformat()} if isinstance(value, datetime) else value


def _from_json(value: Any) -> Any:
    if is_json_object(value) and set(value) == {"$dt"}:
        return datetime.fromisoformat(value["$dt"])
    return value


def _is_tuple(value: object) -> TypeGuard[Tuple[Any, ...]]:
    return isinstance(value, tuple)


def _filter_value_json(value: Any) -> Any:
    if _is_tuple(value):
        return ["tuple", [[type(item).__name__, _to_json(item)] for item in value]]
    return [type(value).__name__, _to_json(value)]


def _fingerprint(scope: str, filters: Sequence[Filter], sort: Sequence[SortKey]) -> str:
    """What a cursor is bound to. ``scope`` is the collection's path: without it a
    cursor from one collection passed for another with the same filters and sort."""
    canonical = json.dumps(
        {
            "p": scope,
            "f": sorted([f.field, f.op.value, _filter_value_json(f.value)] for f in filters),
            "s": [[k.field, k.descending] for k in sort],
        },
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]


def parse_query(
    params: QueryParams, spec: ResourceQuerySpec, codec: CursorCodec, scope: str
) -> Query:
    """Parses a collection's query. ``scope`` identifies the collection, path
    parameters included (the request path); cursors are valid only within it."""
    seen: Set[str] = set()
    for key, _ in params.multi_items():
        if key in seen:
            raise _invalid(f"Parameter '{key}' is repeated.")
        seen.add(key)

    filters: List[Filter] = []
    for key, raw in params.items():
        if key in spec.reserved_params:
            continue
        match = _FILTER_PARAM.fullmatch(key)
        if not match:
            raise _invalid(f"Unknown parameter '{key}'. Filters use field[op]=value.")
        name, op_name = match.groups()
        spec_field = spec.fields.get(name)
        if spec_field is None or not spec_field.filterable:
            raise _invalid(f"'{name}' is not a filterable field.")
        try:
            op = Op(op_name)
        except ValueError as e:
            raise _invalid(f"Unknown operator '{op_name}'.") from e
        if op not in OPS_BY_TYPE[spec_field.type]:
            raise _invalid(f"Operator '{op.value}' is not supported for '{name}'.")
        if op in (Op.IN, Op.NIN):
            parts = [p for p in raw.split(",") if p]
            if not parts or len(parts) > MAX_IN_VALUES:
                raise _invalid(f"'{name}[{op.value}]' takes 1-{MAX_IN_VALUES} values.")
            value: Any = tuple(_coerce(p, spec_field.type, name) for p in parts)
        else:
            value = _coerce(raw, spec_field.type, name)
        filters.append(Filter(name, op, value))

    limit = _parse_bounded("limit", params.get("limit"), 1, spec.max_limit, spec.default_limit)

    sort = _parse_sort(params.get("sort"), spec)
    fields = _parse_fields(params.get("fields"), spec)
    fingerprint = _fingerprint(scope, filters, sort)
    after = None
    offset = 0
    if spec.pagination is PaginationMode.OFFSET:
        offset = _parse_bounded("offset", params.get("offset"), 0, spec.max_offset, 0)
    elif "cursor" in params:
        values = codec.decode(params["cursor"], fingerprint)
        if len(values) != len(sort):
            raise _invalid("Cursor does not match the sort order.", "cursor-mismatch")
        after = tuple(values)
    return Query(tuple(filters), sort, limit, after, fields, fingerprint, offset)


def _parse_bounded(name: str, raw: Optional[str], low: int, high: int, default: int) -> int:
    if raw is None:
        return default
    # A text that is no number, or is longer than one is read from, is refused
    # as a number out of range is.
    number = ascii_int(raw)
    if number is None or not low <= number <= high:
        raise _invalid(f"'{name}' must be between {low} and {high}.")
    return number


def _parse_sort(raw: Optional[str], spec: ResourceQuerySpec) -> Tuple[SortKey, ...]:
    keys: List[SortKey]
    if not raw:
        keys = list(spec.default_sort)
    else:
        keys = []
        for part in raw.split(","):
            descending = part.startswith("-")
            name = part[1:] if descending else part
            spec_field = spec.fields.get(name)
            if spec_field is None or not spec_field.sortable:
                raise _invalid(f"'{name}' is not a sortable field.")
            if any(k.field == name for k in keys):
                raise _invalid(f"'{name}' appears twice in sort.")
            keys.append(SortKey(name, descending))
        if len(keys) > MAX_SORT_KEYS:
            raise _invalid(f"At most {MAX_SORT_KEYS} sort keys are allowed.")
    # The ID tiebreaker makes the order total, which keyset pagination requires.
    if not any(k.field == spec.id_field for k in keys):
        keys.append(SortKey(spec.id_field))
    return tuple(keys)


def _parse_fields(raw: Optional[str], spec: ResourceQuerySpec) -> Optional[FrozenSet[str]]:
    if raw is None:
        return None
    names = [n for n in raw.split(",") if n]
    unknown = [n for n in names if not _FIELD_NAME.fullmatch(n) or n not in spec.fields]
    if not names or unknown:
        raise _invalid(f"Unknown fields: {', '.join(sorted(set(unknown))) or '(empty)'}.")
    return frozenset(names) | {spec.id_field}


def project(record: Mapping[str, Any], fields: Optional[FrozenSet[str]]) -> Dict[str, Any]:
    if fields is None:
        return dict(record)
    return {k: v for k, v in record.items() if k in fields}


class Repository(Protocol):
    async def fetch(self, query: Query) -> List[Dict[str, Any]]:
        """Up to `query.limit + 1` matching rows after `query.after`, in `query.sort` order.

        A SQL implementation translates this to
        WHERE <filters> AND (k1, k2, id) > (:a1, :a2, :a3) ORDER BY k1, k2, id LIMIT :n
        with the comparison direction flipped per descending key.
        """
        ...


class OffsetRepository(Protocol):
    async def fetch_offset(self, query: Query) -> Tuple[List[Dict[str, Any]], int]:
        """Rows `query.offset` to `query.offset + query.limit`, and the total match count."""
        ...


def _matches(record: Mapping[str, Any], f: Filter) -> bool:
    value = record.get(f.field)
    if f.op is Op.EQ:
        return bool(value == f.value)
    if f.op is Op.NE:
        return bool(value != f.value)
    if f.op is Op.IN:
        return value in f.value
    if f.op is Op.NIN:
        return value not in f.value
    if value is None:
        return False
    if f.op is Op.GT:
        return bool(value > f.value)
    if f.op is Op.GTE:
        return bool(value >= f.value)
    if f.op is Op.LT:
        return bool(value < f.value)
    if f.op is Op.LTE:
        return bool(value <= f.value)
    if f.op is Op.PREFIX:
        return str(value).startswith(str(f.value))
    return str(f.value).lower() in str(value).lower()


def _compare(a: Any, b: Any) -> int:
    # Nulls sort last in ascending order.
    if a is None and b is None:
        return 0
    if a is None:
        return 1
    if b is None:
        return -1
    return int(a > b) - int(a < b)


def _row_compare(left: Sequence[Any], right: Sequence[Any], sort: Sequence[SortKey]) -> int:
    for a, b, key in zip(left, right, sort, strict=True):
        result = _compare(a, b)
        if result:
            return -result if key.descending else result
    return 0


class InMemoryRepository:
    """Repository over a list of records; for development, tests and small reference data."""

    def __init__(self, records: Sequence[Mapping[str, Any]]) -> None:
        self._records = [dict(r) for r in records]

    def add(self, record: Mapping[str, Any]) -> None:
        self._records.append(dict(record))

    def all(self) -> List[Dict[str, Any]]:
        return [dict(r) for r in self._records]

    def _ordered(self, query: Query) -> List[Dict[str, Any]]:
        rows = [r for r in self._records if all(_matches(r, f) for f in query.filters)]
        rows.sort(
            key=functools.cmp_to_key(
                lambda a, b: _row_compare(
                    _sort_values(a, query), _sort_values(b, query), query.sort
                )
            )
        )
        return rows

    async def fetch(self, query: Query) -> List[Dict[str, Any]]:
        rows = self._ordered(query)
        if query.after is not None:
            after = query.after
            rows = [r for r in rows if _row_compare(_sort_values(r, query), after, query.sort) > 0]
        return [dict(r) for r in rows[: query.limit + 1]]

    async def fetch_offset(self, query: Query) -> Tuple[List[Dict[str, Any]], int]:
        rows = self._ordered(query)
        page = rows[query.offset : query.offset + query.limit]
        return [dict(r) for r in page], len(rows)


def _sort_values(record: Mapping[str, Any], query: Query) -> Tuple[Any, ...]:
    return tuple(record.get(k.field) for k in query.sort)


async def paginate(
    repository: Repository, query: Query, codec: CursorCodec
) -> Tuple[List[Dict[str, Any]], CursorPagination]:
    rows = await repository.fetch(query)
    has_more = len(rows) > query.limit
    page = rows[: query.limit]
    next_cursor = None
    if has_more and page:
        last = page[-1]
        next_cursor = codec.encode([last.get(k.field) for k in query.sort], query.fingerprint)
    return (
        [project(row, query.fields) for row in page],
        CursorPagination(limit=query.limit, has_more=has_more, next_cursor=next_cursor),
    )


async def paginate_offset(
    repository: OffsetRepository, query: Query
) -> Tuple[List[Dict[str, Any]], OffsetPagination]:
    rows, total = await repository.fetch_offset(query)
    return (
        [project(row, query.fields) for row in rows],
        OffsetPagination(limit=query.limit, offset=query.offset, total=total),
    )
