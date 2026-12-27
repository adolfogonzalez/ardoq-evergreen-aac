"""What one sync run hands the canonical data model (ADR 0015, ADR 0023).

The sync stages three things per accepted source: its records, the exposures
threat intelligence derived from them, and the TBM cost rows its connector read.
A source is accepted when it did not fail, the deletion breaker did not stop it,
and it left no alert unread. Nothing here imports the canonical package, so the
sync can run without it.
"""

import dataclasses
import json
import logging
import os
import tempfile
import weakref
from typing import (
    AbstractSet,
    Any,
    Callable,
    Collection,
    Dict,
    Iterable,
    Iterator,
    Mapping,
    Optional,
    Sequence,
)

from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.contract import ReadsCosts
from ardoq_sync.utils.exceptions import IntegrationError
from ardoq_sync.utils.json_types import is_json_array
from ardoq_sync.utils.security import redact_sensitive_fields, sanitize_for_log

_log = logging.getLogger(__name__)
SPILL_PREFIX = "ardoq-sync-records-"


def _remove(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        # Already gone, or the temporary folder was cleared: nothing is left to free.
        return


class SpilledRecords(Collection[Any]):
    """A source's records kept in a local temporary file until they are staged.

    A run reads every source before it stages any of them, and a list of each
    estate held until then was a second copy of all of them in memory at once.
    The records are written one JSON line each, with no credential-named value and
    a value JSON cannot hold as its text, exactly as staging writes them, and are
    read back one at a time. The file is private to the process's user and is
    removed by ``close``, or when this object is collected or the process ends.
    """

    def __init__(self, records: Iterable[Any], *, redact: bool = True) -> None:
        self._count = 0
        handle = tempfile.NamedTemporaryFile(  # noqa: SIM115 - closed below, path kept
            "w", encoding="utf-8", prefix=SPILL_PREFIX, suffix=".jsonl", delete=False
        )
        self._path: Optional[str] = handle.name
        self._finalizer = weakref.finalize(self, _remove, handle.name)
        try:
            with handle:
                for record in records:
                    if dataclasses.is_dataclass(record) and not isinstance(record, type):
                        # A tree node, as staging writes it: its fields.
                        record = dataclasses.asdict(record)
                    if redact:
                        encoded = json.dumps(
                            redact_sensitive_fields(record), default=str, separators=(",", ":")
                        )
                    else:
                        encoded = json.dumps(record, separators=(",", ":"))
                    handle.write(encoded)
                    handle.write("\n")
                    self._count += 1
        except BaseException:
            self.close()
            raise

    def __len__(self) -> int:
        return self._count

    def __iter__(self) -> Iterator[Any]:
        if self._path is None:
            raise IntegrationError("These records were released; they cannot be read again.")
        with open(self._path, "r", encoding="utf-8") as handle:
            for line in handle:
                yield json.loads(line)

    def __contains__(self, item: object) -> bool:
        return any(record == item for record in self)

    def close(self) -> None:
        """Removes the file; the records cannot be read afterwards."""
        self._path = None
        self._finalizer()


def spilled(records: Sequence[Any], what: str, *, redact: bool = True) -> Collection[Any]:
    """``records`` in a temporary file, or as they are when the file cannot be
    written or one of them is not JSON: the run then holds them in memory, as it
    did before, rather than lose them."""
    try:
        return SpilledRecords(records, redact=redact)
    except (OSError, TypeError, ValueError) as error:
        _log.warning(
            "Could not keep the records of %s on disk; they stay in memory: %s",
            sanitize_for_log(what, 64),
            sanitize_for_log(error),
        )
        return records


def release(records: object) -> None:
    """Frees what ``spilled`` wrote for ``records``; anything else is left alone."""
    if isinstance(records, SpilledRecords):
        records.close()


def accepted(
    batches: Mapping[str, Collection[Any]], *excluded: AbstractSet[str]
) -> Dict[str, Collection[Any]]:
    """``batches`` without the sources any of ``excluded`` holds."""
    return {
        source: rows
        for source, rows in batches.items()
        if not any(source in names for names in excluded)
    }


class Appended(Collection[Any]):
    """Two collections of records read as one, the first before the second,
    with neither copied: the first may be a file of a whole estate."""

    def __init__(self, first: Collection[Any], second: Collection[Any]) -> None:
        self._first, self._second = first, second

    def __len__(self) -> int:
        return len(self._first) + len(self._second)

    def __iter__(self) -> Iterator[Any]:
        yield from self._first
        yield from self._second

    def __contains__(self, item: object) -> bool:
        return item in self._first or item in self._second


def with_findings(
    batches: Mapping[str, Collection[Any]], findings: Mapping[str, Collection[Any]]
) -> Dict[str, Collection[Any]]:
    """``batches`` with each source's ``findings`` after its own records
    (ADR 0079). The findings of a source that stages no batch are left out:
    they are records of that batch and of no other."""
    return {
        source: Appended(rows, findings[source]) if findings.get(source) else rows
        for source, rows in batches.items()
    }


def staged_records(
    extracted: Mapping[str, Collection[Any]],
    canonical: Mapping[str, Collection[Any]],
    treeless: AbstractSet[str],
    builds_tree: Callable[[str], bool],
) -> Dict[str, Collection[Any]]:
    """The records of each source to stage: tree nodes as extracted (``canonical``),
    a native-delta source's stored catalog (``canonical`` too), or the catalogue
    items of a source that builds no tree (``extracted``).

    A tree source's raw records stand in for its nodes only when its tree came back
    empty while its catalogue did not, as IriusRisk's does without
    IRIUSRISK_PROJECTS. A tree that failed, or was not built this run, stages
    nothing: its raw records carry other IDs and fields, which the crosswalk would
    take for different records.
    """
    batches: Dict[str, Collection[Any]] = {
        source: rows
        for source, rows in extracted.items()
        if not builds_tree(source) or (source in treeless and rows)
    }
    batches.update(canonical)
    return batches


def spill_finops(connector: SourceConnector) -> None:
    """Moves the cost rows ``connector`` keeps for staging to a temporary file, as
    soon as it has read them: as a list they stayed in memory while every other
    source was read, a second copy of a large estate's costs. The connector's tree
    reads its cost rollup from the file. Rows already moved are left where they are."""
    if not isinstance(connector, ReadsCosts):
        return
    found: object = connector.last_finops_records
    if is_json_array(found) and found:
        connector.last_finops_records = spilled(found, f"{connector.source_name} cost rows")


def finops_rows(connectors: Iterable[SourceConnector]) -> Dict[str, Collection[Any]]:
    """The TBM cost rows each connector read this run, as the connector keeps them:
    its own list or the file ``spill_finops`` moved them to, not a copy."""
    rows: Dict[str, Collection[Any]] = {}
    for connector in connectors:
        if not isinstance(connector, ReadsCosts):
            continue
        found: object = connector.last_finops_records
        if isinstance(found, SpilledRecords) or is_json_array(found):
            if found or connector.finops_read:
                rows[connector.source_name] = found
    return rows


def release_finops(connectors: Iterable[SourceConnector]) -> None:
    """Frees what ``spill_finops`` wrote; each connector then drops its own rows."""
    for connector in connectors:
        release(connector.last_finops_records if isinstance(connector, ReadsCosts) else None)
