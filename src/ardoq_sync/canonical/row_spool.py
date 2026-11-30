"""Rows kept in a local temporary file between being prepared and being written.

A source's records become Bronze, cleansed and quarantine rows before any of
them is written to the volume. Held as lists, the rows of a large source were a
second and third copy of it in the driver's memory; a spool holds one row at a
time and its count.
"""

import json
import tempfile
from typing import (
    IO,
    Any,
    Dict,
    Generator,
    Iterator,
    List,
    Mapping,
    Optional,
    Sequence,
    Union,
    cast,
    overload,
)

from ardoq_sync.utils.exceptions import IntegrationError

SPOOL_PREFIX = "ardoq-sync-rows-"


class RowSpool(Sequence[Dict[str, Any]]):
    """The rows of one table, appended once and read back in the order appended.

    Each row is one JSON line, which is how it is written to the volume, so
    reading one back gives what the warehouse will be given. The file has no
    name, is private to the process and goes when the spool is closed or
    collected. It has one position, so it is read by one reader at a time and
    not while rows are added: a second reader or an append during a read raises
    instead of losing rows.
    """

    def __init__(self) -> None:
        self._count = 0
        self._handle: Optional[IO[str]] = None
        self._reading = False

    def _file(self) -> IO[str]:
        if self._handle is None:
            try:
                self._handle = tempfile.TemporaryFile(  # noqa: SIM115 - closed by close()
                    "w+", encoding="utf-8", prefix=SPOOL_PREFIX
                )
            except OSError as error:
                raise IntegrationError(
                    f"Could not open a temporary file for prepared rows: {error}"
                ) from error
        return self._handle

    def append(self, row: Mapping[str, Any]) -> None:
        if self._reading:
            raise IntegrationError("A row was added to prepared rows that are being read.")
        try:
            handle = self._file()
            handle.write(json.dumps(row, separators=(",", ":")))
            handle.write("\n")
        except OSError as error:
            raise IntegrationError(f"Could not keep a prepared row on disk: {error}") from error
        self._count += 1

    def __len__(self) -> int:
        return self._count

    def __iter__(self) -> Iterator[Dict[str, Any]]:
        if self._handle is None:
            return
        if self._reading:
            raise IntegrationError("Prepared rows are already being read.")
        handle = self._handle
        self._reading = True
        try:
            handle.seek(0)
            for line in handle:
                yield json.loads(line)
        except OSError as error:
            raise IntegrationError(f"Could not read the prepared rows back: {error}") from error
        finally:
            self._reading = False
            # Back to the end, where the next row is added.
            if not handle.closed:
                handle.seek(0, 2)

    @overload
    def __getitem__(self, index: int) -> Dict[str, Any]: ...

    @overload
    def __getitem__(self, index: slice) -> List[Dict[str, Any]]: ...

    def __getitem__(self, index: Union[int, slice]) -> Union[Dict[str, Any], List[Dict[str, Any]]]:
        if isinstance(index, slice):
            return list(self)[index]
        position = index + self._count if index < 0 else index
        if not 0 <= position < self._count:
            raise IndexError("row index out of range")
        rows = iter(self)
        try:
            for at, row in enumerate(rows):
                if at == position:
                    return row
        finally:
            # Ends the read now, not when the iterator is collected.
            cast(Generator[Dict[str, Any], None, None], rows).close()
        raise IndexError("row index out of range")

    def close(self) -> None:
        """Removes the file. The spool is empty afterwards."""
        if self._handle is not None:
            self._handle.close()
            self._handle = None
        self._count = 0
        self._reading = False
