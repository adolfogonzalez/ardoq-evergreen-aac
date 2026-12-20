"""One store for the reads of one request (ADR 0057).

With the Lakebase copy configured, a read is answered by the copy or by the SQL
warehouse. A request that makes several reads must not have some of each: the
two can be minutes apart. ``pin_store`` and ``one_store`` mark where a request
begins; the serving switch then sends every read made under the mark to the
store the first of them was sent to. Only a copy that fails under such a read
moves the rest of the request to the warehouse.

This module imports nothing but the standard library, so the MCP protocol can
mark a tool call without loading the web framework.
"""

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Generator, Optional


@dataclass
class StorePin:
    """The store the reads of one request go to, once the first has chosen it."""

    store: Optional[str] = None


_PIN: ContextVar[Optional[StorePin]] = ContextVar("ardoq_sync_serving_store", default=None)


def current_pin() -> Optional[StorePin]:
    """The pin of the request being served, or None outside one."""
    return _PIN.get()


def pin_store() -> None:
    """From here on, the reads of the calling task and the tasks it starts go to
    one store. For a task that serves one request and ends with it."""
    _PIN.set(StorePin())


@contextmanager
def one_store() -> Generator[None, None, None]:
    """The reads made within the block go to one store."""
    token = _PIN.set(StorePin())
    try:
        yield
    finally:
        _PIN.reset(token)
