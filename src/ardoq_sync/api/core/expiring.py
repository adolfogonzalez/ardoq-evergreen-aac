"""Values a request may share with the ones that arrive beside it: loaded once,
kept for a few seconds, and dropped when they are older than that."""

import asyncio
import time
from collections import OrderedDict
from typing import Any, Awaitable, Callable, Dict, Tuple


def _retrieved(load: "asyncio.Future[Any]") -> None:
    # Every reader may have gone before the load failed; its error is then no one's.
    if not load.cancelled():
        load.exception()


class ExpiringValues:
    """Values kept for ``seconds``, the ``max_entries`` loaded last at most.

    One load runs per key at a time and every request that arrives while it runs
    is answered by it, its failure included. A failure is then raised again for
    ``failure_seconds`` without another load, so readers of a source that is down
    do not each wait out its timeout. A reader that is cancelled leaves the load
    running for the others. A value is handed out as it is, not copied: it may be
    megabytes, and whoever reads it must not change it.
    """

    def __init__(
        self,
        seconds: float,
        max_entries: int,
        clock: Callable[[], float] = time.monotonic,
        failure_seconds: float = 0.0,
    ) -> None:
        self._seconds = seconds
        self._max_entries = max_entries
        self._clock = clock
        self._failure_seconds = failure_seconds
        # Key -> (loaded at, value), the entry loaded longest ago first.
        self._values: "OrderedDict[str, Tuple[float, Any]]" = OrderedDict()
        self._failures: Dict[str, Tuple[float, Exception]] = {}
        self._loading: Dict[str, "asyncio.Future[Any]"] = {}
        # Raised by clear(): a load that started before it keeps nothing.
        self._cleared = 0

    def _drop_expired(self) -> None:
        now = self._clock()
        for key in [k for k, (at, _) in self._values.items() if now - at >= self._seconds]:
            del self._values[key]
        for key in [
            k for k, (at, _) in self._failures.items() if now - at >= self._failure_seconds
        ]:
            del self._failures[key]

    async def get(self, key: str, load: Callable[[], Awaitable[Any]]) -> Any:
        self._drop_expired()
        held = self._values.get(key)
        if held is not None:
            return held[1]
        failed = self._failures.get(key)
        if failed is not None:
            raise failed[1]
        loading = self._loading.get(key)
        if loading is None:
            loading = asyncio.ensure_future(self._load(key, load, self._cleared))
            loading.add_done_callback(_retrieved)
            self._loading[key] = loading
        return await asyncio.shield(loading)

    async def _load(self, key: str, load: Callable[[], Awaitable[Any]], cleared: int) -> Any:
        try:
            value = await load()
        except Exception as error:
            if cleared == self._cleared and self._failure_seconds > 0:
                self._failures[key] = (self._clock(), error)
            raise
        finally:
            if cleared == self._cleared:
                self._loading.pop(key, None)
        if cleared == self._cleared:
            self._values.pop(key, None)
            self._values[key] = (self._clock(), value)
            while len(self._values) > self._max_entries:
                self._values.popitem(last=False)
        return value

    def clear(self) -> None:
        """Forgets every value and failure; a load still running answers those
        already waiting for it and nobody else."""
        self._cleared += 1
        self._values.clear()
        self._failures.clear()
        self._loading.clear()
