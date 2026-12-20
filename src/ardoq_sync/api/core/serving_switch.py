"""Which store answers a read: the Lakebase copy, or the SQL warehouse (ADR 0057).

``ServingSwitch`` decides for all readers from the last reading of the copy's
state: every served table must be online with no refresh under way and synced,
the oldest of them no older than the configured age, and the API's role must be
able to read every one and unable to write. A reading is taken when a read
arrives and the last one is STATE_SECONDS old, behind that read; nothing reads
the state while no read arrives, so the endpoint may scale to zero. Until a
reading says the copy may answer the warehouse answers at once. Only a read
that arrives when the last reading was good and is overdue, as after a pause,
waits for the new one, and no longer than OVERDUE_WAIT_SECONDS.

A Lakebase statement that fails for want of a credential or a connection sends
the reads to the warehouse until BREAKER_SECONDS have passed and a new reading
vouches for the copy; so do TIMEOUTS_BEFORE_BREAKER statements stopped at
their time limit within TIMEOUT_WINDOW_SECONDS, while one alone is that read's
own. A statement refused for a privilege or a table that is missing moves the
state to ``role-cannot-read``. The switch never reads a store itself: it is
handed the function that looks at the copy.

Under a pin (``store_pin``) the first read of a request chooses the store for
the ones that follow, so one request is answered by one store; only a copy that
fails under it moves the rest of that request to the warehouse.
"""

import asyncio
import logging
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Deque, Dict, List, Optional, Tuple, TypeVar

from ardoq_sync.api.core.lakebase import (
    MISSING_ACCESS_STATES,
    STATEMENT_TIMEOUT_STATE,
    LakebaseStatementRefusedError,
    LakebaseUnavailableError,
)
from ardoq_sync.api.core.querying import Query, Repository
from ardoq_sync.api.core.store_pin import current_pin
from ardoq_sync.api.settings import SERVING_STORE_LAKEBASE, SERVING_STORE_WAREHOUSE
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.security import sanitize_for_log

# How long one reading of the copy's state decides for every reader.
STATE_SECONDS = 60.0
# After a reading that failed or said no: how long before the next one.
STATE_FAILURE_SECONDS = 15.0
# How long past STATE_SECONDS a good reading still decides while the next one is
# being taken.
STATE_GRACE_SECONDS = 30.0
# A read that finds the last good reading older than both waits this long for
# the new one, and takes the warehouse if it has not come. A reading of an
# endpoint that had scaled to zero took about two seconds when measured, most
# of them the workspace's answer about the tables; one of an endpoint that is
# awake took under one.
OVERDUE_WAIT_SECONDS = 3.0
# After a Lakebase statement failed for want of a connection: how long the
# warehouse serves before the copy's state is read again.
BREAKER_SECONDS = 30.0
# A statement stopped at its time limit is that read's own, until this many
# are stopped within this long: then the copy is slow for everyone.
TIMEOUTS_BEFORE_BREAKER = 3
TIMEOUT_WINDOW_SECONDS = 60.0

# Why the warehouse serves although Lakebase is configured.
REASON_STATE_UNAVAILABLE = "copy-state-unavailable"
REASON_NOT_ONLINE = "table-not-online"
REASON_UPDATING = "table-updating"
REASON_NEVER_SYNCED = "table-never-synced"
REASON_TOO_OLD = "copy-too-old"
REASON_ROLE_CAN_WRITE = "role-can-write"
REASON_CANNOT_READ = "role-cannot-read"
REASON_STATEMENT_FAILED = "lakebase-statement-failed"

_T = TypeVar("_T")


@dataclass(frozen=True)
class CopyReading:
    """What one look at the copy found: when its oldest table last read its
    source, or why it cannot be served."""

    as_of: Optional[datetime] = None
    reason: Optional[str] = None


@dataclass(frozen=True)
class ServingState:
    """Where reads go now, for the status resource."""

    store: str
    configured_store: str
    as_of: Optional[datetime] = None
    age_seconds: Optional[int] = None
    max_age_seconds: Optional[int] = None
    reason: Optional[str] = None

    def as_record(self) -> Dict[str, Any]:
        record: Dict[str, Any] = {"store": self.store, "configured_store": self.configured_store}
        for name in ("as_of", "age_seconds", "max_age_seconds", "reason"):
            value = getattr(self, name)
            if value is not None:
                record[name] = value
        return record


WAREHOUSE_STATE = ServingState(SERVING_STORE_WAREHOUSE, SERVING_STORE_WAREHOUSE)


async def _in_thread(read: Callable[[], CopyReading]) -> CopyReading:
    return await asyncio.to_thread(read)


class ServingSwitch:
    """Decides, for every reader, whether the Lakebase copy may answer."""

    def __init__(
        self,
        read: Callable[[], CopyReading],
        max_age_seconds: int,
        clock: Callable[[], float] = time.monotonic,
        now: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
        in_thread: Callable[[Callable[[], CopyReading]], Awaitable[CopyReading]] = _in_thread,
    ) -> None:
        self._log = logging.getLogger(f"{__name__}.ServingSwitch")
        self._read = read
        self._in_thread = in_thread
        self._max_age = max_age_seconds
        self._clock = clock
        self._now = now
        # The last reading and when it was taken; None until the first.
        self._reading: Optional[CopyReading] = None
        self._read_at = float("-inf")
        # The reading being taken, if one is: never more than one at a time.
        self._probe: Optional["asyncio.Task[None]"] = None
        self._failed_at = float("-inf")
        # When each of the last statements stopped at its time limit was.
        self._timeouts: Deque[float] = deque(maxlen=TIMEOUTS_BEFORE_BREAKER)
        # What was last logged, so a state is reported when it changes, not on
        # every request.
        self._reported: Optional[Tuple[str, Optional[str]]] = None

    def _due(self) -> bool:
        reading = self._reading
        if reading is None:
            return True
        if reading.reason is None:
            wait = STATE_SECONDS
        elif reading.reason == REASON_STATEMENT_FAILED:
            wait = BREAKER_SECONDS
        else:
            wait = STATE_FAILURE_SECONDS
        return self._clock() - self._read_at >= wait

    def start(self) -> None:
        """Takes a reading in the background when one is due and none is being
        taken. Needs a running event loop; waits for nothing."""
        if self._probe is None and self._due():
            self._probe = asyncio.ensure_future(self._take())

    async def refresh(self) -> None:
        """Takes a reading when one is due and waits for it: for a caller that
        would rather wait than be told the state is not known yet."""
        self.start()
        probe = self._probe
        if probe is not None:
            await asyncio.shield(probe)

    def close(self) -> None:
        """Stops a reading that is being taken. Called from any thread, also after
        the event loop the reading belonged to has ended."""
        probe, self._probe = self._probe, None
        if probe is not None and not probe.get_loop().is_closed():
            probe.get_loop().call_soon_threadsafe(probe.cancel)

    async def _take(self) -> None:
        started = self._clock()
        try:
            try:
                reading = await self._in_thread(self._read)
            except APIError as error:
                # Whatever kept the state from being read, the warehouse can answer.
                self._log.warning(
                    "The Lakebase copy's state is unknown: %s", sanitize_for_log(error)
                )
                reading = CopyReading(reason=REASON_STATE_UNAVAILABLE)
            except Exception as error:
                self._log.error(
                    "Reading the Lakebase copy's state failed (%s): %s",
                    type(error).__name__,
                    sanitize_for_log(error),
                )
                reading = CopyReading(reason=REASON_STATE_UNAVAILABLE)
            if started >= self._failed_at:
                # A reading begun before a statement failed says nothing of the
                # copy after it.
                self._reading = reading
                self._read_at = self._clock()
        finally:
            self._probe = None

    def _overdue(self) -> bool:
        """Whether the last reading was good and is too old to decide by."""
        reading = self._reading
        return (
            reading is not None
            and reading.reason is None
            and self._clock() - self._read_at >= STATE_SECONDS + STATE_GRACE_SECONDS
        )

    def _current(self) -> CopyReading:
        reading = self._reading
        if reading is None or self._overdue():
            return CopyReading(reason=REASON_STATE_UNAVAILABLE)
        return reading

    async def state(self) -> ServingState:
        """Where a read goes at this moment, and how old the copy is. A reading
        that is due is taken behind this answer. Only when the last reading was
        good and is overdue does the answer wait for the new one, and no longer
        than OVERDUE_WAIT_SECONDS: the copy was sound when last seen, and a
        short wait keeps the first read after a pause on it."""
        self.start()
        probe = self._probe
        if probe is not None and self._overdue():
            # The reading goes on when the wait ends, or the caller leaves.
            await asyncio.wait({probe}, timeout=OVERDUE_WAIT_SECONDS)
        reading = self._current()
        reason = reading.reason
        age: Optional[int] = None
        if reading.as_of is not None:
            age = max(0, int((self._now() - reading.as_of).total_seconds()))
            if reason is None and age > self._max_age:
                reason = REASON_TOO_OLD
        store = SERVING_STORE_LAKEBASE if reason is None else SERVING_STORE_WAREHOUSE
        self._report(store, reason)
        return ServingState(
            store, SERVING_STORE_LAKEBASE, reading.as_of, age, self._max_age, reason
        )

    def _report(self, store: str, reason: Optional[str]) -> None:
        if self._reported == (store, reason):
            return
        self._reported = (store, reason)
        if reason is None:
            self._log.info("Reads are served from the Lakebase copy.")
        else:
            self._log.warning("Reads are served from the SQL warehouse: %s.", reason)

    async def lakebase(self) -> bool:
        return (await self.state()).store == SERVING_STORE_LAKEBASE

    def failed(self, error: LakebaseUnavailableError) -> None:
        """The copy could not be reached under a read: the warehouse serves for
        BREAKER_SECONDS, and after them until a new reading vouches for the copy."""
        self._failed_at = self._read_at = self._clock()
        self._reading = CopyReading(reason=REASON_STATEMENT_FAILED)
        self._timeouts.clear()
        self._log.warning(
            "A Lakebase read failed; the SQL warehouse answers for at least %d s: %s",
            int(BREAKER_SECONDS),
            sanitize_for_log(error),
        )

    def cannot_read(self, error: LakebaseUnavailableError) -> None:
        """Lakebase refused a read for a privilege, a table or the schema: the
        warehouse serves until a reading finds the role able to read them all.
        Without this every read would be sent to the copy, refused, and sent
        again to the warehouse."""
        self._failed_at = self._read_at = self._clock()
        self._reading = CopyReading(reason=REASON_CANNOT_READ)
        self._log.error(
            "The Lakebase role was refused a served table; the SQL warehouse answers "
            "until it may read them all: %s",
            sanitize_for_log(error),
        )

    def _under_a_read(self, error: LakebaseUnavailableError) -> None:
        """What a statement that failed under a read says of the copy."""
        if isinstance(error, LakebaseStatementRefusedError):
            if error.sqlstate in MISSING_ACCESS_STATES:
                self.cannot_read(error)
            # Any other refusal says nothing of the copy's health: one caller's
            # bad value must not move everyone to the warehouse.
            return
        if error.sqlstate != STATEMENT_TIMEOUT_STATE:
            self.failed(error)
            return
        now = self._clock()
        self._timeouts.append(now)
        if (
            len(self._timeouts) == TIMEOUTS_BEFORE_BREAKER
            and now - self._timeouts[0] <= TIMEOUT_WINDOW_SECONDS
        ):
            self.failed(error)

    async def run(
        self, lakebase: Callable[[], Awaitable[_T]], warehouse: Callable[[], Awaitable[_T]]
    ) -> _T:
        """``lakebase()`` when the copy may answer, else ``warehouse()``; and
        ``warehouse()`` too when the copy fails under the read. Within
        a pin the first read chooses for the ones that follow."""
        pin = current_pin()
        if pin is not None and pin.store is not None:
            from_copy = pin.store == SERVING_STORE_LAKEBASE
        else:
            from_copy = await self.lakebase()
            if pin is not None:
                pin.store = SERVING_STORE_LAKEBASE if from_copy else SERVING_STORE_WAREHOUSE
        if from_copy:
            try:
                return await lakebase()
            except LakebaseUnavailableError as error:
                self._under_a_read(error)
                if pin is not None:
                    pin.store = SERVING_STORE_WAREHOUSE
        return await warehouse()


class SwitchedRepository:
    """One view, read from whichever store the switch names."""

    def __init__(self, switch: ServingSwitch, lakebase: Repository, warehouse: Repository) -> None:
        self._switch = switch
        self._lakebase = lakebase
        self._warehouse = warehouse

    async def fetch(self, query: Query) -> List[Dict[str, Any]]:
        return await self._switch.run(
            lambda: self._lakebase.fetch(query), lambda: self._warehouse.fetch(query)
        )


async def settle(switch: Optional[ServingSwitch]) -> ServingState:
    """The serving state to report; the warehouse's when no copy is configured."""
    if switch is None:
        return WAREHOUSE_STATE
    return await asyncio.shield(switch.state())
