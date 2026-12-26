"""Which store answers a read, and what the API says about it (ADR 0057).

The Lakebase copy answers only while every served table is online and synced,
none is older than allowed and the API's role can change none; in every other
case, and whenever the copy fails under a read, the SQL warehouse answers. A
read is never refused because the copy is away, and never answered from a copy
that could not be vouched for.
"""

import ast
import asyncio
import dataclasses
import inspect
import logging
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import (
    Any,
    Awaitable,
    Callable,
    Dict,
    List,
    Mapping,
    Optional,
    Sequence,
    Sized,
    Tuple,
    cast,
)
from unittest.mock import patch

from _api_support import INTEL, OPERATE, READ, ApiTestCase, auth
from pydantic import BaseModel

import ardoq_sync.api
import ardoq_sync.mcp
from ardoq_sync.api import app as api_app
from ardoq_sync.api.core import serving_switch
from ardoq_sync.api.core.lakebase import (
    MISSING_ACCESS_STATES,
    NO_CREDENTIAL,
    STATEMENT_TIMEOUT_STATE,
    LakebaseStatementRefusedError,
    LakebaseTarget,
    LakebaseUnavailableError,
    SyncedTableState,
)
from ardoq_sync.api.core.querying import Query, SortKey
from ardoq_sync.api.core.serving_switch import (
    BREAKER_SECONDS,
    REASON_CANNOT_READ,
    REASON_NEVER_SYNCED,
    REASON_NOT_ONLINE,
    REASON_ROLE_CAN_WRITE,
    REASON_STATE_UNAVAILABLE,
    REASON_STATEMENT_FAILED,
    REASON_TOO_OLD,
    REASON_UPDATING,
    STATE_FAILURE_SECONDS,
    STATE_GRACE_SECONDS,
    STATE_SECONDS,
    TIMEOUT_WINDOW_SECONDS,
    TIMEOUTS_BEFORE_BREAKER,
    WAREHOUSE_STATE,
    CopyReading,
    ServingSwitch,
    settle,
)
from ardoq_sync.api.core.serving_tables import served_views
from ardoq_sync.api.core.store_pin import StorePin, current_pin, one_store, pin_store
from ardoq_sync.api.problems import ApiProblem
from ardoq_sync.api.service import serving_store
from ardoq_sync.api.service.data import DataSource, ServiceData
from ardoq_sync.api.service.serving_store import CopyInspector, SwitchedData, lakebase_backend
from ardoq_sync.api.service.unity_catalog_data import UnityCatalogData
from ardoq_sync.api.settings import (
    DEFAULT_LAKEBASE_MAX_AGE_SECONDS,
    ApiSettings,
    LakebaseServing,
    lakebase_serving_from_env,
)
from ardoq_sync.mcp import server as mcp_server
from ardoq_sync.mcp.gold_queries import GoldViews
from ardoq_sync.mcp.protocol import Caller, McpServer, Tool
from ardoq_sync.utils.exceptions import APIError, ConfigurationError

NOW = datetime(2026, 12, 20, 15, 0, tzinfo=timezone.utc)
SYNCED = NOW - timedelta(minutes=20)
MAX_AGE = 3_600
HOST = "ep-quiet-meadow-a1b2c3d4.database.centralus.azuredatabricks.net"
ENDPOINT = "projects/ardoq-sync/branches/production/endpoints/primary"
ROLE = "0f1e2d3c-4b5a-6978-8695-a4b3c2d1e0f9"
TARGET = LakebaseTarget(HOST, ENDPOINT, "databricks_postgres", ROLE, "arch.ardoq_serving")
WORKSPACE = "https://adb-1234567890123456.7.azuredatabricks.net"
LAKEBASE_ENV = {
    "ARDOQ_API_SERVING_STORE": "lakebase",
    "ARDOQ_API_LAKEBASE_HOST": HOST,
    "ARDOQ_API_LAKEBASE_ENDPOINT": ENDPOINT,
    "ARDOQ_API_LAKEBASE_ROLE": ROLE,
    "ARDOQ_API_LAKEBASE_SCHEMA": "arch.ardoq_serving",
}
STATUS = "/api/v1/serving-status"


class _NoStatements:
    def execute(
        self,
        statement: str,
        parameters: Optional[Mapping[str, str]] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> List[List[Any]]:
        raise AssertionError("no statement is expected")


WAREHOUSE_DATA = UnityCatalogData(_NoStatements(), "arch.inventory")
LOGGER = "ardoq_sync.api.core.serving_switch"


class Copy:
    """What the switch is told about the copy; counts how often it is asked."""

    def __init__(self, reading: Optional[CopyReading] = None) -> None:
        self.reading: Any = reading or CopyReading(as_of=SYNCED)
        self.read = 0

    def __call__(self) -> CopyReading:
        self.read += 1
        if isinstance(self.reading, Exception):
            raise self.reading
        found: CopyReading = self.reading
        return found


class Clock:
    def __init__(self) -> None:
        self.elapsed = 0.0

    def __call__(self) -> float:
        return self.elapsed

    def now(self) -> datetime:
        return NOW + timedelta(seconds=self.elapsed)


def unread_switch(copy: Callable[[], CopyReading], clock: Optional[Clock] = None) -> ServingSwitch:
    clock = clock or Clock()
    return ServingSwitch(copy, MAX_AGE, clock=clock, now=clock.now)


async def switch_over(copy: Copy, clock: Optional[Clock] = None) -> ServingSwitch:
    """A switch that has taken its first reading of ``copy``."""
    switch = unread_switch(copy, clock)
    await switch.refresh()
    return switch


class HeldCopy:
    """A copy whose state takes as long to read as the test holds it for: an
    endpoint that does not answer."""

    def __init__(self) -> None:
        self.release = threading.Event()
        self.started = threading.Event()
        self.read = 0

    def __call__(self) -> CopyReading:
        self.read += 1
        self.started.set()
        self.release.wait(10)
        return CopyReading(as_of=SYNCED)


class TestTheSwitch(unittest.IsolatedAsyncioTestCase):
    async def test_a_fresh_online_copy_answers_and_says_how_old_it_is(self) -> None:
        switch = await switch_over(Copy())
        with self.assertLogs(LOGGER, logging.INFO) as logs:
            state = await switch.state()
        self.assertEqual(
            state.as_record(),
            {
                "store": "lakebase",
                "configured_store": "lakebase",
                "as_of": SYNCED,
                "age_seconds": 1_200,
                "max_age_seconds": MAX_AGE,
            },
        )
        self.assertTrue(await switch.lakebase())
        self.assertIn("Lakebase copy", logs.output[0])

    async def test_no_reader_waits_for_the_first_reading(self) -> None:
        copy = HeldCopy()
        switch = unread_switch(copy)
        try:
            with self.assertLogs(LOGGER, logging.WARNING):
                for _ in range(20):
                    state = await asyncio.wait_for(switch.state(), 1)
                    self.assertEqual(
                        (state.store, state.reason), ("warehouse", REASON_STATE_UNAVAILABLE)
                    )
            await asyncio.to_thread(copy.started.wait, 5)
            # One reading is being taken, however many readers asked.
            self.assertEqual(copy.read, 1)
        finally:
            copy.release.set()
        await switch.refresh()
        self.assertTrue(await switch.lakebase())

    async def test_no_reader_waits_for_a_reading_after_one_that_failed(self) -> None:
        # An endpoint that cannot be reached: the reading fails, and the next
        # one, taken 15 seconds on, hangs for as long as a connection is waited
        # for. Every reader meanwhile is answered at once, by the warehouse.
        clock = Clock()
        copy = Copy()
        copy.reading = LakebaseUnavailableError("Lakebase statement failed.")
        held = HeldCopy()
        calls: List[int] = []

        def read() -> CopyReading:
            calls.append(1)
            return copy() if len(calls) == 1 else held()

        switch = unread_switch(read, clock)
        try:
            with self.assertLogs(LOGGER, logging.WARNING):
                await switch.refresh()
                clock.elapsed = STATE_FAILURE_SECONDS + 1
                for _ in range(20):
                    state = await asyncio.wait_for(switch.state(), 1)
                    self.assertEqual(
                        (state.store, state.reason), ("warehouse", REASON_STATE_UNAVAILABLE)
                    )
                await asyncio.to_thread(held.started.wait, 5)
            self.assertEqual(len(calls), 2)
        finally:
            held.release.set()
        await switch.refresh()

    async def test_a_good_reading_decides_while_the_next_is_taken_but_not_for_long(self) -> None:
        clock = Clock()
        copy = Copy()
        held = HeldCopy()
        calls: List[int] = []

        def read() -> CopyReading:
            calls.append(1)
            return copy() if len(calls) == 1 else held()

        switch = unread_switch(read, clock)
        await switch.refresh()
        try:
            clock.elapsed = STATE_SECONDS + 1
            # Within the grace the old reading decides, and nothing is waited for.
            with patch.object(serving_switch, "OVERDUE_WAIT_SECONDS", 30.0):
                self.assertTrue(await asyncio.wait_for(switch.lakebase(), 1))
            clock.elapsed = STATE_SECONDS + STATE_GRACE_SECONDS
            # Past it the read waits for the new reading, a bounded time, and
            # takes the warehouse when that has not come.
            started = asyncio.get_running_loop().time()
            with (
                patch.object(serving_switch, "OVERDUE_WAIT_SECONDS", 0.05),
                self.assertLogs(LOGGER, logging.WARNING),
            ):
                state = await asyncio.wait_for(switch.state(), 1)
            self.assertGreaterEqual(asyncio.get_running_loop().time() - started, 0.04)
            self.assertEqual((state.store, state.reason), ("warehouse", REASON_STATE_UNAVAILABLE))
            # The reading goes on behind the read that gave up on it.
            self.assertEqual(len(calls), 2)
        finally:
            held.release.set()
        await switch.refresh()
        self.assertTrue(await switch.lakebase())

    async def test_the_first_read_after_a_pause_waits_for_a_reading_and_takes_the_copy(
        self,
    ) -> None:
        clock = Clock()
        copy = Copy()
        switch = await switch_over(copy, clock)
        clock.elapsed = 600
        # The wait is long here: the read returns when the reading does, not
        # when the wait ends.
        with patch.object(serving_switch, "OVERDUE_WAIT_SECONDS", 30.0):
            state = await asyncio.wait_for(switch.state(), 5)
        self.assertEqual((state.store, state.reason, copy.read), ("lakebase", None, 2))

    async def test_after_a_pause_a_copy_no_longer_sound_is_not_read(self) -> None:
        clock = Clock()
        copy = Copy()
        switch = await switch_over(copy, clock)
        clock.elapsed = 600
        copy.reading = CopyReading(reason=REASON_UPDATING)
        with self.assertLogs(LOGGER, logging.WARNING):
            state = await asyncio.wait_for(switch.state(), 5)
        self.assertEqual((state.store, state.reason), ("warehouse", REASON_UPDATING))

    async def test_only_a_good_reading_that_is_overdue_is_waited_for(self) -> None:
        # Never read, and last read as unfit: the warehouse answers at once,
        # however long the reading behind the read takes.
        for first in (None, CopyReading(reason=REASON_NOT_ONLINE)):
            with self.subTest(first=first):
                clock = Clock()
                held = HeldCopy()
                readings: List[int] = []

                def read(
                    first: Optional[CopyReading] = first,
                    held: HeldCopy = held,
                    readings: List[int] = readings,
                ) -> CopyReading:
                    readings.append(1)
                    if first is not None and len(readings) == 1:
                        return first
                    return held()

                switch = unread_switch(read, clock)
                try:
                    with (
                        patch.object(serving_switch, "OVERDUE_WAIT_SECONDS", 30.0),
                        self.assertLogs(LOGGER, logging.WARNING),
                    ):
                        if first is not None:
                            await switch.refresh()
                            clock.elapsed = 600
                        state = await asyncio.wait_for(switch.state(), 1)
                    self.assertEqual(state.store, "warehouse")
                finally:
                    held.release.set()
                await switch.refresh()

    async def test_nothing_reads_the_state_while_no_read_arrives(self) -> None:
        # No loop of its own: an endpoint nobody reads from is left to scale to
        # zero.
        clock = Clock()
        copy = Copy()
        switch = await switch_over(copy, clock)
        for elapsed in (STATE_SECONDS, 600.0, 86_400.0):
            clock.elapsed = elapsed
            await asyncio.sleep(0.01)
        self.assertEqual(copy.read, 1)
        self.assertEqual([name for name in dir(switch) if "loop" in name or "interval" in name], [])
        self.assertNotIn("sleep", inspect.getsource(serving_switch))

    async def test_a_copy_older_than_allowed_is_not_served(self) -> None:
        on_the_limit = Copy(CopyReading(as_of=NOW - timedelta(seconds=MAX_AGE)))
        self.assertTrue(await (await switch_over(on_the_limit)).lakebase())
        too_old = Copy(CopyReading(as_of=NOW - timedelta(seconds=MAX_AGE + 1)))
        with self.assertLogs(LOGGER, logging.WARNING):
            state = await (await switch_over(too_old)).state()
        self.assertEqual((state.store, state.reason), ("warehouse", REASON_TOO_OLD))
        self.assertEqual((state.as_of, state.age_seconds), (too_old.reading.as_of, MAX_AGE + 1))

    async def test_a_copy_that_ages_past_the_limit_between_readings_stops_answering(self) -> None:
        clock = Clock()
        copy = Copy(CopyReading(as_of=NOW - timedelta(seconds=MAX_AGE - 10)))
        switch = await switch_over(copy, clock)
        self.assertTrue(await switch.lakebase())
        clock.elapsed = 11
        with self.assertLogs(LOGGER, logging.WARNING):
            self.assertFalse(await switch.lakebase())
        # The age is worked out at each read; the copy was not asked again.
        self.assertEqual(copy.read, 1)

    async def test_every_reason_the_copy_gives_sends_reads_to_the_warehouse(self) -> None:
        for reason in (
            REASON_NOT_ONLINE,
            REASON_UPDATING,
            REASON_NEVER_SYNCED,
            REASON_ROLE_CAN_WRITE,
        ):
            with self.subTest(reason=reason), self.assertLogs(LOGGER, logging.WARNING):
                state = await (await switch_over(Copy(CopyReading(reason=reason)))).state()
                self.assertEqual((state.store, state.reason), ("warehouse", reason))
                self.assertEqual(state.configured_store, "lakebase")
                self.assertNotIn("as_of", state.as_record())

    async def test_a_state_that_cannot_be_read_sends_reads_to_the_warehouse(self) -> None:
        for error in (
            LakebaseUnavailableError("Lakebase workspace request failed with status 403."),
            APIError("Could not sign in."),
            RuntimeError("the thread pool is shut down"),
        ):
            with self.subTest(error=type(error).__name__):
                with self.assertLogs(LOGGER, logging.WARNING):
                    state = await (await switch_over(self._failing(error))).state()
                self.assertEqual(
                    (state.store, state.reason), ("warehouse", REASON_STATE_UNAVAILABLE)
                )

    @staticmethod
    def _failing(error: Exception) -> Copy:
        copy = Copy()
        copy.reading = error
        return copy

    async def test_the_state_is_read_once_a_minute_however_many_reads_ask(self) -> None:
        clock = Clock()
        copy = Copy()
        switch = await switch_over(copy, clock)
        for _ in range(50):
            await switch.lakebase()
        self.assertEqual(copy.read, 1)
        clock.elapsed = STATE_SECONDS + 1
        for _ in range(50):
            await switch.lakebase()
        await switch.refresh()
        self.assertEqual(copy.read, 2)

    async def test_a_failed_reading_is_tried_again_sooner(self) -> None:
        clock = Clock()
        copy = self._failing(LakebaseUnavailableError("down"))
        with self.assertLogs(LOGGER, logging.WARNING):
            switch = await switch_over(copy, clock)
            for _ in range(5):
                self.assertFalse(await switch.lakebase())
        self.assertEqual(copy.read, 1)
        copy.reading = CopyReading(as_of=SYNCED)
        clock.elapsed = STATE_FAILURE_SECONDS + 1
        await switch.refresh()
        with self.assertLogs(LOGGER, logging.INFO):
            self.assertTrue(await switch.lakebase())
        self.assertEqual(copy.read, 2)

    async def test_a_change_of_store_is_logged_once(self) -> None:
        clock = Clock()
        switch = await switch_over(Copy(), clock)
        with self.assertLogs(LOGGER, logging.INFO) as logs:
            for _ in range(5):
                await switch.state()
            switch.failed(LakebaseUnavailableError("Lakebase statement failed (X, 57014)."))
            for _ in range(5):
                await switch.state()
            clock.elapsed = BREAKER_SECONDS + 1
            await switch.refresh()
            await switch.state()
        self.assertEqual(
            [line.split(":", 2)[2].strip()[:38] for line in logs.output],
            [
                "Reads are served from the Lakebase cop",
                "A Lakebase read failed; the SQL wareho",
                "Reads are served from the SQL warehous",
                "Reads are served from the Lakebase cop",
            ],
        )

    async def test_after_a_failed_read_the_copy_waits_for_a_reading_that_vouches_for_it(
        self,
    ) -> None:
        clock = Clock()
        copy = Copy()
        switch = await switch_over(copy, clock)
        with self.assertLogs(LOGGER, logging.WARNING):
            switch.failed(LakebaseUnavailableError("Lakebase statement failed."))
            clock.elapsed = BREAKER_SECONDS - 1
            await switch.refresh()
            self.assertEqual(copy.read, 1)
            self.assertEqual((await switch.state()).reason, REASON_STATEMENT_FAILED)
            # The half minute over, the copy is not tried under a read: its state
            # is read first, and until it is the warehouse goes on answering.
            copy.reading = LakebaseUnavailableError("still down")
            clock.elapsed = BREAKER_SECONDS + 1
            self.assertFalse(await switch.lakebase())
            await switch.refresh()
            self.assertEqual(copy.read, 2)
            self.assertEqual((await switch.state()).reason, REASON_STATE_UNAVAILABLE)

    async def test_a_reading_begun_before_a_read_failed_does_not_vouch_for_the_copy(self) -> None:
        clock = Clock()
        held = HeldCopy()
        switch = unread_switch(held, clock)
        with self.assertLogs(LOGGER, logging.WARNING):
            await switch.state()
            await asyncio.to_thread(held.started.wait, 5)
            clock.elapsed = 1
            switch.failed(LakebaseUnavailableError("Lakebase statement failed."))
            held.release.set()
            await switch.refresh()
            self.assertEqual((await switch.state()).reason, REASON_STATEMENT_FAILED)

    async def test_closing_stops_a_reading_that_is_being_taken(self) -> None:
        held = HeldCopy()
        switch = unread_switch(held)
        with self.assertLogs(LOGGER, logging.WARNING):
            await switch.state()
        await asyncio.to_thread(switch.close)
        held.release.set()
        await asyncio.sleep(0)
        switch.close()


class TestAReadUnderTheSwitch(unittest.IsolatedAsyncioTestCase):
    @staticmethod
    async def _from_lakebase() -> str:
        return "lakebase"

    @staticmethod
    async def _from_warehouse() -> str:
        return "warehouse"

    async def test_the_copy_answers_while_it_may(self) -> None:
        switch = await switch_over(Copy())
        self.assertEqual(await switch.run(self._from_lakebase, self._from_warehouse), "lakebase")

    async def test_the_warehouse_answers_when_the_copy_may_not(self) -> None:
        asked: List[str] = []

        async def lakebase() -> str:
            asked.append("lakebase")
            return "lakebase"

        with self.assertLogs(LOGGER, logging.WARNING):
            switch = await switch_over(Copy(CopyReading(reason=REASON_NOT_ONLINE)))
            self.assertEqual(await switch.run(lakebase, self._from_warehouse), "warehouse")
        self.assertEqual(asked, [])

    async def test_a_read_the_copy_fails_is_answered_by_the_warehouse(self) -> None:
        clock = Clock()
        switch = await switch_over(Copy(), clock)
        attempts: List[float] = []

        async def lakebase() -> str:
            attempts.append(clock.elapsed)
            if clock.elapsed < 100:
                raise LakebaseUnavailableError("Lakebase statement failed.")
            return "lakebase"

        with self.assertLogs(LOGGER, logging.WARNING):
            self.assertEqual(await switch.run(lakebase, self._from_warehouse), "warehouse")
            # For the next half minute the copy is not tried at all.
            state = await switch.state()
            self.assertEqual((state.store, state.reason), ("warehouse", REASON_STATEMENT_FAILED))
            self.assertEqual(await switch.run(lakebase, self._from_warehouse), "warehouse")
            self.assertEqual(attempts, [0.0])
            clock.elapsed = BREAKER_SECONDS + 1
            # Nor after it, until its state has been read again.
            self.assertEqual(await switch.run(lakebase, self._from_warehouse), "warehouse")
            self.assertEqual(attempts, [0.0])
            await switch.refresh()
            self.assertEqual(await switch.run(lakebase, self._from_warehouse), "warehouse")
            self.assertEqual(attempts, [0.0, BREAKER_SECONDS + 1])
            clock.elapsed = 200
            await switch.refresh()
            self.assertEqual(await switch.run(lakebase, self._from_warehouse), "lakebase")

    async def test_a_statement_the_copy_refused_moves_no_other_reader(self) -> None:
        # A value Postgres cannot take, sent by one caller, is that caller's
        # read alone: the copy goes on answering everyone else.
        switch = await switch_over(Copy())

        async def refused() -> str:
            raise LakebaseStatementRefusedError("Lakebase refused the statement.")

        self.assertEqual(await switch.run(refused, self._from_warehouse), "warehouse")
        state = await switch.state()
        self.assertEqual((state.store, state.reason), ("lakebase", None))
        self.assertEqual(await switch.run(self._from_lakebase, self._from_warehouse), "lakebase")

    async def test_a_copy_without_a_column_the_view_gained_leaves_that_read_to_the_warehouse(
        self,
    ) -> None:
        # The copy is a snapshot of the view as it was. A statement that names a
        # column the view has gained since is refused (SQLSTATE 42703): the
        # warehouse answers that read, and the copy goes on answering the others.
        import psycopg

        from ardoq_sync.api.core.lakebase import _is_refusal

        unknown = psycopg.errors.UndefinedColumn('column "subject_id" does not exist')
        self.assertEqual((_is_refusal(unknown), unknown.sqlstate), (True, "42703"))
        self.assertNotIn("42703", MISSING_ACCESS_STATES)
        switch = await switch_over(Copy())

        async def refused() -> str:
            raise LakebaseStatementRefusedError("Lakebase refused the statement.", "42703")

        for _ in range(3):
            self.assertEqual(await switch.run(refused, self._from_warehouse), "warehouse")
        state = await switch.state()
        self.assertEqual((state.store, state.reason), ("lakebase", None))
        self.assertEqual(await switch.run(self._from_lakebase, self._from_warehouse), "lakebase")

    async def test_a_refusal_for_a_missing_grant_or_table_moves_everyone_to_the_warehouse(
        self,
    ) -> None:
        # Privilege, table, schema: each read would be refused the same way, so
        # the first refusal is the last statement sent until a reading says the
        # role may read them all.
        for sqlstate in sorted(MISSING_ACCESS_STATES):
            with self.subTest(sqlstate=sqlstate):
                clock = Clock()
                copy = Copy()
                switch = await switch_over(copy, clock)
                attempts: List[float] = []

                async def refused(
                    sqlstate: str = sqlstate, clock: Clock = clock, attempts: List[float] = attempts
                ) -> str:
                    attempts.append(clock.elapsed)
                    raise LakebaseStatementRefusedError("Lakebase refused the statement.", sqlstate)

                with self.assertLogs(LOGGER, logging.ERROR) as logs:
                    self.assertEqual(await switch.run(refused, self._from_warehouse), "warehouse")
                    state = await switch.state()
                    self.assertEqual((state.store, state.reason), ("warehouse", REASON_CANNOT_READ))
                    self.assertEqual(await switch.run(refused, self._from_warehouse), "warehouse")
                    clock.elapsed = STATE_FAILURE_SECONDS - 1
                    self.assertEqual(await switch.run(refused, self._from_warehouse), "warehouse")
                self.assertIn("was refused a served table", logs.output[0])
                self.assertEqual((attempts, copy.read), ([0.0], 1))
                # The state is read again as soon as after any reading that said no.
                clock.elapsed = STATE_FAILURE_SECONDS
                await switch.refresh()
                self.assertEqual(copy.read, 2)
                self.assertEqual(
                    await switch.run(self._from_lakebase, self._from_warehouse), "lakebase"
                )

    async def test_a_reading_begun_before_the_refusal_does_not_vouch_for_the_copy(self) -> None:
        clock = Clock()
        held = HeldCopy()
        switch = unread_switch(held, clock)
        switch.start()
        await asyncio.to_thread(held.started.wait, 5)
        clock.elapsed = 1
        with self.assertLogs(LOGGER, logging.ERROR):
            switch.cannot_read(LakebaseStatementRefusedError("refused", "42501"))
        held.release.set()
        await switch.refresh()
        with self.assertLogs(LOGGER, logging.WARNING):
            state = await switch.state()
        self.assertEqual((state.store, state.reason), ("warehouse", REASON_CANNOT_READ))

    async def _stopped_at_the_limit(self) -> str:
        raise LakebaseUnavailableError("Lakebase statement failed.", STATEMENT_TIMEOUT_STATE)

    async def test_one_statement_stopped_at_its_time_limit_is_that_reads_own(self) -> None:
        clock = Clock()
        switch = await switch_over(Copy(), clock)
        for _ in range(TIMEOUTS_BEFORE_BREAKER - 1):
            self.assertEqual(
                await switch.run(self._stopped_at_the_limit, self._from_warehouse), "warehouse"
            )
            state = await switch.state()
            self.assertEqual((state.store, state.reason), ("lakebase", None))
            clock.elapsed += 1
        self.assertEqual(await switch.run(self._from_lakebase, self._from_warehouse), "lakebase")

    async def test_statements_stopped_again_and_again_send_everyone_to_the_warehouse(
        self,
    ) -> None:
        clock = Clock()
        switch = await switch_over(Copy(), clock)
        with self.assertLogs(LOGGER, logging.WARNING):
            for _ in range(TIMEOUTS_BEFORE_BREAKER):
                clock.elapsed += TIMEOUT_WINDOW_SECONDS / TIMEOUTS_BEFORE_BREAKER - 1
                await switch.run(self._stopped_at_the_limit, self._from_warehouse)
            state = await switch.state()
        self.assertEqual((state.store, state.reason), ("warehouse", REASON_STATEMENT_FAILED))

    async def test_statements_stopped_far_apart_send_no_one_to_the_warehouse(self) -> None:
        clock = Clock()
        copy = Copy()
        switch = await switch_over(copy, clock)
        for _ in range(TIMEOUTS_BEFORE_BREAKER * 3):
            clock.elapsed += TIMEOUT_WINDOW_SECONDS / (TIMEOUTS_BEFORE_BREAKER - 1) + 1
            await switch.refresh()
            self.assertEqual(
                await switch.run(self._stopped_at_the_limit, self._from_warehouse), "warehouse"
            )
            state = await switch.state()
            self.assertEqual((state.store, state.reason), ("lakebase", None))

    async def test_a_breaker_that_opened_forgets_the_time_limits_before_it(self) -> None:
        clock = Clock()
        switch = await switch_over(Copy(), clock)
        with self.assertLogs(LOGGER, logging.WARNING):
            for _ in range(TIMEOUTS_BEFORE_BREAKER):
                await switch.run(self._stopped_at_the_limit, self._from_warehouse)
            clock.elapsed = BREAKER_SECONDS
            await switch.refresh()
        # One more, soon after the copy answers again, is one and not a fourth.
        await switch.run(self._stopped_at_the_limit, self._from_warehouse)
        state = await switch.state()
        self.assertEqual((state.store, state.reason), ("lakebase", None))

    async def test_a_read_without_a_credential_waits_for_the_reading_that_asks_for_one(
        self,
    ) -> None:
        # The statement fails at once; the next reading, which asks the
        # workspace, is what brings the copy back.
        clock = Clock()
        copy = Copy()
        switch = await switch_over(copy, clock)

        async def no_credential() -> str:
            raise LakebaseUnavailableError(NO_CREDENTIAL)

        with self.assertLogs(LOGGER, logging.WARNING):
            self.assertEqual(await switch.run(no_credential, self._from_warehouse), "warehouse")
            state = await switch.state()
            self.assertEqual(state.reason, REASON_STATEMENT_FAILED)
        clock.elapsed = BREAKER_SECONDS
        await switch.refresh()
        self.assertEqual(copy.read, 2)
        self.assertEqual(await switch.run(self._from_lakebase, self._from_warehouse), "lakebase")

    async def test_an_answer_that_is_a_refusal_is_not_asked_of_the_warehouse_too(self) -> None:
        async def refused() -> str:
            raise ApiProblem(400, "invalid-query", "Invalid query parameters")

        asked: List[str] = []

        async def warehouse() -> str:
            asked.append("warehouse")
            return "warehouse"

        with self.assertRaises(ApiProblem):
            await (await switch_over(Copy())).run(refused, warehouse)
        self.assertEqual(asked, [])

    async def test_when_both_fail_the_warehouses_failure_is_the_answer(self) -> None:
        async def lakebase() -> str:
            raise LakebaseUnavailableError("down")

        async def warehouse() -> str:
            raise APIError("SQL warehouse unavailable.")

        with self.assertLogs(LOGGER, logging.WARNING), self.assertRaises(APIError) as raised:
            await (await switch_over(Copy())).run(lakebase, warehouse)
        self.assertNotIsInstance(raised.exception, LakebaseUnavailableError)

    async def test_without_a_copy_the_state_is_the_warehouses(self) -> None:
        self.assertIs(await settle(None), WAREHOUSE_STATE)
        self.assertEqual(
            WAREHOUSE_STATE.as_record(), {"store": "warehouse", "configured_store": "warehouse"}
        )
        self.assertEqual((await settle(await switch_over(Copy()))).store, "lakebase")


class TestOneStoreForARequest(unittest.IsolatedAsyncioTestCase):
    @staticmethod
    async def _from_lakebase() -> str:
        return "lakebase"

    @staticmethod
    async def _from_warehouse() -> str:
        return "warehouse"

    async def _read(self, switch: ServingSwitch) -> str:
        return await switch.run(self._from_lakebase, self._from_warehouse)

    async def test_the_first_read_chooses_for_the_reads_that_follow(self) -> None:
        clock = Clock()
        copy = Copy()
        switch = await switch_over(copy, clock)
        with one_store():
            self.assertEqual(await self._read(switch), "lakebase")
            # The copy stops being vouched for while the request is served.
            copy.reading = CopyReading(reason=REASON_NOT_ONLINE)
            clock.elapsed = STATE_SECONDS + 1
            await switch.refresh()
            with self.assertLogs(LOGGER, logging.WARNING):
                self.assertFalse(await switch.lakebase())
            self.assertEqual(await self._read(switch), "lakebase")
            # A task the request starts reads with it.
            self.assertEqual(await asyncio.ensure_future(self._read(switch)), "lakebase")
        # The next request chooses for itself.
        with one_store():
            self.assertEqual(await self._read(switch), "warehouse")
            copy.reading = CopyReading(as_of=SYNCED)
            clock.elapsed += STATE_FAILURE_SECONDS + 1
            await switch.refresh()
            self.assertTrue(await switch.lakebase())
            self.assertEqual(await self._read(switch), "warehouse")

    async def test_outside_a_request_each_read_chooses(self) -> None:
        clock = Clock()
        copy = Copy()
        switch = await switch_over(copy, clock)
        self.assertEqual(await self._read(switch), "lakebase")
        copy.reading = CopyReading(reason=REASON_NOT_ONLINE)
        clock.elapsed = STATE_SECONDS + 1
        await switch.refresh()
        with self.assertLogs(LOGGER, logging.WARNING):
            self.assertEqual(await self._read(switch), "warehouse")

    async def _failing_under_a_request(self, error: Exception) -> List[str]:
        switch = await switch_over(Copy())
        asked: List[str] = []

        async def lakebase() -> str:
            asked.append("lakebase")
            raise error

        with one_store():
            self.assertEqual(await switch.run(lakebase, self._from_warehouse), "warehouse")
            self.assertEqual(await switch.run(lakebase, self._from_warehouse), "warehouse")
        return asked

    async def test_a_copy_that_fails_under_a_request_moves_the_rest_of_it_to_the_warehouse(
        self,
    ) -> None:
        with self.assertLogs(LOGGER, logging.WARNING):
            asked = await self._failing_under_a_request(
                LakebaseUnavailableError("Lakebase statement failed.")
            )
        self.assertEqual(asked, ["lakebase"])

    async def test_a_statement_refused_under_a_request_moves_the_rest_of_it_too(self) -> None:
        asked = await self._failing_under_a_request(
            LakebaseStatementRefusedError("Lakebase refused the statement.")
        )
        self.assertEqual(asked, ["lakebase"])

    async def test_pin_store_marks_the_task_it_is_called_in(self) -> None:
        clock = Clock()
        copy = Copy()
        switch = await switch_over(copy, clock)

        async def request() -> Tuple[str, str]:
            pin_store()
            first = await self._read(switch)
            copy.reading = CopyReading(reason=REASON_NOT_ONLINE)
            clock.elapsed += STATE_SECONDS + 1
            await switch.refresh()
            return first, await self._read(switch)

        self.assertEqual(await asyncio.ensure_future(request()), ("lakebase", "lakebase"))
        # The pin went with the task: this one is not under it.
        with self.assertLogs(LOGGER, logging.WARNING):
            self.assertEqual(await self._read(switch), "warehouse")


class Workspace:
    def __init__(self, states: Mapping[str, SyncedTableState]) -> None:
        self.states = dict(states)
        self.asked: List[str] = []
        self.minted = 0
        self.mint_error: Optional[Exception] = None

    def database_token(self) -> str:
        self.minted += 1
        if self.mint_error:
            raise self.mint_error
        return "a-credential"

    def synced_tables(self, tables: Sequence[str]) -> List[SyncedTableState]:
        self.asked += tables
        return [self.states[table] for table in tables]


class Client:
    """Answers the statement that asks what the role may do: schemas usable,
    tables readable, tables writable, roles that could write."""

    def __init__(self, writable: Any = ("0", "0"), readable: Any = ("1", "3")) -> None:
        self.writable = (
            writable
            if writable is None or isinstance(writable, Exception)
            else (
                *readable,
                *writable,
            )
        )
        self.statements: List[Tuple[str, Dict[str, str]]] = []

    def execute(
        self, statement: str, parameters: Optional[Mapping[str, str]] = None
    ) -> List[List[Any]]:
        self.statements.append((statement, dict(parameters or {})))
        if isinstance(self.writable, Exception):
            raise self.writable
        return [] if self.writable is None else [list(self.writable)]


class TestTheCopyInspector(unittest.TestCase):
    TABLES = frozenset({"v_sources", "v_evidence", "vw_canonical_entity_current"})

    def inspector(
        self, client: Client, **changed: SyncedTableState
    ) -> Tuple[CopyInspector, Workspace]:
        states = {
            table: SyncedTableState(table, True, SYNCED + timedelta(seconds=index))
            for index, table in enumerate(sorted(self.TABLES))
        }
        states.update(changed)
        workspace = Workspace(states)
        inspector = CopyInspector(
            workspace,  # type: ignore[arg-type]
            client,  # type: ignore[arg-type]
            TARGET,
            self.TABLES,
        )
        return inspector, workspace

    def test_the_copy_is_as_old_as_its_oldest_table(self) -> None:
        client = Client()
        inspector, workspace = self.inspector(client)
        self.assertEqual(inspector.read(), CopyReading(as_of=SYNCED))
        self.assertEqual(workspace.asked, sorted(self.TABLES))
        self.assertEqual(
            client.statements,
            [
                (
                    serving_store.ROLE_PRIVILEGES,
                    {
                        "schema": "ardoq_serving",
                        "tables": "v_evidence,v_sources,vw_canonical_entity_current",
                    },
                )
            ],
        )
        self.assertEqual(workspace.minted, 1)

    def test_the_role_is_asked_about_while_the_tables_are(self) -> None:
        # One after the other they would take twice as long, and the read that
        # waits for a reading after a pause would wait for both.
        tables_asked = threading.Event()
        overlapped: List[bool] = []

        class WaitingClient(Client):
            def execute(
                self, statement: str, parameters: Optional[Mapping[str, str]] = None
            ) -> List[List[Any]]:
                overlapped.append(tables_asked.wait(5))
                return super().execute(statement, parameters)

        inspector, workspace = self.inspector(WaitingClient())
        asked = workspace.synced_tables

        def synced_tables(tables: Sequence[str]) -> List[SyncedTableState]:
            tables_asked.set()
            return asked(tables)

        with patch.object(workspace, "synced_tables", synced_tables):
            self.assertEqual(inspector.read(), CopyReading(as_of=SYNCED))
        self.assertEqual(overlapped, [True])

    def test_the_credential_is_asked_for_by_the_reading_and_before_anything_else(self) -> None:
        client = Client()
        inspector, workspace = self.inspector(client)
        workspace.mint_error = LakebaseUnavailableError("Lakebase workspace request failed.")
        with self.assertRaises(LakebaseUnavailableError):
            inspector.read()
        self.assertEqual((workspace.minted, workspace.asked, client.statements), (1, [], []))

    def test_a_role_that_may_not_read_every_served_table_keeps_the_copy_out(self) -> None:
        # No use of the schema; a table short, by a missing grant or a missing
        # table; none at all.
        for readable in (("0", "3"), ("1", "2"), ("1", "0"), ("0", "0")):
            with self.subTest(readable=readable):
                inspector, _ = self.inspector(Client(readable=readable))
                with self.assertLogs("ardoq_sync.api.service.serving_store", logging.ERROR) as logs:
                    self.assertEqual(inspector.read(), CopyReading(reason=REASON_CANNOT_READ))
                self.assertIn(f"may read {readable[1]} of the 3 served tables", logs.output[0])

    def test_an_answer_that_is_not_four_counts_is_no_reading(self) -> None:
        for answer in (("0",), None, ()):
            with self.subTest(answer=answer):
                client = Client()
                client.writable = answer
                inspector, _ = self.inspector(client)
                with self.assertRaises(LakebaseUnavailableError):
                    inspector.read()

    def test_the_read_check_counts_the_schema_and_each_served_table(self) -> None:
        statement = serving_store.ROLE_PRIVILEGES
        for part in (
            "has_schema_privilege(n.oid, 'USAGE')",
            "c.relname = ANY(string_to_array(CAST(%(tables)s AS TEXT), ','))",
            "has_table_privilege(c.oid, 'SELECT')",
        ):
            self.assertIn(part, statement)
        # A schema that is not there is a count of none, never an error.
        self.assertNotIn("has_schema_privilege(r.oid, CAST(", statement)

    def test_one_table_that_is_not_online_or_never_synced_keeps_the_copy_out(self) -> None:
        offline = SyncedTableState("v_evidence", False, SYNCED)
        unsynced = SyncedTableState("v_evidence", True, None)
        for state, reason in ((offline, REASON_NOT_ONLINE), (unsynced, REASON_NEVER_SYNCED)):
            with self.subTest(reason=reason):
                inspector, _ = self.inspector(Client(), v_evidence=state)
                with self.assertLogs("ardoq_sync.api.service.serving_store", logging.WARNING):
                    self.assertEqual(inspector.read(), CopyReading(reason=reason))

    def test_a_table_being_refreshed_keeps_the_copy_out(self) -> None:
        updating = SyncedTableState("v_evidence", True, SYNCED, updating=True)
        client = Client()
        inspector, _ = self.inspector(client, v_evidence=updating)
        self.assertEqual(inspector.read(), CopyReading(reason=REASON_UPDATING))
        # The role is asked about alongside the tables, and the tables' state
        # is the one reported when both keep the copy out.
        self.assertEqual(len(client.statements), 1)
        inspector, _ = self.inspector(Client(readable=("0", "0")), v_evidence=updating)
        self.assertEqual(inspector.read(), CopyReading(reason=REASON_UPDATING))

    def test_a_role_that_can_change_a_table_keeps_the_copy_out(self) -> None:
        # Tables it could write to; roles of its that could create or override.
        for answer in (("1", "0"), ("17", "0"), ("0", "1"), ("x", "0")):
            with self.subTest(answer=answer):
                inspector, _ = self.inspector(Client(answer))
                with self.assertLogs("ardoq_sync.api.service.serving_store", logging.ERROR):
                    self.assertEqual(inspector.read(), CopyReading(reason=REASON_ROLE_CAN_WRITE))

    def test_the_privilege_check_looks_at_every_way_to_change_a_row(self) -> None:
        for privilege in ("INSERT", "UPDATE", "DELETE", "TRUNCATE"):
            self.assertIn(privilege, serving_store.ROLE_PRIVILEGES)
        self.assertIn("has_table_privilege", serving_store.ROLE_PRIVILEGES)
        # Partitioned parents too: a synced table is one.
        self.assertIn("('r', 'p')", serving_store.ROLE_PRIVILEGES)

    def test_the_privilege_check_looks_past_the_tables_and_past_the_role_itself(self) -> None:
        statement = serving_store.ROLE_PRIVILEGES
        # Every role the connected one is a member of, inherited or not.
        self.assertEqual(statement.count("pg_has_role(current_user, r.oid, 'MEMBER')"), 2)
        for way in (
            "r.rolsuper",
            "r.rolcreaterole",
            "r.rolbypassrls",
            "has_schema_privilege(r.oid, s.oid, 'CREATE')",
            "has_database_privilege(r.oid, current_database(), 'CREATE')",
        ):
            self.assertIn(way, statement)

    def test_a_copy_that_cannot_be_asked_raises_for_the_switch_to_answer(self) -> None:
        inspector, _ = self.inspector(Client(LakebaseUnavailableError("down")))
        with self.assertRaises(LakebaseUnavailableError):
            inspector.read()


class _Unreachable:
    """A view of a copy that cannot be reached: every read of it fails."""

    async def fetch(self, query: Query) -> List[Dict[str, Any]]:
        raise LakebaseUnavailableError("Lakebase statement failed.")

    async def fetch_offset(self, query: Query) -> Tuple[List[Dict[str, Any]], int]:
        raise LakebaseUnavailableError("Lakebase statement failed.")


class UnreachableData:
    """A data source over a copy that cannot be reached. As with the real one,
    naming a view costs nothing and reading it fails."""

    def __init__(self, shaped_like: ServiceData) -> None:
        self._shape = shaped_like

    def __getattr__(self, name: str) -> Any:
        member = getattr(self._shape, name)
        if name == "sources":
            return _Unreachable()
        if inspect.iscoroutinefunction(member):

            async def fail(*_: Any, **__: Any) -> Any:
                raise LakebaseUnavailableError("Lakebase statement failed.")

            return fail

        def view(*_: Any, **__: Any) -> _Unreachable:
            return _Unreachable()

        return view


def unreachable() -> DataSource:
    return cast(DataSource, UnreachableData(ServiceData.seeded(3)))


def query(limit: int = 500) -> Query:
    return Query(filters=(), sort=(SortKey("id"),), limit=limit)


class TestSwitchedData(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.copy = ServiceData.seeded(catalog_items_per_source=3)
        self.warehouse = ServiceData.seeded(catalog_items_per_source=5)

    async def _catalog_size(self, data: DataSource) -> int:
        catalog = data.catalog("aws")
        assert catalog is not None
        return len(await catalog.fetch(query()))

    async def test_each_read_comes_from_the_copy_while_it_may_answer(self) -> None:
        data = SwitchedData(await switch_over(Copy()), self.copy, self.warehouse)
        self.assertEqual(await self._catalog_size(data), 3)

    async def test_each_read_comes_from_the_warehouse_when_it_may_not(self) -> None:
        refused = await switch_over(Copy(CopyReading(reason=REASON_TOO_OLD)))
        with self.assertLogs(LOGGER, logging.WARNING):
            data = SwitchedData(refused, self.copy, self.warehouse)
            self.assertEqual(await self._catalog_size(data), 5)

    async def test_it_is_the_whole_data_source(self) -> None:
        expected = {
            name
            for name in vars(DataSource)
            if not name.startswith("_") and callable(getattr(DataSource, name, None))
        } | {"sources"}
        self.assertGreaterEqual(len(expected), 17)
        self.assertEqual(expected - set(dir(SwitchedData)), set())

    @staticmethod
    def _sizes(answers: List[Any]) -> List[Any]:
        def size(answer: Any) -> Any:
            return len(cast(Sized, answer)) if isinstance(answer, (list, dict, tuple)) else answer

        return [size(answer) for answer in answers]

    async def _read_everything(self, data: DataSource, only: Optional[int] = None) -> List[Any]:
        catalog = data.catalog("aws")
        assert catalog is not None
        reads: List[Callable[[], Awaitable[Any]]] = [
            lambda: data.sources.fetch_offset(query(5)),
            data.source_records,
            lambda: catalog.fetch(query(5)),
            lambda: data.backups("workspace").fetch(query(5)),
            lambda: data.backup("workspace", "missing"),
            lambda: data.evidence().fetch(query(5)),
            lambda: data.evidence_record("missing"),
            lambda: data.latest_evidence("missing"),
            lambda: data.run_results("missing"),
            lambda: data.recent_run_results(3),
            data.environments,
            lambda: data.data_quality_exceptions().fetch(query(5)),
            lambda: data.site_rotations().fetch(query(5)),
            lambda: data.site_rotation_compliance().fetch(query(5)),
            data.ardoq_readiness,
            lambda: data.ardoq_readiness_checks("missing", None).fetch(query(5)),
            lambda: data.ardoq_readiness_counts("missing", None),
        ]
        chosen = reads if only is None else [reads[only]]
        return [await read() for read in chosen]

    async def test_every_read_answers_as_the_store_it_came_from(self) -> None:
        same = ServiceData.seeded(catalog_items_per_source=3)
        switched = SwitchedData(await switch_over(Copy()), self.copy, self.warehouse)
        answers = await self._read_everything(switched)
        self.assertEqual(len(answers), 17)
        self.assertEqual(self._sizes(answers), self._sizes(await self._read_everything(same)))

    async def test_every_read_falls_back_when_the_copy_is_unreachable(self) -> None:
        clock = Clock()
        switch = await switch_over(Copy(), clock)
        data = SwitchedData(switch, unreachable(), self.warehouse)
        expected = await self._read_everything(self.warehouse)
        with self.assertLogs(LOGGER, logging.WARNING):
            # The breaker is let close before each read, so each one is tried
            # against the copy, fails there and is answered by the warehouse.
            answers: List[Any] = []
            for index in range(len(expected)):
                clock.elapsed += BREAKER_SECONDS + 1
                await switch.refresh()
                self.assertTrue(await switch.lakebase())
                answers.append((await self._read_everything(data, only=index))[0])
                self.assertEqual((await switch.state()).reason, REASON_STATEMENT_FAILED)
        self.assertEqual(self._sizes(answers), self._sizes(expected))

    async def test_a_source_neither_store_has_a_catalog_for_has_none(self) -> None:
        data = SwitchedData(await switch_over(Copy()), self.copy, self.warehouse)
        self.assertIsNone(data.catalog("no-such-source"))


class TestSwitchedGoldViews(unittest.IsolatedAsyncioTestCase):
    async def test_the_gold_views_follow_the_same_switch(self) -> None:
        copy, warehouse = GoldViews.seeded(), GoldViews.seeded()
        failing = dataclasses.replace(copy, entities=_Unreachable(), allocation_reader=None)
        clock = Clock()
        switch = await switch_over(Copy(), clock)
        views = GoldViews.switched(switch, failing, warehouse)
        expected = await warehouse.entities.fetch(query())
        self.assertTrue(expected)
        self.assertEqual(
            await views.relationships.fetch(query()), await copy.relationships.fetch(query())
        )
        with self.assertLogs(LOGGER, logging.WARNING):
            self.assertEqual(await views.entities.fetch(query()), expected)
        self.assertEqual((await switch.state()).reason, REASON_STATEMENT_FAILED)
        clock.elapsed = BREAKER_SECONDS + 1
        await switch.refresh()
        self.assertEqual(
            await views.finops_allocation("2026-11"), await warehouse.finops_allocation("2026-11")
        )

    async def test_every_view_of_the_gold_layer_is_switched(self) -> None:
        seeded = GoldViews.seeded()
        with self.assertLogs(LOGGER, logging.WARNING):
            refused = await switch_over(Copy(CopyReading(reason=REASON_NOT_ONLINE)))
            views = GoldViews.switched(refused, _all_unreachable(seeded), seeded)
            for field in dataclasses.fields(GoldViews):
                reader = getattr(views, field.name)
                if hasattr(reader, "fetch"):
                    with self.subTest(view=field.name):
                        self.assertEqual(
                            await reader.fetch(query()),
                            await getattr(seeded, field.name).fetch(query()),
                        )


def _all_unreachable(views: GoldViews) -> GoldViews:
    changed: Dict[str, Any] = {
        field.name: _Unreachable()
        for field in dataclasses.fields(GoldViews)
        if hasattr(getattr(views, field.name), "fetch")
    }
    return dataclasses.replace(views, **changed)


class TestSettings(unittest.TestCase):
    def test_the_warehouse_serves_unless_the_setting_says_lakebase(self) -> None:
        for env in ({}, {"ARDOQ_API_SERVING_STORE": "warehouse"}, {"ARDOQ_API_SERVING_STORE": " "}):
            self.assertIsNone(lakebase_serving_from_env(env))
        # The other settings alone turn nothing on.
        rest = {k: v for k, v in LAKEBASE_ENV.items() if k != "ARDOQ_API_SERVING_STORE"}
        self.assertIsNone(lakebase_serving_from_env(rest))

    def test_lakebase_takes_where_the_copy_is_and_who_reads_it(self) -> None:
        serving = lakebase_serving_from_env(LAKEBASE_ENV)
        self.assertEqual(serving, LakebaseServing(TARGET, DEFAULT_LAKEBASE_MAX_AGE_SECONDS))
        self.assertEqual(DEFAULT_LAKEBASE_MAX_AGE_SECONDS, 26 * 3_600)
        tuned = lakebase_serving_from_env(
            {
                **LAKEBASE_ENV,
                "ARDOQ_API_SERVING_STORE": " Lakebase ",
                "ARDOQ_API_LAKEBASE_DATABASE": "serving",
                "ARDOQ_API_LAKEBASE_MAX_AGE_SECONDS": "7200",
            }
        )
        assert tuned is not None
        self.assertEqual((tuned.target.database, tuned.max_age_seconds), ("serving", 7_200))

    def test_a_setting_that_is_missing_or_refused_stops_the_start(self) -> None:
        cases: Dict[str, Dict[str, str]] = {
            "unknown store": {"ARDOQ_API_SERVING_STORE": "postgres"},
            "no host": {"ARDOQ_API_LAKEBASE_HOST": ""},
            "no endpoint": {"ARDOQ_API_LAKEBASE_ENDPOINT": " "},
            "no role": {"ARDOQ_API_LAKEBASE_ROLE": ""},
            "no schema": {"ARDOQ_API_LAKEBASE_SCHEMA": ""},
            "host elsewhere": {"ARDOQ_API_LAKEBASE_HOST": "db.example.test"},
            "schema without catalog": {"ARDOQ_API_LAKEBASE_SCHEMA": "ardoq_serving"},
            "database not a name": {"ARDOQ_API_LAKEBASE_DATABASE": 'x" sslmode=disable'},
            "age not a number": {"ARDOQ_API_LAKEBASE_MAX_AGE_SECONDS": "a day"},
            "age too short": {"ARDOQ_API_LAKEBASE_MAX_AGE_SECONDS": "59"},
            "age too long": {"ARDOQ_API_LAKEBASE_MAX_AGE_SECONDS": "2592001"},
        }
        for name, changed in cases.items():
            with self.subTest(case=name), self.assertRaises(ConfigurationError):
                lakebase_serving_from_env({**LAKEBASE_ENV, **changed})

    def test_a_stored_password_is_refused(self) -> None:
        for key in ("ARDOQ_API_LAKEBASE_PASSWORD", "PGPASSWORD"):
            with self.subTest(key=key), self.assertRaises(ConfigurationError) as raised:
                lakebase_serving_from_env({**LAKEBASE_ENV, key: "hunter2-not-a-secret"})
            self.assertNotIn("hunter2", str(raised.exception))
        # With the warehouse serving, a PGPASSWORD is none of this setting's concern.
        self.assertIsNone(lakebase_serving_from_env({"PGPASSWORD": "x"}))

    def test_the_api_needs_its_databricks_identity_to_read_the_copy(self) -> None:
        base = {
            "ARDOQ_API_JWT_ISSUER": "https://login.example.test/tenant/v2.0",
            "ARDOQ_API_JWT_AUDIENCE": "api://ardoq-sync",
            "ARDOQ_API_JWKS_URL": "https://login.example.test/keys",
            "ARDOQ_API_CURSOR_SECRET": "c" * 64,
        }
        self.assertIsNone(ApiSettings.from_env(base).lakebase)
        with self.assertRaises(ConfigurationError) as raised:
            ApiSettings.from_env({**base, **LAKEBASE_ENV, "ARDOQ_API_DEV_SEEDED": "true"})
        self.assertIn("ARDOQ_API_DATABRICKS_HOST", str(raised.exception))


class TestNoStandingCredential(unittest.TestCase):
    """The trust boundary of the Lakebase path: the API side stores no password
    and gains no secret; it presents the identity it already has."""

    def test_the_settings_hold_no_password_token_or_secret_for_lakebase(self) -> None:
        for holder in (LakebaseServing, LakebaseTarget):
            names = {field.name for field in dataclasses.fields(holder)}
            for name in names:
                with self.subTest(holder=holder.__name__, field=name):
                    for word in ("password", "secret", "token", "key", "credential"):
                        self.assertNotIn(word, name)

    def test_no_module_of_the_api_side_reads_a_postgres_password(self) -> None:
        packages = (Path(ardoq_sync.api.__file__).parent, Path(ardoq_sync.mcp.__file__).parent)
        password_variables = {"PGPASSWORD", "PGPASSFILE", "ARDOQ_API_LAKEBASE_PASSWORD"}
        seen = 0
        for package in packages:
            for path in sorted(package.rglob("*.py")):
                tree = ast.parse(path.read_text(encoding="utf-8"))
                seen += 1
                for node in ast.walk(tree):
                    # A password is only ever a keyword of the pool's own
                    # connection arguments, filled from the minted credential.
                    if isinstance(node, ast.keyword) and node.arg in ("password", "passfile"):
                        self.fail(f"{path.name} passes a password to a call")
                    if isinstance(node, ast.Constant) and node.value in password_variables:
                        self.assertEqual(path.name, "settings.py", path.name)
                    if isinstance(node, ast.Constant) and isinstance(node.value, str):
                        self.assertNotRegex(node.value, r"postgres(ql)?://[^\s/]+:[^\s/]+@")
        self.assertGreater(seen, 40)

    def test_the_only_password_is_the_credential_minted_for_each_connection(self) -> None:
        source = Path(serving_store.__file__).parent.parent / "core" / "lakebase.py"
        tree = ast.parse(source.read_text(encoding="utf-8"))
        passwords = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Dict)
            for key in node.keys
            if isinstance(key, ast.Constant) and key.value == "password"
        ]
        self.assertEqual(len(passwords), 1)
        value = passwords[0].values[0]
        # The one held, never one asked for where a pool's thread would wait.
        self.assertEqual(ast.unparse(value), "token")
        self.assertIn("token = tokens.cached_token()", source.read_text(encoding="utf-8"))

    def test_the_copy_is_read_with_the_identity_the_warehouse_is_read_with(self) -> None:
        serving = LakebaseServing(TARGET, MAX_AGE)
        credential = object()
        with (
            patch.object(serving_store, "LakebaseWorkspace") as workspace,
            patch.object(serving_store, "LakebaseClient") as client,
        ):
            backend = lakebase_backend(
                WORKSPACE,
                credential,  # type: ignore[arg-type]
                serving,
                "arch.inventory",
                "arch.90_gold",
                True,
                WAREHOUSE_DATA,
            )
        self.assertEqual(workspace.call_args.args, (WORKSPACE, TARGET, credential))
        # The client is handed the workspace to ask for credentials, nothing else.
        self.assertEqual(client.call_args.args, (TARGET, workspace.return_value))
        self.assertEqual(backend.dialect.tables, served_views(gold=True, mcp=True))
        self.assertEqual(
            list(backend.closers),
            [backend.switch.close, client.return_value.close, workspace.return_value.close],
        )
        # What one reader found of a readiness result, the other knows.
        self.assertIs(backend.data.unverified_readiness, WAREHOUSE_DATA.unverified_readiness)

    def test_the_mcp_tools_views_are_served_only_where_the_tools_are(self) -> None:
        with (
            patch.object(serving_store, "LakebaseWorkspace"),
            patch.object(serving_store, "LakebaseClient"),
        ):
            backend = lakebase_backend(
                WORKSPACE,
                object(),  # type: ignore[arg-type]
                LakebaseServing(TARGET, MAX_AGE),
                "arch.inventory",
                "arch.90_gold",
                False,
                WAREHOUSE_DATA,
            )
        self.assertEqual(backend.dialect.tables, served_views(gold=True, mcp=False))
        self.assertNotIn("vw_fact_entity_exposures_current", backend.dialect.tables)
        self.assertIn("vw_data_quality_exceptions", backend.dialect.tables)

    def test_a_pod_without_certificate_authorities_does_not_start(self) -> None:
        with patch.object(
            serving_store, "ca_bundle", side_effect=ConfigurationError("set SSL_CERT_FILE")
        ):
            with self.assertRaises(ConfigurationError):
                lakebase_backend(
                    WORKSPACE,
                    object(),  # type: ignore[arg-type]
                    LakebaseServing(TARGET, MAX_AGE),
                    "arch.inventory",
                    None,
                    False,
                    WAREHOUSE_DATA,
                )

    def test_without_a_gold_schema_only_the_read_model_is_vouched_for(self) -> None:
        with (
            patch.object(serving_store, "LakebaseWorkspace"),
            patch.object(serving_store, "LakebaseClient"),
        ):
            backend = lakebase_backend(
                WORKSPACE,
                object(),  # type: ignore[arg-type]
                LakebaseServing(TARGET, MAX_AGE),
                "arch.inventory",
                None,
                True,
                WAREHOUSE_DATA,
            )
        self.assertEqual(backend.dialect.tables, served_views(gold=False, mcp=True))

    def test_a_missing_driver_stops_the_start(self) -> None:
        with patch.object(
            serving_store, "require_driver", side_effect=ConfigurationError("install the api extra")
        ):
            with self.assertRaises(ConfigurationError):
                lakebase_backend(
                    WORKSPACE,
                    object(),  # type: ignore[arg-type]
                    LakebaseServing(TARGET, MAX_AGE),
                    "arch.inventory",
                    None,
                    False,
                    WAREHOUSE_DATA,
                )


PRODUCTION_SETTINGS: Dict[str, Any] = {
    "databricks_host": WORKSPACE,
    "sync_job_id": 7,
    "sql_warehouse_id": "abcdef0123456789",
    "unity_catalog_schema": "arch.inventory",
}


class TestTheApiBuildsBothStores(unittest.TestCase):
    def _backends(self, **changed: Any) -> Any:
        settings = ApiSettings(
            jwt_issuer="https://login.example.test/tenant/v2.0",
            jwt_audience="api://ardoq-sync",
            jwks_url="https://login.example.test/keys",
            cursor_secret=b"c" * 32,
            **{**PRODUCTION_SETTINGS, **changed},
        )
        with (
            patch("ardoq_sync.utils.databricks_auth.workspace_credential") as credential,
            patch("ardoq_sync.store.databricks_jobs.DatabricksJobsClient"),
            patch("ardoq_sync.store.sql_warehouse.SqlWarehouseClient") as warehouse,
            patch("ardoq_sync.api.core.redis_jobs.RedisJobStore"),
            patch("ardoq_sync.api.core.redis_jobs.RedisJobQueue"),
            patch.object(api_app, "lakebase_backend", wraps=lakebase_backend) as backend,
            patch.object(serving_store, "LakebaseWorkspace"),
            patch.object(serving_store, "LakebaseClient"),
        ):
            built = api_app.production_backends(settings, object())
        return built, backend, credential, warehouse

    def test_by_default_only_the_warehouse_is_read(self) -> None:
        built, backend, _, _ = self._backends()
        backend.assert_not_called()
        self.assertIsNone(built.serving)
        self.assertNotIsInstance(built.data, SwitchedData)
        self.assertEqual(len(built.closers), 2)

    def test_with_the_setting_the_copy_answers_and_the_warehouse_stays_behind(self) -> None:
        serving = LakebaseServing(TARGET, MAX_AGE)
        built, backend, credential, warehouse = self._backends(
            lakebase=serving, canonical_gold_schema="arch.90_gold"
        )
        self.assertIsInstance(built.data, SwitchedData)
        self.assertIsInstance(built.serving, ServingSwitch)
        self.assertIsNotNone(built.gold)
        # The one credential built for the warehouse reads the copy too.
        credential.assert_called_once()
        self.assertIs(backend.call_args.args[1], credential.return_value)
        self.assertIs(warehouse.call_args.args[2], credential.return_value)
        self.assertEqual(len(built.closers), 5)
        self.assertEqual(built.closers[0], built.serving.close)


class TestWhereARequestBegins(ApiTestCase):
    """The API marks each request, and the MCP protocol each tool call: the reads
    made under one mark go to one store."""

    async def test_each_request_of_the_api_has_a_mark_of_its_own(self) -> None:
        seen: List[Optional[StorePin]] = []

        async def probe() -> Dict[str, str]:
            seen.append(current_pin())
            return {}

        self.app.add_api_route("/api/v1/store-pin-probe", probe)
        for _ in range(2):
            response = await self.client.get("/api/v1/store-pin-probe", headers=auth(READ))
            self.assertEqual(response.status_code, 200)
        first, second = seen
        assert first is not None and second is not None
        self.assertIsNot(first, second)
        self.assertEqual((first.store, second.store), (None, None))

    async def test_each_tool_call_has_a_mark_of_its_own(self) -> None:
        seen: List[Optional[StorePin]] = []

        class NoArguments(BaseModel):
            pass

        async def handler(arguments: object, caller: Caller) -> object:
            seen.append(current_pin())
            return {}

        tool = Tool("get_store_pin", "Pin", "Says which mark it runs under.", NoArguments, handler)
        server = McpServer([tool], [], [], "1", "")
        call: Dict[str, Any] = {
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {"name": "get_store_pin", "arguments": {}},
        }
        # Two calls of one batch are two tool calls, each with its own mark.
        answer = await server.handle([{**call, "id": 1}, {**call, "id": 2}], Caller("someone"))
        assert isinstance(answer, list)
        self.assertEqual(len(cast(List[object], answer)), 2)
        first, second = seen
        assert first is not None and second is not None
        self.assertIsNot(first, second)
        # And none is left behind for whatever the caller's task does next.
        self.assertIsNone(current_pin())


class TestTheMcpServerFollowsTheSwitch(unittest.TestCase):
    ENV = {
        "ARDOQ_API_DATABRICKS_HOST": WORKSPACE,
        "ARDOQ_API_SQL_WAREHOUSE_ID": "abcdef0123456789",
        "ARDOQ_API_UNITY_CATALOG_SCHEMA": "arch.inventory",
        "ARDOQ_API_CANONICAL_GOLD_SCHEMA": "arch.90_gold",
    }

    def _server(self, env: Mapping[str, str]) -> Tuple[Any, Any, Any]:
        with (
            patch("azure.identity.DefaultAzureCredential"),
            patch.object(mcp_server, "SqlWarehouseClient") as warehouse,
            patch.object(serving_store, "LakebaseWorkspace") as workspace,
            patch.object(serving_store, "LakebaseClient") as client,
            patch.object(mcp_server, "build_server", wraps=mcp_server.build_server) as build,
        ):
            _, closers = mcp_server.configured_server(env, False, None)
            return build.call_args.args, closers, (warehouse, workspace, client)

    def test_without_the_setting_it_reads_the_warehouse_only(self) -> None:
        built, closers, (_, workspace, _) = self._server(self.ENV)
        self.assertNotIsInstance(built[0], SwitchedData)
        workspace.assert_not_called()
        self.assertEqual(len(closers), 1)

    def test_with_the_setting_it_reads_the_copy_behind_the_same_switch(self) -> None:
        built, closers, (warehouse, workspace, client) = self._server({**self.ENV, **LAKEBASE_ENV})
        self.assertIsInstance(built[0], SwitchedData)
        self.assertIsNotNone(built[1])
        # One identity: the credential the warehouse client got reads the copy.
        self.assertIs(workspace.call_args.args[2], warehouse.call_args.args[2])
        self.assertEqual(
            list(closers)[1:],
            [client.return_value.close, workspace.return_value.close, warehouse.return_value.close],
        )
        self.assertEqual(getattr(closers[0], "__name__", ""), "close")
        self.assertIsInstance(getattr(closers[0], "__self__", None), ServingSwitch)

    def test_a_refused_lakebase_setting_stops_the_server(self) -> None:
        for changed in (
            {"ARDOQ_API_LAKEBASE_HOST": "db.example.test"},
            {"PGPASSWORD": "x"},
            {"ARDOQ_API_SERVING_STORE": "both"},
        ):
            with self.subTest(changed=sorted(changed)), self.assertRaises(ConfigurationError):
                self._server({**self.ENV, **LAKEBASE_ENV, **changed})


class TestServingStatus(ApiTestCase):
    async def _status(self, *scopes: str) -> Any:
        return await self.client.get(STATUS, headers=auth(*(scopes or (READ,))))

    def _in_production(self, switch: Optional[ServingSwitch]) -> None:
        self.container.settings = dataclasses.replace(self.settings, **PRODUCTION_SETTINGS)
        self.container.serving = switch

    async def test_it_needs_sync_read(self) -> None:
        self.assertEqual((await self.client.get(STATUS)).status_code, 401)
        self.assertEqual((await self._status(INTEL)).status_code, 403)
        self.assertEqual((await self._status(OPERATE)).status_code, 403)
        self.assertEqual((await self._status(READ)).status_code, 200)

    async def test_a_development_instance_says_its_data_is_seeded(self) -> None:
        answer = await self._status()
        self.assertEqual(answer.json()["data"], {"store": "memory", "configured_store": "memory"})
        self.assertEqual(answer.headers["cache-control"], "no-store")
        self.assertEqual(answer.json()["meta"]["api_version"], "v1")

    async def test_without_the_copy_the_warehouse_answers(self) -> None:
        self._in_production(None)
        self.assertEqual(
            (await self._status()).json()["data"],
            {"store": "warehouse", "configured_store": "warehouse"},
        )

    async def test_with_the_copy_it_says_how_old_the_data_is(self) -> None:
        self._in_production(await switch_over(Copy()))
        self.assertEqual(
            (await self._status()).json()["data"],
            {
                "store": "lakebase",
                "configured_store": "lakebase",
                "as_of": "2026-12-20T14:40:00+00:00",
                "age_seconds": 1_200,
                "max_age_seconds": MAX_AGE,
            },
        )

    async def test_when_the_warehouse_answers_instead_it_says_why(self) -> None:
        reasons = (
            REASON_STATE_UNAVAILABLE,
            REASON_NOT_ONLINE,
            REASON_NEVER_SYNCED,
            REASON_ROLE_CAN_WRITE,
        )
        for reason in reasons:
            with self.subTest(reason=reason), self.assertLogs(LOGGER, logging.WARNING):
                self._in_production(await switch_over(Copy(CopyReading(reason=reason))))
                data = (await self._status()).json()["data"]
                self.assertEqual(
                    (data["store"], data["configured_store"], data["reason"]),
                    ("warehouse", "lakebase", reason),
                )

    async def test_every_reason_is_one_the_contract_lists(self) -> None:
        import yaml

        contract_path = Path(__file__).resolve().parent.parent / "docs" / "api" / "openapi.yaml"
        contract: Any = yaml.safe_load(contract_path.read_text(encoding="utf-8"))
        schema = contract["components"]["schemas"]["ServingStatus"]
        reasons = {
            value
            for name, value in vars(serving_switch).items()
            if name.startswith("REASON_") and isinstance(value, str)
        }
        self.assertEqual(set(schema["properties"]["reason"]["enum"]), reasons)
        self.assertEqual(
            set(schema["properties"]["store"]["enum"]), {"warehouse", "lakebase", "memory"}
        )


if __name__ == "__main__":
    unittest.main()
