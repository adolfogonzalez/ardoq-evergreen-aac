"""A run whose masking settings disagree is refused before it pushes or
publishes anything (ADR 0061): the Ardoq environment against the read model,
the key the warehouse reads against the key the sync holds, and the sync
against what the canonical job recorded of itself. The canonical job refuses
for its part, before it refreshes a view, against what the sync recorded."""

import json
import logging
import threading
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple, cast
from unittest.mock import patch

from _testsupport import FakeFlags

from ardoq_sync.canonical.gold_reconciliation import GoldReconciler
from ardoq_sync.canonical.layout import EXECUTION_JOB, EXECUTION_SYNC, CanonicalSchemas
from ardoq_sync.canonical.masking_agreement import SyncMasking
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.masking.agreement import check_masking_agreement
from ardoq_sync.masking.policy import key_fingerprint
from ardoq_sync.masking.pseudonyms import Pseudonymizer
from ardoq_sync.masking.views import ViewMasking
from ardoq_sync.store.masking_record import (
    RECORD_CREATE,
    RECORD_READ,
    RECORD_WRITE,
    TABLE_MASKING_RECORD,
    MaskingRecord,
    MaskingSetting,
)
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.store.uc_semantics import MASKED_MARK, PROPERTY_READ, Relation
from ardoq_sync.utils.exceptions import APIError, ConfigurationError, IntegrationError
from ardoq_sync.utils.feature_flags import (
    FF_FEATURE_CANONICAL_DATA_MODEL,
    FF_FEATURE_ENVIRONMENT_MASKING,
    FF_FEATURE_ENVIRONMENT_MASKING_UNMASK_DEV,
    FF_FEATURE_UNITY_CATALOG_PUBLISH,
)
from ardoq_sync.utils.logging import AUDIT_LOG_NAME

KEY = "11" * 32
OTHER_KEY = "22" * 32
FINGERPRINT = key_fingerprint(Pseudonymizer(bytes.fromhex(KEY)))
OTHER = key_fingerprint(Pseudonymizer(bytes.fromhex(OTHER_KEY)))
VIEWS = ViewMasking("masking-scope", "masking-key", "ardoq-sync unmasked")
NOW = datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)
RECORD = Relation("arch", "gold", TABLE_MASKING_RECORD)
SYNC_RECORD = Relation("arch", "ardoq", TABLE_MASKING_RECORD)
PUBLISHING = {FF_FEATURE_UNITY_CATALOG_PUBLISH: True}
MASKED = {**PUBLISHING, FF_FEATURE_ENVIRONMENT_MASKING: True}
CANONICAL = {FF_FEATURE_CANONICAL_DATA_MODEL: True}
DEV = {1: {"url": "https://dev.ardoq.test", "token": "t", "org_label": None}}
PROD = {4: {"url": "https://prod.ardoq.test", "token": "t", "org_label": None}}


class Warehouse(SqlWarehouseClient):
    """Gives ``fingerprint`` as the key's, ``record`` as the canonical job's row
    and ``sync_record`` as the sync's; an exception in a row's place is raised."""

    def __init__(
        self, fingerprint: object = FINGERPRINT, record: object = None, sync_record: object = None
    ) -> None:
        self.fingerprint = fingerprint
        self.record = record
        self.sync_record = sync_record
        self.statements: List[Tuple[str, Dict[str, str]]] = []

    def execute(
        self,
        statement: str,
        parameters: Optional[Mapping[str, str]] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> List[List[Any]]:
        _ = cancel_event
        self.statements.append((statement, dict(parameters or {})))
        if statement == RECORD_READ:
            own = dict(parameters or {}).get("table") == SYNC_RECORD.quoted
            record = self.sync_record if own else self.record
            if isinstance(record, Exception):
                raise record
            return [] if record is None else [list(cast(Tuple[Any, ...], record))]
        if statement.startswith("SELECT substr("):
            return [[self.fingerprint]]
        return []


def settings(
    environments: Mapping[int, Any] = DEV,
    views: Optional[ViewMasking] = VIEWS,
    key: Optional[str] = KEY,
    execution: str = EXECUTION_SYNC,
    warehouse_id: Optional[str] = "wh",
) -> EngineSettings:
    return cast(
        EngineSettings,
        SimpleNamespace(
            databricks_host="https://adb.test",
            databricks_sql_warehouse_id=warehouse_id,
            unity_catalog_catalog="arch",
            unity_catalog_schema="ardoq",
            ardoq_environments=dict(environments),
            read_model_masking=views,
            ardoq_masking_key=key,
            canonical_execution=execution,
            canonical_schemas=SimpleNamespace(gold="gold"),
        ),
    )


class TestAgreement(unittest.TestCase):
    def check(
        self,
        flags: Mapping[str, bool],
        engine: EngineSettings,
        warehouse: Optional[Warehouse] = None,
        formerly_masked: bool = False,
    ) -> Optional[MaskingSetting]:
        client = warehouse

        def shared() -> SqlWarehouseClient:
            if client is None:
                self.fail("no warehouse is asked for")
            return client

        return check_masking_agreement(FakeFlags(**flags), engine, shared, formerly_masked)

    def refused(
        self,
        reason: str,
        flags: Mapping[str, bool],
        engine: EngineSettings,
        warehouse: Optional[Warehouse] = None,
    ) -> str:
        with (
            self.assertLogs(AUDIT_LOG_NAME, level=logging.INFO) as audit,
            self.assertRaises(ConfigurationError) as raised,
        ):
            self.check(flags, engine, warehouse)
        events = [json.loads(record.getMessage()) for record in audit.records]
        self.assertEqual(
            [(event["event"], event["reason"]) for event in events],
            [("masking.agreement.refused", reason)],
        )
        message = str(raised.exception)
        for secret in (KEY, OTHER_KEY):
            self.assertNotIn(secret, message)
            self.assertNotIn(secret, json.dumps(events))
        return message

    def test_a_deployment_that_publishes_nothing_is_not_checked(self) -> None:
        self.assertIsNone(self.check({FF_FEATURE_ENVIRONMENT_MASKING: True}, settings(views=None)))
        self.assertIsNone(self.check(MASKED, settings(views=None, warehouse_id=None)))

    def test_an_unmasked_deployment_agrees_without_asking_the_warehouse(self) -> None:
        self.assertEqual(
            self.check(PUBLISHING, settings(PROD, views=None, key=None)), MaskingSetting(False)
        )
        # Production is never masked, whatever the flag says.
        self.assertEqual(
            self.check(MASKED, settings(PROD, views=None, key=None)), MaskingSetting(False)
        )

    def test_a_masked_ardoq_with_an_unmasked_read_model_is_refused(self) -> None:
        message = self.refused("read_model_unmasked", MASKED, settings(views=None))
        self.assertIn("READ_MODEL_MASKING_SECRET_SCOPE", message)

    def test_a_masked_read_model_with_an_unmasked_ardoq_is_refused(self) -> None:
        for flags, environments in ((PUBLISHING, DEV), (MASKED, PROD)):
            with self.subTest(flags=sorted(flags), environments=sorted(environments)):
                self.refused("ardoq_unmasked", flags, settings(environments))

    def test_the_switch_that_unmasks_ardoq_leaves_the_read_model_masked(self) -> None:
        # Who reads the views unmasked is a matter of the group, not of the flag
        # that sends an Ardoq environment real values for a while.
        flags = {**MASKED, FF_FEATURE_ENVIRONMENT_MASKING_UNMASK_DEV: True}
        self.assertEqual(
            self.check(flags, settings(), Warehouse()), MaskingSetting(True, FINGERPRINT)
        )
        self.refused("read_model_unmasked", flags, settings(views=None))

    def test_the_key_the_warehouse_reads_is_the_key_the_sync_holds(self) -> None:
        warehouse = Warehouse()
        self.assertEqual(
            self.check(MASKED, settings(), warehouse), MaskingSetting(True, FINGERPRINT)
        )
        asked = [s for s, _ in warehouse.statements if s.startswith("SELECT substr(")]
        self.assertEqual(asked, [VIEWS.key_fingerprint_query("arch", "ardoq")])
        message = self.refused("key", MASKED, settings(), Warehouse(OTHER))
        # The command that writes the scope again from the Key Vault, not the
        # one that leaves a scope that holds a key as it is.
        self.assertIn("--repair-masking-key", message)
        self.assertNotIn("--ensure-masking-key", message)
        self.refused("no_key", MASKED, settings(key=None), Warehouse())

    def test_a_canonical_job_that_masks_alike_agrees(self) -> None:
        flags = {**MASKED, **CANONICAL}
        engine = settings(execution=EXECUTION_JOB)
        warehouse = Warehouse(record=("true", FINGERPRINT))
        self.assertEqual(self.check(flags, engine, warehouse), MaskingSetting(True, FINGERPRINT))
        read = (RECORD_READ, {"table": RECORD.quoted})
        self.assertIn(read, warehouse.statements)
        # The sync says what it masks before it reads what the job masks: the
        # job reads that, and one of the two has to be written first.
        written = (
            RECORD_WRITE,
            {"table": SYNC_RECORD.quoted, "masked": "true", "fingerprint": FINGERPRINT},
        )
        self.assertLess(warehouse.statements.index(written), warehouse.statements.index(read))

    def test_a_refused_sync_has_still_said_what_it_masks(self) -> None:
        warehouse = Warehouse()
        self.refused(
            "no_record", {**MASKED, **CANONICAL}, settings(execution=EXECUTION_JOB), warehouse
        )
        self.assertIn(RECORD_WRITE, [statement for statement, _ in warehouse.statements])

    def test_a_deployment_that_masks_nothing_asks_the_warehouse_nothing(self) -> None:
        # As before there was any masking: no table, no statement, no warning.
        unmasked = settings(PROD, views=None, key=None, execution=EXECUTION_JOB)
        with self.assertNoLogs(level=logging.WARNING):
            self.assertEqual(
                self.check({**PUBLISHING, **CANONICAL}, unmasked), MaskingSetting(False)
            )

    def test_a_sync_that_stopped_masking_says_so_once_more(self) -> None:
        unmasked = settings(PROD, views=None, key=None, execution=EXECUTION_JOB)
        warehouse = Warehouse()
        self.assertEqual(
            self.check({**PUBLISHING, **CANONICAL}, unmasked, warehouse, formerly_masked=True),
            MaskingSetting(False),
        )
        table = {"table": SYNC_RECORD.quoted}
        self.assertEqual(
            warehouse.statements,
            [
                (RECORD_CREATE, table),
                (RECORD_WRITE, {**table, "masked": "false", "fingerprint": ""}),
            ],
        )
        # Without a canonical job there is nobody to tell.
        self.assertEqual(
            self.check(PUBLISHING, settings(PROD, views=None, key=None), formerly_masked=True),
            MaskingSetting(False),
        )

    def test_a_canonical_job_that_masks_otherwise_is_refused(self) -> None:
        flags = {**MASKED, **CANONICAL}
        engine = settings(execution=EXECUTION_JOB)
        message = self.refused("canonical_masked", flags, engine, Warehouse(record=("false", None)))
        self.assertIn("Gold views are not masked and the sync's read model is masked", message)
        message = self.refused("canonical_key", flags, engine, Warehouse(record=(True, OTHER)))
        self.assertIn("different keys", message)

    def test_a_masked_deployment_that_cannot_read_the_record_is_refused(self) -> None:
        flags = {**MASKED, **CANONICAL}
        engine = settings(execution=EXECUTION_JOB)
        for record in (None, APIError("no SELECT on the table"), IntegrationError("gone")):
            with self.subTest(record=record):
                message = self.refused("no_record", flags, engine, Warehouse(record=record))
                self.assertIn(TABLE_MASKING_RECORD, message)

    def test_a_canonical_model_built_by_the_sync_itself_has_no_record_to_read(self) -> None:
        warehouse = Warehouse(record=("false", None))
        self.assertEqual(
            self.check({**MASKED, **CANONICAL}, settings(), warehouse),
            MaskingSetting(True, FINGERPRINT),
        )
        self.assertNotIn(RECORD_READ, [statement for statement, _ in warehouse.statements])


class TestRecord(unittest.TestCase):
    def test_the_row_is_replaced_each_run_and_the_table_made_once(self) -> None:
        warehouse = Warehouse()
        record = MaskingRecord(warehouse, RECORD)
        record.write(MaskingSetting(True, FINGERPRINT))
        record.write(MaskingSetting(False))
        table = {"table": RECORD.quoted}
        self.assertEqual(
            warehouse.statements,
            [
                (RECORD_CREATE, table),
                (RECORD_WRITE, {**table, "masked": "true", "fingerprint": FINGERPRINT}),
                (RECORD_WRITE, {**table, "masked": "false", "fingerprint": ""}),
            ],
        )

    def test_nothing_but_a_fingerprint_is_written(self) -> None:
        warehouse = Warehouse()
        for value in (KEY, "abc", "G" * 16):
            with self.subTest(value=len(value)), self.assertRaises(IntegrationError):
                MaskingRecord(warehouse, RECORD).write(MaskingSetting(True, value))
        self.assertEqual(warehouse.statements, [])

    def test_the_row_is_read_back_as_it_was_written(self) -> None:
        for row, expected in (
            (("true", FINGERPRINT), MaskingSetting(True, FINGERPRINT)),
            ((True, FINGERPRINT), MaskingSetting(True, FINGERPRINT)),
            (("false", None), MaskingSetting(False)),
            (("true", "not a fingerprint"), MaskingSetting(True)),
        ):
            with self.subTest(row=row):
                self.assertEqual(MaskingRecord(Warehouse(record=row), RECORD).read(), expected)
        self.assertIsNone(MaskingRecord(Warehouse(), RECORD).read())
        self.assertIsNone(MaskingRecord(Warehouse(record=("true",)), RECORD).read())

    def test_a_record_that_cannot_be_read_is_none_and_is_logged(self) -> None:
        with self.assertLogs("ardoq_sync.store.masking_record.MaskingRecord", "WARNING") as logs:
            self.assertIsNone(MaskingRecord(Warehouse(record=APIError("denied")), RECORD).read())
        self.assertIn("could not be read", logs.output[0])


class GoldWarehouse(Warehouse):
    """Describes every view as one sensitive column, and fails the statement
    that starts with ``fail_on``."""

    def __init__(
        self,
        fingerprint: object = FINGERPRINT,
        fail_on: Optional[str] = None,
        sync_record: object = None,
        views_masked: bool = False,
    ) -> None:
        super().__init__(fingerprint, sync_record=sync_record)
        self.fail_on = fail_on
        self.views_masked = views_masked

    def execute(
        self,
        statement: str,
        parameters: Optional[Mapping[str, str]] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> List[List[Any]]:
        if self.fail_on and statement.startswith(self.fail_on):
            raise IntegrationError("warehouse unavailable")
        if statement.startswith("SELECT is_account_group_member("):
            return [["true"]]
        if statement.startswith("DESCRIBE QUERY"):
            return [["name", "string", None]]
        if statement == PROPERTY_READ and self.views_masked:
            self.statements.append((statement, dict(parameters or {})))
            return [["ardoq_sync.semantics", MASKED_MARK + "ab" * 32]]
        return super().execute(statement, parameters, cancel_event)


class TestTheCanonicalJobSaysWhatItMasks(unittest.TestCase):
    def reconciled(
        self,
        warehouse: GoldWarehouse,
        masking: Optional[ViewMasking],
        sync_masking: Optional[SyncMasking] = None,
    ) -> Tuple[Optional[str], List[Tuple[str, Dict[str, str]]]]:
        reconciler = GoldReconciler(
            warehouse,
            "arch",
            CanonicalSchemas(gold="gold"),
            clock=lambda: NOW,
            masking=masking,
            sync_masking=sync_masking,
        )
        with self.assertLogs(level=logging.INFO):
            result = reconciler.reconcile("20261120T120000Z-0123abcd")
        return result.failed_stage, warehouse.statements

    def test_a_masked_job_records_its_fingerprint_before_it_writes_anything(self) -> None:
        failed, statements = self.reconciled(GoldWarehouse(), VIEWS)
        self.assertIsNone(failed)
        table = {"table": RECORD.quoted}
        written = (RECORD_WRITE, {**table, "masked": "true", "fingerprint": FINGERPRINT})
        self.assertIn(written, statements)
        merges = [i for i, (s, _) in enumerate(statements) if s.startswith("MERGE INTO")]
        self.assertLess(statements.index(written), merges[0])
        self.assertNotIn(KEY, json.dumps(statements))

    def test_a_job_that_masks_nothing_reads_and_writes_nothing_of_it(self) -> None:
        for sync_masking in (None, SyncMasking(GoldWarehouse(), SYNC_RECORD)):
            failed, statements = self.reconciled(GoldWarehouse(), None, sync_masking)
            self.assertIsNone(failed)
            text = [statement for statement, _ in statements]
            for statement in (RECORD_CREATE, RECORD_WRITE, RECORD_READ):
                self.assertNotIn(statement, text)
            self.assertEqual([s for s in text if s.startswith("CREATE OR REPLACE TABLE")], [])

    def test_a_job_that_cannot_say_what_it_masks_publishes_nothing(self) -> None:
        for fail_on, fingerprint in (
            (RECORD_WRITE, FINGERPRINT),
            (RECORD_CREATE, FINGERPRINT),
            (None, None),
        ):
            with self.subTest(fail_on=fail_on, fingerprint=fingerprint):
                failed, statements = self.reconciled(GoldWarehouse(fingerprint, fail_on), VIEWS)
                self.assertEqual(failed, "masking_record")
                self.assertEqual([s for s, _ in statements if s.startswith("MERGE INTO")], [])

    def test_the_masked_rows_are_written_last_of_the_tables_as_the_run_leaves_them(self) -> None:
        failed, statements = self.reconciled(GoldWarehouse(), VIEWS)
        self.assertIsNone(failed)
        text = [statement for statement, _ in statements]
        rows = [i for i, s in enumerate(text) if s.startswith("CREATE OR REPLACE TABLE")]
        views = [i for i, s in enumerate(text) if s.startswith("ALTER VIEW IDENTIFIER(:view) AS")]
        self.assertTrue(rows and views)
        # Each view's rows once when it is built, and once more after the last view.
        after = [i for i in rows if i > views[-1]]
        self.assertEqual(len(after) * 2, len(rows))
        self.assertTrue(all("__masked` COMMENT" in text[i] for i in rows))
        failed, _ = self.reconciled(GoldWarehouse(), VIEWS)
        self.assertIsNone(failed)

    def test_a_failure_to_write_the_masked_rows_fails_the_run_at_that_stage(self) -> None:
        warehouse = GoldWarehouse()
        reconciler = GoldReconciler(
            warehouse, "arch", CanonicalSchemas(gold="gold"), clock=lambda: NOW, masking=VIEWS
        )
        calls = {"n": 0}
        real = reconciler._semantics.materialise_masked  # pyright: ignore[reportPrivateUsage]

        def failing(views: Any = None) -> int:
            calls["n"] += 1
            _ = real
            raise IntegrationError("warehouse unavailable")

        with (
            patch.object(
                reconciler._semantics,  # pyright: ignore[reportPrivateUsage]
                "materialise_masked",
                failing,
            ),
            self.assertLogs(level=logging.ERROR),
        ):
            result = reconciler.reconcile("20261120T120000Z-0123abcd")
        self.assertEqual((result.failed_stage, calls["n"]), ("masked_rows", 1))


class TestTheCanonicalJobRefusesForItself(unittest.TestCase):
    """A job on its own checks its masking against the sync's before it
    refreshes a view: the sync's refusal stops only the sync."""

    def run_job(
        self,
        warehouse: GoldWarehouse,
        masking: Optional[ViewMasking],
        record: Optional[Relation] = SYNC_RECORD,
        removed: bool = False,
    ) -> Tuple[Optional[str], List[str], List[Tuple[str, str]]]:
        reconciler = GoldReconciler(
            warehouse,
            "arch",
            CanonicalSchemas(gold="gold"),
            clock=lambda: NOW,
            masking=masking,
            sync_masking=SyncMasking(warehouse, record, removed),
        )
        with self.assertLogs(AUDIT_LOG_NAME, level=logging.INFO) as audit:
            result = reconciler.reconcile("20261120T120000Z-0123abcd")
        events = [json.loads(record.getMessage()) for record in audit.records]
        refusals = [
            (event["event"], event["reason"])
            for event in events
            if event["event"] == "canonical.masking.refused"
        ]
        return result.failed_stage, [s for s, _ in warehouse.statements], refusals

    def assert_nothing_published(self, statements: List[str]) -> None:
        for start in ("ALTER VIEW", "CREATE VIEW", "MERGE INTO", "CREATE OR REPLACE TABLE"):
            self.assertEqual([s for s in statements if s.startswith(start)], [], start)
        self.assertNotIn(RECORD_WRITE, statements)

    def test_a_masked_job_agrees_with_a_sync_that_masks_with_its_key(self) -> None:
        warehouse = GoldWarehouse(sync_record=("true", FINGERPRINT))
        failed, statements, refusals = self.run_job(warehouse, VIEWS)
        self.assertEqual((failed, refusals), (None, []))
        read = statements.index(RECORD_READ)
        self.assertLess(read, statements.index(RECORD_WRITE))
        self.assertLess(
            read, min(i for i, s in enumerate(statements) if s.startswith("ALTER VIEW"))
        )

    def test_a_masked_job_refuses_a_sync_that_does_not_mask_as_it_does(self) -> None:
        for reason, record, relation in (
            ("sync_unmasked", ("false", None), SYNC_RECORD),
            ("sync_key", ("true", OTHER), SYNC_RECORD),
            ("no_sync_record", None, SYNC_RECORD),
            ("no_sync_record", APIError("no SELECT on the table"), SYNC_RECORD),
            ("no_read_schema", ("true", FINGERPRINT), None),
        ):
            with self.subTest(reason=reason, record=record):
                warehouse = GoldWarehouse(sync_record=record)
                failed, statements, refusals = self.run_job(warehouse, VIEWS, relation)
                self.assertEqual(failed, "masking_record")
                self.assertEqual(refusals, [("canonical.masking.refused", reason)])
                self.assert_nothing_published(statements)

    def test_an_unmasked_job_refuses_to_unmask_a_view_it_was_not_told_to(self) -> None:
        # Its settings went missing from its environment: not a decision to
        # show the real values.
        failed, statements, refusals = self.run_job(GoldWarehouse(views_masked=True), None)
        self.assertEqual(failed, "views")
        self.assertEqual(refusals, [("canonical.masking.refused", "views_masked")])
        for start in ("ALTER VIEW", "CREATE VIEW"):
            self.assertEqual([s for s in statements if s.startswith(start)], [], start)

    def test_an_unmasked_job_told_that_masking_was_taken_away_unmasks_and_says_so(self) -> None:
        warehouse = GoldWarehouse(views_masked=True)
        failed, statements, refusals = self.run_job(warehouse, None, removed=True)
        self.assertEqual((failed, refusals), (None, []))
        written = (RECORD_WRITE, {"table": RECORD.quoted, "masked": "false", "fingerprint": ""})
        self.assertEqual(warehouse.statements.count(written), 1)
        first = min(i for i, s in enumerate(statements) if s.startswith("ALTER VIEW"))
        self.assertLess(warehouse.statements.index(written), first)

    def test_the_refusal_names_the_settings_and_never_a_key(self) -> None:
        check = SyncMasking(GoldWarehouse(sync_record=("true", OTHER)), SYNC_RECORD)

        def disagree() -> None:
            check.agree(MaskingSetting(True, FINGERPRINT))

        calls: Tuple[Tuple[Callable[[], None], str], ...] = (
            (disagree, "UNMASKED_GROUP"),
            (check.confirm_removed, "READ_MODEL_MASKING_REMOVED"),
        )
        for call, expected in calls:
            with (
                self.assertLogs(AUDIT_LOG_NAME, level=logging.INFO),
                self.assertRaises(ConfigurationError) as raised,
            ):
                call()
            self.assertIn(expected, str(raised.exception))
            self.assertNotIn(FINGERPRINT, str(raised.exception))


if __name__ == "__main__":
    unittest.main()
