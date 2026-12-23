"""The rotation posture a sync stamps on an application's components (ADR 0033):
the five fields of its row of the compliance view, read once a run and only when
a node needs it, and marked unsettled when there is no row or no reading."""

import logging
import unittest
from typing import Any, Dict, List, Optional, Sequence, cast
from unittest.mock import MagicMock

from _testsupport import ConfigSandbox, FakeFlags, as_mock, make_node
from test_manager import TreeStub, bare_manager

from ardoq_sync.architecture.ardoq_use_cases import SURVEY_FIELDS
from ardoq_sync.config import Config
from ardoq_sync.csdm import BUSINESS_APPLICATION_TYPE
from ardoq_sync.default_registries import (
    DEFAULT_ATTRIBUTE_REGISTRY,
    ROTATION_POSTURE,
    UNSETTLED_POSTURE_FIELDS,
)
from ardoq_sync.models import ResourceNode
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.store.uc_semantics import Relation
from ardoq_sync.sync import rotation_posture
from ardoq_sync.sync.rotation_posture import (
    COMPLIANCE_READ,
    IN_ROTATION_SCOPE,
    MAX_APPLICATIONS,
    VIEW_COMPLIANCE,
    PinnedRotationFlag,
    RotationPosture,
    build_rotation_posture,
    stamp_rotation_posture,
    summary_of,
    takes_rotation_posture,
)
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.flag_keys import (
    FF_FEATURE_MODEL_ALIGNER,
    FF_FEATURE_SITE_ROTATION_ATTESTATION,
)

APP = "APM00042"
VIEW = Relation("arch", "04_gold_architecture", VIEW_COMPLIANCE)
ROW: List[Any] = [APP, "eu-north-1, eu-west-1", None, "2026-11-20T08:00:00", "COMPLIANT", "16"]


def application(tag: Optional[str] = APP, **extra: Any) -> ResourceNode:
    fields = {"dog_tag_apm": tag, **extra} if tag else dict(extra)
    return make_node(
        "servicenow-app",
        "Orders",
        2,
        "ServiceNow",
        resource_type=BUSINESS_APPLICATION_TYPE,
        extra_fields=fields,
    )


def system(tag: Optional[str] = APP) -> ResourceNode:
    return make_node(
        "architecture-orders",
        "Orders",
        0,
        "ArchitectureAsCode",
        resource_type="Software System",
        c4_level="Context",
        extra_fields={"dog_tag_apm": tag} if tag else {},
    )


class Warehouse:
    """A warehouse that answers the one read, or fails it."""

    def __init__(self, rows: Sequence[Sequence[Any]] = (), error: Optional[Exception] = None):
        self.rows = [list(row) for row in rows]
        self.error = error
        self.reads: List[Dict[str, str]] = []
        self.built = 0

    def execute(self, statement: str, parameters: Dict[str, str]) -> List[List[Any]]:
        assert statement == COMPLIANCE_READ
        self.reads.append(dict(parameters))
        if self.error is not None:
            raise self.error
        return self.rows

    def client(self) -> SqlWarehouseClient:
        self.built += 1
        return cast(SqlWarehouseClient, self)

    def posture(self, view: Optional[Relation] = VIEW) -> RotationPosture:
        return RotationPosture(self.client, view)


class QuietTestCase(unittest.TestCase):
    def setUp(self) -> None:
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)


class TestWhichNodesTakeIt(unittest.TestCase):
    def test_a_business_application_and_a_declared_system_with_a_dog_tag_do(self) -> None:
        self.assertTrue(takes_rotation_posture(application()))
        self.assertTrue(takes_rotation_posture(system()))

    def test_a_node_without_a_valid_dog_tag_does_not(self) -> None:
        for tag in (None, "", "APM12", "TRMP00042", "apm00042"):
            with self.subTest(tag=tag):
                self.assertFalse(takes_rotation_posture(application(tag)))
                self.assertFalse(takes_rotation_posture(system(tag)))

    def test_no_other_type_or_source_does(self) -> None:
        tagged = {"dog_tag_apm": APP}
        others = (
            make_node(
                "s", "s", 2, "ServiceNow", resource_type="cmdb_ci_server", extra_fields=tagged
            ),
            make_node("i", "i", 2, "AWS", resource_type="AWS::EC2::Instance", extra_fields=tagged),
            make_node(
                "c",
                "c",
                1,
                "ArchitectureAsCode",
                resource_type="Container",
                c4_level="Container",
                extra_fields=tagged,
            ),
            make_node(
                "p",
                "p",
                0,
                "ArchitectureAsCode",
                resource_type="Person",
                c4_level="Context",
                extra_fields=tagged,
            ),
        )
        for node in others:
            with self.subTest(node=node.id):
                self.assertFalse(takes_rotation_posture(node))


class TestTheSummary(unittest.TestCase):
    def test_a_row_gives_its_five_fields_and_leaves_an_empty_one_out(self) -> None:
        tag, fields = summary_of(ROW)
        self.assertEqual(tag, APP)
        self.assertEqual(
            fields,
            {
                "active_sites": "eu-north-1, eu-west-1",
                "last_rotation_at": "2026-11-20T08:00:00",
                "rotation_compliance_status": "COMPLIANT",
                "days_since_last_rotation": 16,
            },
        )
        self.assertLessEqual(set(fields), set(ROTATION_POSTURE))

    def test_the_sites_and_hosts_the_view_names_are_taken_whole(self) -> None:
        # The view names at most 20 of each; a site's name may hold a comma.
        sites = ", ".join(f"Site{n:02d}, TX" for n in range(15))
        _, fields = summary_of([APP, f" {sites} ", "esx-01, esx-02", None, "NEVER_ROTATED", 3])
        self.assertEqual(fields["active_sites"], sites)
        self.assertEqual(fields["active_hosts"], "esx-01, esx-02")
        self.assertNotIn("last_rotation_at", fields)
        _, empty = summary_of([APP, "  ", None, None, "NEVER_ROTATED", 3])
        self.assertNotIn("active_sites", empty)

    def test_days_are_a_whole_number_or_left_out(self) -> None:
        for held, expected in (("16", 16), (16.0, 16), (0, 0), (None, None), ("soon", None)):
            _, fields = summary_of([APP, "x", None, None, "COMPLIANT", held])
            with self.subTest(held=held):
                self.assertEqual(fields.get("days_since_last_rotation"), expected)

    def test_a_row_says_whether_the_application_is_held_to_a_rotation(self) -> None:
        # No field of Ardoq's: the scorecard reads it, so that an application
        # nothing asks to rotate is not failed for not rotating (ADR 0050).
        self.assertIn(", in_rotation_scope FROM", COMPLIANCE_READ)
        self.assertNotIn(IN_ROTATION_SCOPE, ROTATION_POSTURE)
        # A statement's JSON_ARRAY result gives a BOOLEAN as text.
        cases = (
            ("true", True),
            ("false", False),
            (" TRUE ", True),
            ("False", False),
            (True, True),
            (False, False),
            (None, None),
            ("", None),
            ("yes", None),
            (1, None),
        )
        for held, expected in cases:
            _, fields = summary_of([*ROW, held])
            with self.subTest(held=held):
                self.assertIs(fields.get(IN_ROTATION_SCOPE), expected)
        self.assertNotIn(IN_ROTATION_SCOPE, summary_of(ROW)[1])
        # A scope an earlier read stamped does not outlive a row that has none.
        app = application()
        app.extra_fields[IN_ROTATION_SCOPE] = True
        self.assertEqual(stamp_rotation_posture([app], Warehouse([ROW]).posture()), 1)
        self.assertNotIn(IN_ROTATION_SCOPE, app.extra_fields)
        self.assertEqual(stamp_rotation_posture([app], Warehouse([[*ROW, False]]).posture()), 1)
        self.assertIs(app.extra_fields[IN_ROTATION_SCOPE], False)

    def test_the_read_names_the_view_by_parameter_and_is_bounded(self) -> None:
        self.assertIn("FROM IDENTIFIER(:view)", COMPLIANCE_READ)
        self.assertTrue(COMPLIANCE_READ.endswith(f"LIMIT {MAX_APPLICATIONS + 1}"))
        self.assertNotIn("owner_email", COMPLIANCE_READ)
        self.assertNotIn("*", COMPLIANCE_READ)


class TestStamping(QuietTestCase):
    def test_a_node_takes_the_fields_of_its_application_s_row(self) -> None:
        warehouse = Warehouse([ROW, ["APM00099", "DC1", "esx-01", None, "OVERDUE", 400]])
        app, declared = application(), system()
        given = stamp_rotation_posture([app, declared], warehouse.posture())
        self.assertEqual(given, 2)
        for node in (app, declared):
            self.assertEqual(node.extra_fields["active_sites"], "eu-north-1, eu-west-1")
            self.assertEqual(node.extra_fields["rotation_compliance_status"], "COMPLIANT")
            self.assertEqual(node.extra_fields["days_since_last_rotation"], 16)
            self.assertEqual(node.extra_fields["last_rotation_at"], "2026-11-20T08:00:00")
            self.assertNotIn("active_hosts", node.extra_fields)
            self.assertNotIn(UNSETTLED_POSTURE_FIELDS, node.extra_fields)
        self.assertEqual(warehouse.reads, [{"view": VIEW.quoted}])

    def test_a_value_a_node_arrived_with_is_replaced_by_the_ledger_s(self) -> None:
        app = application(active_hosts="made-up", rotation_compliance_status="COMPLIANT")
        stamp_rotation_posture(
            [app], Warehouse([[APP, "DC1", None, None, "OVERDUE", 400]]).posture()
        )
        self.assertNotIn("active_hosts", app.extra_fields)
        self.assertEqual(app.extra_fields["rotation_compliance_status"], "OVERDUE")

    def test_a_node_without_a_row_keeps_what_ardoq_holds(self) -> None:
        app = application("APM00007")
        app.extra_fields[UNSETTLED_POSTURE_FIELDS] = ["drift_status"]
        self.assertEqual(stamp_rotation_posture([app], Warehouse([ROW]).posture()), 0)
        self.assertEqual(
            app.extra_fields[UNSETTLED_POSTURE_FIELDS], sorted(["drift_status", *ROTATION_POSTURE])
        )
        self.assertFalse(set(ROTATION_POSTURE) & set(app.extra_fields))

    def test_a_view_that_cannot_be_read_leaves_every_node_unsettled(self) -> None:
        failures: Sequence[Exception] = (APIError("warehouse down"), RuntimeError("no identity"))
        for error in failures:
            warehouse = Warehouse(error=error)
            posture = warehouse.posture()
            app, declared = application(), system()
            with self.subTest(error=type(error).__name__):
                self.assertEqual(stamp_rotation_posture([app, declared], posture), 0)
                for node in (app, declared):
                    self.assertEqual(
                        node.extra_fields[UNSETTLED_POSTURE_FIELDS], sorted(ROTATION_POSTURE)
                    )
                # A failed read is not tried again for the next tree of the run.
                stamp_rotation_posture([application()], posture)
                self.assertEqual(len(warehouse.reads), 1)

    def test_it_says_whether_the_view_it_was_asked_for_was_read(self) -> None:
        unread = Warehouse(error=APIError("warehouse down")).posture()
        # Nothing asked yet, nothing unloaded.
        self.assertEqual(unread.unloaded_inputs(), ())
        stamp_rotation_posture([application()], unread)
        self.assertEqual(unread.unloaded_inputs(), (*ROTATION_POSTURE, IN_ROTATION_SCOPE))
        unread.start_run()
        self.assertEqual(unread.unloaded_inputs(), ())
        # Read, with no row of the application: the view was loaded.
        read = Warehouse([ROW]).posture()
        stamp_rotation_posture([application("APM00007")], read)
        self.assertEqual(read.unloaded_inputs(), ())

    def test_a_failed_read_is_logged_sanitised_and_audited(self) -> None:
        logging.disable(logging.NOTSET)
        posture = Warehouse(error=APIError("down\nINJECTED")).posture()
        audit = MagicMock()
        posture._audit = audit
        with self.assertLogs("ardoq_sync.sync.rotation_posture.RotationPosture", "ERROR") as logs:
            self.assertIsNone(posture.summaries())
        self.assertEqual(len(logs.output), 1)
        self.assertNotIn("\n", logs.records[0].getMessage())
        audit.log.assert_called_once_with(
            "posture.failed", tree_source="all", posture="rotation posture", error="APIError"
        )

    def test_more_applications_than_the_bound_is_a_failed_read(self) -> None:
        rows = [[f"APM{n:05d}", "DC1", None, None, "COMPLIANT", 1] for n in range(3)]
        original = rotation_posture.MAX_APPLICATIONS
        rotation_posture.MAX_APPLICATIONS = 2
        self.addCleanup(setattr, rotation_posture, "MAX_APPLICATIONS", original)
        self.assertIsNone(Warehouse(rows).posture().summaries())

    def test_without_a_catalog_every_read_fails_and_no_client_is_built(self) -> None:
        warehouse = Warehouse([ROW])
        app = application()
        stamp_rotation_posture([app], warehouse.posture(view=None))
        self.assertEqual(app.extra_fields[UNSETTLED_POSTURE_FIELDS], sorted(ROTATION_POSTURE))
        self.assertEqual((warehouse.built, warehouse.reads), (0, []))


class TestOneReadARun(QuietTestCase):
    def test_the_view_is_read_once_whatever_the_number_of_trees(self) -> None:
        warehouse = Warehouse([ROW])
        posture = warehouse.posture()
        for _ in range(4):
            stamp_rotation_posture([application(), system()], posture)
        self.assertEqual(len(warehouse.reads), 1)
        self.assertEqual(warehouse.built, 1)

    def test_it_is_not_read_for_a_tree_that_needs_nothing(self) -> None:
        warehouse = Warehouse([ROW])
        instance = make_node("i", "i", 2, "AWS", extra_fields={"dog_tag_apm": APP})
        self.assertEqual(
            stamp_rotation_posture([instance, application(None)], warehouse.posture()), 0
        )
        self.assertEqual((warehouse.built, warehouse.reads), (0, []))
        self.assertNotIn(UNSETTLED_POSTURE_FIELDS, instance.extra_fields)

    def test_the_next_run_reads_it_again(self) -> None:
        warehouse = Warehouse([ROW])
        posture = warehouse.posture()
        stamp_rotation_posture([application()], posture)
        posture.start_run()
        warehouse.rows = [[APP, "DC2", None, None, "OVERDUE", 400]]
        app = application()
        stamp_rotation_posture([app], posture)
        self.assertEqual(len(warehouse.reads), 2)
        self.assertEqual(app.extra_fields["active_sites"], "DC2")


class TestTheFlag(ConfigSandbox):
    def flags(self, on: bool) -> FakeFlags:
        return FakeFlags(**{FF_FEATURE_SITE_ROTATION_ATTESTATION: on})

    def test_it_is_off_by_default_and_then_nothing_is_built_or_read(self) -> None:
        warehouse = Warehouse([ROW])
        self.assertIsNone(build_rotation_posture(FakeFlags(), warehouse.client, Config.current()))
        self.assertIsNone(
            build_rotation_posture(self.flags(False), warehouse.client, Config.current())
        )
        app, before = application(), dict(application().extra_fields)
        self.assertEqual(stamp_rotation_posture([app], None), 0)
        self.assertEqual(app.extra_fields, before)
        self.assertEqual((warehouse.built, warehouse.reads), (0, []))

    def test_on_it_reads_the_view_of_the_configured_gold_schema(self) -> None:
        Config.UNITY_CATALOG_CATALOG = "arch"
        warehouse = Warehouse([ROW])
        posture = build_rotation_posture(self.flags(True), warehouse.client, Config.current())
        assert posture is not None
        # Building it reads nothing and builds no client.
        self.assertEqual((warehouse.built, warehouse.reads), (0, []))
        stamp_rotation_posture([application()], posture)
        gold = Config.current().canonical_schemas.gold
        self.assertEqual(warehouse.reads, [{"view": f"`arch`.`{gold}`.`{VIEW_COMPLIANCE}`"}])

    def test_on_without_a_catalog_the_fields_are_unsettled(self) -> None:
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)
        Config.UNITY_CATALOG_CATALOG = None
        warehouse = Warehouse([ROW])
        posture = build_rotation_posture(self.flags(True), warehouse.client, Config.current())
        app = application()
        stamp_rotation_posture([app], posture)
        self.assertEqual(app.extra_fields[UNSETTLED_POSTURE_FIELDS], sorted(ROTATION_POSTURE))

    def test_a_run_reads_it_once_however_it_changes(self) -> None:
        live = MagicMock()
        live.is_enabled.side_effect = [True, False]
        pinned = PinnedRotationFlag(live)
        self.assertTrue(pinned.is_enabled(FF_FEATURE_SITE_ROTATION_ATTESTATION))
        self.assertTrue(pinned.is_enabled(FF_FEATURE_SITE_ROTATION_ATTESTATION, default=False))
        # Any other flag is read as it stands.
        self.assertFalse(pinned.is_enabled(FF_FEATURE_MODEL_ALIGNER, default=True))
        live.is_enabled.assert_called_with(FF_FEATURE_MODEL_ALIGNER, True)
        self.assertEqual(live.is_enabled.call_count, 2)
        pinned.close()
        live.close.assert_called_once_with()

    def test_no_field_it_stamps_is_a_survey_answer(self) -> None:
        written = {DEFAULT_ATTRIBUTE_REGISTRY[name] for name in ROTATION_POSTURE}
        self.assertEqual(len(written), 5)
        self.assertIn("DR_Plan_Verified", SURVEY_FIELDS)
        self.assertFalse(written & set(SURVEY_FIELDS))


class TestInTheRun(ConfigSandbox):
    """The tree runner stamps after the posture step, once a run."""

    def setUp(self) -> None:
        super().setUp()
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)
        self.servicenow = TreeStub([application()], name="ServiceNow", workspace="ws-sn")
        self.aws = TreeStub(
            [make_node("i", "i", 2, "AWS", extra_fields={"dog_tag_apm": APP})],
            name="AWS",
            workspace="ws-aws",
        )
        self.mgr = bare_manager(
            [self.aws, self.servicenow], FakeFlags(**{FF_FEATURE_MODEL_ALIGNER: False})
        )
        self.warehouse = Warehouse([ROW])

    def pushed(self) -> Dict[str, ResourceNode]:
        calls = as_mock(self.mgr.state.ardoq.push_model_tree).call_args_list
        return {call.args[0][0].source: call.args[0][0] for call in calls}

    def test_with_the_feature_off_no_node_changes_and_nothing_is_read(self) -> None:
        self.assertIsNone(self.mgr.state.rotation_posture)
        self.mgr.trees.push_model_trees()
        fields = self.pushed()["ServiceNow"].extra_fields
        self.assertFalse(set(ROTATION_POSTURE) & set(fields))
        self.assertNotIn(UNSETTLED_POSTURE_FIELDS, fields)
        self.assertEqual(self.warehouse.reads, [])

    def test_with_it_on_the_application_is_stamped_and_each_run_reads_once(self) -> None:
        self.mgr.state.rotation_posture = self.warehouse.posture()
        self.mgr.trees.push_model_trees()
        pushed = self.pushed()
        self.assertEqual(
            pushed["ServiceNow"].extra_fields["rotation_compliance_status"], "COMPLIANT"
        )
        self.assertFalse(set(ROTATION_POSTURE) & set(pushed["AWS"].extra_fields))
        self.assertEqual(len(self.warehouse.reads), 1)
        self.mgr.trees.push_model_trees()
        self.assertEqual(len(self.warehouse.reads), 2)

    def test_the_record_kept_for_bronze_carries_no_rotation_posture(self) -> None:
        self.mgr.state.rotation_posture = self.warehouse.posture()
        self.mgr.trees.push_model_trees()
        calls = as_mock(self.mgr.state.store.write_source_raw).call_args_list
        kept = [record for call in calls for record in call.args[1]]
        self.assertEqual(len(kept), 2)
        for record in kept:
            self.assertFalse(set(ROTATION_POSTURE) & set(record.get("extra_fields") or {}))

    def test_an_unreadable_view_does_not_fail_the_source(self) -> None:
        self.mgr.state.rotation_posture = Warehouse(error=APIError("down")).posture()
        self.mgr.trees.push_model_trees()
        fields = self.pushed()["ServiceNow"].extra_fields
        self.assertEqual(fields[UNSETTLED_POSTURE_FIELDS], sorted(ROTATION_POSTURE))
        self.assertEqual(self.mgr.state.failed_sources, set())


if __name__ == "__main__":
    unittest.main()
