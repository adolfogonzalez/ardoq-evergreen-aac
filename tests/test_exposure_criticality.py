"""The business criticality of the application an exposure-judged cloud resource
belongs to (ADR 0049): taken from the Business Application ServiceNow holds in
this run, and never assumed."""

import logging
import unittest
from datetime import date
from typing import Any, Dict, List, Optional

from _testsupport import ConfigSandbox, FakeFlags, as_mock, make_node
from test_manager import TreeStub, bare_manager

from ardoq_sync.architecture.ardoq_blueprint import build_blueprint, render_blueprint
from ardoq_sync.architecture.network_exposure_catalogue import (
    EXPOSED,
    EXPOSURE_APPLICATION_CRITICALITY,
    EXPOSURE_PRODUCT,
    INTERNET_EXPOSURE,
    NETWORK_EXPOSURE_ATTRIBUTES,
    NETWORK_EXPOSURE_FIELDS,
    NETWORK_EXPOSURE_REPORTS,
    NOT_EXPOSED,
    SECURITY_WIDGETS,
)
from ardoq_sync.connectors.network_exposure import Assessment
from ardoq_sync.csdm import BUSINESS_APPLICATION_TYPE
from ardoq_sync.default_registries import DEFAULT_ATTRIBUTE_REGISTRY, PRODUCT_ATTRIBUTES
from ardoq_sync.models import ResourceNode
from ardoq_sync.security_findings import catalog as findings_catalog
from ardoq_sync.security_findings.model import load_mappings, stamp_findings
from ardoq_sync.sync.exposure_criticality import (
    MAX_CRITICALITY_LENGTH,
    application_criticalities,
    stamp_exposure_criticality,
)
from ardoq_sync.utils.feature_flags import FF_FEATURE_NETWORK_EXPOSURE

FIELD = "Exposure_Application_Criticality"
PAYMENTS = "APM00001"
LEDGER = "APM00002"


def application(
    node_id: str, key: object, criticality: object = None, kind: str = BUSINESS_APPLICATION_TYPE
) -> ResourceNode:
    fields: Dict[str, Any] = {"dog_tag_apm": key}
    if criticality is not None:
        fields["application_criticality"] = criticality
    return make_node(node_id, node_id, 1, "ServiceNow", resource_type=kind, extra_fields=fields)


def resource(
    node_id: str,
    key: Optional[str] = PAYMENTS,
    exposure: Optional[str] = EXPOSED,
    source: str = "Azure",
    **fields: Any,
) -> ResourceNode:
    if key is not None:
        fields["dog_tag_apm"] = key
    if exposure is not None:
        fields[INTERNET_EXPOSURE] = exposure
    return make_node(node_id, node_id, 2, source, extra_fields=fields)


def stamp(
    nodes: List[ResourceNode],
    applications: Optional[List[ResourceNode]],
    enabled: bool = True,
    source: str = "Azure",
) -> int:
    pushed = {} if applications is None else {"ServiceNow": applications}
    return stamp_exposure_criticality(source, nodes, pushed, enabled)


class ApplicationCriticalitiesTest(unittest.TestCase):
    def test_each_business_application_states_its_own(self) -> None:
        found = application_criticalities(
            [application("a", PAYMENTS, " 1 - most critical "), application("b", LEDGER, "3 - low")]
        )
        self.assertEqual(found, {PAYMENTS: "1 - most critical", LEDGER: "3 - low"})

    def test_an_application_that_states_none_is_not_given_one(self) -> None:
        for criticality in (None, "", "   ", 1, "x" * (MAX_CRITICALITY_LENGTH + 1)):
            with self.subTest(criticality=criticality):
                self.assertEqual(
                    application_criticalities([application("a", PAYMENTS, criticality)]), {}
                )

    def test_a_key_two_applications_hold_names_neither(self) -> None:
        found = application_criticalities(
            [
                application("a", PAYMENTS, "1 - most critical"),
                application("b", PAYMENTS),
                application("c", LEDGER, "3 - low"),
            ]
        )
        self.assertEqual(found, {LEDGER: "3 - low"})

    def test_only_a_business_application_with_a_well_formed_key_counts(self) -> None:
        found = application_criticalities(
            [
                application("a", PAYMENTS, "1 - most critical", kind="Technology Product"),
                application("b", "payments", "2 - somewhat critical"),
                application("c", None, "2 - somewhat critical"),
            ]
        )
        self.assertEqual(found, {})

    def test_a_key_held_in_the_full_list_counts_as_held(self) -> None:
        # The dog-tag links read every key an application carries, not its first.
        both = application("b", LEDGER, "3 - low")
        both.extra_fields["dog_tag_apm_all"] = [LEDGER, PAYMENTS, LEDGER, 7]
        found = application_criticalities([application("a", PAYMENTS, "1 - most critical"), both])
        self.assertEqual(found, {LEDGER: "3 - low"})
        self.assertEqual(
            application_criticalities([both]), {LEDGER: "3 - low", PAYMENTS: "3 - low"}
        )


class WithSecurityFindingsTest(unittest.TestCase):
    def test_a_finding_under_a_resource_is_neither_judged_nor_ranked(self) -> None:
        # A cloud's findings are hung under the resources they name once the tree
        # is judged (ADR 0048): a finding is no resource the internet reaches, and
        # the node that stands for the internet is no resource a finding names.
        machine = (
            "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm1"
        )
        fields: Dict[str, Any] = {"azure_id": machine, "dog_tag_apm": PAYMENTS}
        nodes = [
            make_node("sub", "sub", 1, "Azure"),
            make_node(machine, "vm1", 2, "Azure", parent_id="sub", extra_fields=fields),
        ]
        assessment = Assessment(True)
        assessment.note(machine, {"public": True, "label": "public network access"}, machine)
        self.assertEqual(assessment.finish(nodes, "sub", "Azure"), 1)
        internet = nodes[-1]
        self.assertEqual(internet.name, "Internet")
        row: Dict[str, Any] = {
            "id": f"{machine}/providers/Microsoft.Security/assessments/a-1",
            "name": "a-1",
            "title": "Machines should have vulnerability findings resolved",
            "severity": "High",
            "status": "Unhealthy",
            "resourceId": machine,
            "firstSeen": "2026-12-10T08:00:00Z",
            "lastSeen": "2026-12-16T08:00:00Z",
        }
        log = logging.getLogger("tests.exposure_criticality")
        added = stamp_findings(nodes, "azure", [row], load_mappings(), date(2026, 12, 18), log)
        self.assertEqual([node.resource_type for node in added], [findings_catalog.FINDING_TYPE])
        nodes += added
        count = stamp(nodes, [application("a", PAYMENTS, "1 - most critical")])
        self.assertEqual(count, 1)
        self.assertEqual(added[0].extra_fields["dog_tag_apm"], PAYMENTS)
        self.assertTrue(set(NETWORK_EXPOSURE_ATTRIBUTES).isdisjoint(added[0].extra_fields))
        self.assertTrue(set(findings_catalog.ATTRIBUTES).isdisjoint(internet.extra_fields))
        self.assertEqual(nodes[1].extra_fields[INTERNET_EXPOSURE], EXPOSED)
        self.assertEqual(
            nodes[1].extra_fields[EXPOSURE_APPLICATION_CRITICALITY], "1 - most critical"
        )
        self.assertEqual(nodes[1].extra_fields[findings_catalog.STATUS_FIELD], "Reported")


class StampTest(unittest.TestCase):
    def test_a_resource_naming_several_applications_takes_only_what_they_agree_on(self) -> None:
        known = [
            application("a", PAYMENTS, "1 - most critical"),
            application("b", LEDGER, "3 - low"),
            application("c", "APM00003", "1 - most critical"),
            application("d", "APM00004"),
        ]
        cases = (
            ([PAYMENTS, LEDGER], None),
            ([PAYMENTS, "APM00003"], "1 - most critical"),
            ([PAYMENTS, "APM00004"], None),
            ([PAYMENTS, "APM00009"], None),
            ([PAYMENTS, PAYMENTS], "1 - most critical"),
        )
        for keys, expected in cases:
            with self.subTest(keys=keys):
                node = resource("vm", keys[0], dog_tag_apm_all=keys)
                stamp([node], known)
                self.assertEqual(node.extra_fields.get(EXPOSURE_APPLICATION_CRITICALITY), expected)
        # The full list alone names the applications as well.
        listed = resource("fn", None, dog_tag_apm_all=[LEDGER])
        stamp([listed], known)
        self.assertEqual(listed.extra_fields[EXPOSURE_APPLICATION_CRITICALITY], "3 - low")

    def test_a_judged_resource_takes_its_applications_criticality(self) -> None:
        nodes = [resource("vm"), resource("db", exposure=NOT_EXPOSED), resource("fn", LEDGER)]
        count = stamp(nodes, [application("a", PAYMENTS, "1 - most critical")])
        self.assertEqual(count, 2)
        self.assertEqual(
            [node.extra_fields.get(EXPOSURE_APPLICATION_CRITICALITY) for node in nodes],
            ["1 - most critical", "1 - most critical", None],
        )

    def test_unknown_stays_unknown(self) -> None:
        cases: Dict[str, Optional[List[ResourceNode]]] = {
            "no ServiceNow tree in the run": None,
            "an empty ServiceNow tree": [],
            "no application holds the key": [application("a", LEDGER, "3 - low")],
            "the application states none": [application("a", PAYMENTS)],
            "two applications hold the key": [
                application("a", PAYMENTS, "1 - most critical"),
                application("b", PAYMENTS, "1 - most critical"),
            ],
        }
        for case, applications in cases.items():
            with self.subTest(case=case):
                node = resource("vm")
                self.assertEqual(stamp([node], applications), 0)
                self.assertNotIn(EXPOSURE_APPLICATION_CRITICALITY, node.extra_fields)

    def test_a_resource_that_was_not_judged_or_names_no_application_takes_none(self) -> None:
        nodes = [resource("vm", exposure=None), resource("db", key=None)]
        self.assertEqual(stamp(nodes, [application("a", PAYMENTS, "1 - most critical")]), 0)
        for node in nodes:
            self.assertNotIn(EXPOSURE_APPLICATION_CRITICALITY, node.extra_fields)

    def test_a_value_the_source_itself_held_is_dropped(self) -> None:
        tagged = {EXPOSURE_APPLICATION_CRITICALITY: "from a tag"}
        known, unknown = resource("vm", **tagged), resource("db", LEDGER, **tagged)
        stamp([known, unknown], [application("a", PAYMENTS, "2 - somewhat critical")])
        self.assertEqual(
            known.extra_fields[EXPOSURE_APPLICATION_CRITICALITY], "2 - somewhat critical"
        )
        self.assertNotIn(EXPOSURE_APPLICATION_CRITICALITY, unknown.extra_fields)

    def test_with_the_flag_off_or_another_source_no_node_changes(self) -> None:
        applications = [application("a", PAYMENTS, "1 - most critical")]
        for enabled, source in ((False, "Azure"), (True, "VMware")):
            with self.subTest(enabled=enabled, source=source):
                node = resource("vm", source=source, **{EXPOSURE_APPLICATION_CRITICALITY: "kept"})
                before = dict(node.extra_fields)
                self.assertEqual(stamp([node], applications, enabled, source), 0)
                self.assertEqual(node.extra_fields, before)


class RunTest(ConfigSandbox):
    """The tree runner stamps a cloud tree from the ServiceNow tree of the same run."""

    def _run(self, flag: bool, servicenow: Any = None) -> Any:
        self.cloud = resource("vm")
        tree = servicenow or [application("app", PAYMENTS, "1 - most critical")]
        self.manager = bare_manager(
            [
                TreeStub([self.cloud], "Azure", workspace="ws-azure"),
                TreeStub(tree, "ServiceNow", workspace="ws-snow"),
            ],
            FakeFlags(
                **{"feature.model_aligner.enabled": False, FF_FEATURE_NETWORK_EXPOSURE: flag}
            ),
        )
        self.manager.trees.push_model_trees()
        return self.manager

    def test_a_cloud_resource_takes_the_criticality_before_the_bronze_copy(self) -> None:
        with self.assertLogs("test.SyncManager", level="INFO") as logs:
            manager = self._run(True)
        self.assertEqual(
            self.cloud.extra_fields[EXPOSURE_APPLICATION_CRITICALITY], "1 - most critical"
        )
        self.assertIn(
            "[Azure] 1 judged resources took the business criticality", "\n".join(logs.output)
        )
        written = {
            call.args[0]: call.args[1]
            for call in as_mock(manager.state.store.write_source_raw).call_args_list
        }
        (record,) = written["Azure_tree"]
        self.assertIn("1 - most critical", repr(record))

    def test_with_the_flag_off_nothing_is_said(self) -> None:
        self._run(False)
        self.assertNotIn(EXPOSURE_APPLICATION_CRITICALITY, self.cloud.extra_fields)

    def test_a_run_whose_servicenow_tree_failed_says_nothing(self) -> None:
        with self.assertLogs("test.SyncManager", level="ERROR"):
            self._run(True, RuntimeError("down"))
        self.assertNotIn(EXPOSURE_APPLICATION_CRITICALITY, self.cloud.extra_fields)


class CatalogueTest(unittest.TestCase):
    def test_the_field_is_part_of_the_exposure_product(self) -> None:
        self.assertIn(EXPOSURE_APPLICATION_CRITICALITY, NETWORK_EXPOSURE_ATTRIBUTES)
        self.assertEqual(NETWORK_EXPOSURE_FIELDS[EXPOSURE_APPLICATION_CRITICALITY], FIELD)
        self.assertEqual(DEFAULT_ATTRIBUTE_REGISTRY[EXPOSURE_APPLICATION_CRITICALITY], FIELD)
        self.assertEqual(PRODUCT_ATTRIBUTES[EXPOSURE_APPLICATION_CRITICALITY], (EXPOSURE_PRODUCT,))

    def test_every_exposure_report_can_be_ranked_by_it(self) -> None:
        for report in NETWORK_EXPOSURE_REPORTS:
            with self.subTest(report=report[0]):
                self.assertIn(FIELD, report[2])
        self.assertEqual(
            [role for role, field, _ in SECURITY_WIDGETS if field == FIELD],
            ["azure", "aws", "gcp", "oci"],
        )

    def test_a_blueprint_asks_for_the_field_only_with_the_product_on(self) -> None:
        self.assertNotIn(FIELD, render_blueprint(build_blueprint()))
        self.assertIn(FIELD, render_blueprint(build_blueprint(products=(EXPOSURE_PRODUCT,))))


if __name__ == "__main__":
    unittest.main()
