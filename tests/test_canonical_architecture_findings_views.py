"""The Gold views of policy and drift findings, run on the five tasks (ADR 0079).

The records are what the run stages (``_findings_records``): a design, and the
findings of signed evidence turned into records by the run's own code. The
real tasks load them into DuckDB and the views' own SQL reads them back: each
finding with the application it is tied to by identifiers, the ones tied to
none with the reason, and of each engine whether its results were read at all.
"""

import unittest
from dataclasses import replace
from typing import Any, ClassVar, Dict, List, Mapping, Optional, Sequence, Tuple

import _findings_records as records
from test_canonical_data_flow_views import Row, one
from test_canonical_hosting_exposure_views import HostingScenario
from test_canonical_resolution_scenarios import SCHEMAS, run_id

from ardoq_sync import architecture_findings as staged
from ardoq_sync.canonical import architecture_findings_sql as sql
from ardoq_sync.canonical import architecture_findings_views as views
from ardoq_sync.canonical import impact_coverage_sql as coverage_sql
from ardoq_sync.canonical.application_build_views import VIEW_APPLICATION_COMPONENTS_CURRENT
from ardoq_sync.canonical.cleanse_tables import KIND_FINOPS, batch_log_table
from ardoq_sync.canonical.gold_reconciliation import VIEW_ENTITY_CURRENT
from ardoq_sync.canonical.hosting_exposure_views import VIEW_HOSTING_CURRENT
from ardoq_sync.canonical.identity_tables import CANONICAL_ENTITY_TABLE, XREF_TABLE
from ardoq_sync.canonical.impact_coverage_views import VIEW_REVIEW_COVERAGE_CURRENT
from ardoq_sync.canonical.layout import CanonicalSchemas
from ardoq_sync.canonical.statements import quoted
from ardoq_sync.impact_coverage.rules import AREA_DRIFT, AREA_POLICY
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.exceptions import ValidationError
from ardoq_sync.utils.json_types import is_json_object

PAYMENTS, ORDERS = "Payments Platform", "Orders Platform"
POLICY, DRIFT = staged.ENGINE_POLICY, staged.ENGINE_DRIFT


class FindingsScenario(HostingScenario):
    def load(self, batches: Mapping[str, Sequence[object]], run: int = 0) -> "FindingsScenario":
        super().load(batches, run)
        return self

    def findings(self) -> List[Row]:
        # The stand-in rebuilds a view when it is read: the two the tie reads first.
        self.view(VIEW_APPLICATION_COMPONENTS_CURRENT)
        self.view(VIEW_HOSTING_CURRENT)
        return self.named(views.VIEW_ARCHITECTURE_FINDINGS_CURRENT)

    def resources(self) -> List[Row]:
        self.findings()
        return self.named(views.VIEW_ARCHITECTURE_FINDING_RESOURCES_CURRENT)

    def evaluations(self) -> Dict[str, Row]:
        self.findings()
        return {
            str(row["evaluation_engine"]): row
            for row in self.view(views.VIEW_ARCHITECTURE_EVALUATIONS_CURRENT)
        }

    def coverage(self) -> Dict[Tuple[str, str], Row]:  # type: ignore[override]
        self.evaluations()
        return {
            (str(row["application_enterprise_entity_id"]), str(row["review_area"])): row
            for row in self.named(VIEW_REVIEW_COVERAGE_CURRENT)
            if row["review_area"] in (AREA_POLICY, AREA_DRIFT)
        }


def ties(rows: Sequence[Row], kind: str, **wanted: Any) -> List[Tuple[Any, Any, Any]]:
    """The application, the tie and the reason of each row of a kind of finding."""
    return sorted(
        (
            (row["application_enterprise_entity_id"], row["finding_tie"], row["untied_reason"])
            for row in rows
            if row["finding_kind"] == kind
            and all(row[key] == value for key, value in wanted.items())
        ),
        key=str,
    )


class TestTheEstate(unittest.TestCase):
    """One estate with a finding of every kind, read through each view."""

    scenario: ClassVar[FindingsScenario]
    findings: ClassVar[List[Row]]
    evaluations: ClassVar[Dict[str, Row]]
    coverage: ClassVar[Dict[Tuple[str, str], Row]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.scenario = FindingsScenario().load(records.estate())
        cls.findings = cls.scenario.findings()
        cls.evaluations = cls.scenario.evaluations()
        cls.coverage = cls.scenario.coverage()

    def test_each_row_has_the_columns_of_its_view_in_order(self) -> None:
        self.scenario.findings()
        for name in views.ARCHITECTURE_FINDINGS_VIEWS:
            rows = self.scenario.view(name)
            self.assertTrue(rows, name)
            self.assertEqual(tuple(rows[0]), views.VIEW_COLUMNS[name], name)

    def test_a_violation_on_an_element_is_tied_to_the_application_it_is_a_part_of(self) -> None:
        row = one(self.findings, finding_kind="encryption-at-rest")
        self.assertEqual(
            row,
            {
                "application_enterprise_entity_id": PAYMENTS,
                "application_key": records.PAYMENTS,
                "finding_tie": sql.TIED,
                "untied_reason": None,
                "finding_id": row["finding_id"],
                "finding_engine": POLICY,
                "finding_kind": "encryption-at-rest",
                "finding_on": sql.ON_ELEMENT,
                "subject_enterprise_entity_id": "Payments API",
                "element_id": "pay-api",
                "risk_id": None,
                "provider": None,
                "resource_type": None,
                "severity": "high",
                "finding_status": staged.OPEN,
                "waived_until": None,
                "basis": staged.BASIS_DECLARED,
                "finding_detail": "The design breaks the rule encryption-at-rest.",
                "source_system": "ArchitectureAsCode",
                "batch_id": run_id(0),
                "evaluated_at": records.WRITTEN_AT,
                "evidence_id": records.POLICY_EVIDENCE,
                "evidence_sha256": records.POLICY_DIGEST,
            },
        )
        self.assertTrue(str(row["finding_id"]).startswith(staged.FINDING_ID_PREFIX))

    def test_a_violation_on_the_system_that_is_the_application_is_on_the_application(self) -> None:
        row = one(self.findings, finding_kind="owner-required")
        self.assertEqual(row["finding_on"], sql.ON_APPLICATION)
        self.assertEqual(row["application_enterprise_entity_id"], PAYMENTS)
        self.assertEqual(row["subject_enterprise_entity_id"], PAYMENTS)

    def test_a_finding_on_what_two_applications_share_is_a_row_for_each(self) -> None:
        self.assertEqual(
            ties(self.findings, "tls-everywhere"),
            [(ORDERS, sql.TIED_TO_SEVERAL, None), (PAYMENTS, sql.TIED_TO_SEVERAL, None)],
        )
        waived = [row for row in self.findings if row["finding_kind"] == "tls-everywhere"]
        self.assertEqual({row["finding_status"] for row in waived}, {staged.WAIVED})
        self.assertEqual({row["waived_until"] for row in waived}, {"2027-03-31"})
        self.assertEqual(len({row["finding_id"] for row in waived}), 1)

    def test_a_breach_of_the_risk_policy_is_tied_through_the_elements_of_the_risk(self) -> None:
        row = one(self.findings, finding_kind=staged.KIND_RISK_MITIGATION)
        self.assertEqual(row["finding_on"], sql.ON_RISK)
        self.assertEqual(row["risk_id"], "R-001")
        self.assertEqual(row["application_enterprise_entity_id"], PAYMENTS)
        self.assertEqual(row["severity"], sql.NOT_REPORTED)

    def test_a_finding_that_cannot_be_tied_is_kept_with_the_step_that_failed(self) -> None:
        untied = {
            (row["finding_kind"], row["element_id"], row["provider"]): row["untied_reason"]
            for row in self.findings
            if row["finding_tie"] == sql.UNTIED
        }
        self.assertEqual(
            untied,
            {
                ("naming", "lone", None): sql.UNTIED_NO_APPLICATION,
                ("naming", "removed", None): sql.UNTIED_NO_RECORD,
                ("repository-layout", None, None): sql.UNTIED_NAMES_NOTHING,
                (staged.KIND_SHADOW, None, "azure"): sql.UNTIED_NO_APPLICATION,
                (staged.KIND_SHADOW, None, "aws"): sql.UNTIED_NO_RESOURCE,
            },
        )
        for row in self.findings:
            if row["finding_tie"] == sql.UNTIED:
                self.assertIsNone(row["application_enterprise_entity_id"])
                self.assertIsNone(row["application_key"])
        whole = one(self.findings, finding_kind="repository-layout")
        self.assertEqual(whole["finding_on"], sql.ON_DESIGN)

    def test_every_staged_finding_is_in_the_view_and_none_twice_for_an_application(self) -> None:
        held = [
            record["id"]
            for record in records.staged()
            if record["resource_type"] == staged.FINDING_TYPE
        ]
        self.assertEqual(len(held), 16)
        self.assertEqual(sorted({str(row["finding_id"]) for row in self.findings}), sorted(held))
        pairs = [
            (row["finding_id"], row["application_enterprise_entity_id"]) for row in self.findings
        ]
        self.assertEqual(len(pairs), len(set(pairs)))

    def test_a_running_resource_no_design_claims_is_tied_by_the_id_its_provider_gives(self) -> None:
        # The evidence writes the ID in capitals; the cloud record in lower case.
        rows = [row for row in self.findings if row["finding_kind"] == staged.KIND_SHADOW]
        tied = one(rows, finding_tie=sql.TIED)
        self.assertEqual(tied["application_enterprise_entity_id"], ORDERS)
        self.assertEqual(tied["subject_enterprise_entity_id"], "ord-store")
        self.assertEqual(tied["finding_on"], sql.ON_RESOURCE)
        self.assertEqual(tied["basis"], staged.BASIS_OBSERVED)
        self.assertEqual(tied["resource_type"], "Microsoft.Storage/storageAccounts")

    def test_what_differs_from_what_runs_is_derived_from_the_two_compared(self) -> None:
        phantom = one(self.findings, finding_kind=staged.KIND_PHANTOM)
        self.assertEqual(phantom["application_enterprise_entity_id"], ORDERS)
        self.assertEqual(phantom["basis"], staged.BASIS_COMPARED)
        self.assertEqual(phantom["evaluated_at"], records.COMPARED_AT)
        self.assertEqual(phantom["evidence_id"], records.DRIFT_EVIDENCE)
        self.assertEqual(phantom["evidence_sha256"], records.DRIFT_DIGEST)
        resiliency = one(self.findings, finding_kind=staged.KIND_RESILIENCY)
        self.assertEqual(resiliency["severity"], "high")
        # It names the resource it was measured on and is on the element.
        self.assertEqual(resiliency["finding_on"], sql.ON_ELEMENT)
        self.assertEqual(
            resiliency["finding_detail"], "zone_redundant: expected true, actual false"
        )
        details = sorted(
            str(row["finding_detail"])
            for row in self.findings
            if row["finding_kind"] == staged.KIND_CONFIGURATION
        )
        self.assertEqual(details[1], "sku: the declared value and the actual value differ")
        # A value of a property named as a credential is never staged.
        self.assertNotIn("one-thing", details[0])
        self.assertNotIn("another-thing", details[0])

    def test_what_could_not_be_seen_or_compared_is_listed_and_is_no_difference(self) -> None:
        unseen = one(self.findings, finding_kind=staged.KIND_NOT_OBSERVABLE)
        self.assertEqual(unseen["finding_status"], staged.NOT_OBSERVABLE)
        self.assertEqual(
            ties(self.findings, staged.KIND_NOT_COMPARED, finding_status=staged.NOT_COMPARED),
            [(ORDERS, sql.TIED_TO_SEVERAL, None), (PAYMENTS, sql.TIED_TO_SEVERAL, None)],
        )

    def test_no_view_for_every_consumer_holds_the_id_or_the_name_of_a_resource(self) -> None:
        for name in views.ARCHITECTURE_FINDINGS_SHARED_VIEWS:
            self.assertNotIn("resource_id", views.VIEW_COLUMNS[name])
            self.assertNotIn("resource_name", views.VIEW_COLUMNS[name])
            for row in self.scenario.view(name):
                text = " ".join(str(value) for value in row.values()).lower()
                self.assertNotIn("/subscriptions/", text)
                self.assertNotIn("arn:aws", text)
        self.assertEqual(
            views.ARCHITECTURE_FINDINGS_DETAIL_VIEWS,
            (views.VIEW_ARCHITECTURE_FINDING_RESOURCES_CURRENT,),
        )

    def test_the_resources_of_the_findings_are_listed_for_the_exposure_readers(self) -> None:
        rows = self.scenario.resources()
        # The one not compared is on the node two applications run on.
        self.assertEqual(len(rows), 10)
        shadow = one(rows, finding_kind=staged.KIND_SHADOW, finding_tie=sql.TIED)
        self.assertEqual(shadow["resource_id"], records.STORE.upper())
        self.assertEqual(shadow["resource_name"], "ord-store")
        self.assertEqual(shadow["resource_enterprise_entity_id"], "ord-store")
        self.assertEqual(shadow["application_enterprise_entity_id"], ORDERS)
        gone = one(rows, finding_kind=staged.KIND_PHANTOM)
        self.assertEqual(gone["resource_id"], records.GONE)
        self.assertIsNone(gone["resource_enterprise_entity_id"])
        self.assertEqual(
            {row["finding_id"] for row in rows} - {r["finding_id"] for r in self.findings}, set()
        )

    def test_a_value_that_differs_is_beside_the_resource_and_never_in_a_detail(self) -> None:
        rows = [
            row
            for row in self.scenario.resources()
            if row["finding_kind"] == staged.KIND_CONFIGURATION
        ]
        sku = one(rows, declared_value="D2")
        self.assertEqual((sku["observed_value"], sku["resource_id"]), ("D4", records.WEB))
        (secret,) = [row for row in rows if row is not sku]
        for column in ("declared_value", "observed_value"):
            self.assertNotIn("thing", str(secret[column]))
            for name in views.ARCHITECTURE_FINDINGS_SHARED_VIEWS:
                self.assertNotIn(column, views.VIEW_COLUMNS[name])

    def test_each_engine_has_one_row_that_counts_its_findings(self) -> None:
        self.assertEqual(
            self.evaluations[POLICY],
            {
                "evaluation_engine": POLICY,
                "evaluation_status": staged.EVALUATED,
                "evaluation_reason": None,
                "evaluation_scope": "2 of 3 rules applied; not applied: ai-controls",
                "rules_applied": 2,
                "evaluated_at": records.WRITTEN_AT,
                "findings_in_evidence": 7,
                "findings_listed": 7,
                "findings_tied": 4,
                "findings_untied": 3,
                "evidence_id": records.POLICY_EVIDENCE,
                "evidence_sha256": records.POLICY_DIGEST,
                "evidence_signed": staged.YES,
                "source_system": "ArchitectureAsCode",
                "batch_id": run_id(0),
            },
        )
        drift = self.evaluations[DRIFT]
        self.assertEqual(
            drift["evaluation_scope"],
            "Providers compared: azure; 2 of 3 bindings of the design compared",
        )
        self.assertIsNone(drift["rules_applied"])
        self.assertEqual((drift["findings_in_evidence"], drift["findings_listed"]), (9, 9))
        self.assertEqual((drift["findings_tied"], drift["findings_untied"]), (7, 2))
        self.assertEqual(drift["evaluated_at"], records.COMPARED_AT)

    def test_the_review_coverage_says_what_each_engine_answers_of_each_application(self) -> None:
        said = {
            key: (row["coverage_status"], row["answered_by"], row["not_reported"], row["not_read"])
            for key, row in self.coverage.items()
        }
        self.assertEqual(
            said[(PAYMENTS, AREA_POLICY)],
            (coverage_sql.ANSWERED, [coverage_sql.PART_VIOLATIONS], [], []),
        )
        self.assertEqual(
            said[(PAYMENTS, AREA_DRIFT)],
            (
                coverage_sql.PARTLY_ANSWERED,
                [coverage_sql.PART_DRIFT],
                [coverage_sql.PART_NOT_OBSERVABLE],
                [coverage_sql.PART_NOT_COMPARED],
            ),
        )
        self.assertEqual(
            said[(ORDERS, AREA_DRIFT)],
            (
                coverage_sql.PARTLY_ANSWERED,
                [coverage_sql.PART_DRIFT],
                [],
                [coverage_sql.PART_NOT_COMPARED],
            ),
        )
        # An application with no design: the engines had nothing of it to read.
        for area in (AREA_POLICY, AREA_DRIFT):
            self.assertEqual(
                said[("Archive", area)],
                (coverage_sql.NOT_REPORTED, [], [coverage_sql.PART_NO_DESIGN], []),
            )
        self.assertEqual(len(said), 8)

    def test_a_finding_is_no_entity_of_the_estate_and_no_component_of_an_application(self) -> None:
        types = {
            str(row["entity_type"]).lower()
            for row in self.scenario.view(VIEW_ENTITY_CURRENT)
            if row["csdm_class"] is not None
        }
        self.assertNotIn(staged.FINDING_TYPE.lower(), types)
        self.assertNotIn(staged.EVALUATION_TYPE.lower(), types)
        parts = self.scenario.named(VIEW_APPLICATION_COMPONENTS_CURRENT)
        self.assertEqual(
            sorted(str(row["element_enterprise_entity_id"]) for row in parts),
            ["Lone Worker", "Orders API", ORDERS, "Payments API", PAYMENTS],
        )


def clean_design() -> List[object]:
    """The design with nothing of Orders bound to a resource, and the node both
    applications are deployed on bound to none."""
    return records.design(orders_bound=False, node_bound=False)


def clean(designed: Optional[Sequence[object]] = None) -> Dict[str, Any]:
    """Evidence of two engines that ran, judged and compared the whole of a
    design and found nothing."""
    return {
        "policy": records.clean_policy(),
        "drift": records.clean_drift(records.bindings(designed)),
    }


def found_nothing(designed: Optional[Sequence[object]] = None) -> List[Any]:
    """What the run stages of that evidence, with the bindings of the design."""
    held = clean(designed)
    return records.staged(held["policy"], held["drift"], records.bindings(designed))


class TestAbsence(unittest.TestCase):
    """Nothing found, nothing reported and nothing read are told apart."""

    def coverage(
        self, findings: Sequence[Any], designed: Optional[Sequence[object]] = None
    ) -> Dict[Tuple[str, str], Row]:
        self.scenario = FindingsScenario().load(records.estate(findings, designed))
        return self.scenario.coverage()

    def test_an_engine_that_ran_and_found_nothing_of_a_design_says_none_found(self) -> None:
        coverage = self.coverage(found_nothing())
        self.assertEqual(self.scenario.findings(), [])
        for area in (AREA_POLICY, AREA_DRIFT):
            row = coverage[(PAYMENTS, area)]
            self.assertEqual(row["coverage_status"], coverage_sql.NONE_FOUND, area)
            self.assertEqual((row["not_reported"], row["not_read"]), ([], []))
        evaluated = self.scenario.evaluations()
        self.assertEqual(evaluated[POLICY]["evaluation_status"], staged.EVALUATED)
        self.assertEqual(evaluated[POLICY]["findings_in_evidence"], 0)
        self.assertEqual(
            (evaluated[DRIFT]["findings_tied"], evaluated[DRIFT]["findings_untied"]), (0, 0)
        )

    def test_a_design_with_nothing_bound_is_not_reported_of_drift_and_never_clean(self) -> None:
        designed = clean_design()
        coverage = self.coverage(found_nothing(designed), designed)
        row = coverage[(ORDERS, AREA_DRIFT)]
        self.assertEqual(row["coverage_status"], coverage_sql.NOT_REPORTED)
        self.assertEqual(row["not_reported"], [coverage_sql.PART_NO_BINDING])
        # The policy asks for no binding.
        self.assertEqual(
            coverage[(ORDERS, AREA_POLICY)]["coverage_status"], coverage_sql.NONE_FOUND
        )

    def test_a_batch_without_the_record_of_an_evaluation_is_not_read_and_never_clean(self) -> None:
        coverage = self.coverage([])
        evaluated = self.scenario.evaluations()
        for engine, area in ((POLICY, AREA_POLICY), (DRIFT, AREA_DRIFT)):
            self.assertEqual(evaluated[engine]["evaluation_status"], sql.NOT_READ)
            self.assertEqual(evaluated[engine]["evaluation_reason"], sql.REASON_NO_RECORD)
            self.assertIsNone(evaluated[engine]["findings_tied"])
            self.assertIsNone(evaluated[engine]["findings_untied"])
            self.assertEqual(evaluated[engine]["batch_id"], run_id(0))
            for application in (PAYMENTS, "Archive"):
                row = coverage[(application, area)]
                self.assertEqual(row["coverage_status"], coverage_sql.NOT_READ)
                self.assertEqual(row["not_read"], [coverage_sql.PART_EVALUATION])
                # Nothing is said of a design while the engine was not read.
                self.assertEqual(row["not_reported"], [])

    def test_a_part_deployed_nowhere_is_not_named_while_the_comparison_was_not_read(self) -> None:
        part = records.element("pay-new", "Payments New", "Container", parent="pay")
        row = self.coverage([], [*records.design(), part])[(PAYMENTS, AREA_DRIFT)]
        self.assertEqual(
            (row["coverage_status"], row["not_reported"], row["not_read"]),
            (coverage_sql.NOT_READ, [], [coverage_sql.PART_EVALUATION]),
        )

    def test_an_engine_staged_as_not_evaluated_is_not_read_with_its_reason(self) -> None:
        found = clean()
        held = [
            *staged.policy_records(
                records.evidence(found["policy"], records.POLICY_EVIDENCE, records.POLICY_DIGEST)
            ),
            staged.unevaluated(DRIFT, staged.REASON_OLD_DRIFT),
        ]
        coverage = self.coverage(held)
        evaluated = self.scenario.evaluations()
        self.assertEqual(evaluated[DRIFT]["evaluation_status"], sql.NOT_READ)
        self.assertEqual(evaluated[DRIFT]["evaluation_reason"], staged.REASON_OLD_DRIFT)
        self.assertIsNone(evaluated[DRIFT]["evidence_id"])
        self.assertEqual(coverage[(PAYMENTS, AREA_DRIFT)]["coverage_status"], coverage_sql.NOT_READ)
        self.assertEqual(
            coverage[(PAYMENTS, AREA_POLICY)]["coverage_status"], coverage_sql.NONE_FOUND
        )

    def test_a_waived_violation_is_an_answer_and_no_finding_of_none(self) -> None:
        found = clean()
        waived = {
            **records.violation("tls-everywhere", "high", "pay-api"),
            "exception": {"reason": "Until the mesh", "expires": "2027-03-31"},
        }
        coverage = self.coverage(
            records.staged({**found["policy"], "waived": [waived]}, found["drift"])
        )
        row = coverage[(PAYMENTS, AREA_POLICY)]
        self.assertEqual(row["coverage_status"], coverage_sql.ANSWERED)
        self.assertEqual(row["answered_by"], [coverage_sql.PART_VIOLATIONS])

    def test_a_design_and_an_evaluation_of_an_older_batch_are_not_those_of_the_newest(
        self,
    ) -> None:
        evaluated = found_nothing()
        scenario = FindingsScenario().load(records.estate(evaluated))
        self.assertEqual(
            scenario.coverage()[(PAYMENTS, AREA_POLICY)]["coverage_status"],
            coverage_sql.NONE_FOUND,
        )
        # The next batch declares Orders alone: Payments has no design in it.
        orders = [
            records.element("ord", "Orders Platform", "Context", dog_tag_apm=records.ORDERS),
            records.element("ord-api", "Orders API", "Container", parent="ord"),
        ]
        scenario.load(records.estate(evaluated, designed=orders), run=1)
        # The application is then named as the CMDB names it.
        row = scenario.coverage()[("Payments", AREA_POLICY)]
        self.assertEqual(row["coverage_status"], coverage_sql.NOT_REPORTED)
        self.assertEqual(row["not_reported"], [coverage_sql.PART_NO_DESIGN])
        # And the one after holds no record of an evaluation: the older ones
        # are not read as its own.
        scenario.load(records.estate([], designed=orders), run=2)
        for engine, row in scenario.evaluations().items():
            self.assertEqual(row["evaluation_status"], sql.NOT_READ, engine)
            self.assertEqual(row["evaluation_reason"], sql.REASON_NO_RECORD, engine)
            self.assertEqual(row["batch_id"], run_id(2), engine)

    def test_a_later_batch_that_reads_no_records_leaves_the_designs_read(self) -> None:
        scenario = FindingsScenario().load(records.estate(found_nothing()))
        log = batch_log_table("arch", SCHEMAS)
        scenario.warehouse.execute(
            f"INSERT INTO {log} SELECT * REPLACE (:run AS _ingest_batch_id, "  # noqa: S608
            f":kind AS kind) FROM {log} LIMIT 1",
            {"run": run_id(1), "kind": KIND_FINOPS},
        )
        scenario.pass_again(run=1)
        for engine, row in scenario.evaluations().items():
            self.assertEqual(row["evaluation_status"], staged.EVALUATED, engine)

    def test_a_list_cut_short_is_never_a_finding_of_none(self) -> None:
        many = {
            **clean()["drift"],
            "summary": {"shadow": staged.MAX_FINDINGS_OF_A_KIND + 5},
            "shadow": [{"provider": "azure", "resourceId": records.NODES}],
        }
        coverage = self.coverage(records.staged(clean()["policy"], many))
        evaluated = self.scenario.evaluations()[DRIFT]
        self.assertEqual(
            (evaluated["findings_in_evidence"], evaluated["findings_listed"]),
            (staged.MAX_FINDINGS_OF_A_KIND + 5, 1),
        )
        row = coverage[(PAYMENTS, AREA_DRIFT)]
        self.assertEqual(row["coverage_status"], coverage_sql.NOT_READ)
        self.assertEqual(row["not_read"], [coverage_sql.PART_BEYOND_LIST])

    def test_a_run_that_did_not_read_the_designs_leaves_both_areas_not_read(self) -> None:
        scenario = FindingsScenario().load(records.estate())
        later = records.estate()
        del later["ArchitectureAsCode"]
        scenario.load(later, run=1)
        for engine, evaluated in scenario.evaluations().items():
            self.assertEqual(
                (evaluated["evaluation_status"], evaluated["evaluation_reason"]),
                (sql.NOT_READ, sql.REASON_DESIGNS_NOT_READ),
                engine,
            )
            for column in ("evaluated_at", "findings_listed", "findings_tied", "evidence_id"):
                self.assertIsNone(evaluated[column], f"{engine} {column}")
            self.assertEqual(evaluated["batch_id"], run_id(0))
        coverage = scenario.coverage()
        row = coverage[(PAYMENTS, AREA_POLICY)]
        # What the older batch found is shown, and is not an answer of today.
        self.assertEqual(row["coverage_status"], coverage_sql.PARTLY_ANSWERED)
        self.assertEqual(row["sources_not_read"], ["ArchitectureAsCode"])
        self.assertEqual(
            coverage[("Archive", AREA_DRIFT)]["coverage_status"], coverage_sql.NOT_READ
        )
        self.assertEqual({row["batch_id"] for row in scenario.findings()}, {run_id(0)})


class TestWhatWasNotLookedAt(unittest.TestCase):
    """None found is said of an application only where nothing its design needs
    was left out: each case here leaves one thing out."""

    def coverage(
        self,
        policy: Optional[Mapping[str, Any]] = None,
        drift: Optional[Mapping[str, Any]] = None,
        designed: Optional[Sequence[object]] = None,
    ) -> Dict[Tuple[str, str], Row]:
        found = clean(designed)
        findings = records.staged(
            policy or found["policy"], drift or found["drift"], records.bindings(designed)
        )
        self.scenario = FindingsScenario().load(records.estate(findings, designed))
        return self.scenario.coverage()

    def said(self, row: Row) -> Tuple[Any, Any, Any]:
        return row["coverage_status"], row["not_reported"], row["not_read"]

    def test_a_binding_the_comparison_does_not_state_is_not_compared_and_names_itself(self) -> None:
        drift = clean()["drift"]
        drift[staged.BINDINGS_COMPARED_KEY] = [
            held for held in drift[staged.BINDINGS_COMPARED_KEY] if held["elementId"] != "ord-api"
        ]
        coverage = self.coverage(drift=drift)
        row = one(self.scenario.findings(), finding_engine=DRIFT)
        self.assertEqual(
            (
                row["finding_kind"],
                row["finding_status"],
                row["element_id"],
                row["application_enterprise_entity_id"],
                row["finding_detail"],
            ),
            (
                staged.KIND_NOT_COMPARED,
                staged.NOT_COMPARED,
                "ord-api",
                ORDERS,
                staged.NOT_COMPARED_BINDING,
            ),
        )
        self.assertEqual(
            self.said(coverage[(ORDERS, AREA_DRIFT)]),
            (coverage_sql.NOT_READ, [], [coverage_sql.PART_NOT_COMPARED]),
        )
        # What was compared of the other application agreed, and still says so.
        self.assertEqual(
            self.said(coverage[(PAYMENTS, AREA_DRIFT)]), (coverage_sql.NONE_FOUND, [], [])
        )
        evaluated = self.scenario.evaluations()[DRIFT]
        self.assertEqual(
            evaluated["evaluation_scope"],
            "Providers compared: aws, azure; 2 of 3 bindings of the design compared",
        )
        # The envelope holds no finding: the one listed is what it left out.
        self.assertEqual((evaluated["findings_in_evidence"], evaluated["findings_tied"]), (0, 1))

    def test_an_element_bound_to_another_resource_since_is_not_compared(self) -> None:
        drift = clean()["drift"]
        before = records.binding("ord-api", "azure", records.STORE)
        drift[staged.BINDINGS_COMPARED_KEY] = [
            before if held["elementId"] == "ord-api" else held
            for held in drift[staged.BINDINGS_COMPARED_KEY]
        ]
        drift["phantom"] = [before]
        coverage = self.coverage(drift=drift)
        findings = self.scenario.findings()
        # The difference found is of the binding it had: it is tied to nothing.
        self.assertEqual(
            ties(findings, staged.KIND_PHANTOM), [(None, sql.UNTIED, sql.UNTIED_OTHER_BINDING)]
        )
        self.assertEqual(ties(findings, staged.KIND_NOT_COMPARED), [(ORDERS, sql.TIED, None)])
        self.assertEqual(
            self.said(coverage[(ORDERS, AREA_DRIFT)]),
            (coverage_sql.NOT_READ, [], [coverage_sql.PART_NOT_COMPARED]),
        )

    def test_a_value_of_a_binding_the_comparison_does_not_state_is_kept_with_no_resource(
        self,
    ) -> None:
        entry = {"elementId": "pay-api", "attribute": "sku", "declared": "D2", "actual": "D4"}
        drift = {**clean()["drift"], staged.BINDINGS_COMPARED_KEY: [], "configuration": [entry]}
        self.coverage(drift=drift)
        row = one(self.scenario.resources(), finding_kind=staged.KIND_CONFIGURATION)
        self.assertEqual(
            (row["resource_id"], row["declared_value"], row["observed_value"], row["finding_tie"]),
            (None, "D2", "D4", sql.UNTIED),
        )

    def test_a_resource_the_design_binds_since_is_no_longer_unclaimed(self) -> None:
        drift = {
            **clean()["drift"],
            "summary": {"shadow": 1},
            "shadow": [{"provider": "azure", "resourceId": records.WEB.upper()}],
        }
        self.coverage(drift=drift)
        self.assertEqual(
            ties(self.scenario.findings(), staged.KIND_SHADOW),
            [(None, sql.UNTIED, sql.UNTIED_OTHER_BINDING)],
        )

    def test_a_node_of_another_design_is_no_design_of_the_application(self) -> None:
        # The CMDB holds Orders and the tag of its store; the design of a
        # platform declares a node bound to that store, and nothing of Orders.
        platform = [
            records.stated(
                records.element("host", "Platform Host", "InfrastructureNode"),
                **records.bound(records.STORE),
            )
        ]
        coverage = self.coverage(designed=platform)
        for area in (AREA_POLICY, AREA_DRIFT):
            with self.subTest(area=area):
                self.assertEqual(
                    self.said(coverage[("Orders", area)]),
                    (coverage_sql.NOT_REPORTED, [coverage_sql.PART_NO_DESIGN], []),
                )

    def test_a_part_of_another_application_is_no_design_of_what_runs_on_it(self) -> None:
        # Orders runs on the store, as the tag of its record says. The design of
        # Payments binds a part of Payments to it, which is one entity with it,
        # whether or not the part states whose it is.
        for key in (None, records.PAYMENTS):
            designed = [
                records.element(
                    "pay", "Payments Platform", "Context", dog_tag_apm=records.PAYMENTS
                ),
                records.stated(
                    records.element(
                        "pay-db", "Payments Store", "Container", parent="pay", dog_tag_apm=key
                    ),
                    **records.bound(records.STORE),
                ),
            ]
            coverage = self.coverage(designed=designed)
            for area in (AREA_POLICY, AREA_DRIFT):
                with self.subTest(key=key, area=area):
                    self.assertEqual(
                        coverage[(PAYMENTS, area)]["coverage_status"], coverage_sql.NONE_FOUND
                    )
                    self.assertEqual(
                        self.said(coverage[("Orders", area)]),
                        (coverage_sql.NOT_REPORTED, [coverage_sql.PART_NO_DESIGN], []),
                    )

    def test_what_another_design_binds_is_no_binding_of_the_application(self) -> None:
        # Orders runs on the store, as the tag of its record says, and its own
        # design binds nothing. Another design binds an element to the store.
        system = records.element("ord", ORDERS, "Context", dog_tag_apm=records.ORDERS)
        api = records.element("ord-api", "Orders API", "Container", parent="ord")
        host = records.stated(
            records.element("host", "Platform Host", "InfrastructureNode"),
            **records.bound(records.STORE),
        )
        payments = [
            records.element("pay", PAYMENTS, "Context", dog_tag_apm=records.PAYMENTS),
            records.stated(
                records.element("pay-db", "Payments Store", "Container", parent="pay"),
                **records.bound(records.STORE),
            ),
        ]
        shared = [
            payments[0],
            records.stated(
                records.element("pay-db", "Payments Store", "Container", parent="pay"),
                deployedOn=[records.record("host")],
            ),
            host,
        ]
        for case, designed in (
            ("the system alone", [system]),
            ("a node another application is deployed on", [system, api, *shared]),
            ("a node of a platform", [system, host]),
            ("a node of a platform, beside a part", [system, api, host]),
            ("a part of another application", [system, api, *payments]),
        ):
            with self.subTest(case=case):
                coverage = self.coverage(designed=designed)
                self.assertEqual(
                    self.said(coverage[(ORDERS, AREA_DRIFT)]),
                    (coverage_sql.NOT_REPORTED, [coverage_sql.PART_NO_BINDING], []),
                )
                self.assertEqual(
                    coverage[(ORDERS, AREA_POLICY)]["coverage_status"], coverage_sql.NONE_FOUND
                )

    def test_a_node_on_a_server_the_cmdb_names_is_no_binding_of_the_application(self) -> None:
        # The CMDB says that Payments runs on a server. The design of a platform
        # declares the node that is this server and binds it, and the design of
        # Payments binds nothing.
        designed = [
            records.element("pay", PAYMENTS, "Context", dog_tag_apm=records.PAYMENTS),
            records.element("pay-api", "Payments API", "Container", parent="pay"),
            records.stated(
                records.element("host", "Platform Host", "InfrastructureNode"),
                **records.bound(records.NODES),
            ),
        ]
        scenario = FindingsScenario().load(records.estate(found_nothing(designed), designed))
        xref = quoted("arch", SCHEMAS.silver_canonical, XREF_TABLE)
        scenario.warehouse.execute(
            f"UPDATE {xref} SET enterprise_entity_id = "  # noqa: S608
            f"(SELECT enterprise_entity_id FROM {xref} WHERE source_record_id = 'servicenow-srv') "
            "WHERE source_record_id = :host",
            {"host": records.record("host")},
        )
        scenario.pass_again()
        self.assertEqual(
            self.said(scenario.coverage()[(PAYMENTS, AREA_DRIFT)]),
            (coverage_sql.NOT_REPORTED, [coverage_sql.PART_NO_BINDING], []),
        )

    def test_a_part_on_a_bound_node_it_is_deployed_on_is_compared_through_the_node(self) -> None:
        designed = [
            records.element("ord", ORDERS, "Context", dog_tag_apm=records.ORDERS),
            records.stated(
                records.element("ord-api", "Orders API", "Container", parent="ord"),
                deployedOn=[records.record("host")],
            ),
            # A component runs where its container does.
            records.element("ord-job", "Orders Job", "Component", parent="ord-api"),
            records.stated(
                records.element("host", "Host", "InfrastructureNode"),
                **records.bound(records.STORE),
            ),
        ]
        coverage = self.coverage(designed=designed)
        self.assertEqual(
            self.said(coverage[(ORDERS, AREA_DRIFT)]), (coverage_sql.NONE_FOUND, [], [])
        )

    def test_a_system_is_asked_for_no_place_of_its_own(self) -> None:
        # Only a component of its one container is deployed.
        designed = [
            records.element("ord", ORDERS, "Context", dog_tag_apm=records.ORDERS),
            records.element("ord-api", "Orders API", "Container", parent="ord"),
            records.stated(
                records.element("ord-job", "Orders Job", "Component", parent="ord-api"),
                deployedOn=[records.record("host")],
            ),
            records.stated(
                records.element("host", "Host", "InfrastructureNode"),
                **records.bound(records.STORE),
            ),
        ]
        coverage = self.coverage(designed=designed)
        self.assertEqual(
            self.said(coverage[(ORDERS, AREA_DRIFT)]), (coverage_sql.NONE_FOUND, [], [])
        )

    def test_a_part_bound_to_nothing_and_deployed_nowhere_is_named(self) -> None:
        part = records.element("pay-new", "Payments New", "Container", parent="pay")
        inside = records.element("pay-step", "Payments Step", "Component", parent="pay-new")
        run = records.stated(inside, deployedOn=[records.record("node")])
        rest = records.element("pay-tool", "Payments Tool", "Component", parent="pay-new")
        held = records.element("pay-task", "Payments Task", "Component", parent="pay-api")
        placed = records.stated(part, deployedOn=[records.record("node")])
        bound = records.stated(part, **records.bound(records.NODES))
        named: Tuple[str, List[str], List[str]] = (
            coverage_sql.NOT_REPORTED,
            [coverage_sql.PART_UNBOUND_PART],
            [],
        )
        clean_of_all: Tuple[str, List[str], List[str]] = (coverage_sql.NONE_FOUND, [], [])
        for case, added, expected in (
            ("a container", [part], named),
            ("a container and a component", [part, inside], named),
            ("a component beside one that is deployed", [part, run, rest], named),
            ("a container of a component that is deployed", [part, run], clean_of_all),
            ("a component of a container that is bound", [held], clean_of_all),
            ("a container that is deployed, with a component", [placed, inside], clean_of_all),
            ("a container that is bound, with a component", [bound, inside], clean_of_all),
        ):
            with self.subTest(case=case):
                coverage = self.coverage(designed=[*records.design(), *added])
                self.assertEqual(self.said(coverage[(PAYMENTS, AREA_DRIFT)]), expected)
                # The policy judges a part wherever it runs, and the other
                # application has no such part.
                self.assertEqual(self.said(coverage[(PAYMENTS, AREA_POLICY)]), clean_of_all)
                self.assertEqual(self.said(coverage[(ORDERS, AREA_DRIFT)]), clean_of_all)

    def test_a_part_of_another_application_deployed_nowhere_is_not_named_of_this_one(self) -> None:
        # The part of Payments is made one entity with the store of Orders by hand.
        part = records.element("pay-new", "Payments New", "Container", parent="pay")
        designed = [*records.design(), part]
        scenario = FindingsScenario().load(records.estate(found_nothing(designed), designed))
        xref = quoted("arch", SCHEMAS.silver_canonical, XREF_TABLE)
        scenario.warehouse.execute(
            f"UPDATE {xref} SET enterprise_entity_id = "  # noqa: S608
            f"(SELECT enterprise_entity_id FROM {xref} WHERE source_record_id = 'azure-ord-store') "
            "WHERE source_record_id = :part",
            {"part": records.record("pay-new")},
        )
        scenario.pass_again()
        coverage = scenario.coverage()
        self.assertEqual(
            self.said(coverage[(ORDERS, AREA_DRIFT)]), (coverage_sql.NONE_FOUND, [], [])
        )

    def test_a_component_of_a_container_of_no_application_is_named_by_itself(self) -> None:
        # The container that holds it is a part of nothing: only the component
        # states whose it is, and no other row could say where it runs.
        lone = records.element(
            "lone-job", "Lone Job", "Component", parent="lone", dog_tag_apm=records.PAYMENTS
        )
        # Its code runs nowhere the design says either, and places nothing.
        code = records.element("lone-code", "Lone Code", "Code", parent="lone-job")
        coverage = self.coverage(designed=[*records.design(), lone, code])
        self.assertEqual(
            self.said(coverage[(PAYMENTS, AREA_DRIFT)]),
            (coverage_sql.NOT_REPORTED, [coverage_sql.PART_UNBOUND_PART], []),
        )

    def test_a_container_of_another_application_places_no_component(self) -> None:
        # One part is in the design of Payments and states the key of Orders. What
        # is known of the node belongs to Payments, and Orders would never say that
        # the node is bound to nothing.
        orders = [
            records.element("ord", ORDERS, "Context", dog_tag_apm=records.ORDERS),
            records.stated(
                records.element("ord-api", "Orders API", "Container", parent="ord"),
                deployedOn=[records.record("host")],
            ),
            records.stated(
                records.element("host", "Host", "InfrastructureNode"),
                **records.bound(records.STORE),
            ),
        ]
        payments = records.element("pay", PAYMENTS, "Context", dog_tag_apm=records.PAYMENTS)
        nowhere = records.element("bare", "Bare Node", "InfrastructureNode")
        on_it = {"deployedOn": [records.record("bare")]}
        box = records.element("box", "Box", "Container", parent="pay")
        step = records.element("step", "Step", "Component", parent="box")
        his_box = records.element(
            "box", "Box", "Container", parent="pay", dog_tag_apm=records.ORDERS
        )
        his_step = records.element(
            "step", "Step", "Component", parent="box", dog_tag_apm=records.ORDERS
        )
        lone_box = records.element("box", "Box", "Container")
        for case, parts in (
            ("a component by the container of another", [records.stated(box, **on_it), his_step]),
            ("a component by a container of none", [records.stated(lone_box, **on_it), his_step]),
        ):
            with self.subTest(case=case):
                coverage = self.coverage(designed=[*orders, payments, nowhere, *parts])
                self.assertEqual(
                    self.said(coverage[(ORDERS, AREA_DRIFT)]),
                    (coverage_sql.NOT_REPORTED, [coverage_sql.PART_UNBOUND_PART], []),
                )
        # The other way round the node is one the application runs on: what its
        # container holds is deployed there, whoever the component belongs to.
        on_host = {"deployedOn": [records.record("host")]}
        for place, status, not_reported in (
            (on_it, coverage_sql.NOT_REPORTED, [coverage_sql.PART_UNBOUND_NODE]),
            (on_host, coverage_sql.NONE_FOUND, []),
        ):
            with self.subTest(place=place):
                parts = [his_box, records.stated(step, **place)]
                coverage = self.coverage(designed=[*orders, payments, nowhere, *parts])
                self.assertEqual(
                    self.said(coverage[(ORDERS, AREA_DRIFT)]), (status, not_reported, [])
                )

    def refunds(self, box: Mapping[str, Any], *beside: object) -> List[object]:
        """The design, with Refunds, which no CMDB holds and whose own API is
        bound and deployed on the shared cluster, and a container in the design
        of Payments that states the key of Refunds."""
        part = records.element(
            "ref-box", "Refunds Box", "Container", parent="pay", dog_tag_apm=records.REFUNDS
        )
        own = records.element("ref-api", "Refunds API", "Container", parent="ref")
        return [
            *records.design(),
            records.element("ref", "Refunds", "Context", dog_tag_apm=records.REFUNDS),
            records.stated(
                own, deployedOn=[records.record("node")], **records.bound(records.STORE)
            ),
            records.element("bare", "Bare Node", "InfrastructureNode"),
            records.stated(
                records.element("host", "Host", "InfrastructureNode"),
                **records.bound(records.NODES),
            ),
            records.stated(part, **box),
            *beside,
        ]

    def test_a_part_that_states_the_key_of_an_application_no_cmdb_holds_is_its_part(self) -> None:
        step = records.element("ref-step", "Refunds Step", "Component", parent="ref-box")
        on_bare, on_host = (
            {"deployedOn": [records.record("bare")]},
            {"deployedOn": [records.record("host")]},
        )
        unbound: Tuple[str, List[str], List[str]] = (
            coverage_sql.NOT_REPORTED,
            [coverage_sql.PART_UNBOUND_NODE],
            [],
        )
        cases: Sequence[Tuple[str, List[object], Tuple[str, List[str], List[str]]]] = (
            ("deployed on a node bound to nothing", self.refunds(on_bare), unbound),
            (
                "holds what is deployed on one",
                self.refunds({}, records.stated(step, **on_bare)),
                unbound,
            ),
            (
                "deployed nowhere",
                self.refunds({}),
                (coverage_sql.NOT_REPORTED, [coverage_sql.PART_UNBOUND_PART], []),
            ),
            (
                "holds a component deployed nowhere beside one that is",
                self.refunds(
                    {},
                    records.stated(step, **on_host),
                    records.element("ref-idle", "Refunds Idle", "Component", parent="ref-box"),
                ),
                (coverage_sql.NOT_REPORTED, [coverage_sql.PART_UNBOUND_PART], []),
            ),
            (
                "deployed on a node that is bound",
                self.refunds(on_host),
                (coverage_sql.NONE_FOUND, [], []),
            ),
        )
        for case, designed, expected in cases:
            with self.subTest(case=case):
                coverage = self.coverage(designed=designed)
                self.assertEqual(self.said(coverage[("Refunds", AREA_DRIFT)]), expected)

    def test_a_finding_on_such_a_part_or_its_node_is_of_the_application(self) -> None:
        step = records.element("ref-step", "Refunds Step", "Component", parent="ref-box")
        code = records.element("ref-code", "Refunds Code", "Code", parent="ref-step")
        on_host = {"deployedOn": [records.record("host")]}
        for case, uncompared, designed in (
            ("the part", "ref-box", self.refunds(records.bound(records.GONE))),
            ("its node", "host", self.refunds(on_host)),
            (
                "what it contains",
                "ref-step",
                self.refunds(on_host, records.stated(step, **records.bound(records.GONE))),
            ),
            (
                "what that contains",
                "ref-code",
                self.refunds(on_host, step, records.stated(code, **records.bound(records.GONE))),
            ),
        ):
            with self.subTest(case=case):
                drift = clean(designed)["drift"]
                drift[staged.BINDINGS_COMPARED_KEY] = [
                    held
                    for held in drift[staged.BINDINGS_COMPARED_KEY]
                    if held["elementId"] != uncompared
                ]
                coverage = self.coverage(drift=drift, designed=designed)
                tied = {
                    row["application_enterprise_entity_id"]
                    for row in self.scenario.findings()
                    if row["finding_status"] == staged.NOT_COMPARED
                }
                self.assertIn("Refunds", tied)
                self.assertNotIn(ORDERS, tied)
                self.assertEqual(
                    self.said(coverage[("Refunds", AREA_DRIFT)])[0], coverage_sql.NOT_READ
                )

    def test_a_binding_of_the_node_of_such_a_part_is_a_binding_of_the_application(self) -> None:
        part = records.element(
            "ref-box", "Refunds Box", "Container", parent="pay", dog_tag_apm=records.REFUNDS
        )
        designed = [
            *records.design(),
            records.element("ref", "Refunds", "Context", dog_tag_apm=records.REFUNDS),
            records.stated(part, deployedOn=[records.record("node")]),
        ]
        coverage = self.coverage(designed=designed)
        self.assertEqual(
            self.said(coverage[("Refunds", AREA_DRIFT)]), (coverage_sql.NONE_FOUND, [], [])
        )

    def test_a_binding_inside_such_a_part_is_a_binding_of_the_application(self) -> None:
        designed = [
            *records.design(),
            records.element("ref", "Refunds", "Context", dog_tag_apm=records.REFUNDS),
            records.element(
                "ref-box", "Refunds Box", "Container", parent="pay", dog_tag_apm=records.REFUNDS
            ),
            records.stated(
                records.element("ref-step", "Refunds Step", "Component", parent="ref-box"),
                **records.bound(records.NODES),
            ),
        ]
        coverage = self.coverage(designed=designed)
        self.assertEqual(
            self.said(coverage[("Refunds", AREA_DRIFT)]), (coverage_sql.NONE_FOUND, [], [])
        )

    def test_a_part_that_states_a_key_two_applications_hold_is_of_both(self) -> None:
        designed = self.refunds({"deployedOn": [records.record("bare")]})
        scenario = FindingsScenario().load(records.estate(found_nothing(designed), designed))
        entity = quoted("arch", SCHEMAS.silver_canonical, CANONICAL_ENTITY_TABLE)
        scenario.warehouse.execute(
            f"UPDATE {entity} SET dog_tag_apm = :key WHERE dog_tag_apm = :other",  # noqa: S608
            {"key": records.REFUNDS, "other": records.ORDERS},
        )
        scenario.pass_again()
        coverage = scenario.coverage()
        for application in ("Refunds", ORDERS):
            with self.subTest(application=application):
                self.assertEqual(
                    self.said(coverage[(application, AREA_DRIFT)]),
                    (coverage_sql.NOT_REPORTED, [coverage_sql.PART_UNBOUND_NODE], []),
                )

    def test_an_element_that_states_the_key_is_a_design(self) -> None:
        part = records.element("solo", "Orders Worker", "Container", dog_tag_apm=records.ORDERS)
        coverage = self.coverage(designed=[part])
        self.assertEqual(
            self.said(coverage[("Orders", AREA_POLICY)]), (coverage_sql.NONE_FOUND, [], [])
        )
        self.assertEqual(
            self.said(coverage[("Orders", AREA_DRIFT)]),
            (coverage_sql.NOT_REPORTED, [coverage_sql.PART_NO_BINDING], []),
        )

    def test_a_node_is_no_design_whatever_it_states(self) -> None:
        # One node states the key of Orders and is bound to its store. The other
        # is bound to nothing, and is made one entity with the store by hand.
        host = records.stated(
            records.element("host", "Host", "InfrastructureNode", dog_tag_apm=records.ORDERS),
            **records.bound(records.STORE),
        )
        spare = records.element("spare", "Spare Node", "DeploymentNode")
        xref = quoted("arch", SCHEMAS.silver_canonical, XREF_TABLE)
        for designed in ([host], [spare], [host, spare]):
            with self.subTest(designed=len(designed)):
                findings = found_nothing(designed)
                scenario = FindingsScenario().load(records.estate(findings, designed))
                scenario.warehouse.execute(
                    f"UPDATE {xref} SET enterprise_entity_id = "  # noqa: S608
                    f"(SELECT enterprise_entity_id FROM {xref} "
                    "WHERE source_record_id = 'azure-ord-store') "
                    "WHERE source_record_id = :spare",
                    {"spare": records.record("spare")},
                )
                scenario.pass_again()
                coverage = scenario.coverage()
                for area in (AREA_POLICY, AREA_DRIFT):
                    self.assertEqual(
                        self.said(coverage[("Orders", area)]),
                        (coverage_sql.NOT_REPORTED, [coverage_sql.PART_NO_DESIGN], []),
                        area,
                    )

    def test_a_policy_none_of_whose_rules_was_applied_is_not_reported(self) -> None:
        off = [
            {"rule": "naming", "policyId": "P-1", "evaluated": False, "note": "disabled"},
            {"rule": "ai-controls", "policyId": "P-2", "evaluated": True, "note": "No AI system"},
            {"rule": "tls", "policyId": "P-3", "evaluated": "yes", "note": None},
        ]
        for rules, scope in (
            (off, "0 of 3 rules applied; not applied: naming, ai-controls, tls"),
            ([], "0 of 0 rules applied"),
        ):
            with self.subTest(scope=scope):
                coverage = self.coverage(policy={**clean()["policy"], "rules": rules})
                self.assertEqual(
                    self.said(coverage[(PAYMENTS, AREA_POLICY)]),
                    (coverage_sql.NOT_REPORTED, [coverage_sql.PART_NO_RULE], []),
                )
                evaluated = self.scenario.evaluations()[POLICY]
                self.assertEqual(
                    (evaluated["evaluation_scope"], evaluated["rules_applied"]), (scope, 0)
                )
                # The comparison applies no rule and is not held to one.
                self.assertEqual(
                    coverage[(PAYMENTS, AREA_DRIFT)]["coverage_status"], coverage_sql.NONE_FOUND
                )

    def test_a_node_bound_to_nothing_is_named_beside_what_was_compared(self) -> None:
        designed = records.design(node_bound=False)
        coverage = self.coverage(designed=designed)
        for application in (PAYMENTS, ORDERS):
            with self.subTest(application=application):
                self.assertEqual(
                    self.said(coverage[(application, AREA_DRIFT)]),
                    (coverage_sql.NOT_REPORTED, [coverage_sql.PART_UNBOUND_NODE], []),
                )
                # The policy judges a node whatever it is bound to.
                self.assertEqual(
                    coverage[(application, AREA_POLICY)]["coverage_status"],
                    coverage_sql.NONE_FOUND,
                )

    def test_an_entry_the_evidence_repeats_leaves_nothing_unread(self) -> None:
        violation = records.violation("naming", "low", "pay-api")
        coverage = self.coverage(policy={**clean()["policy"], "violations": [violation] * 3})
        self.assertEqual(
            self.said(coverage[(PAYMENTS, AREA_POLICY)]), (coverage_sql.ANSWERED, [], [])
        )
        self.assertEqual(
            self.said(coverage[(ORDERS, AREA_POLICY)]), (coverage_sql.NONE_FOUND, [], [])
        )


def without(element_id: str) -> List[object]:
    """The design with one element, which the run states as a mapping, left out."""
    gone = records.record(element_id)
    return [node for node in records.design() if not (is_json_object(node) and node["id"] == gone)]


class TestAnElementTheDesignNoLongerHolds(unittest.TestCase):
    """The comparison was made before the element left the design. The
    cross-reference still holds its record, with the entity it was of."""

    def test_a_finding_on_it_is_tied_to_nothing_and_says_why(self) -> None:
        scenario = FindingsScenario().load(records.estate())
        self.assertEqual(ties(scenario.findings(), staged.KIND_PHANTOM), [(ORDERS, sql.TIED, None)])
        left = without("ord-api")
        later = records.staged(bound_to=records.bindings(left))
        scenario.load(records.estate(later, designed=left), run=1)
        phantom = one(scenario.findings(), finding_kind=staged.KIND_PHANTOM)
        self.assertEqual(phantom["batch_id"], run_id(1))
        self.assertEqual(
            (
                phantom["finding_tie"],
                phantom["untied_reason"],
                phantom["application_enterprise_entity_id"],
                phantom["subject_enterprise_entity_id"],
            ),
            (sql.UNTIED, sql.UNTIED_NO_RECORD, None, None),
        )

    def test_a_violation_that_names_it_is_tied_to_nothing_too(self) -> None:
        # A record of a violation states no binding: only the batch says that
        # the element is gone.
        scenario = FindingsScenario().load(records.estate())
        left = without("pay-api")
        scenario.load(records.estate(designed=left), run=1)
        self.assertEqual(
            ties(scenario.findings(), "encryption-at-rest"),
            [(None, sql.UNTIED, sql.UNTIED_NO_RECORD)],
        )


class TestAnEntityThatIsNoLongerCurrent(unittest.TestCase):
    """The estate with one entity marked as the tombstones mark it."""

    def setUp(self) -> None:
        self.scenario = FindingsScenario().load(records.estate())
        self.ids = {name: held for held, name in self.scenario.names().items()}

    def retire(self, name: str) -> None:
        table = quoted("arch", SCHEMAS.silver_canonical, CANONICAL_ENTITY_TABLE)
        self.scenario.warehouse.execute(
            f"UPDATE {table} SET record_status = 'STALE' "  # noqa: S608
            "WHERE enterprise_entity_id = :entity",
            {"entity": self.ids[name]},
        )
        self.scenario.pass_again()

    def test_an_application_that_is_gone_is_given_no_finding(self) -> None:
        self.retire(PAYMENTS)
        findings = self.scenario.findings()
        self.assertNotIn(PAYMENTS, {row["application_enterprise_entity_id"] for row in findings})
        row = one(findings, finding_kind="owner-required")
        self.assertEqual(
            (row["finding_tie"], row["untied_reason"], row["subject_enterprise_entity_id"]),
            (sql.UNTIED, sql.UNTIED_NO_RECORD, None),
        )

    def test_an_element_whose_entity_is_gone_is_no_subject(self) -> None:
        self.retire("Lone Worker")
        row = one(self.scenario.findings(), element_id="lone")
        self.assertEqual(
            (row["untied_reason"], row["subject_enterprise_entity_id"]),
            (sql.UNTIED_NO_RECORD, None),
        )

    def test_a_resource_whose_entity_is_gone_is_no_subject(self) -> None:
        self.retire("aks-nodes")
        row = one(self.scenario.resources(), resource_id=records.NODES)
        self.assertIsNone(row["resource_enterprise_entity_id"])
        finding = one(self.scenario.findings(), finding_id=row["finding_id"])
        self.assertEqual(finding["untied_reason"], sql.UNTIED_NO_RESOURCE)


class TestARecordOfAnotherSourceWithTheSameId(unittest.TestCase):
    """A record ID names a record of one source. The connectors begin theirs
    with the name of the source, so two of one ID are written by hand here: a
    record of the CMDB is given the ID of an element or of a resource."""

    def given_the_id(self, scenario: FindingsScenario, sys_id: str, record_id: str) -> None:
        xref = quoted("arch", SCHEMAS.silver_canonical, XREF_TABLE)
        scenario.warehouse.execute(
            f"UPDATE {xref} SET source_record_id = :given "  # noqa: S608
            "WHERE source_system = 'ServiceNow' AND source_record_id = :held",
            {"given": record_id, "held": f"servicenow-{sys_id}"},
        )
        held = scenario.warehouse.execute(
            f"SELECT count(*) FROM {xref} WHERE source_record_id = :given",  # noqa: S608
            {"given": record_id},
        )
        self.assertEqual(int(str(held[0][0])), 2, record_id)
        scenario.pass_again()

    def test_it_ties_nothing(self) -> None:
        scenario = FindingsScenario().load(records.estate())
        self.given_the_id(scenario, "arc", records.record("lone"))
        self.given_the_id(scenario, "led", "azure-aks-nodes")
        self.assertEqual(
            ties(scenario.findings(), "naming", element_id="lone"),
            [(None, sql.UNTIED, sql.UNTIED_NO_APPLICATION)],
        )
        nodes = one(scenario.resources(), resource_id=records.NODES)
        self.assertEqual(
            (nodes["finding_tie"], nodes["resource_enterprise_entity_id"]),
            (sql.UNTIED, "aks-nodes"),
        )

    def test_its_application_is_not_given_the_node_of_that_id(self) -> None:
        designed = [*records.design(), records.element("spare", "Spare Node", "DeploymentNode")]
        scenario = FindingsScenario().load(records.estate(found_nothing(designed), designed))
        self.given_the_id(scenario, "pay", records.record("spare"))
        row = scenario.coverage()[(PAYMENTS, AREA_DRIFT)]
        self.assertEqual((row["coverage_status"], row["not_reported"]), ("None found", []))


class TestTheNewestBatch(unittest.TestCase):
    def test_a_finding_that_is_closed_is_in_no_later_batch_and_is_not_shown(self) -> None:
        scenario = FindingsScenario().load(records.estate())
        self.assertEqual(len({row["finding_id"] for row in scenario.findings()}), 16)
        fixed = records.policy_content()
        fixed["violations"] = fixed["violations"][:1]
        scenario.load(records.estate(records.staged(policy=fixed)), run=1)
        rows = scenario.findings()
        self.assertEqual({row["batch_id"] for row in rows}, {run_id(1)})
        kinds = {row["finding_kind"] for row in rows if row["finding_engine"] == POLICY}
        self.assertEqual(kinds, {"encryption-at-rest", "tls-everywhere", "risk-mitigation"})
        self.assertEqual(scenario.evaluations()[POLICY]["findings_listed"], 3)

    def test_the_same_finding_keeps_its_id_from_one_batch_to_the_next(self) -> None:
        scenario = FindingsScenario().load(records.estate())
        first = {row["finding_id"] for row in scenario.findings()}
        scenario.load(records.estate(), run=1)
        self.assertEqual({row["finding_id"] for row in scenario.findings()}, first)


class TestTheTieReadsNoName(unittest.TestCase):
    def test_an_element_named_as_an_application_is_not_tied_to_it(self) -> None:
        design = [
            *records.design(),
            # Named as the application Archive is, and a part of nothing.
            records.element("namesake", "Archive", "Container"),
        ]
        content = records.policy_content()
        content["violations"] = [records.violation("naming", "low", "namesake")]
        scenario = FindingsScenario().load(
            records.estate(records.staged(policy=content), designed=design)
        )
        row = one(scenario.findings(), finding_kind="naming")
        self.assertEqual(row["finding_tie"], sql.UNTIED)
        self.assertEqual(row["untied_reason"], sql.UNTIED_NO_APPLICATION)
        self.assertIsNone(row["application_enterprise_entity_id"])

    def test_a_resource_named_as_a_tagged_one_is_tied_by_its_id_alone(self) -> None:
        content = {
            **clean()["drift"],
            "summary": {"shadow": 1},
            # The name of a resource Orders is tagged on, and the ID of another.
            "shadow": [{"provider": "azure", "resourceId": records.NODES, "name": "ord-store"}],
        }
        scenario = FindingsScenario().load(records.estate(records.staged(drift=content)))
        row = one(scenario.findings(), finding_kind=staged.KIND_SHADOW)
        self.assertEqual(row["finding_tie"], sql.UNTIED)
        self.assertEqual(row["subject_enterprise_entity_id"], "aks-nodes")

    def test_a_resource_of_another_provider_with_the_same_id_is_not_the_resource(self) -> None:
        content = {
            **clean()["drift"],
            "summary": {"shadow": 1},
            "shadow": [{"provider": "gcp", "resourceId": records.STORE}],
        }
        scenario = FindingsScenario().load(records.estate(records.staged(drift=content)))
        row = one(scenario.findings(), finding_kind=staged.KIND_SHADOW)
        self.assertEqual(row["untied_reason"], sql.UNTIED_NO_RESOURCE)


class TestEachRouteOfTheTie(unittest.TestCase):
    """One estate in which each route of the tie is the only one a finding has."""

    findings: ClassVar[List[Row]]

    @classmethod
    def setUpClass(cls) -> None:
        node = [records.record("node")]
        design = [
            *records.design(),
            # A part of Payments that is deployed nowhere and bound to nothing.
            records.element("pay-job", "Payments Job", "Container", parent="pay"),
            # A part of Payments of a level the build does not list, deployed.
            records.stated(
                records.element("pay-db", "Payments Database", "InfrastructureNode", parent="pay"),
                deployedOn=node,
            ),
            # A part of nothing that calls a part of Payments.
            replace(
                records.element("caller", "Caller", "Container"),
                relationships=[(records.record("pay-api"), "Connects To")],
            ),
            # An element a design gave the type of a staged finding.
            ResourceNode(
                id=records.record("odd"),
                name="Odd",
                depth=1,
                source="ArchitectureAsCode",
                resource_type=staged.FINDING_TYPE,
            ),
        ]
        found = clean()
        bound_to = {**records.bindings(design), records.record("lone"): ("azure", records.WEB)}
        policy = {
            **found["policy"],
            "violations": [
                records.violation("naming", "low", element_id)
                for element_id in ("pay-job", "pay-db", "caller")
            ],
        }
        drift = {
            **found["drift"],
            "summary": {"shadow": 1},
            # The provider as another tool writes it.
            "shadow": [{"provider": "Azure", "resourceId": records.STORE}],
            # Measured on a machine of Payments, and on an element of nothing.
            staged.BINDINGS_COMPARED_KEY: [
                *found["drift"][staged.BINDINGS_COMPARED_KEY],
                records.binding("lone", "azure", records.WEB),
            ],
            "resiliencyDrift": [
                {
                    "elementId": "lone",
                    "resourceId": records.WEB,
                    "provider": "azure",
                    "property": "zone_redundant",
                    "expected": True,
                    "actual": False,
                }
            ],
        }
        scenario = FindingsScenario().load(
            records.estate(records.staged(policy, drift, bound_to), designed=design)
        )
        cls.findings = scenario.findings()

    def test_a_part_that_runs_nowhere_is_tied_as_a_component(self) -> None:
        self.assertEqual(
            ties(self.findings, "naming", element_id="pay-job"), [(PAYMENTS, sql.TIED, None)]
        )

    def test_a_part_the_build_does_not_list_is_tied_by_where_it_is_deployed(self) -> None:
        self.assertEqual(
            ties(self.findings, "naming", element_id="pay-db"), [(PAYMENTS, sql.TIED, None)]
        )

    def test_an_element_is_not_tied_through_what_it_is_related_to(self) -> None:
        self.assertEqual(
            ties(self.findings, "naming", element_id="caller"),
            [(None, sql.UNTIED, sql.UNTIED_NO_APPLICATION)],
        )

    def test_a_finding_on_an_element_is_not_tied_through_the_resource_it_names(self) -> None:
        row = one(self.findings, finding_kind=staged.KIND_RESILIENCY)
        self.assertEqual(
            (row["finding_tie"], row["untied_reason"]), (sql.UNTIED, sql.UNTIED_NO_APPLICATION)
        )
        self.assertEqual(row["subject_enterprise_entity_id"], "Lone Worker")
        self.assertEqual(row["finding_on"], sql.ON_ELEMENT)

    def test_the_provider_is_compared_whatever_its_case(self) -> None:
        row = one(self.findings, finding_kind=staged.KIND_SHADOW)
        self.assertEqual(row["provider"], "Azure")
        self.assertEqual(
            (row["application_enterprise_entity_id"], row["finding_tie"]), (ORDERS, sql.TIED)
        )

    def test_an_element_typed_as_a_finding_is_no_finding(self) -> None:
        ids = [str(row["finding_id"]) for row in self.findings]
        self.assertEqual(len(ids), 5)
        for finding_id in ids:
            self.assertTrue(finding_id.startswith(staged.FINDING_ID_PREFIX), finding_id)


class TestTheStatements(unittest.TestCase):
    def test_the_views_are_declared_once_each_with_a_comment_for_every_column(self) -> None:
        derived = views.ArchitectureFindingsViews("arch", SCHEMAS)
        self.assertEqual(derived.tables(), ())
        declared = derived.views()
        self.assertEqual(
            [relation.name for relation, _, _ in declared], list(views.ARCHITECTURE_FINDINGS_VIEWS)
        )
        for relation, body, semantics in declared:
            self.assertEqual(relation.schema, SCHEMAS.gold)
            self.assertTrue(body.startswith("WITH "), relation.name)
            self.assertEqual(
                tuple(name for name, _ in semantics.columns), views.VIEW_COLUMNS[relation.name]
            )
        derived.materialise()
        derived.evaluate(run_id(0))

    def test_the_findings_are_read_from_the_newest_batch_of_the_cleansed_table_alone(self) -> None:
        bodies = views.view_bodies("arch", SCHEMAS)
        for name, body in bodies.items():
            self.assertIn("architectureascode_clean", body, name)
            self.assertNotIn("evidence/", body, name)
            self.assertNotIn("natural_name", body, name)
            self.assertNotIn("canonical_name", body, name)

    def test_a_name_that_is_no_identifier_is_refused(self) -> None:
        with self.assertRaises(ValidationError):
            views.ArchitectureFindingsViews("arch; DROP", SCHEMAS)
        with self.assertRaises(ValidationError):
            views.view_bodies("arch", CanonicalSchemas(gold="gold; DROP"))

    def test_the_words_of_the_views_are_the_words_the_run_stages(self) -> None:
        self.assertEqual(sql.EVALUATION_WORDS, (staged.EVALUATED, sql.NOT_READ))
        self.assertEqual(sql.TIES, (sql.TIED, sql.TIED_TO_SEVERAL, sql.UNTIED))
        self.assertEqual(len(set(sql.UNTIED_REASONS)), 5)
        self.assertEqual(len(set(sql.FINDING_SUBJECTS)), 5)


if __name__ == "__main__":
    unittest.main()
