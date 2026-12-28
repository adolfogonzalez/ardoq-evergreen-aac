"""Policy and drift findings through one whole run of the sync, offline (ADR 0079).

The reference estate of the offline review (ADR 0071) is run with the real
manager, the real store of evidence and the stand-in for Ardoq:

- with a drift comparison signed into the store before the run, its findings
  reach the Gold views tied to the reference application by identifiers, and
  the review pack of that application shows them;
- the stand-in is sent the requests ``data/review_ardoq_requests.json``
  records, byte for byte, with the findings staged, with none to stage and
  with the staging failing, and no request names a finding;
- a deployment that publishes nowhere stages the same findings and builds no
  Ardoq client;
- a staging that fails for one engine never fails the run and takes nothing
  from the other: the views say of that engine that it was not read, never
  that nothing was found.

The run is dated by the machine's clock, as a run is: nothing here asserts a
time, and the comparison's evidence carries no time of its own, so that it is
dated by the envelope the store writes.
"""

import functools
import json
import unittest
from typing import Any, Dict, List, Mapping, Tuple

from _fakewarehouse_state import Row
from _review_run import ReviewRun, run_review
from test_offline_review import RECORDED, sent, the_run
from test_review_pack_reference import KEY, pack_of, sections_of

from ardoq_sync import architecture_findings as staged
from ardoq_sync.canonical.architecture_findings_sql import (
    NOT_READ,
    ON_ELEMENT,
    ON_RESOURCE,
    TIED,
    UNTIED,
    UNTIED_NO_RECORD,
    UNTIED_NO_RESOURCE,
    VIEW_ARCHITECTURE_EVALUATIONS_CURRENT,
    VIEW_ARCHITECTURE_FINDING_RESOURCES_CURRENT,
    VIEW_ARCHITECTURE_FINDINGS_CURRENT,
)
from ardoq_sync.canonical.architecture_findings_views import ARCHITECTURE_FINDINGS_VIEWS
from ardoq_sync.canonical.entity_records_views import VIEW_ENTITY_RECORDS_CURRENT
from ardoq_sync.canonical.impact_coverage_views import VIEW_REVIEW_COVERAGE_CURRENT
from ardoq_sync.impact_coverage.rules import AREA_DRIFT, AREA_POLICY
from ardoq_sync.publish_target import TARGET_NONE
from ardoq_sync.read_surface import DRIFT_CATEGORY
from ardoq_sync.sync.manager import SyncManager

GROUP = (
    "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-payments-prod/providers/"
)
# The resources the elements ``sql-prod`` and ``aks-prod`` of the reference
# design are bound to, a network Azure reads that no element is bound to, and two IDs nothing read.
DATABASE = f"{GROUP}Microsoft.DBforPostgreSQL/flexibleServers/psql-payments-prod"
NETWORK = f"{GROUP}Microsoft.Network/virtualNetworks/vnet-payments-prod"
NEVER_READ = f"{GROUP}Microsoft.Compute/virtualMachines/vm-nobody-read"
GONE = f"{GROUP}Microsoft.Compute/virtualMachines/vm-gone"
CLUSTER = f"{GROUP}Microsoft.ContainerService/managedClusters/aks-payments-prod"
DATABASE_ELEMENT = "sql-prod"
CLUSTER_ELEMENT = "aks-prod"
NO_ELEMENT = "no-such-element"
ENTITIES = "vw_canonical_entity_current"

COMPARISON: Dict[str, Any] = {
    "providersEvaluated": ["azure"],
    staged.BINDINGS_COMPARED_KEY: [
        {"elementId": CLUSTER_ELEMENT, "provider": "azure", "resourceId": CLUSTER},
        {"elementId": DATABASE_ELEMENT, "provider": "azure", "resourceId": DATABASE},
        {"elementId": NO_ELEMENT, "provider": "azure", "resourceId": GONE},
    ],
    "configuration": [
        {
            "elementId": DATABASE_ELEMENT,
            "attribute": "sku",
            "declared": "GP_Standard_D2s_v3",
            "actual": "GP_Standard_D4s_v3",
        }
    ],
    "resiliencyDrift": [
        {
            "elementId": DATABASE_ELEMENT,
            "resourceId": DATABASE,
            "provider": "azure",
            "property": "zone_redundant",
            "expected": True,
            "actual": False,
            "severity": "high",
        }
    ],
    "shadow": [
        {
            "provider": "azure",
            "resourceId": NETWORK,
            "name": "vnet-payments-prod",
            "resourceType": "Microsoft.Network/virtualNetworks",
        },
        {"provider": "azure", "resourceId": NEVER_READ, "name": "vm-nobody-read"},
    ],
    "phantom": [{"elementId": NO_ELEMENT, "provider": "azure", "resourceId": GONE}],
}


def with_a_comparison(manager: SyncManager) -> None:
    """Signs the comparison into the run's store, as the drift job does."""
    manager.state.store.write_evidence(
        DRIFT_CATEGORY,
        staged.SOURCE,
        COMPARISON,
        signing_key=manager.state.settings.hmac_salt_key,
    )


def _unreadable(manager: SyncManager) -> None:
    """Makes the store fail when it is asked for the newest comparison."""

    def fails(category: str) -> str:
        raise RuntimeError("the volume of the evidence is not mounted")

    store: Any = manager.state.store
    store.latest_evidence = fails


@functools.cache
def the_run_with_a_comparison() -> ReviewRun:
    return run_review(before_run=with_a_comparison)


@functools.cache
def the_run_that_publishes_nowhere() -> ReviewRun:
    return run_review(before_run=with_a_comparison, publish_target=TARGET_NONE)


@functools.cache
def the_run_that_could_not_stage() -> ReviewRun:
    return run_review(before_run=_unreadable)


def evaluations(run: ReviewRun) -> Dict[str, Row]:
    return {
        row["evaluation_engine"]: row for row in run.gold(VIEW_ARCHITECTURE_EVALUATIONS_CURRENT)
    }


def findings(run: ReviewRun) -> Dict[Tuple[str, Any], Row]:
    """The findings by their kind and what each names: an element, or failing
    one the resource the resources view gives for the finding."""
    resources = {
        row["finding_id"]: row["resource_id"]
        for row in run.gold(VIEW_ARCHITECTURE_FINDING_RESOURCES_CURRENT)
    }
    held: Dict[Tuple[str, Any], Row] = {}
    for row in run.gold(VIEW_ARCHITECTURE_FINDINGS_CURRENT):
        held[row["finding_kind"], row["element_id"] or resources[row["finding_id"]]] = row
    return held


def coverage(run: ReviewRun) -> Dict[str, Row]:
    return {
        row["review_area"]: row
        for row in run.gold(VIEW_REVIEW_COVERAGE_CURRENT)
        if row["application_key"] == KEY
    }


def shape(row: Mapping[str, Any]) -> Dict[str, Any]:
    """A finding without what dates it: the run and the envelope it came from."""
    dated = ("batch_id", "evaluated_at", "evidence_id", "evidence_sha256")
    return {column: value for column, value in row.items() if column not in dated}


class TestTheFindingsReachTheViews(unittest.TestCase):
    def test_the_run_is_whole_and_both_engines_were_read(self) -> None:
        run = the_run_with_a_comparison()
        self.assertEqual(run.failed, [])
        said = evaluations(run)
        self.assertEqual(
            {engine: row["evaluation_status"] for engine, row in said.items()},
            dict.fromkeys(staged.ENGINES, staged.EVALUATED),
        )
        drift = said[staged.ENGINE_DRIFT]
        self.assertEqual(
            (
                drift["findings_in_evidence"],
                drift["findings_listed"],
                drift["findings_tied"],
                drift["findings_untied"],
            ),
            (5, 5, 3, 2),
        )
        self.assertEqual(
            drift["evaluation_scope"],
            "Providers compared: azure; 2 of 2 bindings of the design compared",
        )
        # The review's settings hold no signing key, and the row says so.
        self.assertEqual(drift["evidence_signed"], staged.NO)
        self.assertEqual(len(drift["evidence_sha256"]), 64)
        self.assertTrue(drift["evidence_id"].endswith(drift["evidence_sha256"][:12]))

    def test_a_finding_on_an_element_is_tied_to_the_application_by_identifiers(self) -> None:
        held = findings(the_run_with_a_comparison())
        (application,) = {
            row["application_enterprise_entity_id"]
            for row in the_run_with_a_comparison().gold(VIEW_REVIEW_COVERAGE_CURRENT)
            if row["application_key"] == KEY
        }
        for kind, severity in (
            (staged.KIND_CONFIGURATION, "Not reported"),
            (staged.KIND_RESILIENCY, "high"),
        ):
            with self.subTest(kind=kind):
                row = held[kind, DATABASE_ELEMENT]
                self.assertEqual(
                    (
                        row["finding_tie"],
                        row["application_key"],
                        row["application_enterprise_entity_id"],
                    ),
                    (TIED, KEY, application),
                )
                self.assertEqual(
                    (row["finding_on"], row["severity"], row["finding_status"], row["basis"]),
                    (ON_ELEMENT, severity, staged.OPEN, staged.BASIS_COMPARED),
                )
                self.assertIsNotNone(row["subject_enterprise_entity_id"])

    def test_a_resource_no_element_is_bound_to_is_tied_through_the_record_of_its_provider(
        self,
    ) -> None:
        run = the_run_with_a_comparison()
        shadow = findings(run)[staged.KIND_SHADOW, NETWORK]
        self.assertEqual(
            (shadow["finding_tie"], shadow["application_key"], shadow["finding_on"]),
            (TIED, KEY, ON_RESOURCE),
        )
        self.assertEqual(shadow["basis"], staged.BASIS_OBSERVED)
        (resource,) = [
            row
            for row in run.gold(VIEW_ARCHITECTURE_FINDING_RESOURCES_CURRENT)
            if row["finding_id"] == shadow["finding_id"]
        ]
        self.assertEqual(
            resource["resource_enterprise_entity_id"], shadow["subject_enterprise_entity_id"]
        )
        # The ID of the resource is in the resources view alone.
        self.assertNotIn("resource_id", shadow)
        self.assertNotIn(NETWORK, json.dumps(shadow, default=str))

    def test_what_no_identifier_ties_is_kept_and_says_which_step_failed(self) -> None:
        held = findings(the_run_with_a_comparison())
        untied = {
            (kind, named): row["untied_reason"]
            for (kind, named), row in held.items()
            if row["finding_tie"] == UNTIED
        }
        self.assertEqual(
            untied,
            {
                (staged.KIND_SHADOW, NEVER_READ): UNTIED_NO_RESOURCE,
                (staged.KIND_PHANTOM, NO_ELEMENT): UNTIED_NO_RECORD,
            },
        )
        for key in untied:
            self.assertIsNone(held[key]["application_key"])
            self.assertIsNone(held[key]["application_enterprise_entity_id"])
        self.assertEqual(len(held), 5)

    def test_the_coverage_of_the_application_says_what_was_answered(self) -> None:
        areas = coverage(the_run_with_a_comparison())
        self.assertEqual(
            (areas[AREA_POLICY]["coverage_status"], areas[AREA_DRIFT]["coverage_status"]),
            ("None found", "Answered"),
        )
        # Without a comparison the same application is not read, never clean.
        before = coverage(the_run())
        self.assertEqual(
            (before[AREA_POLICY]["coverage_status"], before[AREA_DRIFT]["coverage_status"]),
            ("None found", "Not read"),
        )
        self.assertEqual(
            evaluations(the_run())[staged.ENGINE_DRIFT]["evaluation_reason"],
            staged.REASON_NO_DRIFT,
        )

    def test_the_review_pack_shows_them_and_asks_of_them(self) -> None:
        run = the_run_with_a_comparison()
        pack = pack_of(run)
        sections = sections_of(pack)
        self.assertEqual(sections["policy_findings"]["rows"], [])
        drift = sections["drift_findings"]["rows"]
        self.assertEqual(
            sorted((row["finding_kind"], row["element_id"]) for row in drift),
            [
                (staged.KIND_CONFIGURATION, DATABASE_ELEMENT),
                (staged.KIND_RESILIENCY, DATABASE_ELEMENT),
                (staged.KIND_SHADOW, None),
            ],
        )
        self.assertEqual({row["application_key"] for row in drift}, {KEY})
        self.assertEqual(
            sorted(row["resource_id"] for row in sections["finding_resources"]["rows"]),
            # The difference of its configuration and that of its resiliency.
            sorted([DATABASE, DATABASE, NETWORK]),
        )
        values = {
            (row["declared_value"], row["observed_value"])
            for row in sections["finding_resources"]["rows"]
            if row["finding_kind"] == staged.KIND_CONFIGURATION
        }
        self.assertEqual(values, {("GP_Standard_D2s_v3", "GP_Standard_D4s_v3")})
        self.assertEqual(
            sorted(row["untied_reason"] for row in sections["untied_findings"]["rows"]),
            sorted([UNTIED_NO_RECORD, UNTIED_NO_RESOURCE]),
        )
        asked = {
            (question["section"], question["status"]): question
            for question in pack["questions"]
            if question["section"] in ("drift_findings", "untied_findings")
        }
        self.assertEqual(
            sorted(asked), [("drift_findings", staged.OPEN), ("untied_findings", UNTIED)]
        )
        self.assertEqual(asked["drift_findings", staged.OPEN]["rows"], 3)
        self.assertEqual(asked["untied_findings", UNTIED]["rows"], 2)
        self.assertFalse(
            [q for q in pack["questions"] if q["section"] == "architecture_evaluations"]
        )

    def test_a_reader_without_the_scope_is_shown_the_findings_and_not_the_resources(self) -> None:
        pack = pack_of(the_run_with_a_comparison(), restricted=False)
        sections = sections_of(pack)
        self.assertEqual(len(sections["drift_findings"]["rows"]), 3)
        self.assertEqual(sections["finding_resources"]["state"], "withheld")
        self.assertNotIn("rows", sections["finding_resources"])
        self.assertIn("finding_resources", [held["section"] for held in pack["withheld"]])
        text = json.dumps(pack, default=str)
        for held in (DATABASE, NETWORK, NEVER_READ, GONE, "GP_Standard_D2s_v3"):
            self.assertNotIn(held, text)


class TestArdoqSeesNoDifference(unittest.TestCase):
    def test_the_requests_are_those_recorded_with_findings_and_without(self) -> None:
        recorded: Dict[str, List[str]] = json.loads(RECORDED.read_text("ascii"))
        expected = recorded["canonical data model on"]
        for name, run in (
            ("no comparison to stage", the_run()),
            ("findings staged", the_run_with_a_comparison()),
            ("staging failed", the_run_that_could_not_stage()),
        ):
            with self.subTest(run=name):
                self.assertEqual(sent(run), expected)
                self.assertEqual(run.request_digest(), the_run().request_digest())
        self.assertTrue(expected)

    def test_no_request_names_a_finding_or_an_evaluation(self) -> None:
        run = the_run_with_a_comparison()
        self.assertTrue(run.requests)
        staged_ids = [
            row["finding_id"].encode("ascii")
            for row in run.gold(VIEW_ARCHITECTURE_FINDINGS_CURRENT)
        ]
        self.assertEqual(len(staged_ids), 5)
        words = [
            staged.FINDING_ID_PREFIX.encode("ascii"),
            staged.EVALUATION_ID_PREFIX.encode("ascii"),
            staged.FINDING_TYPE.encode("ascii"),
            staged.EVALUATION_TYPE.encode("ascii"),
            NEVER_READ.encode("ascii"),
            *staged_ids,
        ]
        for method, url, body in run.requests:
            for word in words:
                self.assertNotIn(word, body, f"{method} {url}")
                self.assertNotIn(word, url.encode("utf-8"))

    def test_a_finding_is_an_entity_of_no_estate_and_changes_no_other_view(self) -> None:
        # As a security finding is (ADR 0048), a finding is a record of its
        # source and so an entity, of a class that is matched with nothing and
        # counted in no estate. Beside the entity view, the view of each entity's
        # records and the three views of findings, every Gold view holds the
        # rows it held without them.
        run, before = the_run_with_a_comparison(), the_run()
        kinds = {staged.FINDING_TYPE.lower(), staged.EVALUATION_TYPE.lower()}
        entities = run.gold(ENTITIES)
        mine = {
            row["enterprise_entity_id"]
            for row in entities
            if str(row["entity_type"]).lower() in kinds
        }
        self.assertEqual(len(mine), 7)
        self.assertEqual(len(entities) - len(before.gold(ENTITIES)), 5)
        own = {ENTITIES, VIEW_ENTITY_RECORDS_CURRENT, *ARCHITECTURE_FINDINGS_VIEWS}
        others = [view for view in run.gold_views() if view not in own]
        self.assertGreater(len(others), 40)
        for view in others:
            with self.subTest(view=view):
                rows = run.gold(view)
                self.assertEqual(len(rows), len(before.gold(view)))
                naming = [
                    row
                    for row in rows
                    if any(isinstance(value, str) and value in mine for value in row.values())
                ]
                self.assertEqual(naming, [])


class TestADeploymentThatPublishesNowhere(unittest.TestCase):
    def test_it_stages_the_same_findings_and_builds_no_client(self) -> None:
        nowhere, with_ardoq = the_run_that_publishes_nowhere(), the_run_with_a_comparison()
        self.assertEqual((nowhere.requests, nowhere.clients_built, nowhere.failed), ([], 0, []))
        self.assertEqual(with_ardoq.clients_built, 1)
        self.assertEqual(
            {key: shape(row) for key, row in findings(nowhere).items()},
            {key: shape(row) for key, row in findings(with_ardoq).items()},
        )
        self.assertEqual(
            (
                coverage(nowhere)[AREA_POLICY]["coverage_status"],
                coverage(nowhere)[AREA_DRIFT]["coverage_status"],
            ),
            ("None found", "Answered"),
        )


class TestAStagingThatFails(unittest.TestCase):
    def test_the_run_does_not_fail_and_the_policy_evidence_is_still_written(self) -> None:
        run = the_run_that_could_not_stage()
        self.assertEqual(run.failed, [])
        self.assertEqual(run.gold(VIEW_ARCHITECTURE_FINDINGS_CURRENT), [])

    def test_the_engine_that_failed_is_not_read_and_the_other_keeps_its_answer(self) -> None:
        run = the_run_that_could_not_stage()
        said = evaluations(run)
        self.assertEqual(
            {
                engine: (row["evaluation_status"], row["evaluation_reason"])
                for engine, row in said.items()
            },
            {
                staged.ENGINE_POLICY: (staged.EVALUATED, None),
                staged.ENGINE_DRIFT: (NOT_READ, staged.REASON_FAILED),
            },
        )
        self.assertIsNone(said[staged.ENGINE_DRIFT]["findings_in_evidence"])
        areas = coverage(run)
        self.assertEqual(
            (areas[AREA_POLICY]["coverage_status"], areas[AREA_DRIFT]["coverage_status"]),
            ("None found", "Not read"),
        )
        questions = [
            q for q in pack_of(run)["questions"] if q["section"] == "architecture_evaluations"
        ]
        self.assertEqual([q["status"] for q in questions], [NOT_READ])


if __name__ == "__main__":
    unittest.main()
