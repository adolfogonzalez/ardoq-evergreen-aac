"""Policy violations and drift findings as records of the architecture batch (ADR 0079).

Three things are held here: what a record of a finding says and how it is
named (``ardoq_sync.architecture_findings``); that the run stages only what it
read back from signed evidence and verified, and says so where it could not
(``ardoq_sync.sync.staged_findings``); and that the records join the batch of
the architecture source without being copied into its tree.
"""

import collections
import json
import logging
import os
import shutil
import tempfile
import unittest
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional, Tuple, cast
from unittest.mock import MagicMock

import _findings_records as records
from _testsupport import ConfigSandbox, as_mock
from test_manager import bare_manager

from ardoq_sync import architecture_findings as staged
from ardoq_sync.architecture.c4 import RuntimeBinding
from ardoq_sync.architecture.drift import detect_drift
from ardoq_sync.canonical.bronze_silver import prepare_batch
from ardoq_sync.config import Config
from ardoq_sync.connectors.architecture_as_code import ArchitectureAsCodeConnector
from ardoq_sync.models import ResourceNode
from ardoq_sync.read_surface import DRIFT_CATEGORY, POLICY_CATEGORY
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.evidence import build_envelope, verify_envelope
from ardoq_sync.sync.canonical_handoff import Appended, with_findings
from ardoq_sync.sync.staged_findings import EvidenceShelf, FindingsStager
from ardoq_sync.utils.exceptions import IntegrationError

# The estate's clock: nothing here is dated by the machine.
RUN_STARTED = datetime(2026, 11, 1, 6, 0, tzinfo=timezone.utc)
RUN_ID = RUN_STARTED.strftime("%Y%m%dT%H%M%SZ") + "-0123abcd"
KEY = "an-invented-signing-key"  # noqa: S105 - not a credential
LOG = logging.getLogger("test.FindingsStager")
BOUND = records.bindings()


def stager(
    shelf: EvidenceShelf, key: Optional[str], audit: Optional[MagicMock] = None
) -> FindingsStager:
    """A stager whose clock is the estate's: the run began when it says."""
    return FindingsStager(shelf, key, LOG, audit or MagicMock(), now=lambda: RUN_STARTED)


def fields(record: Mapping[str, Any]) -> Dict[str, Any]:
    held: Dict[str, Any] = record["extra_fields"]
    return held


def of_kind(found: List[Any], kind: str) -> List[Dict[str, Any]]:
    return [r for r in found if fields(r).get(staged.KIND_FIELD) == kind]


def policy() -> List[Any]:
    return staged.policy_records(
        records.evidence(records.policy_content(), records.POLICY_EVIDENCE, records.POLICY_DIGEST)
    )


def drift(
    content: Optional[Mapping[str, Any]] = None,
    signed: bool = True,
    bound: Optional[staged.Bindings] = None,
) -> List[Any]:
    """The records of a comparison, held against the bindings of the design
    of ``_findings_records`` where none are given."""
    return staged.drift_records(
        records.evidence(
            content or records.drift_content(), records.DRIFT_EVIDENCE, records.DRIFT_DIGEST, signed
        ),
        BOUND if bound is None else bound,
    )


def policy_of(content: Mapping[str, Any]) -> List[Any]:
    return staged.policy_records(
        records.evidence(content, records.POLICY_EVIDENCE, records.POLICY_DIGEST)
    )


class TestTheRecords(unittest.TestCase):
    def test_an_evaluation_counts_what_its_evidence_holds_and_names_the_evidence(self) -> None:
        evaluation = policy()[0]
        self.assertEqual(evaluation["id"], staged.evaluation_id(staged.ENGINE_POLICY))
        self.assertEqual(evaluation["resource_type"], staged.EVALUATION_TYPE)
        self.assertEqual(
            fields(evaluation),
            {
                staged.EVALUATION_ENGINE_FIELD: staged.ENGINE_POLICY,
                staged.EVALUATION_STATUS_FIELD: staged.EVALUATED,
                staged.EVALUATION_SCOPE_FIELD: "2 of 3 rules applied; not applied: ai-controls",
                staged.EVALUATION_RULES_FIELD: 2,
                staged.EVALUATION_FOUND_FIELD: 7,
                staged.EVALUATION_LISTED_FIELD: 7,
                staged.EVALUATED_AT_FIELD: records.WRITTEN_AT,
                staged.EVIDENCE_ID_FIELD: records.POLICY_EVIDENCE,
                staged.EVIDENCE_DIGEST_FIELD: records.POLICY_DIGEST,
                staged.EVIDENCE_SIGNED_FIELD: staged.YES,
            },
        )

    def test_a_violation_names_its_element_by_the_id_of_its_record(self) -> None:
        (found,) = of_kind(policy(), "encryption-at-rest")
        self.assertEqual(
            fields(found),
            {
                staged.ENGINE_FIELD: staged.ENGINE_POLICY,
                staged.KIND_FIELD: "encryption-at-rest",
                staged.SEVERITY_FIELD: "high",
                staged.STATUS_FIELD: staged.OPEN,
                staged.BASIS_FIELD: staged.BASIS_DECLARED,
                staged.SUBJECT_RECORD_FIELD: "architecture-as-code-pay-api",
                staged.ELEMENT_FIELD: "pay-api",
                staged.DETAIL_FIELD: "The design breaks the rule encryption-at-rest.",
                staged.EVALUATED_AT_FIELD: records.WRITTEN_AT,
                staged.EVIDENCE_ID_FIELD: records.POLICY_EVIDENCE,
                staged.EVIDENCE_DIGEST_FIELD: records.POLICY_DIGEST,
                staged.EVIDENCE_SIGNED_FIELD: staged.YES,
            },
        )
        self.assertEqual(found["name"], "policy encryption-at-rest on pay-api")

    def test_a_record_has_no_parent_and_no_relationship(self) -> None:
        for record in [*policy(), *drift()]:
            self.assertIsNone(record["parent_id"])
            self.assertIsNone(record["c4_level"])
            self.assertEqual(record["depth"], 0)
            self.assertEqual(record["source"], staged.SOURCE)
            self.assertNotIn("relationships", record)
            self.assertNotIn("connections", record)
            self.assertTrue(record["id"].startswith("architecture-as-code-_"))

    def test_a_waived_violation_says_until_when_and_a_breach_names_its_risk(self) -> None:
        (waived,) = of_kind(policy(), "tls-everywhere")
        self.assertEqual(fields(waived)[staged.STATUS_FIELD], staged.WAIVED)
        self.assertEqual(fields(waived)[staged.WAIVED_UNTIL_FIELD], "2027-03-31")
        # Who approved an exception and why stay in the evidence.
        self.assertNotIn("CAB", json.dumps(waived))
        (breach,) = of_kind(policy(), staged.KIND_RISK_MITIGATION)
        self.assertEqual(fields(breach)[staged.RISK_FIELD], "R-001")
        self.assertEqual(
            fields(breach)[staged.SUBJECT_RECORD_FIELD], "architecture-as-code-risk-R-001"
        )
        self.assertNotIn(staged.SEVERITY_FIELD, fields(breach))

    def test_each_kind_of_drift_is_a_record_with_how_it_is_known(self) -> None:
        found = drift()
        said = {
            kind: {
                (fields(r)[staged.STATUS_FIELD], fields(r)[staged.BASIS_FIELD])
                for r in of_kind(found, kind)
            }
            for kind in staged.DRIFT_KINDS
        }
        compared = staged.BASIS_COMPARED
        self.assertEqual(
            said,
            {
                staged.KIND_PHANTOM: {(staged.OPEN, compared)},
                staged.KIND_SHADOW: {(staged.OPEN, staged.BASIS_OBSERVED)},
                staged.KIND_CONFIGURATION: {(staged.OPEN, compared)},
                staged.KIND_RESILIENCY: {(staged.OPEN, compared)},
                staged.KIND_NOT_OBSERVABLE: {(staged.NOT_OBSERVABLE, compared)},
                staged.KIND_NOT_COMPARED: {(staged.NOT_COMPARED, compared)},
            },
        )
        evaluation = fields(found[0])
        self.assertEqual(evaluation[staged.EVALUATED_AT_FIELD], records.COMPARED_AT)
        self.assertEqual(
            evaluation[staged.EVALUATION_SCOPE_FIELD],
            "Providers compared: azure; 2 of 3 bindings of the design compared",
        )
        self.assertNotIn(staged.EVALUATION_RULES_FIELD, evaluation)
        self.assertEqual(evaluation[staged.EVALUATION_FOUND_FIELD], 9)

    def test_a_resource_no_design_claims_is_named_by_its_provider_and_id_alone(self) -> None:
        shadows = of_kind(drift(), staged.KIND_SHADOW)
        self.assertEqual(len(shadows), 3)
        for shadow in shadows:
            held = fields(shadow)
            self.assertNotIn(staged.SUBJECT_RECORD_FIELD, held)
            self.assertNotIn(staged.ELEMENT_FIELD, held)
            self.assertTrue(held[staged.PROVIDER_FIELD])
            self.assertTrue(held[staged.RESOURCE_FIELD])
            # The name of a record is shown unmasked: it holds no ID and no name
            # of a resource.
            self.assertNotIn(str(held[staged.RESOURCE_FIELD]).lower(), shadow["name"].lower())
            self.assertNotIn(str(held.get(staged.RESOURCE_NAME_FIELD)), shadow["name"])

    def test_a_value_of_a_property_named_as_a_credential_is_never_staged(self) -> None:
        text = json.dumps(drift())
        self.assertNotIn("one-thing", text)
        self.assertNotIn("another-thing", text)
        self.assertIn("properties.adminPassword: the declared value", text)

    def test_a_value_is_beside_the_resource_and_never_in_the_sentence_of_a_finding(self) -> None:
        # Each is a value a provider writes: the account is in every one, and
        # in forms no list of them could be trusted to hold.
        account = "000000000000"
        for value in (
            f"arn:aws:kms:eu-west-1:{account}:key/demo",
            f"projects/{account}/keys/demo",
            f"{account}.dkr.ecr.eu-west-1.amazonaws.com",
            account,
            int("9" + account[1:]),
        ):
            with self.subTest(value=value):
                content = {
                    **records.clean_drift(),
                    "configuration": [
                        {
                            "elementId": "pay-api",
                            "attribute": "kms",
                            "declared": value,
                            "actual": "none",
                            "note": "the inventory lists it",
                        }
                    ],
                    "resiliencyDrift": [
                        {
                            "elementId": "pay-api",
                            "property": "backup",
                            "expected": value,
                            "actual": 0,
                        }
                    ],
                    "resiliencyNotObservable": [
                        {"elementId": "pay-api", "property": "copies", "expected": value}
                    ],
                }
                found = drift(content)[1:]
                self.assertEqual(
                    [fields(r)[staged.DETAIL_FIELD] for r in found],
                    [
                        "kms: the declared value and the actual value differ; "
                        "the inventory lists it",
                        "backup: what is expected and what was seen differ",
                        "copies; the inventory does not show it",
                    ],
                )
                for record in found:
                    self.assertEqual(fields(record)[staged.DECLARED_FIELD], str(value))
                    self.assertNotIn(str(value), record["name"])
                self.assertEqual(
                    [fields(r).get(staged.OBSERVED_FIELD) for r in found], ["none", "0", None]
                )

    def test_a_truth_value_and_a_small_number_are_shown_in_the_sentence(self) -> None:
        for expected, actual, detail in (
            (True, False, "copies: expected true, actual false"),
            (3, 1.5, "copies: expected 3, actual 1.5"),
            (staged.MAX_SHOWN_NUMBER, -1, f"copies: expected {staged.MAX_SHOWN_NUMBER}, actual -1"),
            (staged.MAX_SHOWN_NUMBER + 1, 1, "copies: what is expected and what was seen differ"),
        ):
            with self.subTest(expected=expected):
                entry = {
                    "elementId": "pay-api",
                    "property": "copies",
                    "expected": expected,
                    "actual": actual,
                }
                found = drift({**records.clean_drift(), "resiliencyDrift": [entry]})
                self.assertEqual(fields(found[1])[staged.DETAIL_FIELD], detail)

    def test_a_long_value_and_a_long_sentence_are_cut_between_words(self) -> None:
        content = records.drift_content()
        content["configuration"] = [
            {"elementId": "pay-api", "attribute": "tags", "declared": "word " * 80, "actual": "x"}
        ]
        (found,) = of_kind(drift(content), staged.KIND_CONFIGURATION)
        declared = str(fields(found)[staged.DECLARED_FIELD])
        self.assertLessEqual(len(declared), staged.MAX_VALUE)
        self.assertTrue(declared.startswith("word word"))
        self.assertEqual(fields(found)[staged.OBSERVED_FIELD], "x")
        long = records.policy_content()
        long["violations"] = [{**records.violation("naming", "low", "lone"), "message": "a " * 900}]
        (cut,) = of_kind(
            staged.policy_records(
                records.evidence(long, records.POLICY_EVIDENCE, records.POLICY_DIGEST)
            ),
            "naming",
        )
        self.assertLessEqual(len(str(fields(cut)[staged.DETAIL_FIELD])), staged.MAX_DETAIL)

    def test_the_same_finding_has_the_same_id_and_another_has_another(self) -> None:
        first, again = policy(), policy()
        self.assertEqual([r["id"] for r in first], [r["id"] for r in again])
        ids = [r["id"] for r in [*first, *drift()]]
        self.assertEqual(len(ids), len(set(ids)))
        # Two rules broken by one element with one message are two findings.
        moved = records.policy_content()
        moved["violations"][0]["elementId"] = "pay"
        changed = staged.policy_records(
            records.evidence(moved, records.POLICY_EVIDENCE, records.POLICY_DIGEST)
        )
        self.assertNotEqual(
            of_kind(first, "encryption-at-rest")[0]["id"],
            of_kind(changed, "encryption-at-rest")[0]["id"],
        )

    def test_a_finding_listed_twice_is_one_record(self) -> None:
        content = records.policy_content()
        content["violations"] = [records.violation("naming", "low", "lone")] * 3
        found = staged.policy_records(
            records.evidence(content, records.POLICY_EVIDENCE, records.POLICY_DIGEST)
        )
        self.assertEqual(len(of_kind(found, "naming")), 1)
        # Three entries that say the same are one finding, and it is listed.
        self.assertEqual(fields(found[0])[staged.EVALUATION_FOUND_FIELD], 3)
        self.assertEqual(fields(found[0])[staged.EVALUATION_LISTED_FIELD], 3)

    def test_a_finding_listed_twice_takes_one_place_of_its_kind(self) -> None:
        bound = staged.MAX_FINDINGS_OF_A_KIND
        shadows = [{"provider": "azure", "resourceId": f"/r/{n}"} for n in range(bound)]
        found = drift({"providersEvaluated": ["azure"], "shadow": [shadows[0], *shadows]})
        self.assertEqual(len(of_kind(found, staged.KIND_SHADOW)), bound)
        self.assertEqual(fields(found[0])[staged.EVALUATION_FOUND_FIELD], bound)

    def test_an_entry_repeated_past_the_bound_of_its_kind_is_counted_once(self) -> None:
        bound = staged.MAX_FINDINGS_OF_A_KIND
        shadows = [{"provider": "azure", "resourceId": f"/r/{n}"} for n in range(bound + 2)]
        found = drift({"providersEvaluated": ["azure"], "shadow": [*shadows, shadows[-1]]})
        self.assertEqual(len(of_kind(found, staged.KIND_SHADOW)), bound)
        self.assertEqual(fields(found[0])[staged.EVALUATION_FOUND_FIELD], bound + 2)

    def test_the_count_of_resources_is_the_summary_s_only_where_it_is_the_greater(self) -> None:
        shadows = [{"provider": "azure", "resourceId": f"/r/{n}"} for n in range(3)]
        for summary, counted in (
            ({"shadow": 9}, 9),
            ({"shadow": 1}, 3),
            ({"shadow": -5}, 3),
            ({"shadow": True}, 3),
            ({"shadow": "9"}, 3),
            ({}, 3),
            (None, 3),
        ):
            with self.subTest(summary=summary):
                found = drift({**records.clean_drift(), "summary": summary, "shadow": shadows})
                self.assertEqual(fields(found[0])[staged.EVALUATION_FOUND_FIELD], counted)
        alone = drift({**records.clean_drift(), "summary": {"shadow": True}})
        self.assertEqual(fields(alone[0])[staged.EVALUATION_FOUND_FIELD], 0)

    def test_the_same_resource_id_of_two_providers_is_two_findings(self) -> None:
        shadows = [{"provider": name, "resourceId": "/r/1"} for name in ("azure", "gcp")]
        found = drift({**records.clean_drift(), "shadow": shadows})
        self.assertEqual(len({r["id"] for r in of_kind(found, staged.KIND_SHADOW)}), 2)

    def test_two_values_of_one_property_are_two_findings(self) -> None:
        entry = {"elementId": "pay-api", "attribute": "sku", "declared": "D2", "actual": "D4"}
        for other in ({"declared": "D3"}, {"actual": "D5"}):
            with self.subTest(other=other):
                found = drift(
                    {**records.clean_drift(), "configuration": [entry, {**entry, **other}]}
                )
                self.assertEqual(
                    len({r["id"] for r in of_kind(found, staged.KIND_CONFIGURATION)}), 2
                )

    def test_only_a_rule_that_judged_the_design_counts_and_the_others_are_named(self) -> None:
        for rule, applied in (
            ({"evaluated": True, "note": None}, 1),
            ({"evaluated": True}, 1),
            ({"evaluated": True, "note": " "}, 1),
            ({"evaluated": True, "note": "no AI system is declared"}, 0),
            ({"evaluated": False, "note": None}, 0),
            ({"evaluated": "yes"}, 0),
            ({"evaluated": 1}, 0),
            ({}, 0),
        ):
            with self.subTest(rule=rule):
                content = {**records.policy_content(), "rules": [{"rule": "naming", **rule}]}
                held = fields(policy_of(content)[0])
                self.assertEqual(held[staged.EVALUATION_RULES_FIELD], applied)
                self.assertEqual(
                    held[staged.EVALUATION_SCOPE_FIELD],
                    "1 of 1 rules applied"
                    if applied
                    else "0 of 1 rules applied; not applied: naming",
                )
        nameless = {**records.policy_content(), "rules": [{"evaluated": False}]}
        self.assertEqual(
            fields(policy_of(nameless)[0])[staged.EVALUATION_SCOPE_FIELD],
            "0 of 1 rules applied; not applied: a rule of no name",
        )

    def test_the_bounds_are_the_ones_the_documents_state(self) -> None:
        self.assertEqual(staged.MAX_FINDINGS_OF_A_KIND, 500)
        self.assertEqual(staged.DRIFT_EVIDENCE_DAYS, 7)

    def test_an_open_violation_whose_exception_lapsed_says_no_day(self) -> None:
        content = records.policy_content()
        lapsed = {
            **records.violation("naming", "low", "lone"),
            "exception": {"reason": "Lapsed", "expires": "2026-01-31", "approvedBy": "CAB"},
        }
        content["violations"] = [lapsed]
        found = staged.policy_records(
            records.evidence(content, records.POLICY_EVIDENCE, records.POLICY_DIGEST)
        )
        (record,) = of_kind(found, "naming")
        self.assertEqual(fields(record)[staged.STATUS_FIELD], staged.OPEN)
        self.assertIsNone(fields(record).get(staged.WAIVED_UNTIL_FIELD))

    def test_no_more_of_a_kind_are_listed_than_a_batch_holds_and_all_are_counted(self) -> None:
        many = staged.MAX_FINDINGS_OF_A_KIND + 7
        content = {
            "providersEvaluated": ["azure"],
            "summary": {"shadow": many + 100},
            "shadow": [{"provider": "azure", "resourceId": f"/r/{n}"} for n in range(many)],
            "phantom": [{"elementId": "pay-api", "provider": "azure", "resourceId": "/r/gone"}],
        }
        found = drift(content)
        self.assertEqual(len(of_kind(found, staged.KIND_SHADOW)), staged.MAX_FINDINGS_OF_A_KIND)
        self.assertEqual(len(of_kind(found, staged.KIND_PHANTOM)), 1)
        evaluation = fields(found[0])
        # The summary counts the resources the evidence itself did not list.
        self.assertEqual(evaluation[staged.EVALUATION_FOUND_FIELD], many + 100 + 1)
        self.assertEqual(
            evaluation[staged.EVALUATION_LISTED_FIELD], staged.MAX_FINDINGS_OF_A_KIND + 1
        )

    def test_an_entry_that_is_no_finding_is_left_out_and_still_counted(self) -> None:
        content: Dict[str, Any] = {
            "providersEvaluated": "azure",
            "summary": {"shadow": True},
            "phantom": [{"provider": "azure"}, "text", None, {"elementId": ["pay"]}],
            "shadow": [{"provider": "azure"}, {"resourceId": "/r/1"}],
            "configuration": [{"elementId": "pay-api"}],
            "resiliencyDrift": [{"elementId": "pay-api"}],
            "resiliencyNotObservable": [{"property": "backup"}],
            "notEvaluated": [{}],
        }
        found = drift(content)
        # Beside the evaluation, what the design binds and nothing compared.
        self.assertEqual(
            [fields(r)[staged.KIND_FIELD] for r in found[1:]], [staged.KIND_NOT_COMPARED] * 3
        )
        evaluation = fields(found[0])
        self.assertEqual(
            evaluation[staged.EVALUATION_SCOPE_FIELD],
            "No provider's inventory was compared; 0 of 3 bindings of the design compared",
        )
        self.assertEqual(evaluation[staged.EVALUATION_FOUND_FIELD], 10)
        self.assertEqual(evaluation[staged.EVALUATION_LISTED_FIELD], 0)
        bare = staged.policy_records(
            records.evidence(
                {
                    "violations": [{"rule": "naming"}, {"message": "m"}],
                    "riskPolicyViolations": [{}],
                },
                records.POLICY_EVIDENCE,
                records.POLICY_DIGEST,
            )
        )
        self.assertEqual(len(bare), 1)
        self.assertEqual(fields(bare[0])[staged.EVALUATION_FOUND_FIELD], 3)

    def test_evidence_no_key_signed_says_so(self) -> None:
        self.assertEqual(fields(drift(signed=False)[0])[staged.EVIDENCE_SIGNED_FIELD], staged.NO)

    def test_an_engine_that_was_not_evaluated_is_one_record_with_the_reason(self) -> None:
        record = staged.unevaluated(staged.ENGINE_DRIFT, staged.REASON_NO_DRIFT)
        self.assertEqual(record["id"], staged.evaluation_id(staged.ENGINE_DRIFT))
        self.assertEqual(
            fields(record),
            {
                staged.EVALUATION_ENGINE_FIELD: staged.ENGINE_DRIFT,
                staged.EVALUATION_STATUS_FIELD: staged.NOT_EVALUATED,
                staged.EVALUATION_REASON_FIELD: staged.REASON_NO_DRIFT,
            },
        )

    def test_the_records_are_cleansed_as_any_record_of_the_source_is(self) -> None:
        found = [*policy(), *drift()]
        batch = prepare_batch(staged.SOURCE, RUN_ID, found, RUN_STARTED)
        try:
            self.assertEqual(list(batch.quarantine), [])
            clean = list(batch.clean)
        finally:
            batch.close()
        self.assertEqual(
            sorted(row["source_record_id"] for row in clean), sorted(r["id"] for r in found)
        )
        types = {row["entity_type"] for row in clean}
        self.assertEqual(types, {"architecture evaluation", "architecture finding"})
        # No finding is given an application key by its text.
        self.assertEqual({row.get("dog_tag_apm") for row in clean}, {None})

    def test_the_categories_are_the_ones_the_evidence_is_written_under(self) -> None:
        self.assertEqual(staged.POLICY_EVIDENCE_CATEGORY, POLICY_CATEGORY)
        self.assertEqual(staged.DRIFT_EVIDENCE_CATEGORY, DRIFT_CATEGORY)
        self.assertEqual(staged.SOURCE, "ArchitectureAsCode")


class TestTheComparisonAsItIsMade(unittest.TestCase):
    """The report the drift comparison writes, staged as the run stages it."""

    MACHINE = records.WEB

    def report(self, bound_to: Dict[str, Tuple[str, str]]) -> Dict[str, Any]:
        """The report of a design of two nodes against an inventory of Azure
        that holds one machine, bound or not."""
        nodes = [
            {
                "id": element_id,
                "name": element_id,
                "type": "Host",
                "c4Level": "InfrastructureNode",
                "parentId": "prod",
                "runtime": {"provider": provider, "resourceId": resource_id},
            }
            for element_id, (provider, resource_id) in bound_to.items()
        ]
        root = {"id": "prod", "name": "Prod", "type": "Env", "c4Level": "DeploymentNode"}
        connector = ArchitectureAsCodeConnector("unused.json", "ws", today=RUN_STARTED.date())
        parsed = connector.parse_manifest({"schemaVersion": 2, "components": [root, *nodes]})
        machine = ResourceNode(
            id="azure-pay-web",
            name="pay-web",
            depth=2,
            source="Azure",
            resource_type="Microsoft.Compute/virtualMachines",
            extra_fields={"azure_id": self.MACHINE.lower()},
        )
        return detect_drift(parsed, {"azure": [asdict(machine)]}, RUN_STARTED).to_dict()

    def held(self, today: Dict[str, Tuple[str, str]], report: Dict[str, Any]) -> List[Any]:
        bound = {records.record(element_id): held for element_id, held in today.items()}
        evidence = records.evidence(report, records.DRIFT_EVIDENCE, records.DRIFT_DIGEST)
        self.assertTrue(staged.states_bindings(evidence))
        return staged.drift_records(evidence, bound)

    def said(self, found: List[Any]) -> List[Tuple[Any, Any, Any, bool]]:
        return [
            (
                fields(r)[staged.KIND_FIELD],
                fields(r).get(staged.ELEMENT_FIELD),
                fields(r)[staged.DETAIL_FIELD],
                staged.OTHER_BINDING_FIELD in fields(r),
            )
            for r in found[1:]
        ]

    def test_a_binding_that_agrees_leaves_no_finding(self) -> None:
        bound = {"web": ("azure", self.MACHINE)}
        found = self.held(bound, self.report(bound))
        self.assertEqual(self.said(found), [])
        self.assertEqual(
            fields(found[0])[staged.EVALUATION_SCOPE_FIELD],
            "Providers compared: azure; 1 of 1 bindings of the design compared",
        )

    def test_a_provider_without_inventory_is_said_once(self) -> None:
        bound = {"web": ("azure", self.MACHINE), "queue": ("aws", "orders-queue")}
        found = self.held(bound, self.report(bound))
        self.assertEqual(
            self.said(found), [(staged.KIND_NOT_COMPARED, "queue", records.NO_AWS, False)]
        )
        self.assertEqual(fields(found[0])[staged.EVALUATION_FOUND_FIELD], 1)

    def test_a_binding_added_or_changed_since_is_not_compared(self) -> None:
        before = {"web": ("azure", self.MACHINE)}
        moved = {"web": ("azure", records.STORE)}
        added = {**before, "queue": ("aws", "orders-queue")}
        for today, kept, compared in (
            (moved, ("web", staged.NOT_COMPARED_BINDING), "0 of 1"),
            (added, ("queue", staged.NOT_COMPARED_PROVIDER.format(provider="aws")), "1 of 2"),
        ):
            with self.subTest(today=today):
                found = self.held(today, self.report(before))
                self.assertEqual(self.said(found), [(staged.KIND_NOT_COMPARED, *kept, False)])
                evaluation = fields(found[0])
                self.assertIn(
                    f"; {compared} bindings of the design compared",
                    evaluation[staged.EVALUATION_SCOPE_FIELD],
                )
                # What the comparison left out is no finding its envelope holds.
                self.assertEqual(evaluation[staged.EVALUATION_FOUND_FIELD], 0)
                self.assertEqual(evaluation[staged.EVALUATION_LISTED_FIELD], 0)

    def test_a_binding_left_out_then_and_changed_since_is_said_of_both(self) -> None:
        queue = "orders-queue"
        found = self.held({"queue": ("aws", f"{queue}-2")}, self.report({"queue": ("aws", queue)}))
        self.assertEqual(
            [
                (fields(r).get(staged.RESOURCE_FIELD), other)
                for r, (kind, *_, other) in zip(found[1:], self.said(found), strict=True)
                if kind == staged.KIND_NOT_COMPARED
            ],
            [(queue, True), (f"{queue}-2", False)],
        )

    def test_the_case_of_an_id_makes_no_other_binding(self) -> None:
        found = self.held(
            {"web": ("Azure", self.MACHINE.upper())},
            self.report({"web": ("azure", self.MACHINE.lower())}),
        )
        self.assertEqual(self.said(found), [])

    def test_a_phantom_of_a_binding_that_changed_is_of_another_binding(self) -> None:
        gone = {"web": ("azure", records.GONE)}
        found = self.held({"web": ("azure", self.MACHINE)}, self.report(gone))
        self.assertEqual(
            [(kind, element, other) for kind, element, _, other in self.said(found)],
            [
                (staged.KIND_PHANTOM, "web", True),
                # The machine no element was bound to then is bound now.
                (staged.KIND_SHADOW, None, True),
                (staged.KIND_NOT_COMPARED, "web", False),
            ],
        )

    def test_a_resource_is_claimed_by_each_id_its_binding_gives_it(self) -> None:
        arn = f"arn:aws:lambda:eu-west-1:{records.hosting.ACCOUNT}:function:orders"
        topic = "projects/demo/topics/orders"
        for provider, bound_id, shown, claimed in (
            ("aws", arn, "orders", True),
            # The same ID of another provider is another resource.
            ("oci", "orders", "orders", False),
            ("aws", arn, arn, True),
            ("aws", "orders", arn, True),
            ("aws", "orders", f"{arn}-2", False),
            ("gcp", topic, f"//pubsub.googleapis.com/{topic}", True),
            ("gcp", topic, f"//pubsub.googleapis.com/{topic}-2", False),
            ("azure", "orders", "orders", True),
        ):
            with self.subTest(provider=provider, bound=bound_id, shown=shown):
                of = "aws" if provider == "oci" else provider
                content = {
                    **records.clean_drift({}),
                    "shadow": [{"provider": of, "resourceId": shown}],
                }
                (shadow, _) = drift(content, bound={records.record("fn"): (provider, bound_id)})[1:]
                self.assertEqual(staged.OTHER_BINDING_FIELD in fields(shadow), claimed)

    def test_every_binding_left_out_is_listed_past_the_bound_of_a_kind(self) -> None:
        many = staged.MAX_FINDINGS_OF_A_KIND + 3
        bound = {records.record(f"e{n}"): ("aws", f"q-{n}") for n in range(many)}
        for listed in (0, many):
            with self.subTest(listed=listed):
                left_out = [
                    {**entry, "reason": records.NO_AWS}
                    for entry in records.all_compared(bound)[:listed]
                ]
                content = {**records.clean_drift({}), "notEvaluated": left_out}
                found = of_kind(drift(content, bound=bound), staged.KIND_NOT_COMPARED)
                self.assertEqual(len({fields(r)[staged.ELEMENT_FIELD] for r in found}), many)
                self.assertEqual(len(found), many)


class Shelf:
    """A store of evidence held in memory, dated by the test."""

    def __init__(self) -> None:
        self.held: Dict[str, str] = {}
        self.unreadable: List[str] = []

    def put(
        self,
        category: str,
        content: Dict[str, Any],
        written: datetime,
        key: Optional[str] = KEY,
        under: Optional[str] = None,
    ) -> str:
        envelope = build_envelope(category, staged.SOURCE, content, written, key)
        name = f"{written.strftime('%Y%m%dT%H%M%S%fZ')}_{envelope['sha256'][:12]}.json"
        path = f"/evidence/{under or category}/{name}"
        self.held[path] = json.dumps(envelope)
        return path

    def read_evidence(self, path: str) -> str:
        if path in self.unreadable:
            raise IntegrationError("Evidence file is too large to read.")
        return self.held[path]

    def latest_evidence(self, category: str) -> Optional[str]:
        found = [path for path in self.held if path.startswith(f"/evidence/{category}/")]
        return max(found) if found else None


def statuses(found: List[Any]) -> Dict[str, Any]:
    """What each engine's record of its evaluation says: evaluated, or why not."""
    said: Dict[str, Any] = {}
    for record in found:
        held = fields(record)
        if staged.EVALUATION_ENGINE_FIELD in held:
            said[held[staged.EVALUATION_ENGINE_FIELD]] = held.get(
                staged.EVALUATION_REASON_FIELD, held[staged.EVALUATION_STATUS_FIELD]
            )
    return said


class TestTheStager(unittest.TestCase):
    def setUp(self) -> None:
        self.shelf = Shelf()
        self.audit = MagicMock()
        self.written = RUN_STARTED - timedelta(minutes=30)
        self.policy = self.shelf.put(POLICY_CATEGORY, records.policy_content(), self.written)
        self.drift = self.shelf.put(
            DRIFT_CATEGORY, records.drift_content(), RUN_STARTED - timedelta(hours=8)
        )

    def staged(
        self, key: Optional[str] = KEY, path: object = None, evaluated: bool = True
    ) -> List[Any]:
        return stager(self.shelf, key, self.audit).records(
            evaluated, self.policy if path is None else path, RUN_ID, BOUND
        )

    def test_what_is_staged_is_what_was_signed_and_names_its_envelope(self) -> None:
        found = self.staged()
        self.assertEqual(
            statuses(found),
            {staged.ENGINE_POLICY: staged.EVALUATED, staged.ENGINE_DRIFT: staged.EVALUATED},
        )
        self.assertEqual(len(found), 2 + 16)
        envelope = json.loads(self.shelf.held[self.policy])
        evaluation = fields(found[0])
        self.assertEqual(evaluation[staged.EVIDENCE_DIGEST_FIELD], envelope["sha256"])
        self.assertEqual(
            evaluation[staged.EVIDENCE_ID_FIELD], os.path.basename(self.policy)[: -len(".json")]
        )
        self.assertEqual(evaluation[staged.EVIDENCE_SIGNED_FIELD], staged.YES)
        self.assertEqual(evaluation[staged.EVALUATED_AT_FIELD], self.written.isoformat())

    def test_the_evidence_is_left_as_it_was_written(self) -> None:
        before = dict(self.shelf.held)
        self.staged()
        self.assertEqual(self.shelf.held, before)
        for text in self.shelf.held.values():
            envelope = json.loads(text)
            verify_envelope(envelope, KEY, envelope["category"])

    def test_evidence_that_was_changed_is_not_staged(self) -> None:
        envelope = json.loads(self.shelf.held[self.drift])
        envelope["content"]["shadow"] = []
        self.shelf.held[self.drift] = json.dumps(envelope)
        with self.assertLogs(LOG, "WARNING") as logged:
            found = self.staged()
        self.assertEqual(statuses(found)[staged.ENGINE_DRIFT], staged.REASON_NOT_VERIFIED)
        self.assertEqual(statuses(found)[staged.ENGINE_POLICY], staged.EVALUATED)
        self.assertEqual(
            [r for r in found if fields(r).get(staged.ENGINE_FIELD) == staged.ENGINE_DRIFT], []
        )
        self.assertIn("could not be read back", logged.output[0])
        # Evidence that does not verify may have been changed: it is audited.
        self.audit.log.assert_called_once_with(
            "canonical.findings.unverified",
            run_id=RUN_ID,
            category=DRIFT_CATEGORY,
            reason="EvidenceError",
        )

    def test_evidence_that_verifies_is_not_audited(self) -> None:
        self.staged()
        self.audit.log.assert_not_called()

    def test_evidence_signed_with_another_key_is_not_staged(self) -> None:
        with self.assertLogs(LOG, "WARNING"):
            found = self.staged(key="another-invented-key")
        self.assertEqual(
            statuses(found),
            {
                staged.ENGINE_POLICY: staged.REASON_NOT_VERIFIED,
                staged.ENGINE_DRIFT: staged.REASON_NOT_VERIFIED,
            },
        )
        self.assertEqual(len(found), 2)
        self.assertEqual(
            [
                (call.args, call.kwargs["category"], call.kwargs["run_id"])
                for call in self.audit.log.call_args_list
            ],
            [
                (("canonical.findings.unverified",), category, RUN_ID)
                for category in (POLICY_CATEGORY, DRIFT_CATEGORY)
            ],
        )

    def test_evidence_of_another_category_is_not_staged_as_drift(self) -> None:
        shelf = Shelf()
        shelf.put(POLICY_CATEGORY, records.policy_content(), self.written, under=DRIFT_CATEGORY)
        with self.assertLogs(LOG, "WARNING"):
            found = stager(shelf, KEY).records(False, None, RUN_ID, BOUND)
        self.assertEqual(statuses(found)[staged.ENGINE_DRIFT], staged.REASON_NOT_VERIFIED)

    def test_evidence_that_is_no_envelope_or_cannot_be_read_is_not_staged(self) -> None:
        for text in ("not json", "[]", '{"content": 1}'):
            with self.subTest(text=text):
                self.shelf.held[self.policy] = text
                with self.assertLogs(LOG, "WARNING"):
                    found = self.staged()
                self.assertEqual(statuses(found)[staged.ENGINE_POLICY], staged.REASON_NOT_VERIFIED)
        self.shelf.unreadable.append(self.drift)
        with self.assertLogs(LOG, "WARNING"):
            found = self.staged()
        self.assertEqual(statuses(found)[staged.ENGINE_DRIFT], staged.REASON_NOT_VERIFIED)

    def test_a_store_that_answers_no_text_is_not_staged(self) -> None:
        self.shelf.held[self.policy] = cast(str, None)
        with self.assertLogs(LOG, "WARNING"):
            found = self.staged()
        self.assertEqual(statuses(found)[staged.ENGINE_POLICY], staged.REASON_NOT_VERIFIED)

    def test_without_a_key_the_digest_is_verified_and_the_record_says_unsigned(self) -> None:
        shelf = Shelf()
        path = shelf.put(POLICY_CATEGORY, records.policy_content(), self.written, key=None)
        found = stager(shelf, "").records(True, path, RUN_ID, BOUND)
        self.assertEqual(statuses(found)[staged.ENGINE_POLICY], staged.EVALUATED)
        self.assertEqual(fields(found[0])[staged.EVIDENCE_SIGNED_FIELD], staged.NO)

    def test_a_run_that_evaluated_no_policy_says_so(self) -> None:
        found = self.staged(evaluated=False)
        self.assertEqual(statuses(found)[staged.ENGINE_POLICY], staged.REASON_NO_POLICY_REPORT)

    def test_evidence_that_could_not_be_written_says_so(self) -> None:
        for path in ("", object()):
            found = stager(self.shelf, KEY).records(True, path, RUN_ID, BOUND)
            self.assertEqual(statuses(found)[staged.ENGINE_POLICY], staged.REASON_NOT_SIGNED)

    def test_a_store_that_holds_no_comparison_says_so(self) -> None:
        shelf = Shelf()
        found = stager(shelf, KEY).records(False, None, RUN_ID, BOUND)
        self.assertEqual(statuses(found)[staged.ENGINE_DRIFT], staged.REASON_NO_DRIFT)

    def test_the_newest_comparison_is_the_one_staged(self) -> None:
        later: Dict[str, Any] = {
            **records.drift_content(),
            "generatedAt": "2026-11-01T02:00:00+00:00",
            "shadow": [],
        }
        self.shelf.put(DRIFT_CATEGORY, later, RUN_STARTED - timedelta(hours=4))
        found = self.staged()
        self.assertEqual(of_kind(found, staged.KIND_SHADOW), [])
        drift_evaluation = next(
            fields(r)
            for r in found
            if fields(r).get(staged.EVALUATION_ENGINE_FIELD) == staged.ENGINE_DRIFT
        )
        self.assertEqual(drift_evaluation[staged.EVALUATED_AT_FIELD], "2026-11-01T02:00:00+00:00")

    def test_a_comparison_older_than_the_limit_is_not_staged(self) -> None:
        limit = timedelta(days=staged.DRIFT_EVIDENCE_DAYS)
        for age, said in (
            (limit, staged.EVALUATED),
            (limit + timedelta(seconds=1), staged.REASON_OLD_DRIFT),
        ):
            with self.subTest(age=age):
                shelf = Shelf()
                made = RUN_STARTED - age
                shelf.put(
                    DRIFT_CATEGORY,
                    {**records.drift_content(), "generatedAt": made.isoformat()},
                    made,
                )
                found = stager(shelf, KEY).records(False, None, RUN_ID, BOUND)
                self.assertEqual(statuses(found)[staged.ENGINE_DRIFT], said)

    def test_a_comparison_dated_in_the_future_is_not_staged(self) -> None:
        # A comparison can be made while the run is under way, and two machines'
        # clocks differ by a little.
        apart = timedelta(minutes=staged.DRIFT_CLOCK_MINUTES)
        for ahead, said in (
            (apart, staged.EVALUATED),
            (apart + timedelta(seconds=1), staged.REASON_FUTURE_DRIFT),
            (timedelta(days=365 * 73), staged.REASON_FUTURE_DRIFT),
        ):
            with self.subTest(ahead=ahead):
                shelf = Shelf()
                made = RUN_STARTED + ahead
                shelf.put(
                    DRIFT_CATEGORY,
                    {**records.drift_content(), "generatedAt": made.isoformat()},
                    self.written,
                )
                found = stager(shelf, KEY).records(False, None, RUN_ID, BOUND)
                self.assertEqual(statuses(found)[staged.ENGINE_DRIFT], said)

    def test_a_comparison_that_states_no_bindings_is_not_staged(self) -> None:
        for held in ({}, {staged.BINDINGS_COMPARED_KEY: "all of them"}):
            with self.subTest(held=held):
                content = records.drift_content()
                del content[staged.BINDINGS_COMPARED_KEY]
                shelf = Shelf()
                shelf.put(DRIFT_CATEGORY, {**content, **held}, self.written)
                found = stager(shelf, KEY).records(False, None, RUN_ID, BOUND)
                self.assertEqual(statuses(found)[staged.ENGINE_DRIFT], staged.REASON_NO_BINDINGS)
                self.assertEqual(len(found), 2)

    def test_a_store_that_fails_for_one_engine_keeps_the_findings_of_the_other(self) -> None:
        read = self.shelf.read_evidence
        failing: List[str] = []

        def fails(path: str) -> str:
            if path in failing:
                raise OSError("the volume is not mounted")
            return read(path)

        self.shelf.read_evidence = fails  # type: ignore[method-assign]
        for unmounted, lost, kept in (
            (self.policy, staged.ENGINE_POLICY, staged.ENGINE_DRIFT),
            (self.drift, staged.ENGINE_DRIFT, staged.ENGINE_POLICY),
        ):
            with self.subTest(lost=lost):
                self.audit.reset_mock()
                failing[:] = [unmounted]
                with self.assertLogs(LOG, "ERROR") as logged:
                    found = self.staged()
                self.assertEqual(
                    statuses(found), {lost: staged.REASON_FAILED, kept: staged.EVALUATED}
                )
                self.assertEqual(of_engine(found, lost), [])
                self.assertTrue(of_engine(found, kept))
                self.assertIn(f"findings of the {lost} evaluation", logged.output[0])
                self.audit.log.assert_called_once_with(
                    "canonical.findings.failure", run_id=RUN_ID, engine=lost, reason="OSError"
                )

    def test_a_comparison_whose_time_cannot_be_read_is_not_staged(self) -> None:
        shelf = Shelf()
        shelf.put(
            DRIFT_CATEGORY, {**records.drift_content(), "generatedAt": "lately"}, self.written
        )
        found = stager(shelf, KEY).records(False, None, RUN_ID, BOUND)
        self.assertEqual(statuses(found)[staged.ENGINE_DRIFT], staged.REASON_OLD_DRIFT)

    def test_a_comparison_without_a_time_of_its_own_is_dated_by_its_envelope(self) -> None:
        content = records.drift_content()
        del content["generatedAt"]
        shelf = Shelf()
        shelf.put(DRIFT_CATEGORY, content, self.written)
        found = stager(shelf, KEY).records(False, None, RUN_ID, BOUND)
        self.assertEqual(statuses(found)[staged.ENGINE_DRIFT], staged.EVALUATED)


class TestTheStore(unittest.TestCase):
    def setUp(self) -> None:
        self.base = os.path.realpath(tempfile.mkdtemp(prefix="findings-store-"))
        self.addCleanup(shutil.rmtree, self.base, True)
        self.store = DatabricksStore(self.base, os.path.join(self.base, "state.json"))

    def keep(self, category: str, name: str, text: str = "{}") -> str:
        directory = os.path.join(self.base, "evidence", category)
        os.makedirs(directory, exist_ok=True)
        path = os.path.join(directory, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        return path

    def test_a_category_with_no_evidence_has_no_newest(self) -> None:
        self.assertIsNone(self.store.latest_evidence(DRIFT_CATEGORY))
        self.keep(POLICY_CATEGORY, "20261101T053000000000Z_0123456789ab.json")
        self.assertIsNone(self.store.latest_evidence(DRIFT_CATEGORY))

    def test_the_newest_is_the_one_written_last_whatever_its_digest(self) -> None:
        self.keep(DRIFT_CATEGORY, "20261030T220000000000Z_ffffffffffff.json")
        newest = self.keep(DRIFT_CATEGORY, "20261031T220000000000Z_000000000000.json")
        self.keep(DRIFT_CATEGORY, "20261029T220000000000Z_aaaaaaaaaaaa.json")
        self.assertEqual(self.store.latest_evidence(DRIFT_CATEGORY), newest)

    def test_a_file_that_is_named_as_no_evidence_is_passed_over(self) -> None:
        kept = self.keep(DRIFT_CATEGORY, "20261031T220000000000Z_000000000000.json")
        self.keep(DRIFT_CATEGORY, "99999999T999999999999Z_notes.json")
        self.keep(DRIFT_CATEGORY, "zz-notes.json")
        self.keep(DRIFT_CATEGORY, "20261101T220000000000Z_000000000000.txt")
        self.assertEqual(self.store.latest_evidence(DRIFT_CATEGORY), kept)

    def test_what_the_store_wrote_is_read_back_and_verifies(self) -> None:
        path = self.store.write_evidence(
            DRIFT_CATEGORY, staged.SOURCE, records.drift_content(), KEY
        )
        self.assertEqual(self.store.latest_evidence(DRIFT_CATEGORY), path)
        found = stager(self.store, KEY).records(False, None, None, BOUND)
        self.assertEqual(statuses(found)[staged.ENGINE_DRIFT], staged.EVALUATED)
        self.assertEqual(len(of_kind(found, staged.KIND_SHADOW)), 3)


class TestTheBatch(unittest.TestCase):
    def test_the_findings_follow_the_records_of_their_source_and_no_other(self) -> None:
        tree = [{"id": "a"}, {"id": "b"}]
        batches = with_findings(
            {staged.SOURCE: tree, "Azure": [{"id": "z"}]},
            {staged.SOURCE: [{"id": "f"}], "GitHub": [{"id": "lost"}]},
        )
        self.assertEqual(list(batches), [staged.SOURCE, "Azure"])
        self.assertEqual(list(batches[staged.SOURCE]), [{"id": "a"}, {"id": "b"}, {"id": "f"}])
        self.assertEqual(len(batches[staged.SOURCE]), 3)
        self.assertIn({"id": "f"}, batches[staged.SOURCE])
        self.assertNotIn({"id": "lost"}, batches[staged.SOURCE])
        self.assertEqual(batches["Azure"], [{"id": "z"}])
        # The records of the tree are read where they are and not copied.
        self.assertEqual(tree, [{"id": "a"}, {"id": "b"}])

    def test_a_source_with_no_finding_keeps_its_own_collection(self) -> None:
        tree: List[Any] = [{"id": "a"}]
        self.assertIs(with_findings({staged.SOURCE: tree}, {})[staged.SOURCE], tree)
        self.assertIs(
            with_findings({staged.SOURCE: tree}, {staged.SOURCE: []})[staged.SOURCE], tree
        )

    def test_two_collections_are_read_as_one_twice_over(self) -> None:
        both = Appended([1, 2], (3,))
        self.assertEqual((list(both), list(both), len(both)), ([1, 2, 3], [1, 2, 3], 3))
        self.assertTrue(2 in both and 3 in both and 4 not in both)


class Stated:
    """A source that evaluated the policies as it read, under the name given,
    and read the bindings of the design of ``_findings_records``."""

    def __init__(self, name: str, content: Optional[Dict[str, Any]]) -> None:
        self.source_name = name
        self.last_parsed: Any = None
        self.last_patterns: Any = None
        self.last_runtime_links = [
            (
                ResourceNode(id=record_id, name=record_id, depth=1, source=name),
                RuntimeBinding(provider, resource_id),
            )
            for record_id, (provider, resource_id) in BOUND.items()
        ]
        self.last_policy_report: Any = None
        if content is not None:
            self.last_policy_report = MagicMock()
            self.last_policy_report.to_dict.return_value = content
        self.last_risk_summary: Any = None
        self.last_risk_violations: Any = None


class TestTheHandOff(ConfigSandbox):
    """The run signs the policy results as it always did, and keeps the
    findings for the canonical model only where there is one."""

    def setUp(self) -> None:
        super().setUp()
        Config.HMAC_SALT_KEY = KEY
        self.manager = bare_manager()
        self.manager.state.run_id = RUN_ID
        self.manager.state.canonical = MagicMock()
        self.shelf = Shelf()
        self.shelf.put(DRIFT_CATEGORY, records.drift_content(), RUN_STARTED - timedelta(hours=8))
        store = self.manager.state.store
        as_mock(store.write_evidence).side_effect = self.write
        as_mock(store.read_evidence).side_effect = self.shelf.read_evidence
        as_mock(store.latest_evidence).side_effect = self.shelf.latest_evidence

    def write(self, category: str, source: str, content: Dict[str, Any], signing_key: str) -> str:
        return self.shelf.put(category, content, RUN_STARTED, signing_key)

    def record(self, name: str = staged.SOURCE, evaluated: bool = True) -> Dict[str, List[Any]]:
        content = {"passed": False, **records.policy_content()} if evaluated else None
        connector: Any = Stated(name, content)
        self.manager.handoff.record_policy_evidence(connector)
        return self.manager.state.canonical_findings

    def test_the_findings_of_both_engines_are_kept_for_the_batch_of_the_designs(self) -> None:
        kept = self.record()
        self.assertEqual(list(kept), [staged.SOURCE])
        engines = collections.Counter(
            fields(r)[staged.ENGINE_FIELD]
            for r in kept[staged.SOURCE]
            if r["resource_type"] == staged.FINDING_TYPE
        )
        self.assertEqual(set(engines), set(staged.ENGINES))
        self.assertEqual(
            [fields(r)[staged.EVALUATION_STATUS_FIELD] for r in evaluations(kept[staged.SOURCE])],
            [staged.EVALUATED, staged.EVALUATED],
        )
        # The comparison is held against the bindings the source has read.
        (compared,) = [
            fields(r)[staged.EVALUATION_SCOPE_FIELD]
            for r in evaluations(kept[staged.SOURCE])
            if fields(r)[staged.EVALUATION_ENGINE_FIELD] == staged.ENGINE_DRIFT
        ]
        self.assertTrue(compared.endswith("; 2 of 3 bindings of the design compared"), compared)
        # What was signed is what was always signed: one envelope, of the policies.
        (call,) = as_mock(self.manager.state.store.write_evidence).call_args_list
        self.assertEqual(call.args[:2], (POLICY_CATEGORY, staged.SOURCE))
        self.assertEqual(
            call.args[2], {"runId": RUN_ID, "passed": False, **records.policy_content()}
        )

    def test_the_records_reach_the_batch_and_never_the_tree(self) -> None:
        self.record()
        tree = list(records.design())
        declared = len(tree)
        self.manager.state.canonical_records = {staged.SOURCE: tree}
        batches = self.manager.handoff._canonical_batches()  # pyright: ignore[reportPrivateUsage]
        kept = self.manager.state.canonical_findings[staged.SOURCE]
        self.assertEqual(list(batches[staged.SOURCE])[len(tree) :], kept)
        self.assertEqual(self.manager.state.canonical_records[staged.SOURCE], tree)
        self.assertEqual(len(tree), declared)

    def test_without_a_canonical_model_nothing_is_kept_and_nothing_is_read_back(self) -> None:
        self.manager.state.canonical = None
        self.assertEqual(self.record(), {})
        as_mock(self.manager.state.store.write_evidence).assert_called_once()
        as_mock(self.manager.state.store.read_evidence).assert_not_called()
        as_mock(self.manager.state.store.latest_evidence).assert_not_called()

    def test_the_policy_results_of_another_source_are_signed_and_not_staged(self) -> None:
        self.assertEqual(self.record("Lucidchart"), {})
        as_mock(self.manager.state.store.write_evidence).assert_called_once()
        as_mock(self.manager.state.store.read_evidence).assert_not_called()

    def test_a_run_that_evaluated_no_policy_says_so_and_still_stages_the_drift(self) -> None:
        kept = self.record(evaluated=False)[staged.SOURCE]
        as_mock(self.manager.state.store.write_evidence).assert_not_called()
        said = {
            fields(r)[staged.EVALUATION_ENGINE_FIELD]: (
                fields(r)[staged.EVALUATION_STATUS_FIELD],
                fields(r).get(staged.EVALUATION_REASON_FIELD),
            )
            for r in evaluations(kept)
        }
        self.assertEqual(
            said,
            {
                staged.ENGINE_POLICY: (staged.NOT_EVALUATED, staged.REASON_NO_POLICY_REPORT),
                staged.ENGINE_DRIFT: (staged.EVALUATED, None),
            },
        )

    def test_evidence_that_could_not_be_written_is_not_staged_as_if_it_were(self) -> None:
        as_mock(self.manager.state.store.write_evidence).side_effect = OSError("disk full")
        kept = self.record()[staged.SOURCE]
        (policy_row,) = [
            r
            for r in evaluations(kept)
            if fields(r)[staged.EVALUATION_ENGINE_FIELD] == staged.ENGINE_POLICY
        ]
        self.assertEqual(
            (
                fields(policy_row)[staged.EVALUATION_STATUS_FIELD],
                fields(policy_row)[staged.EVALUATION_REASON_FIELD],
            ),
            (staged.NOT_EVALUATED, staged.REASON_NOT_SIGNED),
        )
        self.assertEqual(of_engine(kept, staged.ENGINE_POLICY), [])

    def test_a_failure_to_stage_is_audited_and_never_fails_the_run(self) -> None:
        as_mock(self.manager.state.store.latest_evidence).side_effect = RuntimeError("no volume")
        with self.assertLogs("test.SyncManager", level="ERROR") as logged:
            kept = self.record()[staged.SOURCE]
        self.assertIn("Could not stage the findings of the drift evaluation", logged.output[0])
        event = as_mock(self.manager.state.audit.log).call_args_list[-1]
        self.assertEqual(event.args, ("canonical.findings.failure",))
        self.assertEqual(
            event.kwargs, {"run_id": RUN_ID, "engine": "drift", "reason": "RuntimeError"}
        )
        self.assertEqual(
            statuses(kept),
            {staged.ENGINE_POLICY: staged.EVALUATED, staged.ENGINE_DRIFT: staged.REASON_FAILED},
        )
        # The envelope of the policies was written all the same.
        as_mock(self.manager.state.store.write_evidence).assert_called_once()

    def test_the_findings_of_a_run_are_not_those_of_the_next(self) -> None:
        self.record()
        self.manager._release_run_data()  # pyright: ignore[reportPrivateUsage]
        self.assertEqual(self.manager.state.canonical_findings, {})


def evaluations(found: List[Any]) -> List[Any]:
    return [r for r in found if r["resource_type"] == staged.EVALUATION_TYPE]


def of_engine(found: List[Any], engine: str) -> List[Any]:
    return [
        r
        for r in found
        if r["resource_type"] == staged.FINDING_TYPE and fields(r)[staged.ENGINE_FIELD] == engine
    ]


if __name__ == "__main__":
    unittest.main()
