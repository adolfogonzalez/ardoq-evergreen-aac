"""Reads over the published read model, and the synchronous manifest checks (ADR 0011)."""

import json
import threading
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from unittest.mock import patch

from _api_support import INTEL, OPERATE, READ, ApiTestCase, auth, drain

from ardoq_sync.api.service.handlers import JOB_SYNC_RUN
from ardoq_sync.api.service.records import served_evidence
from ardoq_sync.api.service.workspaces import WorkspacePolicy
from ardoq_sync.intel.exposure_check import find_exposures, load_snapshot
from ardoq_sync.store.evidence import build_envelope, verify_envelope

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
MANIFEST_V2 = EXAMPLES / "architecture-as-code" / "manifest-v2.json"
SNAPSHOT = EXAMPLES / "threat-intel" / "example-snapshot.json"
WS = "ws-architecture"
NOW = datetime.now(timezone.utc)


def _recording_thread(
    verify: Callable[..., Dict[str, Any]],
) -> Tuple[Callable[..., Dict[str, Any]], List[threading.Thread]]:
    threads: List[threading.Thread] = []

    def recording(*args: Any, **kwargs: Any) -> Dict[str, Any]:
        threads.append(threading.current_thread())
        return verify(*args, **kwargs)

    return recording, threads


class RecordsTestCase(ApiTestCase):
    async def get(self, path: str, scope: str = READ, **params: Any):
        return await self.client.get(path, headers=auth(scope), params=params)

    async def post(
        self, path: str, body: Optional[Dict[str, Any]], scope: str = READ, key: str = "k-1"
    ):
        return await self.client.post(path, headers=auth(scope, key=key), json=body)


class TestAiDataQualityExceptions(RecordsTestCase):
    async def test_the_collection_filters_by_an_ai_governance_code(self) -> None:
        path = "/api/v1/data-quality-exceptions"
        page = await self.get(path, **{"anomaly_code[eq]": "SHADOW_AI_RESOURCE"})
        self.assertEqual(page.status_code, 200)
        rows: List[Dict[str, Any]] = page.json()["data"]
        self.assertEqual([row["anomaly_code"] for row in rows], ["SHADOW_AI_RESOURCE"])
        self.assertEqual(rows[0]["dama_dimension"], "accuracy")
        self.assertEqual(rows[0]["severity"], "HIGH")
        self.assertNotIn("arn:", json.dumps(rows[0]))
        several = await self.get(
            path, **{"anomaly_code[in]": "UNAPPROVED_AI_IN_PROD,RESTRICTED_DATA_TO_EXTERNAL_AI"}
        )
        self.assertEqual(several.json()["data"], [])


class TestExposureAndAssetExceptions(RecordsTestCase):
    """The findings of ADR 0032: the two of Vulnerability Response say that an
    entity has an exploitable weakness, so they are read only with intel.read."""

    PATH = "/api/v1/data-quality-exceptions"
    VR_CODES = ("OVERDUE_CRITICAL_VULNERABILITY", "EXPIRED_VULNERABILITY_DEFERRAL")

    async def codes(self, *scopes: str, **params: str) -> List[str]:
        page = await self.client.get(
            self.PATH, headers=auth(*scopes), params={"limit": "200", **params}
        )
        self.assertEqual(page.status_code, 200, page.text)
        return [row["anomaly_code"] for row in page.json()["data"]]

    def test_the_api_names_the_codes_the_model_reports(self) -> None:
        # The API may not import the canonical package, so it keeps its own copy.
        from ardoq_sync.api.service import quality
        from ardoq_sync.canonical import exposure_and_assets

        self.assertEqual(quality.VR_ANOMALY_CODES, exposure_and_assets.VR_ANOMALY_CODES)
        self.assertEqual(quality.VR_ANOMALY_CODES, self.VR_CODES)

    async def test_the_vulnerability_findings_are_left_out_without_intel_read(self) -> None:
        without = await self.codes(READ)
        self.assertIn("UNLICENSED_SOFTWARE_EXPOSURE", without)
        self.assertFalse(set(without) & set(self.VR_CODES))
        allowed = await self.codes(READ, INTEL)
        self.assertEqual(sorted(set(allowed) - set(without)), sorted(self.VR_CODES))
        # A filter that does not name a code cannot reach them either.
        for params in (
            {"anomaly_code[prefix]": "OVERDUE"},
            {"anomaly_code[contains]": "VULNERAB"},
            {"anomaly_code[nin]": "MALFORMED_DOG_TAG,EOL_ASSET_IN_PROD"},
            {"anomaly_code[ne]": "MALFORMED_DOG_TAG"},
            {"severity[eq]": "HIGH"},
        ):
            with self.subTest(params=params):
                self.assertFalse(set(await self.codes(READ, **params)) & set(self.VR_CODES))
        self.assertEqual(
            await self.codes(READ, INTEL, **{"anomaly_code[prefix]": "OVERDUE"}),
            ["OVERDUE_CRITICAL_VULNERABILITY"],
        )

    async def test_a_vulnerability_code_asked_for_by_name_is_refused_without_the_scope(
        self,
    ) -> None:
        for params in (
            {"anomaly_code[eq]": "OVERDUE_CRITICAL_VULNERABILITY"},
            {"anomaly_code[in]": "EOL_ASSET_IN_PROD,EXPIRED_VULNERABILITY_DEFERRAL"},
            # However the name is typed: the refusal says which scope is missing.
            {"anomaly_code[eq]": " overdue_critical_vulnerability "},
        ):
            with self.subTest(params=params):
                with self.assertLogs("ardoq_sync.audit", "INFO") as logs:
                    refused = await self.client.get(self.PATH, headers=auth(READ), params=params)
                self.assertEqual(refused.status_code, 403)
                self.assertEqual(refused.json()["detail"], "Requires scope: intel.read.")
                self.assertIn("insufficient_scope", refused.headers["www-authenticate"])
                events = [json.loads(r.getMessage())["event"] for r in logs.records]
                self.assertIn("api.authorization.denied", events)
                allowed = await self.client.get(self.PATH, headers=auth(READ, INTEL), params=params)
                self.assertEqual(allowed.status_code, 200)

    async def test_an_asset_finding_is_filtered_under_sync_read(self) -> None:
        found = await self.codes(READ, **{"anomaly_code[eq]": "UNLICENSED_SOFTWARE_EXPOSURE"})
        self.assertEqual(found, ["UNLICENSED_SOFTWARE_EXPOSURE"])


class TestBackups(RecordsTestCase):
    async def test_lists_pages_filters_and_gets(self):
        page = await self.get(f"/api/v1/workspaces/{WS}/backups", limit="2")
        self.assertEqual(page.status_code, 200)
        body = page.json()
        self.assertEqual([b["kind"] for b in body["data"]], ["delta", "delta"])
        self.assertTrue(body["pagination"]["has_more"])
        rest = await self.get(
            f"/api/v1/workspaces/{WS}/backups", cursor=body["pagination"]["next_cursor"]
        )
        full = rest.json()["data"][0]
        self.assertEqual((full["kind"], full["workspace_id"]), ("full", WS))
        fulls = await self.get(f"/api/v1/workspaces/{WS}/backups", **{"kind[eq]": "full"})
        self.assertEqual([b["id"] for b in fulls.json()["data"]], [full["id"]])
        one = await self.get(f"/api/v1/workspaces/{WS}/backups/{full['id']}")
        self.assertEqual(one.json()["data"]["component_count"], 240)

    async def test_unknown_workspaces_and_backups_are_404(self):
        self.container.workspaces = WorkspacePolicy.from_ids([], [])
        self.assertEqual((await self.get(f"/api/v1/workspaces/{WS}/backups")).status_code, 404)
        self.container.workspaces = WorkspacePolicy.seeded()
        missing = await self.get(f"/api/v1/workspaces/{WS}/backups/nope")
        self.assertEqual(missing.status_code, 404)


class TestSyncRuns(RecordsTestCase):
    async def test_what_a_run_was_asked_for_is_shown_to_its_requester_and_operators(self):
        accepted = await self.post("/api/v1/sync-runs", {"source_ids": ["azure"]}, scope=OPERATE)
        job_id = accepted.json()["data"]["id"]
        await drain(self.container.worker)
        path = f"/api/v1/sync-runs/{job_id}"
        own = (await self.get(path)).json()["data"]
        self.assertEqual(own["source_ids"], ["azure"])
        other = await self.client.get(path, headers=auth(READ, subject="someone-else"))
        self.assertEqual(other.status_code, 200)
        # Only the sources whose results the run published, none yet here.
        self.assertEqual(other.json()["data"]["source_ids"], [])
        self.assertEqual(other.json()["data"]["status"], own["status"])
        operator = await self.client.get(path, headers=auth(READ, OPERATE, subject="on-call"))
        self.assertEqual(operator.json()["data"]["source_ids"], ["azure"])

    async def test_a_requested_run_reports_its_published_counts(self):
        accepted = await self.post(
            "/api/v1/sync-runs", {"source_ids": ["azure", "aws"]}, scope=OPERATE
        )
        job_id = accepted.json()["data"]["id"]
        await drain(self.container.worker)
        pending = (await self.get(f"/api/v1/sync-runs/{job_id}")).json()["data"]
        self.assertEqual(
            (pending["status"], pending["source_ids"]), ("completed", ["azure", "aws"])
        )
        self.assertNotIn("counts", pending)
        self.assertEqual(pending["job"], f"/api/v1/jobs/{job_id}")

        self.container.data = replace(
            self.container.data,
            run_result_rows=[
                {
                    "run_id": "r1",
                    "request_id": job_id,
                    "source_id": "Azure",
                    "extracted": 10,
                    "upserts": 3,
                    "deletes": 1,
                    "stale": 2,
                    "breaker_tripped": False,
                    "published_at": NOW,
                },
                {
                    "run_id": "r1",
                    "request_id": job_id,
                    "source_id": "AWS",
                    "extracted": 5,
                    "upserts": 0,
                    "deletes": 0,
                    "stale": 0,
                    "breaker_tripped": True,
                    "published_at": NOW,
                },
            ],
        )
        run = (await self.get(f"/api/v1/sync-runs/{job_id}")).json()["data"]
        self.assertEqual(run["counts"], {"extracted": 15, "upserts": 3, "deletes": 1, "stale": 2})
        self.assertEqual(run["circuit_breaker_tripped"], ["aws"])

    async def test_a_default_run_reports_the_sources_that_ran(self):
        accepted = await self.post("/api/v1/sync-runs", {}, scope=OPERATE)
        job_id = accepted.json()["data"]["id"]
        await drain(self.container.worker)
        self.container.data = replace(
            self.container.data,
            run_result_rows=[
                {
                    "run_id": "r1",
                    "request_id": job_id,
                    "source_id": source,
                    "extracted": 1,
                    "upserts": 0,
                    "deletes": 0,
                    "stale": 0,
                    "breaker_tripped": False,
                    "published_at": NOW,
                }
                for source in ("GitHub", "Azure")
            ],
        )
        run = (await self.get(f"/api/v1/sync-runs/{job_id}")).json()["data"]
        self.assertEqual(run["source_ids"], ["azure", "github"])

    async def test_other_jobs_and_unknown_ids_are_404(self):
        purge = await self.container.jobs.create("workspace_purge", {"workspace_id": WS}, "u")
        for job_id in (purge.id, "job_" + "f" * 32):
            with self.subTest(job_id):
                self.assertEqual((await self.get(f"/api/v1/sync-runs/{job_id}")).status_code, 404)


class TestEvidence(RecordsTestCase):
    async def test_list_get_content_and_verify(self):
        self.assertEqual((await self.get("/api/v1/evidence")).status_code, 403)
        listed = (await self.get("/api/v1/evidence", INTEL)).json()["data"]
        # Four of the sync's own and one for each seeded rotation (ADR 0033).
        self.assertEqual(len(listed), 6)
        newest = listed[0]
        self.assertEqual(newest["category"], "architecture_drift")
        self.assertEqual(newest["links"]["content"], f"/api/v1/evidence/{newest['id']}/content")
        recent = await self.get(
            "/api/v1/evidence",
            INTEL,
            **{"created_at[gte]": (NOW - timedelta(minutes=90)).isoformat()},
        )
        self.assertEqual([e["id"] for e in recent.json()["data"]], [newest["id"]])

        one = (await self.get(f"/api/v1/evidence/{newest['id']}", INTEL)).json()["data"]
        self.assertEqual(one["sha256"], newest["sha256"])
        content = await self.get(f"/api/v1/evidence/{newest['id']}/content", INTEL)
        stored = next(
            text
            for record, text in self.container.data.evidence_records
            if record["id"] == newest["id"]
        )
        self.assertEqual(content.text, stored)

        verified = await self.post(
            f"/api/v1/evidence/{newest['id']}/verifications", None, scope=INTEL
        )
        self.assertEqual(verified.json()["data"]["digest_valid"], True)
        self.assertIsNone(verified.json()["data"]["signature_valid"])

    async def test_verification_runs_off_the_event_loop(self):
        # Parsing and hashing a large envelope blocked every request.
        record, _text = self.container.data.evidence_records[0]
        verify, threads = _recording_thread(verify_envelope)
        with patch("ardoq_sync.api.service.records.verify_envelope", verify):
            verified = await self.post(
                f"/api/v1/evidence/{record['id']}/verifications", None, scope=INTEL, key="v-1"
            )
        self.assertTrue(verified.json()["data"]["digest_valid"])
        self.assertEqual(len(threads), 1)
        self.assertIsNot(threads[0], threading.current_thread())

    async def test_tampered_evidence_fails_verification_and_unknown_is_404(self):
        record, text = self.container.data.evidence_records[0]
        tampered = text.replace('"providers"', '"provider"')
        self.container.data = replace(self.container.data, evidence_records=[(record, tampered)])
        verified = await self.post(
            f"/api/v1/evidence/{record['id']}/verifications", None, scope=INTEL, key="t-1"
        )
        self.assertFalse(verified.json()["data"]["digest_valid"])
        missing = "20260101T000000000000Z_000000000000"
        self.assertEqual((await self.get(f"/api/v1/evidence/{missing}", INTEL)).status_code, 404)

    async def test_an_envelope_the_reader_is_served_no_form_of_is_not_available(self):
        # What a masked read model serves a reader outside its unmasked group
        # (ADR 0061, ADR 0070): no digest and no content while the masked form
        # waits to be made, and the word unmaskable where it could not be.
        record, text = self.container.data.evidence_records[0]
        waiting = {k: v for k, v in record.items() if k != "sha256"}
        unmaskable = {**record, "sha256": "unmaskable"}
        cases = (
            (waiting, "has no masked form yet; a later publication of the read model makes it."),
            (unmaskable, "could not be masked; a masked read model serves none of its content."),
        )
        base = f"/api/v1/evidence/{record['id']}"
        for number, (served, said) in enumerate(cases):
            self.container.data = replace(self.container.data, evidence_records=[(served, "")])
            answers = (
                await self.get(base, INTEL),
                await self.get(f"{base}/content", INTEL),
                await self.post(f"{base}/verifications", None, scope=INTEL, key=f"n-{number}"),
            )
            for answer in answers:
                with self.subTest(said=said, path=answer.request.url.path):
                    self.assertEqual(answer.status_code, 404)
                    self.assertEqual(answer.headers["content-type"], "application/problem+json")
                    problem = answer.json()
                    self.assertEqual(
                        (problem["code"], problem["title"], problem["detail"]),
                        (
                            "evidence-not-available",
                            "evidence not available",
                            f"Evidence '{record['id']}' {said}",
                        ),
                    )
                    self.assertNotIn("digest_valid", answer.text)
        # An envelope that has a digest and no text is one whose digest fails:
        # that is said as before, and is not this.
        self.container.data = replace(self.container.data, evidence_records=[(record, "")])
        self.assertEqual((await self.get(base, INTEL)).status_code, 200)
        failed = await self.post(f"{base}/verifications", None, scope=INTEL, key="n-digest")
        self.assertEqual(failed.json()["data"]["digest_valid"], False)
        # And one that has its text is served, whatever else: every reader of
        # an unmasked read model, and a masked reader once the form is made.
        self.container.data = replace(self.container.data, evidence_records=[(waiting, text)])
        self.assertEqual((await self.get(f"{base}/content", INTEL)).text, text)
        self.assertEqual(served_evidence((waiting, text), "x"), (waiting, text))


class TestManifestChecks(RecordsTestCase):
    async def test_validation_reports_counts_or_the_error(self):
        manifest = json.loads(MANIFEST_V2.read_text())
        valid = (await self.post("/api/v1/manifest-validations", {"manifest": manifest})).json()
        self.assertEqual(
            valid["data"],
            {
                "valid": True,
                "schema_version": 2,
                "component_count": 2,
                "risk_count": 2,
                "errors": [],
            },
        )
        uncontrolled = json.loads(MANIFEST_V2.read_text())
        for risk in uncontrolled["risks"]:
            risk.update(impact="critical", controlRefs=[])
            risk.pop("exception", None)
        breach = (
            await self.post("/api/v1/manifest-validations", {"manifest": uncontrolled}, key="k-3")
        ).json()
        self.assertFalse(breach["data"]["valid"])
        self.assertIn("controlRefs", breach["data"]["errors"][0]["message"])
        invalid = await self.post(
            "/api/v1/manifest-validations",
            {"manifest": {"schemaVersion": 2, "components": [{"id": "x"}]}},
            key="k-2",
        )
        self.assertEqual(invalid.status_code, 200)
        self.assertFalse(invalid.json()["data"]["valid"])
        self.assertEqual(invalid.json()["data"]["errors"][0]["code"], "invalid-manifest")

    def _publish_snapshot(self) -> str:
        snapshot_text = SNAPSHOT.read_text()
        envelope = json.loads(snapshot_text)
        record = {
            "id": "20261102T000000000000Z_" + envelope["sha256"][:12],
            "category": "threat_intel",
            "source": "ArchitectureAsCode",
            "created_at": NOW,
            "sha256": envelope["sha256"],
            "signed": False,
        }
        self.container.data = replace(
            self.container.data, evidence_records=[(record, snapshot_text)]
        )
        return str(record["id"])

    async def test_a_snapshot_the_reader_is_served_no_form_of_is_not_available(self):
        evidence_id = self._publish_snapshot()
        record, _text = self.container.data.evidence_records[0]
        waiting = {k: v for k, v in record.items() if k != "sha256"}
        self.container.data = replace(self.container.data, evidence_records=[(waiting, "")])
        body = {"manifest": json.loads(MANIFEST_V2.read_text()), "evidence_id": evidence_id}
        refused = await self.post("/api/v1/exposure-checks", body, scope=INTEL, key="s-1")
        self.assertEqual(refused.status_code, 404)
        self.assertEqual(refused.json()["code"], "evidence-not-available")
        # Evidence of another category is told so first, as before.
        other = {**waiting, "category": "architecture_drift"}
        self.container.data = replace(self.container.data, evidence_records=[(other, "")])
        refused = await self.post("/api/v1/exposure-checks", body, scope=INTEL, key="s-2")
        self.assertEqual(
            (refused.status_code, refused.json()["code"]), (422, "evidence-not-a-snapshot")
        )

    async def test_exposure_checks_match_the_cli(self):
        evidence_id = self._publish_snapshot()
        expected = find_exposures(str(MANIFEST_V2), load_snapshot(str(SNAPSHOT), None))
        body = {
            "manifest": json.loads(MANIFEST_V2.read_text()),
            "evidence_id": evidence_id,
            "fail_on": "exploited",
        }
        result = (await self.post("/api/v1/exposure-checks", body, scope=INTEL)).json()["data"]
        self.assertEqual(
            [(f["component"], f["vulnerability"], f["match"]) for f in result["findings"]],
            [(f.component, f.vulnerability, f.match) for f in expected],
        )
        self.assertEqual(result["blocking"], any(f.exploited for f in expected))
        self.assertIn("snapshot_age_days", result)

    async def test_the_snapshot_is_verified_off_the_event_loop(self):
        # Parsing and hashing a large snapshot blocked every request.
        evidence_id = self._publish_snapshot()
        verify, threads = _recording_thread(verify_envelope)
        body = {"manifest": json.loads(MANIFEST_V2.read_text()), "evidence_id": evidence_id}
        with patch("ardoq_sync.api.service.assessments.verify_envelope", verify):
            response = await self.post("/api/v1/exposure-checks", body, scope=INTEL)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(threads), 1)
        self.assertIsNot(threads[0], threading.current_thread())

    async def test_an_exploited_finding_blocks_only_when_asked(self):
        content = verify_envelope(json.loads(SNAPSHOT.read_text()))
        for obj in content["objects"]:
            obj.setdefault("attributes", {})["exploitation_state"] = "Wide"
        envelope = build_envelope("threat_intel", "ArchitectureAsCode", content, NOW)
        record = {
            "id": "20261102T000000000000Z_" + envelope["sha256"][:12],
            "category": "threat_intel",
            "created_at": NOW,
            "sha256": envelope["sha256"],
            "signed": False,
        }
        self.container.data = replace(
            self.container.data, evidence_records=[(record, json.dumps(envelope))]
        )
        manifest = json.loads(MANIFEST_V2.read_text())
        for fail_on, blocking in (("exploited", True), ("none", False)):
            with self.subTest(fail_on):
                result = await self.post(
                    "/api/v1/exposure-checks",
                    {
                        "manifest": manifest,
                        "evidence_id": record["id"],
                        "fail_on": fail_on,
                    },
                    scope=INTEL,
                    key=f"b-{fail_on}",
                )
                self.assertEqual(result.json()["data"]["blocking"], blocking)
                self.assertEqual(result.json()["data"]["findings"][0]["exploitation_state"], "Wide")

    async def test_exposure_check_refusals(self) -> None:
        manifest = json.loads(MANIFEST_V2.read_text())
        drift_id = next(
            r["id"]
            for r, _ in self.container.data.evidence_records
            if r["category"] == "architecture_drift"
        )
        cases: List[Tuple[Dict[str, Any], int, str]] = [
            ({"manifest": manifest, "evidence_id": drift_id}, 422, "evidence-not-a-snapshot"),
            (
                {"manifest": manifest, "evidence_id": "20260101T000000000000Z_000000000000"},
                404,
                "not-found",
            ),
            (
                {"manifest": {"components": []}, "evidence_id": self._intel_id()},
                422,
                "invalid-manifest",
            ),
            ({"manifest": manifest, "evidence_id": "bad"}, 422, "validation-failed"),
        ]
        for index, (body, status, code) in enumerate(cases):
            with self.subTest(code=code):
                response = await self.post(
                    "/api/v1/exposure-checks", body, scope=INTEL, key=f"x-{index}"
                )
                self.assertEqual((response.status_code, response.json()["code"]), (status, code))
        self.assertEqual(
            (await self.post("/api/v1/exposure-checks", cases[0][0], key="x-r")).status_code, 403
        )

    async def test_calm_documents_validate_in_memory_and_refuse_local_file_references(self) -> None:
        calm_doc: Dict[str, Any] = {
            "$schema": "https://calm.finos.org/release/1.3/meta/calm.json",
            "nodes": [
                {
                    "unique-id": "payments-system",
                    "node-type": "system",
                    "name": "Payments System",
                    "description": "Core payments system.",
                },
                {
                    "unique-id": "payments-api",
                    "node-type": "service",
                    "name": "Payments API",
                    "description": "REST API.",
                    "interfaces": [{"unique-id": "payments-http"}],
                },
            ],
            "relationships": [
                {
                    "unique-id": "system-composed-of-api",
                    "relationship-type": {
                        "composed-of": {
                            "container": "payments-system",
                            "nodes": ["payments-api"],
                        }
                    },
                },
                {
                    "unique-id": "system-calls-api",
                    "protocol": "HTTPS",
                    "relationship-type": {
                        "connects": {
                            "source": {"node": "payments-system"},
                            "destination": {
                                "node": "payments-api",
                                "interfaces": ["payments-http"],
                            },
                        }
                    },
                },
            ],
            "flows": [],
        }
        validated = (
            await self.post("/api/v1/manifest-validations", {"manifest": calm_doc}, key="calm-ok")
        ).json()
        self.assertEqual(validated["data"]["valid"], True)
        self.assertEqual(validated["data"]["schema_version"], "CALM 1.3")
        self.assertEqual(validated["data"]["component_count"], 2)

        evidence_id = self._publish_snapshot()
        checked = await self.post(
            "/api/v1/exposure-checks",
            {"manifest": calm_doc, "evidence_id": evidence_id},
            scope=INTEL,
            key="calm-exp-ok",
        )
        self.assertEqual(checked.status_code, 200)
        self.assertEqual(checked.json()["data"]["blocking"], False)

        with_def_url = json.loads(json.dumps(calm_doc))
        with_def_url["nodes"][1]["interfaces"][0]["definition-url"] = "specs/openapi.yaml"
        with_config_url = json.loads(json.dumps(calm_doc))
        with_config_url["nodes"][1]["controls"] = {
            "backups": {
                "description": "Back up.",
                "requirements": [
                    {
                        "requirement-url": (
                            "https://ccc.finos.org/catalogs/core/core/controls/"
                            "v2025.10/CCC.Core.CN14"
                        ),
                        "config-url": "controls/backup.json",
                    }
                ],
            }
        }

        for idx, local_ref_doc in enumerate((with_def_url, with_config_url)):
            with patch("builtins.open", side_effect=AssertionError("filesystem touched")):
                invalid = await self.post(
                    "/api/v1/manifest-validations",
                    {"manifest": local_ref_doc},
                    key=f"calm-local-val-{idx}",
                )
                self.assertEqual(invalid.status_code, 200)
                self.assertFalse(invalid.json()["data"]["valid"])
                refused = await self.post(
                    "/api/v1/exposure-checks",
                    {"manifest": local_ref_doc, "evidence_id": evidence_id},
                    scope=INTEL,
                    key=f"calm-local-exp-{idx}",
                )
                self.assertEqual(
                    (refused.status_code, refused.json()["code"]), (422, "invalid-manifest")
                )

    def _intel_id(self):
        return next(
            r["id"]
            for r, _ in self.container.data.evidence_records
            if r["category"] == "threat_intel"
        )


class TestWebOverview(RecordsTestCase):
    async def test_environments_runs_policy_and_exposures(self):
        job = await self.container.jobs.create(JOB_SYNC_RUN, {"source_ids": ["azure"]}, "u")
        self.container.data = replace(
            self.container.data,
            run_result_rows=[
                {
                    "run_id": "scheduled-1",
                    "request_id": None,
                    "source_id": "Azure",
                    "extracted": 4,
                    "upserts": 1,
                    "deletes": 0,
                    "stale": 0,
                    "breaker_tripped": False,
                    "published_at": NOW - timedelta(hours=6),
                },
                {
                    "run_id": "requested-1",
                    "request_id": job.id,
                    "source_id": "Azure",
                    "extracted": 4,
                    "upserts": 0,
                    "deletes": 0,
                    "stale": 0,
                    "breaker_tripped": False,
                    "published_at": NOW,
                },
            ],
        )
        data = (await self.get("/api/v1/web/operations-overview")).json()["data"]
        self.assertEqual([e["label"] for e in data["environments"]], ["PROD", "UAT"])
        self.assertEqual(data["environments"][1]["drift_status"], "drifted")
        runs = data["recent_sync_runs"]
        self.assertEqual([r["id"] for r in runs], [job.id, "scheduled-1"])
        self.assertEqual((runs[0]["status"], runs[0]["job"]), ("pending", f"/api/v1/jobs/{job.id}"))
        self.assertEqual((runs[1]["status"], runs[1]["job"]), ("completed", None))
        self.assertEqual(data["risk_policy"], {"elevated": 2, "exceptions_expiring_30d": 1})
        self.assertEqual(
            data["exposures_by_state"], {"Wide": 1, "Confirmed": 1, "No Known": 1, "Reported": 1}
        )

    async def test_runs_from_the_view_are_ordered_by_their_start(self):
        # The run results view has no publish time; the run ID carries the start.
        older, newer = "20261101T000000Z-aaaa0001", "20261102T000000Z-aaaa0002"
        row = {
            "request_id": None,
            "source_id": "Azure",
            "extracted": 1,
            "upserts": 0,
            "deletes": 0,
            "stale": 0,
            "breaker_tripped": False,
        }
        self.container.data = replace(
            self.container.data,
            run_result_rows=[
                {**row, "run_id": older, "published_at": NOW},
                {**row, "run_id": newer, "published_at": NOW - timedelta(days=9)},
            ],
        )
        data = (await self.get("/api/v1/web/operations-overview")).json()["data"]
        self.assertEqual([r["id"] for r in data["recent_sync_runs"]], [newer, older])

    async def test_policy_and_exposures_are_omitted_without_evidence(self):
        self.container.data = replace(self.container.data, evidence_records=[])
        data = (await self.get("/api/v1/web/operations-overview")).json()["data"]
        self.assertNotIn("risk_policy", data)
        self.assertNotIn("exposures_by_state", data)

    async def test_the_dashboard_counts_exploited_components(self):
        data = (await self.get("/api/v1/mobile/dashboard")).json()["data"]
        self.assertEqual(data["attention"]["exploited_exposures"], 3)
