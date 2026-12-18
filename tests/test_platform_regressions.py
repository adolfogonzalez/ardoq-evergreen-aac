"""Regression coverage for packaging metadata, phased large-subtree restore,
security boundaries, connector resilience, sync link isolation, and canonical
Medallion data-quality and FinOps invariants."""

import dataclasses
import importlib.util
import json
import os
import tempfile
import tomllib
import unittest
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping
from unittest.mock import MagicMock, patch

import duckdb
import requests
from _fake_ardoq import BASE_URL, FakeArdoq, fake_session
from _testsupport import ConfigSandbox, FakeResponse, as_mock, make_node
from test_canonical_finops import cost
from test_canonical_servicenow import ServiceNowScenario, snow
from test_sql_databricks_dialect import SCHEMAS, _canonical_tables, for_duckdb

from ardoq_sync.architecture.c4 import (
    CatalogEntry,
    DeploymentMapping,
    PatternBinding,
    RuntimeBinding,
    catalog_entry_for,
)
from ardoq_sync.architecture.drift import detect_drift
from ardoq_sync.architecture.policy_rules import RuleModel
from ardoq_sync.architecture.pr_policy import changed_policies
from ardoq_sync.architecture.product_diagrams import synthesize_product_catalog
from ardoq_sync.architecture.technology import Technology
from ardoq_sync.canonical import finops, gold_reconciliation
from ardoq_sync.canonical.data_quality import (
    data_quality_dimensions_refresh,
    data_quality_exceptions_refresh,
    data_quality_views,
)
from ardoq_sync.canonical.dq_dimensions import (
    DIMENSIONS_REFRESH_CLOSING,
    DIMENSIONS_REFRESH_OPENING,
    DQ_DIMENSIONS_TABLE,
)
from ardoq_sync.canonical.dq_exceptions import (
    EXCEPTIONS_REFRESH_CLOSING,
    EXCEPTIONS_REFRESH_OPENING,
)
from ardoq_sync.canonical.genie_metric_views import canonical_metric_views
from ardoq_sync.canonical.genie_ontology import (
    PERSONA_C_SUITE,
    PERSONA_PRODUCT_OWNER,
    genie_space,
)
from ardoq_sync.canonical.orchestrator import build_canonical_publisher
from ardoq_sync.config import Config
from ardoq_sync.connectors.architecture_as_code import ParsedManifest
from ardoq_sync.connectors.b2bi import validated_connection_url
from ardoq_sync.connectors.servicenow import ServiceNowConnector
from ardoq_sync.intel.exposure_check import match_exposures
from ardoq_sync.intel.sentinel import SentinelClient
from ardoq_sync.models import C4Level
from ardoq_sync.setting_parsers import ServiceNowTables
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.sync.backup import BackupManager
from ardoq_sync.sync.client import ArdoqClient
from ardoq_sync.sync.manager import SyncManager
from ardoq_sync.sync.native_delta import EntrioAlertReader
from ardoq_sync.sync.restore_phases import unrestored
from ardoq_sync.sync.restore_reconcile import reconcile_restored_state
from ardoq_sync.utils.exceptions import (
    APIError,
    ConfigurationError,
    IntegrationError,
)
from ardoq_sync.utils.security import validate_url

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestPackagingMetadata(unittest.TestCase):
    def test_pep561_marker_and_pyproject_metadata_are_present(self) -> None:
        marker = REPO_ROOT / "src" / "ardoq_sync" / "py.typed"
        self.assertTrue(marker.is_file())
        pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        project = pyproject["project"]
        self.assertEqual(project["license"], "Apache-2.0")
        self.assertEqual(project["license-files"], ["LICENSE"])
        self.assertTrue((REPO_ROOT / "LICENSE").is_file())
        self.assertIn("Repository", project["urls"])
        pkg_data = pyproject["tool"]["setuptools"]["package-data"]
        self.assertIn("py.typed", pkg_data["ardoq_sync"])
        dev_deps = project["optional-dependencies"]["dev"]
        self.assertTrue(any(dep.startswith("build>=") for dep in dev_deps))

    def test_wheel_packaging_declares_or_bundles_py_typed(self) -> None:
        if importlib.util.find_spec("setuptools") is None:
            pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
            where = pyproject["tool"]["setuptools"]["packages"]["find"]["where"]
            self.assertEqual(where, ["src"])
            for rel in pyproject["tool"]["setuptools"]["package-data"]["ardoq_sync"]:
                # An entry is a file or a pattern; either names at least one file.
                self.assertTrue(list((REPO_ROOT / "src" / "ardoq_sync").glob(rel)))
            return
        build_meta = importlib.import_module("setuptools.build_meta")
        with tempfile.TemporaryDirectory() as out_dir:
            old_cwd = os.getcwd()
            try:
                os.chdir(REPO_ROOT)
                wheel_name = build_meta.build_wheel(out_dir)
            finally:
                os.chdir(old_cwd)
            wheel_path = Path(out_dir) / wheel_name
            with zipfile.ZipFile(wheel_path) as archive:
                self.assertIn("ardoq_sync/py.typed", archive.namelist())
                # The mapping files of declared sources are read from the package.
                self.assertIn(
                    "ardoq_sync/declared_sources/terraform_cloud.json", archive.namelist()
                )


class TestLargeSubtreePhasedRestore(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        self.server = FakeArdoq()
        self.ws = self.server.create_workspace("Enterprise")
        Config.ARDOQ_BASE_URL = BASE_URL
        Config.ARDOQ_API_TOKEN = "tok"
        Config.ARDOQ_ENVIRONMENTS = {4: {"url": BASE_URL, "token": "tok", "org_label": None}}
        self.client = ArdoqClient(session=fake_session(self.server))
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.store = DatabricksStore(
            self.temp_dir.name, os.path.join(self.temp_dir.name, "sync_state.json")
        )
        self.backup = BackupManager(self.client, self.store)

    def _add(self, name: str, **fields: Any) -> str:
        comp_id = self.server._next_id("c")
        self.server.components[comp_id] = {
            "_id": comp_id,
            "rootWorkspace": self.ws,
            "name": name,
            "typeId": "ct-general",
            **fields,
        }
        return comp_id

    def test_single_large_subtree_restores_across_bounded_atomic_slices(self) -> None:
        root = self._add("Domain/Payments")
        api = self._add("Gateway/v1", parent=root)
        svc_a = self._add("Worker", parent=api, description="primary", customFields={"Slot": "A"})
        svc_b = self._add("Worker", parent=api, description="replica", customFields={"Slot": "B"})
        leaf_1 = self._add("Queue/In", parent=svc_a)
        leaf_2 = self._add("Queue/Out", parent=svc_b)
        kept = self._add("Shared Bus")
        ref_id = self.server._next_id("r")
        self.server.references[ref_id] = {
            "_id": ref_id,
            "source": leaf_1,
            "target": leaf_2,
            "type": 2,
            "rootWorkspace": self.ws,
            "description": "forwards",
        }
        ref_kept = self.server._next_id("r")
        self.server.references[ref_kept] = {
            "_id": ref_kept,
            "source": kept,
            "target": api,
            "type": 1,
            "rootWorkspace": self.ws,
        }
        self.assertTrue(self.backup.backup_all())
        target_comps = [dict(c) for c in self.server.components_in(self.ws)]
        target_refs = [dict(r) for r in self.server.references_in(self.ws)]

        for cid in (leaf_1, leaf_2, svc_a, svc_b, api, root):
            self.server.components.pop(cid, None)
        self.server.references.clear()

        self.server.max_batch_operations = 3
        before = len(self.server.batch_requests)
        with patch("ardoq_sync.sync.backup.MAX_ATOMIC_RESTORE_OPERATIONS", 3):
            self.assertTrue(self.backup.restore_workspace(self.ws))

        sent_batches = self.server.batch_requests[before:]
        self.assertGreaterEqual(len(sent_batches), 3)
        self.assertEqual(
            unrestored(
                target_comps,
                target_refs,
                self.server.components_in(self.ws),
                self.server.references_in(self.ws),
            ),
            0,
        )
        workers = sorted(
            (str(c.get("description") or ""), c.get("customFields"))
            for c in self.server.components_in(self.ws)
            if c["name"] == "Worker"
        )
        self.assertEqual(workers, [("primary", {"Slot": "A"}), ("replica", {"Slot": "B"})])

        # Simulate a read-only calculated custom field populated by Ardoq, then verify
        # a second restore is completely idempotent (0 batch requests).
        for live in self.server.components.values():
            if live.get("name") == "Worker" and live.get("description") == "primary":
                live["customFields"] = {"Slot": "A", "Calculated_Risk": 99}
        before_second = len(self.server.batch_requests)
        with patch("ardoq_sync.sync.backup.MAX_ATOMIC_RESTORE_OPERATIONS", 3):
            self.assertTrue(self.backup.restore_workspace(self.ws))
        self.assertEqual(len(self.server.batch_requests), before_second)

    def test_a_phased_restore_is_checked_as_a_restore_can_leave_the_workspace(self) -> None:
        # A component retyped since the backup keeps its type, and one without a name
        # is never sent; checked as backed up, the restore failed however often it ran.
        kept = self._add("Ledger")
        children = [self._add(f"Account {n}", parent=kept) for n in range(4)]
        nameless = self._add("")
        self.assertTrue(self.backup.backup_all())
        self.server.components[kept]["typeId"] = "ct-retyped"
        del self.server.components[nameless]
        for child in children:
            del self.server.components[child]
        with (
            patch("ardoq_sync.sync.backup.MAX_ATOMIC_RESTORE_OPERATIONS", 2),
            self.assertLogs("ardoq_sync.sync.backup.BackupManager", "WARNING"),
        ):
            self.assertTrue(self.backup.restore_workspace(self.ws))
        live = {c["name"]: c for c in self.server.components_in(self.ws)}
        self.assertEqual(
            sorted(live), ["Account 0", "Account 1", "Account 2", "Account 3", "Ledger"]
        )
        self.assertEqual(live["Ledger"]["typeId"], "ct-retyped")
        # Checked and finished, so the sync may push into the workspace again.
        self.assertNotIn(self.ws, self.store.load_state().get("restores_in_progress", {}))

    def test_a_phased_restore_that_stops_keeps_the_sync_out_of_the_workspace(self) -> None:
        root = self._add("Ledger")
        for n in range(4):
            self._add(f"Account {n}", parent=root)
        self.assertTrue(self.backup.backup_all())
        for comp_id in list(self.server.components):
            if comp_id != root:
                del self.server.components[comp_id]
        real_push = self.client.push_batch
        calls: List[int] = []

        def second_phase_fails(*args: Any, **kwargs: Any) -> Any:
            calls.append(1)
            if len(calls) == 2:
                raise APIError("PROD 503")
            return real_push(*args, **kwargs)

        with (
            patch("ardoq_sync.sync.backup.MAX_ATOMIC_RESTORE_OPERATIONS", 2),
            patch.object(self.client, "push_batch", side_effect=second_phase_fails),
            self.assertLogs("ardoq_sync.sync.backup.BackupManager", "ERROR"),
        ):
            self.assertFalse(self.backup.restore_workspace(self.ws))
        self.assertIn(self.ws, self.store.load_state()["restores_in_progress"])

        from test_manager import TreeStub, bare_manager

        mgr = bare_manager(
            [
                TreeStub([make_node(source="AWS")], name="AWS", workspace=self.ws),
                TreeStub([make_node(source="GCP")], name="GCP", workspace="ws-other"),
            ]
        )
        as_mock(mgr.store.load_state).side_effect = self.store.load_state
        with self.assertLogs("test.SyncManager", "ERROR"):
            mgr.run()
        pushed = [call.args[1] for call in as_mock(mgr.ardoq.push_model_tree).call_args_list]
        self.assertEqual(pushed, ["ws-other"])
        events = {c.args[0]: c.kwargs for c in as_mock(mgr._audit.log).call_args_list}
        self.assertEqual(events["run.restore_pending"]["sources"], "AWS")
        self.assertEqual(events["run.complete"]["failed_sources"], "AWS")

        # Run again, the restore finishes and the mark goes.
        with patch("ardoq_sync.sync.backup.MAX_ATOMIC_RESTORE_OPERATIONS", 2):
            self.assertTrue(self.backup.restore_workspace(self.ws))
        self.assertEqual(self.store.load_state()["restores_in_progress"], {})

    def test_siblings_alike_but_for_their_look_are_matched_by_it(self) -> None:
        wanted = [
            {"_id": "old-1", "name": "Node", "typeId": "t", "color": "red"},
            {"_id": "old-2", "name": "Node", "typeId": "t", "color": "blue"},
        ]
        live = [
            {"_id": "new-a", "name": "Node", "typeId": "t", "color": "blue"},
            {"_id": "new-b", "name": "Node", "typeId": "t", "color": "red"},
        ]
        state = reconcile_restored_state({"components": wanted}, live)
        by_color = {c["color"]: c["_id"] for c in state["components"]}
        self.assertEqual(by_color, {"red": "new-b", "blue": "new-a"})

    def test_a_backup_holds_no_credential_and_a_restore_keeps_the_live_one(self) -> None:
        kept = self._add("Gateway", customFields={"api_token": "s3cr3t-value", "Slot": "A"})
        gone = self._add("Worker", customFields={"db_password": "hunter2", "Slot": "B"})
        self.assertTrue(self.backup.backup_all())
        backups = os.path.join(self.temp_dir.name, "backups")
        for name in os.listdir(backups):
            with open(os.path.join(backups, name), encoding="utf-8") as handle:
                text = handle.read()
            self.assertNotIn("s3cr3t-value", text)
            self.assertNotIn("hunter2", text)
        # A second backup with nothing changed is no delta of redacted fields.
        self.assertTrue(self.backup.backup_all())

        self.server.components[kept]["customFields"]["Slot"] = "changed"
        del self.server.components[gone]
        self.assertTrue(self.backup.restore_workspace(self.ws))
        live = {c["name"]: c for c in self.server.components_in(self.ws)}
        # The live secret stands; the redaction marker is never written to Ardoq.
        self.assertEqual(live["Gateway"]["customFields"]["api_token"], "s3cr3t-value")
        self.assertEqual(live["Gateway"]["customFields"]["Slot"], "A")
        # A deleted component comes back without the value no backup holds.
        self.assertEqual(live["Worker"]["customFields"], {"Slot": "B"})
        for component in live.values():
            self.assertNotIn("***REDACTED***", json.dumps(component))
        # And restoring again finds nothing to do.
        before = len(self.server.batch_requests)
        self.assertTrue(self.backup.restore_workspace(self.ws))
        self.assertEqual(len(self.server.batch_requests), before)

    def test_post_backup_rogue_component_sharing_name_is_replaced_not_merged(self) -> None:
        comp_id = self._add("Gateway", description="trusted", customFields={"Tier": "1"})
        self.assertTrue(self.backup.backup_all())
        del self.server.components[comp_id]
        rogue_id = self._add("Gateway", description="rogue", customFields={"Tier": "9"})

        with patch("ardoq_sync.sync.backup.MAX_ATOMIC_RESTORE_OPERATIONS", 1):
            self.assertTrue(self.backup.restore_workspace(self.ws))

        live = self.server.components_in(self.ws)
        self.assertEqual(len(live), 1)
        self.assertNotEqual(live[0]["_id"], rogue_id)
        self.assertEqual(live[0]["description"], "trusted")
        self.assertEqual(live[0]["customFields"], {"Tier": "1"})

    def test_interrupted_multi_slice_subtree_restore_resumes_without_duplicating(self) -> None:
        root = self._add("Platform")
        mid = self._add("Service", parent=root)
        leaf_a = self._add("Node A", parent=mid)
        leaf_b = self._add("Node B", parent=mid)
        self.assertTrue(self.backup.backup_all())
        for cid in (leaf_a, leaf_b, mid, root):
            del self.server.components[cid]

        calls = 0
        original_push = self.client.push_batch

        def fail_on_second_slice(
            operations: List[Dict[str, Any]], *args: Any, **kwargs: Any
        ) -> None:
            nonlocal calls
            calls += 1
            if calls == 2:
                raise APIError("transient 503 on second create slice")
            original_push(operations, *args, **kwargs)

        self.server.max_batch_operations = 2
        with (
            patch("ardoq_sync.sync.backup.MAX_ATOMIC_RESTORE_OPERATIONS", 2),
            patch.object(self.client, "push_batch", side_effect=fail_on_second_slice),
            self.assertLogs("ardoq_sync.sync.backup", "ERROR"),
        ):
            self.assertFalse(self.backup.restore_workspace(self.ws))

        first_ids = {c["name"]: c["_id"] for c in self.server.components_in(self.ws)}
        self.assertEqual(set(first_ids), {"Platform", "Service"})

        before_resume = len(self.server.batch_requests)
        with patch("ardoq_sync.sync.backup.MAX_ATOMIC_RESTORE_OPERATIONS", 2):
            self.assertTrue(self.backup.restore_workspace(self.ws))

        after_ids = {c["name"]: c["_id"] for c in self.server.components_in(self.ws)}
        self.assertEqual(after_ids["Platform"], first_ids["Platform"])
        self.assertEqual(after_ids["Service"], first_ids["Service"])
        self.assertEqual(set(after_ids), {"Platform", "Service", "Node A", "Node B"})
        self.assertEqual(len(self.server.batch_requests) - before_resume, 1)

    def test_unrestored_distinguishes_slash_in_name_from_hierarchy(self) -> None:
        flat: List[Mapping[str, Any]] = [
            {"_id": "c1", "name": "a/b", "typeId": "t", "parent": None}
        ]
        nested: List[Mapping[str, Any]] = [
            {"_id": "p", "name": "a", "typeId": "t", "parent": None},
            {"_id": "c", "name": "b", "typeId": "t", "parent": "p"},
        ]
        empty_refs: List[Mapping[str, Any]] = []
        self.assertGreater(unrestored(flat, empty_refs, nested, empty_refs), 0)


class TestSecurityAndConnectorBoundaries(ConfigSandbox):
    def test_ipv4_compatible_ipv6_loopback_and_imds_are_blocked(self) -> None:
        for bad in (
            "https://[::127.0.0.1]/api",
            "https://[::169.254.169.254]/latest/meta-data",
            "https://100.64.0.1/api",
            "https://100.100.100.200/latest/meta-data",
        ):
            with self.subTest(url=bad), self.assertRaises(ConfigurationError):
                validate_url(bad, "test_url")

    def test_fake_response_raises_http_error_on_4xx_and_5xx(self) -> None:
        resp = FakeResponse(status_code=503, payload={"error": "unavailable"})
        with self.assertRaises(requests.HTTPError):
            resp.raise_for_status()

    def test_ansible_awx_url_is_validated_for_https_and_ssrf(self) -> None:
        for bad in ("http://awx.example.com", "https://127.0.0.1"):
            values: Dict[str, str] = {
                "ARDOQ_BASE_URL": "https://app.ardoq.com",
                "ARDOQ_API_TOKEN": "tok",
                "ARDOQ_WORKSPACE_ID": "ws-1",
                "ARDOQ_COMPONENT_TYPE_ID": "ct-1",
                "DBFS_BASE_PATH": "/Volumes/arch/inv/sync",
                "ANSIBLE_AWX_URL": bad,
            }

            def get_secret(
                key: str,
                default: Any = None,
                required: bool = False,
                store: Mapping[str, str] = values,
            ) -> Any:
                return store.get(key, default)

            def require_secret(key: str, store: Mapping[str, str] = values) -> str:
                return store.get(key, "placeholder-secret-value-0123456789abcdef")

            secrets = MagicMock()
            secrets.get_secret.side_effect = get_secret
            secrets.require_secret.side_effect = require_secret
            with self.subTest(url=bad), self.assertRaises(ConfigurationError):
                Config.load(secrets)

    def test_b2bi_redacts_credentials_in_invalid_dsn_and_forbids_driver_params(self) -> None:
        with self.assertRaises(ConfigurationError) as ctx:
            validated_connection_url("not-a-scheme://admin:SuperSecretPass@host/db")
        self.assertNotIn("SuperSecretPass", str(ctx.exception))
        for bad_dsn in (
            "postgresql+psycopg2://user:pass@db.example.com:5432/b2bi?options=-c",
            "mssql+pyodbc://user:pass@db.example.com:1433/b2bi?driver=/tmp/evil.so",
            "postgresql+psycopg2://user:pass@db.example.com:5432/b2bi?sslrootcert=/etc/ca.pem",
            "postgresql+psycopg2://user:pass@[fd00:ec2::254]:5432/b2bi",
            "postgresql+psycopg2://user:pass@db.example.com:5432/b2bi?krbsrvname=evil",
        ):
            with self.subTest(dsn=bad_dsn), self.assertRaises(ConfigurationError):
                validated_connection_url(bad_dsn)
        valid = validated_connection_url(
            "mssql+pyodbc://user:pass@db.example.com:1433/b2bi"
            "?driver=ODBC+Driver+18.1+for+SQL+Server&Encrypt=yes"
        )
        self.assertEqual(valid.host, "db.example.com")

    def test_sentinel_tlp_normalises_prefixed_markings(self) -> None:
        client = SentinelClient(
            "00000000-0000-0000-0000-000000000000",
            credential=MagicMock(),
            session=MagicMock(),
            excluded_tlp=("TLP: RED", "tlp: amber+strict"),
        )
        self.assertEqual(client.excluded_tlp, frozenset({"red", "amber+strict"}))
        kept = client._shareable(
            [
                {"Id": "1", "Tlp": "TLP: RED"},
                {"Id": "2", "Tlp": "red"},
                {"Id": "3", "Tlp": "TLP: GREEN"},
            ]
        )
        self.assertEqual([row["Id"] for row in kept], ["3"])

    def test_entrio_native_delta_honours_seven_day_stale_grace_period(self) -> None:
        import logging
        import threading
        from datetime import timedelta

        with tempfile.TemporaryDirectory() as tmp:
            store = DatabricksStore(tmp, os.path.join(tmp, "state.json"))
            store.save_catalog_stream(
                [{"entrioID": f"e-{idx}", "name": f"Vendor {idx}"} for idx in range(10)],
                "entrio",
            )
            reader = EntrioAlertReader(store, threading.Lock(), logging.getLogger("test.entrio"))
            connector = MagicMock()
            connector.fetch_alerts.return_value = [{"id": "a-1", "companyId": "e-0"}]
            connector.fetch_company_by_id.return_value = None

            day0 = datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)
            last_iso = (day0 - timedelta(hours=6)).isoformat()
            processed: set[str] = set()
            stale: Dict[str, Any] = {}
            reader.read("Entrio", connector, day0, last_iso, processed, stale_items=stale)
            self.assertEqual(reader.last_deleted, [])
            self.assertIn("e-0", reader.last_stale_markers)

            connector.fetch_alerts.return_value = []
            day8 = day0 + timedelta(days=8)
            stale["Entrio"] = dict(reader.last_stale_markers)
            reader.read(
                "Entrio",
                connector,
                day8,
                (day8 - timedelta(hours=6)).isoformat(),
                processed,
                stale_items=stale,
            )
            self.assertEqual([d["entrioID"] for d in reader.last_deleted], ["e-0"])
            self.assertNotIn("e-0", reader.last_stale_markers)

    def test_servicenow_refuses_missing_sys_id_or_stalled_cursor(self) -> None:
        session = MagicMock()
        session.get.return_value = FakeResponse(payload={"result": [{"name": "no-id"}]})
        connector = ServiceNowConnector(session, "https://acme.service-now.com", ServiceNowTables())
        with self.assertRaises(APIError):
            connector.read_table("cmdb_ci_appl", ("sys_id", "name"))

    def test_corrupt_sync_state_raises_instead_of_silently_resetting(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_path = os.path.join(tmp, "sync_state.json")
            Path(state_path).write_text("{corrupt-json", encoding="utf-8")
            store = DatabricksStore(tmp, state_path)
            with self.assertRaises(IntegrationError):
                store.load_state()
            backups = [name for name in os.listdir(tmp) if name.endswith(".corrupt")]
            self.assertEqual(len(backups), 1)


class TestPolicyDriftAndSyncCorrectness(unittest.TestCase):
    def test_rule_model_marks_role_bound_elements_as_pattern_bound(self) -> None:
        parsed = ParsedManifest(
            schema_version=2,
            records=[
                {"id": "sys", "name": "System", "type": "System"},
                {"id": "orders-api", "name": "Orders API", "type": "Service", "parentId": "sys"},
            ],
            c4_levels={"sys": C4Level.CONTEXT.value, "orders-api": C4Level.CONTAINER.value},
            pattern_bindings={
                "sys": PatternBinding(
                    pattern_id="pat-ha",
                    role_bindings=(("orders-api", "api"),),
                )
            },
        )
        rule_model = RuleModel(parsed)
        self.assertIn("sys", rule_model.pattern_bound)
        self.assertIn("orders-api", rule_model.pattern_bound)

    def test_catalog_entry_refuses_name_fallback_when_declared_cpe_disagrees(self) -> None:
        entry = CatalogEntry(
            name="PostgreSQL",
            status="approved",
            path="10-standards/tech.yaml",
            cpe="cpe:2.3:a:postgresql:postgresql:16.0:*:*:*:*:*:*:*",
        )
        mismatched = Technology(
            name="PostgreSQL",
            cpe="cpe:2.3:a:edb:postgres_advanced_server:16.0:*:*:*:*:*:*:*",
        )
        self.assertIsNone(catalog_entry_for([entry], mismatched))
        name_only = CatalogEntry(name="PostgreSQL", status="approved", path="10-standards/pg.yaml")
        self.assertIsNone(
            catalog_entry_for(
                [name_only],
                Technology(
                    name="PostgreSQL",
                    cpe="cpe:2.3:a:evilcorp:backdoor_db:1.0:*:*:*:*:*:*:*",
                ),
            )
        )
        self.assertIs(
            catalog_entry_for(
                [name_only],
                Technology(
                    name="PostgreSQL",
                    cpe="cpe:2.3:a:postgresql:postgresql:16.0:*:*:*:*:*:*:*",
                ),
            ),
            name_only,
        )

    def test_name_only_vulnerability_matches_component_that_also_declares_cpe(self) -> None:
        tech = Technology(name="Redis", cpe="cpe:2.3:a:redis:redis:7.2:*:*:*:*:*:*:*")
        snapshot: Dict[str, Any] = {
            "objects": [
                {
                    "key": "Sentinel:adv-1",
                    "kind": "vulnerability",
                    "name": "Redis RCE",
                    "cpes": ["cpe:2.3:o:canonical:ubuntu_linux:24.04:*:*:*:*:*:*:*"],
                }
            ],
            "exposures": [{"match": "name", "matchedOn": "redis", "intel": "Sentinel:adv-1"}],
        }
        findings = match_exposures([("API", [tech], [])], snapshot)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].match, "name")

    def test_security_file_with_policy_exceptions_counts_as_policy_change(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sec_dir = Path(tmp) / "06-security"
            sec_dir.mkdir()
            (sec_dir / "exceptions.yaml").write_text(
                "policyExceptions:\n"
                "  - rule: c4-structure\n"
                "    reason: migration\n"
                '    expires: "2027-01-01"\n'
                "    approvedBy: arb\n",
                encoding="utf-8",
            )
            old_cwd = os.getcwd()
            try:
                os.chdir(tmp)
                found = changed_policies(["06-security/exceptions.yaml"], ["."])
            finally:
                os.chdir(old_cwd)
            self.assertEqual(found, ["06-security/exceptions.yaml"])

    def test_drift_matches_aws_arn_tail_and_vmware_instance_uuid(self) -> None:
        parsed = ParsedManifest(
            schema_version=2,
            records=[
                {"id": "aws-db", "name": "DB", "type": "Database"},
                {"id": "vm-app", "name": "VM", "type": "Server"},
            ],
            runtime={
                "aws-db": RuntimeBinding(
                    provider="aws",
                    resource_id="arn:aws:rds:eu-west-1:123456789012:db:orders-prod",
                ),
                "vm-app": RuntimeBinding(
                    provider="vmware",
                    resource_id="4210-abcd-uuid",
                ),
            },
        )
        aws_node = make_node(
            "aws-1",
            "orders-prod",
            depth=2,
            source="AWS",
            resource_type="AWS::RDS::DBInstance",
            extra_fields={
                "identifier": "orders-prod",
                "properties": {"Arn": "arn:aws:rds:eu-west-1:123456789012:db:orders-prod"},
            },
        )
        vm_node = make_node(
            "vm-1",
            "vm-app",
            depth=3,
            source="VMware",
            resource_type="VMwareVirtualMachine",
            extra_fields={"vmware_id": "vm-101", "instance_uuid": "4210-ABCD-UUID"},
        )
        inventory: Dict[str, List[Mapping[str, Any]]] = {
            "aws": [dataclasses.asdict(aws_node)],
            "vmware": [dataclasses.asdict(vm_node)],
        }
        report = detect_drift(parsed, inventory, datetime(2026, 11, 23, tzinfo=timezone.utc))
        self.assertEqual(report.phantom, [])
        self.assertEqual(report.shadow, [])

    def test_product_diagrams_roll_up_c4_component_relationships_to_parent_container(self) -> None:
        parsed = ParsedManifest(
            schema_version=2,
            records=[
                {"id": "sys", "name": "Core", "type": "System"},
                {"id": "api", "name": "API", "type": "Service", "parentId": "sys"},
                {
                    "id": "repo-mod",
                    "name": "OrderRepo",
                    "type": "Module",
                    "parentId": "api",
                    "relationships": [{"target": "db", "typeId": "queries"}],
                },
                {"id": "db", "name": "Ledger DB", "type": "Database", "parentId": "sys"},
                {"id": "eks-node", "name": "EKS", "type": "Node"},
                {"id": "rds-node", "name": "RDS", "type": "Node"},
            ],
            c4_levels={
                "sys": C4Level.CONTEXT.value,
                "api": C4Level.CONTAINER.value,
                "repo-mod": C4Level.COMPONENT.value,
                "db": C4Level.CONTAINER.value,
                "eks-node": C4Level.DEPLOYMENT_NODE.value,
                "rds-node": C4Level.DEPLOYMENT_NODE.value,
            },
            deployments=[
                DeploymentMapping(element_id="api", node_id="eks-node"),
                DeploymentMapping(element_id="db", node_id="rds-node"),
            ],
            runtime={
                "eks-node": RuntimeBinding(provider="aws", resource_id="eks-orders"),
                "rds-node": RuntimeBinding(provider="aws", resource_id="rds-ledger"),
            },
        )
        sources_data: Dict[str, List[Dict[str, Any]]] = {
            "AWS": [
                dataclasses.asdict(
                    make_node(
                        "aws-eks",
                        "eks-orders",
                        depth=2,
                        source="AWS",
                        resource_type="AWS::EKS::Cluster",
                        extra_fields={"identifier": "eks-orders"},
                    )
                ),
                dataclasses.asdict(
                    make_node(
                        "aws-rds",
                        "rds-ledger",
                        depth=2,
                        source="AWS",
                        resource_type="AWS::RDS::DBInstance",
                        extra_fields={"identifier": "rds-ledger"},
                    )
                ),
            ]
        }
        catalog = synthesize_product_catalog(sources_data, manifest=parsed)
        self.assertGreaterEqual(len(catalog.relationships), 1)

    def test_link_reconciler_excludes_failed_connectors(self) -> None:
        from test_manager import StubConnector, bare_manager

        healthy = StubConnector("ArchitectureAsCode")
        failed = StubConnector("GitHub")
        mgr: SyncManager = bare_manager([healthy, failed])
        mgr.state.failed_sources = {"GitHub"}
        reconciler = mgr.trees._link_reconciler()
        self.assertEqual([c.source_name for c in reconciler.connectors], ["ArchitectureAsCode"])


class TestCanonicalFinOpsDqAndGenieCompleteness(ConfigSandbox):
    def test_canonical_publisher_stages_into_canonical_stage_path_when_set(self) -> None:
        with (
            tempfile.TemporaryDirectory() as sync_vol,
            tempfile.TemporaryDirectory() as stage_vol,
            patch("ardoq_sync.canonical.orchestrator.VOLUMES_PREFIX", os.sep),
        ):
            Config.CANONICAL_EXECUTION = "job"
            Config.CANONICAL_STAGE_PATH = stage_vol
            flags = MagicMock()
            flags.is_enabled.return_value = True
            sync_store = DatabricksStore(sync_vol, os.path.join(sync_vol, "state.json"))
            publisher = build_canonical_publisher(flags, sync_store)
            assert publisher is not None
            run = "20261123T120000Z-abcd1234"
            publisher.publish(run, {"AWS": [{"id": "i-1"}]}, {}, {})
            stage_store = DatabricksStore(stage_vol, os.path.join(stage_vol, "state.json"))
            self.assertEqual(sync_store.list_stage_batches(), [])
            self.assertEqual(
                [(b.batch_id, b.name) for b in stage_store.list_stage_batches()],
                [(run, "aws")],
            )

    def test_atomic_stage_run_hides_files_until_committed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vol = os.path.join(tmp, "vol")
            os.makedirs(vol)
            store = DatabricksStore(vol, os.path.join(vol, "state.json"))
            run = "20261123T120000Z-abcd1234"
            store.begin_stage_run(run)
            store.write_stage_batch(run, "aws", [{"id": "i-1"}])
            self.assertEqual(store.list_stage_batches(), [])
            store.commit_stage_run(run)
            batches = store.list_stage_batches()
            self.assertEqual([(b.batch_id, b.name) for b in batches], [(run, "aws")])

    def test_duplicate_servicenow_dog_tags_do_not_link_or_allocate_spend(self) -> None:
        scenario = ServiceNowScenario()
        records = {
            "ServiceNow": [
                snow("app1", "BusinessApplication", dog_tag_apm="APM00001"),
                snow("app2", "BusinessApplication", dog_tag_apm="APM00001"),
            ],
            "AWS": [
                make_node(
                    "aws-1",
                    "i-1",
                    depth=2,
                    source="AWS",
                    resource_type="AWS::EC2::Instance",
                    extra_fields={"identifier": "i-1", "dog_tag_apm": "APM00001"},
                )
            ],
        }
        scenario.sync(0, records, {"ServiceNow": [cost("c1", dog_tag_apm="APM00001")]})
        self.assertEqual(scenario.relationships(), set())
        fact_table = f"`arch`.`{SCHEMAS.gold}`.`{finops.FINOPS_FACT_TABLE}`"
        (fact_row,) = scenario.warehouse.rows(fact_table)
        self.assertTrue(fact_row["is_unallocated"])

    def test_dq_exceptions_null_safety_and_provider_specific_accuracy_in_duckdb(self) -> None:
        conn = duckdb.connect()
        self.addCleanup(conn.close)
        for macro in (
            "try_to_timestamp(x) AS TRY_CAST(x AS TIMESTAMP)",
            "try_to_date(x) AS TRY_CAST(x AS DATE)",
            "arrays_overlap(a, b) AS list_has_any(a, b)",
        ):
            conn.execute(f"CREATE MACRO {macro}")
        for name, statement in _canonical_tables().items():
            ddl = statement.split(") COMMENT '", 1)[0] + (")" if ") COMMENT '" in statement else "")
            conn.execute(for_duckdb(ddl.replace("IDENTIFIER(:table)", f"`{name}`")))
        for name, body in [
            *gold_reconciliation.view_definitions("arch", SCHEMAS).items(),
            *((rel.name, body) for rel, body, _ in data_quality_views("arch", SCHEMAS)),
        ]:
            conn.execute(f'CREATE VIEW "{SCHEMAS.gold}__{name}" AS {for_duckdb(body)}')

        b1 = "20261123T120000Z-00000001"
        ts = "TIMESTAMP '2026-11-23 12:00:00'"
        statements = [
            (
                f'INSERT INTO "{SCHEMAS.silver_cleansed}__aws_clean" VALUES '  # noqa: S608
                "('AWS', 'aws-other', 'other', 'other', 'AWS::EC2::Instance', NULL, "
                "'eu-west-1', NULL, 'h1', '{\"extra_fields\":{\"identifier\":\"i-other\"}}', "
                f"{ts}, '{b1}', '/p')"
            ),
            (
                f'INSERT INTO "{SCHEMAS.silver_cleansed}__azure_clean" VALUES '  # noqa: S608
                "('Azure', 'az-1', 'vm1', 'vm1', 'microsoft.compute/virtualmachines', NULL, "
                "'eastus', NULL, 'h2', '{\"extra_fields\":"
                f"{{\"azure_id\":\"/subscriptions/1/vm1\"}}}}', {ts}, '{b1}', '/p')"
            ),
            (
                f'INSERT INTO "{SCHEMAS.silver_cleansed}__servicenow_clean" VALUES '  # noqa: S608
                "('ServiceNow', 'sn-1', 'vm1', 'vm1', 'cmdb_ci_vm_instance', NULL, 'eastus', "
                'NULL, \'h3\', \'{"depth":2,"extra_fields":{"runtime_provider":"aws",'
                f"\"runtime_resource_id\":\"i-missing\"}}}}', {ts}, '{b1}', '/p')"
            ),
            (
                f'INSERT INTO "{SCHEMAS.silver_canonical}__entity_xref" VALUES '  # noqa: S608
                f"('Azure', 'az-1', 'ENT-1', 'EXACT_NATURAL_KEY', '{b1}', '{b1}', NULL, {ts}), "
                f"('ServiceNow', 'sn-1', 'ENT-1', 'EXACT_NATURAL_KEY', '{b1}', '{b1}', NULL, {ts})"
            ),
            (
                f'INSERT INTO "{SCHEMAS.silver_canonical}__canonical_entity" '  # noqa: S608
                "(enterprise_entity_id, record_status, canonical_name, entity_type, region, "
                "owner_email, application_criticality, data_sensitivity, contributing_sources, "
                "_attr_provenance, first_seen_at, updated_at) VALUES "
                "('ENT-1', 'ACTIVE', 'vm1', 'vm', 'eastus', 'o@example.com', 'TIER_2', "
                "'INTERNAL', ['Azure', 'ServiceNow'], "
                f"MAP {{'canonical_name': 'ServiceNow'}}, {ts}, {ts})"
            ),
            (
                f'INSERT INTO "{SCHEMAS.silver_cleansed}__quarantine_items" VALUES '  # noqa: S608
                f"('{b1}', 'AWS', 'q-1', 'MISSING_IDENTITY', NULL, '{{}}', FALSE, {ts})"
            ),
        ]
        for stmt in statements:
            conn.execute(stmt)

        refresh_sql = (
            data_quality_exceptions_refresh("arch", SCHEMAS)
            .removeprefix(EXCEPTIONS_REFRESH_OPENING)
            .removesuffix(EXCEPTIONS_REFRESH_CLOSING)
        )
        rows = conn.execute(for_duckdb(refresh_sql)).fetchall()
        by_code = {row[4]: row for row in rows}
        self.assertIn("PHANTOM_CMDB_CI", by_code)
        self.assertIn("QUARANTINED_RECORD", by_code)
        for row in rows:
            self.assertIsNotNone(row[1], row)
            self.assertIsNotNone(row[11], row)

        dim_refresh_sql = (
            data_quality_dimensions_refresh("arch", SCHEMAS)
            .removeprefix(DIMENSIONS_REFRESH_OPENING)
            .removesuffix(DIMENSIONS_REFRESH_CLOSING)
        )
        conn.execute(
            f'INSERT INTO "{SCHEMAS.gold}__{DQ_DIMENSIONS_TABLE}" {for_duckdb(dim_refresh_sql)}'  # noqa: S608
        )
        dim_sql = (
            "SELECT source_system, accuracy_pct "  # noqa: S608
            f'FROM "{SCHEMAS.gold}__vw_data_quality_dimension_scores"'
        )
        dim_rows = conn.execute(dim_sql).fetchall()
        accuracy_by_source = dict(dim_rows)
        self.assertEqual(accuracy_by_source["ServiceNow"], 0.0)
        self.assertIsNone(accuracy_by_source["Azure"])

    def test_genie_personas_and_metric_views_expose_csdm_dog_tags_and_governance(self) -> None:
        views = {view.name: view for _, view in canonical_metric_views("arch", SCHEMAS)}
        for mv_name in ("mv_enterprise_risk_posture", "mv_pattern_and_resiliency_conformance"):
            dims = {d.name for d in views[mv_name].dimensions}
            self.assertTrue({"dog_tag_apm", "dog_tag_trmp", "csdm_class", "csdm_domain"} <= dims)
        estate_dims = {d.name for d in views["mv_estate_and_provenance_health"].dimensions}
        self.assertTrue({"csdm_class", "csdm_domain", "csdm_lifecycle_stage"} <= estate_dims)

        po_tables = {
            t["identifier"].rsplit(".", 1)[1]
            for t in genie_space(PERSONA_PRODUCT_OWNER, "arch", SCHEMAS, "inventory")[
                "data_sources"
            ]["tables"]
        }
        self.assertTrue(
            {
                "v_evidence_drift_findings",
                "v_evidence_policy_violations",
                "vw_data_quality_exceptions",
            }
            <= po_tables
        )
        c_suite_tables = {
            t["identifier"].rsplit(".", 1)[1]
            for t in genie_space(PERSONA_C_SUITE, "arch", SCHEMAS, "inventory")["data_sources"][
                "tables"
            ]
        }
        self.assertTrue(
            {"v_evidence_drift_findings", "v_evidence_policy_violations"} <= c_suite_tables
        )
