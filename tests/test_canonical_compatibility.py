"""The canonical data model leaves the existing read surface as it was.

The Unity Catalog publishers, the read model and the API never import the
canonical package or read its flag, so turning the flag on cannot change a
statement they run. No canonical module reads `UNITY_CATALOG_SCHEMA` or names
one of its tables or views, except the Genie ontology: it describes both surfaces
for Genie, runs no statement, and gives the canonical job only
its Gold metric views. The one thing the model adds to the read surface is its
signed data quality envelope, which the read model publishes with the rest of the
signed files (ADR 0021): only Task 5 writes one, under a category of its own and
with the canonical key. A canonical failure leaves a sync's results as they were.
"""

import ast
import re
import unittest
from pathlib import Path
from typing import List, Set
from unittest.mock import MagicMock

from _catalog_doubles import scripted
from _testsupport import as_mock
from test_manager import bare_manager

from ardoq_sync.canonical import site_rotation
from ardoq_sync.canonical.data_quality import CANONICAL_DATA_QUALITY_CATEGORY
from ardoq_sync.main import DRIFT_EVIDENCE_CATEGORY
from ardoq_sync.read_surface import (
    SITE_ROTATION_CATEGORY,
    TABLE_CATALOG_ITEMS,
    TABLE_SYNC_RUNS,
    VIEW_CATALOG_ITEMS,
    VIEW_SOURCES,
    VIEW_SYNC_RUNS,
)
from ardoq_sync.store.read_model_tables import TABLES
from ardoq_sync.sync.manager_handoff import (
    ARCHITECTURE_POLICY_EVIDENCE_CATEGORY,
    DATA_QUALITY_EVIDENCE_CATEGORY,
    THREAT_INTEL_EVIDENCE_CATEGORY,
    THREAT_INTEL_PARTIAL_EVIDENCE_CATEGORY,
)
from ardoq_sync.utils.flag_keys import FF_FEATURE_CANONICAL_DATA_MODEL

SRC = Path(__file__).resolve().parent.parent / "src" / "ardoq_sync"
CANONICAL = SRC / "canonical"
ONTOLOGY = CANONICAL / "genie_ontology.py"
# Categories the sync signs with HMAC_SALT_KEY; the canonical key signs none of them.
SYNC_CATEGORIES = (
    DRIFT_EVIDENCE_CATEGORY,
    ARCHITECTURE_POLICY_EVIDENCE_CATEGORY,
    DATA_QUALITY_EVIDENCE_CATEGORY,
    THREAT_INTEL_EVIDENCE_CATEGORY,
    THREAT_INTEL_PARTIAL_EVIDENCE_CATEGORY,
)
# The publishers of UNITY_CATALOG_SCHEMA, the read model and the control-plane API.
EXISTING_SURFACE = [
    SRC / "sync" / "unity_catalog.py",
    SRC / "sync" / "read_model.py",
    *sorted((SRC / "api").rglob("*.py")),
]


def imported_modules(path: Path) -> Set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    modules: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module)
    return modules


def top_level_imports(path: Path) -> Set[str]:
    """Modules imported when ``path`` is imported: not in a function or a class, and
    not under ``if TYPE_CHECKING:``."""
    modules: Set[str] = set()
    pending: List[ast.stmt] = list(ast.parse(path.read_text(encoding="utf-8")).body)
    while pending:
        node = pending.pop()
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module)
        elif isinstance(node, ast.If):
            checking = isinstance(node.test, ast.Name) and node.test.id == "TYPE_CHECKING"
            pending.extend(node.orelse if checking else [*node.body, *node.orelse])
        elif isinstance(node, ast.Try):
            pending.extend([*node.body, *node.orelse, *node.finalbody])
            for handler in node.handlers:
                pending.extend(handler.body)
    return modules


def existing_names() -> List[str]:
    names = [TABLE_CATALOG_ITEMS, TABLE_SYNC_RUNS, VIEW_CATALOG_ITEMS, VIEW_SOURCES, VIEW_SYNC_RUNS]
    for table, (_, view) in TABLES.items():
        names += [table, view]
    return names


class TestExistingSurface(unittest.TestCase):
    def test_the_publishers_and_the_api_neither_import_the_model_nor_read_its_flag(self):
        for path in EXISTING_SURFACE:
            with self.subTest(path=path.name):
                modules = imported_modules(path)
                self.assertFalse({m for m in modules if m.startswith("ardoq_sync.canonical")})
                text = path.read_text(encoding="utf-8")
                self.assertNotIn("FF_FEATURE_CANONICAL_DATA_MODEL", text)
                self.assertNotIn(FF_FEATURE_CANONICAL_DATA_MODEL, text)

    def test_no_sync_module_imports_the_model_and_the_manager_only_when_it_runs(self):
        # The sync runs with the model switched off, so it loads none of it until
        # the manager is asked to run it.
        sync = sorted((SRC / "sync").glob("*.py"))
        names = {path.name for path in sync}
        self.assertLessEqual(
            {"catalog_ops.py", "connector_discovery.py", "native_delta.py", "run_records.py"},
            names,
        )
        for path in sync:
            modules = (
                top_level_imports(path) if path.name == "manager.py" else (imported_modules(path))
            )
            with self.subTest(path=path.name):
                self.assertFalse({m for m in modules if m.startswith("ardoq_sync.canonical")})

    def test_the_model_s_imports_are_found_wherever_a_module_makes_them(self):
        manager = SRC / "sync" / "manager.py"
        self.assertIn("ardoq_sync.canonical.orchestrator", imported_modules(manager))
        self.assertNotIn("ardoq_sync.canonical.orchestrator", top_level_imports(manager))

    def test_no_canonical_module_names_the_existing_schema_or_its_objects(self):
        names = existing_names()
        for path in sorted(p for p in CANONICAL.glob("*.py") if p != ONTOLOGY):
            text = path.read_text(encoding="utf-8")
            with self.subTest(path=path.name):
                # Only the layout's separation check mentions the setting, to refuse it.
                self.assertNotIn("Config.UNITY_CATALOG_SCHEMA", text)
                for name in names:
                    self.assertIsNone(re.search(rf"\b{re.escape(name)}\b", text), name)


class TestGenieOntology(unittest.TestCase):
    def test_the_ontology_runs_no_statement(self):
        text = ONTOLOGY.read_text(encoding="utf-8")
        self.assertNotIn("ardoq_sync.store.sql_warehouse", imported_modules(ONTOLOGY))
        self.assertNotIn(".execute(", text)
        self.assertNotIn("Config.UNITY_CATALOG_SCHEMA", text)

    def test_the_canonical_job_takes_only_its_gold_metric_views(self):
        for path in sorted(p for p in CANONICAL.glob("*.py") if p != ONTOLOGY):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            imported = {
                alias.name
                for node in ast.walk(tree)
                if isinstance(node, ast.ImportFrom)
                and node.module == "ardoq_sync.canonical.genie_ontology"
                for alias in node.names
            }
            with self.subTest(path=path.name):
                self.assertLessEqual(imported, {"canonical_metric_views"})


class TestCanonicalEnvelopes(unittest.TestCase):
    def test_only_task_five_writes_an_envelope_under_its_own_category(self):
        writers = sorted(
            path.name for path in CANONICAL.glob("*.py") if ".write_evidence(" in path.read_text()
        )
        self.assertEqual(writers, ["data_quality.py", "site_rotation.py"])
        text = (CANONICAL / "data_quality.py").read_text(encoding="utf-8")
        call = text[text.index(".write_evidence(") :]
        self.assertIn("CANONICAL_DATA_QUALITY_CATEGORY,", call[:200])
        self.assertIn("signing_key=self._signing_key", call[:300])
        self.assertNotIn("HMAC_SALT_KEY", text)
        self.assertNotIn(CANONICAL_DATA_QUALITY_CATEGORY, SYNC_CATEGORIES)

    def test_the_rotation_ledger_signs_with_the_canonical_key_alone(self):
        text = (CANONICAL / "site_rotation.py").read_text(encoding="utf-8")
        self.assertEqual(text.count(".write_evidence("), 1)
        call = text[text.index(".write_evidence(") :]
        self.assertIn("EVIDENCE_CATEGORY, EVIDENCE_SOURCE,", call[:200])
        self.assertIn("signing_key=self._signing_key", call[:300])
        self.assertEqual(
            (site_rotation.EVIDENCE_CATEGORY, site_rotation.EVIDENCE_SOURCE),
            ("site_rotation", "GoldSiteRotation"),
        )
        self.assertNotIn(site_rotation.EVIDENCE_CATEGORY, SYNC_CATEGORIES)
        self.assertEqual(SITE_ROTATION_CATEGORY, site_rotation.EVIDENCE_CATEGORY)
        # It names neither the sync's key nor an object of the read schema, which
        # the canonical job has no grant on.
        for name in (
            "site_rotation.py",
            "site_rotation_extraction.py",
            "site_rotation_moves.py",
            "site_rotation_views.py",
        ):
            module = (CANONICAL / name).read_text(encoding="utf-8")
            with self.subTest(module=name):
                self.assertNotIn("HMAC_SALT_KEY", module)
                self.assertNotIn("v_evidence", module)
                self.assertNotIn("ardoq_sync.sync", module)
                self.assertNotIn("UNITY_CATALOG_SCHEMA", module)


class TestSyncResults(unittest.TestCase):
    def test_a_canonical_failure_leaves_the_runs_results_unchanged(self):
        mgr = bare_manager()
        mgr.state.run_id = "20261120T120000Z-0123abcd"
        scripted(mgr.state.lifecycle).tripped_sources = frozenset()
        mgr.state.extracted = {"Azure": 3}
        mgr.state.changes = {"Azure": (1, 0)}
        before = mgr.handoff.run_results({})
        mgr.state.canonical = MagicMock(execution="sync")
        as_mock(mgr.state.canonical).publish.side_effect = RuntimeError("warehouse gone")
        with self.assertLogs("test.SyncManager", "ERROR"):
            mgr.handoff.publish_canonical()
        self.assertEqual(mgr.handoff.run_results({}), before)


if __name__ == "__main__":
    unittest.main()
