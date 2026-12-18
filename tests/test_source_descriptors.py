"""The source descriptors (ADR 0040): the two tables are consistent, the lists
built from them say what the tables say, and every place a source is still
written by hand agrees with them. A failure names the place to change."""

import ast
import dataclasses
import importlib
import unittest
from pathlib import Path
from typing import Any, Dict, Iterable, List, Set, Tuple

from test_bootstrap_platform import artefacts, field_specs

from ardoq_sync import registries, source_descriptors
from ardoq_sync.api.service import source_catalog
from ardoq_sync.architecture import ardoq_blueprint
from ardoq_sync.canonical import classification, layout, site_rotation_views
from ardoq_sync.declared_sources.definition import packaged_definitions
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.setting_parsers import (
    DEFAULT_WORKSPACE_SOURCES,
    WORKSPACE_ID_SETTINGS,
    WORKSPACE_SETTING_SOURCES,
)
from ardoq_sync.source_descriptors import (
    SOURCES,
    WORKSPACES,
    Source,
    SourceDescriptorError,
    Workspace,
    validate,
)
from ardoq_sync.sync import node_quality
from ardoq_sync.utils import feature_flags

ROOT = Path(__file__).resolve().parent.parent
CONNECTORS = ROOT / "src" / "ardoq_sync" / "connectors"
GUIDE = ROOT / "docs" / "adding_a_source.md"
CONFIG_GUIDE = ROOT / "docs" / "ardoq_sync_config_management.md"

DEFAULT = Workspace("default", "ARDOQ_WORKSPACE_ID", "Portfolio", "Default")
OWN = Workspace("crm", "CRM_ARDOQ_WORKSPACE_ID", "CRM", "CRM")
ENTRY = Source("Portal", "default", "portal", "Portal", "cloud", "connector.portal.enabled")
CRM = Source("Crm", "crm", "crm", "CRM", "cloud", "connector.crm.enabled")


def changed(source: Source, **values: Any) -> Source:
    described: Dict[str, Any] = {**dataclasses.asdict(source), **values}
    return Source(**described)


def workspace(**values: Any) -> Workspace:
    """The workspace ``OWN`` with ``values`` in place of its own."""
    described: Dict[str, Any] = {**dataclasses.asdict(OWN), **values}
    return Workspace(**described)


class TestValidation(unittest.TestCase):
    def refused(self, pattern: str, workspaces: Tuple[Workspace, ...], *sources: Source) -> None:
        with self.assertRaisesRegex(SourceDescriptorError, pattern):
            validate(workspaces, sources)

    def test_the_shipped_tables_are_consistent(self) -> None:
        validate(WORKSPACES, SOURCES)

    def test_a_small_pair_of_tables_is_accepted(self) -> None:
        validate((DEFAULT, OWN), (ENTRY, CRM, Source("CrmLibrary", "crm", listed=False)))

    def test_the_default_workspace_comes_first_and_cannot_fall_back(self) -> None:
        self.refused("described first", (OWN, DEFAULT), ENTRY, CRM)
        self.refused("described first", ())
        fallback = dataclasses.replace(DEFAULT, falls_back_to_default=True)
        self.refused("fall back to itself", (fallback,), ENTRY)

    def test_a_workspace_needs_a_key_a_setting_a_name_and_a_label(self) -> None:
        for values, pattern in (
            ({"role": "CRM"}, "lower-case key"),
            ({"setting": "CRM_WORKSPACE"}, "ARDOQ_WORKSPACE_ID"),
            ({"ardoq_name": ""}, "a name and a label"),
            ({"label": ""}, "a name and a label"),
        ):
            with self.subTest(values=values):
                self.refused(pattern, (DEFAULT, workspace(**values)), ENTRY, CRM)

    def test_a_workspace_is_described_once_and_used(self) -> None:
        twin = workspace(setting="OTHER_ARDOQ_WORKSPACE_ID")
        self.refused("Workspace role described more than once: crm", (DEFAULT, OWN, twin), ENTRY)
        same_setting = workspace(role="erp")
        self.refused("Workspace setting described more than once", (DEFAULT, OWN, same_setting))
        self.refused("No source pushes to the workspace: crm", (DEFAULT, OWN), ENTRY)

    def test_a_source_needs_a_usable_name_a_described_workspace_and_a_known_mode(self) -> None:
        for values, pattern in (
            ({"name": "9lives"}, "not usable"),
            ({"name": "has space"}, "not usable"),
            ({"name": "ThreatIntel"}, "not usable"),
            ({"workspace": "nowhere"}, "which is not described"),
            ({"sync_mode": "push"}, "unknown sync mode"),
        ):
            with self.subTest(values=values):
                self.refused(pattern, (DEFAULT,), changed(ENTRY, **values))

    def test_a_listed_source_is_described_in_full_and_an_unlisted_one_not_at_all(self) -> None:
        for field in ("api_id", "display_name", "kind", "flag"):
            with self.subTest(missing=field):
                self.refused("is listed, so it needs", (DEFAULT,), changed(ENTRY, **{field: ""}))
        self.refused("lower-case key", (DEFAULT,), changed(ENTRY, api_id="Portal"))
        self.refused("connector.<key>.enabled", (DEFAULT,), changed(ENTRY, flag="portal.on"))
        self.refused("is not listed, so it has no", (DEFAULT,), changed(ENTRY, listed=False))

    def test_names_table_names_api_ids_and_flags_are_unique(self) -> None:
        other = Source("Other", "default", "other", "Other", "cloud", "connector.other.enabled")
        for values, pattern in (
            ({"name": "Portal"}, "Source described more than once: Portal"),
            ({"name": "PORTAL"}, "Source table name described more than once: portal"),
            ({"api_id": "portal"}, "API id described more than once: portal"),
            ({"flag": "connector.portal.enabled"}, "Connector flag described more than once"),
        ):
            with self.subTest(values=values):
                self.refused(pattern, (DEFAULT,), ENTRY, changed(other, **values))


class TestDerivedLists(unittest.TestCase):
    def test_the_api_lists_every_listed_source_in_the_order_described(self) -> None:
        listed = [source for source in SOURCES if source.listed]
        self.assertEqual(
            source_catalog.SOURCES,
            [
                {
                    "id": source.api_id,
                    "source_name": source.name,
                    "display_name": source.display_name,
                    "kind": source.kind,
                    "sync_mode": source.sync_mode,
                    "feature_flag": source.flag,
                }
                for source in listed
            ],
        )
        self.assertIsNone(source_catalog.by_source_name("IriusRiskLibrary"))
        entrio = source_catalog.by_id("entrio")
        assert entrio is not None
        self.assertEqual(entrio["sync_mode"], "native_delta")

    def test_each_workspace_is_a_setting_and_a_role_in_the_order_described(self) -> None:
        self.assertEqual(WORKSPACE_ID_SETTINGS, tuple(w.setting for w in WORKSPACES))
        self.assertEqual(ardoq_blueprint.ROLE_NAMES, tuple(w.role for w in WORKSPACES))
        self.assertEqual(ardoq_blueprint.ROLE_NAMES[0], "default")
        for role, workspace in zip(ardoq_blueprint.ROLES, WORKSPACES, strict=True):
            self.assertEqual(
                (role.role, role.setting, role.expected_name),
                (workspace.role, workspace.setting, workspace.ardoq_name),
            )

    def test_a_setting_names_the_sources_of_its_workspace(self) -> None:
        self.assertEqual(
            WORKSPACE_SETTING_SOURCES["IRIUSRISK_ARDOQ_WORKSPACE_ID"],
            ("IriusRisk", "IriusRiskLibrary"),
        )
        self.assertEqual(WORKSPACE_SETTING_SOURCES["ARDOQ_WORKSPACE_ID"], ("Entrio",))
        pushed = [name for names in WORKSPACE_SETTING_SOURCES.values() for name in names]
        self.assertCountEqual(pushed, [source.name for source in SOURCES])

    def test_only_the_marked_workspaces_fall_back_to_the_default_one(self) -> None:
        self.assertEqual(
            ardoq_blueprint.DEFAULT_WORKSPACE_ROLES, ("architecture", "iriusrisk", "lucidchart")
        )
        self.assertEqual(
            DEFAULT_WORKSPACE_SOURCES,
            frozenset({"ArchitectureAsCode", "IriusRisk", "IriusRiskLibrary", "Lucidchart"}),
        )

    def test_threat_intelligence_rides_with_the_marked_workspaces_only(self) -> None:
        intel = source_descriptors.THREAT_INTEL_SOURCE
        with_intel = [role.role for role in ardoq_blueprint.ROLES if intel in role.sources]
        self.assertEqual(with_intel, ["architecture", "github", "servicenow"])
        for role in ardoq_blueprint.ROLES:
            own = tuple(name for name in role.sources if name != intel)
            self.assertEqual(own, source_descriptors.sources_of(role.role))
        self.assertNotIn(intel, source_descriptors.SOURCE_NAMES)

    def test_the_canonical_model_names_a_table_after_each_source_it_keeps(self) -> None:
        tokens = dict(layout.SOURCE_TABLE_TOKENS)
        self.assertEqual(tokens, {s.name: s.name.lower() for s in SOURCES if s.canonical})
        self.assertNotIn("ProductReference", tokens)
        self.assertEqual(tokens["IBM_ACE"], "ibm_ace")
        self.assertEqual(list(tokens), sorted(tokens, key=str.casefold))


def connector_source_names() -> Dict[str, str]:
    """The source name each connector module publishes under: the ``source_name``
    it hands its base class, a literal or a constant of the module."""
    found: Dict[str, str] = {}
    for path in sorted(CONNECTORS.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        module = importlib.import_module(f"ardoq_sync.connectors.{path.stem}")
        for node in ast.walk(tree):
            for keyword in node.keywords if isinstance(node, ast.Call) else ():
                if keyword.arg != "source_name":
                    continue
                if isinstance(keyword.value, ast.Constant):
                    found[path.name] = str(keyword.value.value)
                elif isinstance(keyword.value, ast.Name):
                    found[path.name] = str(getattr(module, keyword.value.id, ""))
    return found


class TestHandWrittenPlaces(unittest.TestCase):
    """Each test names the file a new source or workspace still has to be added to."""

    def known(self, where: str, names: Iterable[str], extra: Iterable[str] = ()) -> None:
        unknown = sorted(set(names) - set(source_descriptors.SOURCE_NAMES) - set(extra))
        self.assertEqual(
            unknown, [], f"{where} names a source ardoq_sync/source_descriptors.py does not."
        )

    def test_utils_feature_flags_has_a_constant_for_each_connector_flag(self) -> None:
        constants = {
            value for name, value in vars(feature_flags).items() if name.startswith("FF_CONNECTOR_")
        }
        self.assertEqual(constants, set(source_descriptors.CONNECTOR_FLAGS))

    def test_engine_settings_has_a_field_for_each_workspace_setting(self) -> None:
        fields = {field.name for field in dataclasses.fields(EngineSettings)}
        missing = [w.setting for w in WORKSPACES if w.setting.lower() not in fields]
        self.assertEqual(missing, [])

    def test_the_bootstrap_asks_for_each_workspace_and_falls_back_as_the_engine(self) -> None:
        self.assertEqual(
            field_specs.WORKSPACES, tuple((w.role, w.setting, w.label) for w in WORKSPACES)
        )
        self.assertEqual(
            artefacts._DEFAULT_WORKSPACE_ROLES,
            source_descriptors.DEFAULT_WORKSPACE_ROLES,
        )

    def test_each_listed_source_has_a_connector_and_each_connector_a_description(self) -> None:
        published = connector_source_names()
        self.known("A module of ardoq_sync/connectors", published.values())
        declared = [definition.source for definition in packaged_definitions()]
        self.known("A mapping file of ardoq_sync/declared_sources", declared)
        self.assertEqual(sorted(set(declared) & set(published.values())), [])
        read = {*published.values(), *declared}
        without = sorted({s.name for s in SOURCES if s.listed} - read)
        self.assertEqual(without, [], "A listed source has no connector module or mapping file.")

    def test_the_orders_of_trust_name_only_described_sources(self) -> None:
        providers = layout.THREAT_INTEL_PROVIDERS
        defaults = registries.RegistryManager.DEFAULT_CANONICAL_SURVIVORSHIP_REGISTRY
        for attribute, sources in defaults.items():
            self.known(f"registries.py, attribute {attribute},", sources, providers)
        self.assertEqual(
            layout.SURVIVORSHIP_SOURCES,
            frozenset(layout.SOURCE_TABLE_TOKENS) | frozenset(providers),
        )

    def test_the_groups_of_sources_name_only_described_sources(self) -> None:
        groups: List[Tuple[str, Iterable[str]]] = [
            ("ardoq_blueprint.TAG_MAPPED_SOURCES", ardoq_blueprint.TAG_MAPPED_SOURCES),
            ("ardoq_blueprint.ALL_SOURCES", ardoq_blueprint.ALL_SOURCES),
            ("site_rotation_views.PLACEMENT_SOURCES", site_rotation_views.PLACEMENT_SOURCES),
            ("site_rotation_views.DECLARED_SOURCES", site_rotation_views.DECLARED_SOURCES),
            ("classification.NON_ESTATE_SOURCES", classification.NON_ESTATE_SOURCES),
            ("node_quality.RUNTIME_SOURCES", node_quality.RUNTIME_SOURCES),
            ("node_quality.DRAWING_SOURCES", node_quality.DRAWING_SOURCES),
        ]
        for where, names in groups:
            with self.subTest(where=where):
                self.known(where, names, (source_descriptors.THREAT_INTEL_SOURCE,))


def table_rows(text: str, heading: str) -> List[Tuple[str, ...]]:
    """The rows of the table under ``heading``, without its header and rule."""
    section = text.split(f"## {heading}\n", 1)[1].split("\n## ", 1)[0]
    lines = [line for line in section.splitlines() if line.startswith("|")]
    return [
        tuple(cell.strip().strip("`") for cell in line.strip("|").split("|")) for line in lines[2:]
    ]


class TestGuide(unittest.TestCase):
    """docs/adding_a_source.md lists what is described, so it cannot go stale."""

    def setUp(self) -> None:
        self.text = GUIDE.read_text(encoding="utf-8")

    def test_the_guide_lists_every_source(self) -> None:
        expected = [
            (
                s.name,
                s.api_id or "-",
                s.flag or "-",
                s.workspace,
                "yes" if s.canonical else "no",
            )
            for s in SOURCES
        ]
        self.assertEqual(table_rows(self.text, "The sources today"), expected)

    def test_the_guide_lists_every_workspace(self) -> None:
        expected = [
            (
                w.role,
                w.setting,
                w.ardoq_name,
                "yes" if w.falls_back_to_default else "no",
                "yes" if w.threat_intel else "no",
            )
            for w in WORKSPACES
        ]
        self.assertEqual(table_rows(self.text, "The workspaces today"), expected)

    def test_every_file_the_guide_names_exists(self) -> None:
        named: Set[str] = set()
        for word in self.text.replace("(", " ").replace(")", " ").split():
            path = word.strip("`.,:;")
            known = path.startswith(("src/", "scripts/", "tests/", "docs/", "examples/"))
            if known and "<" not in path:
                named.add(path)
        self.assertGreater(len(named), 8)
        missing = sorted(path for path in named if not (ROOT / path).exists())
        self.assertEqual(missing, [])

    def test_the_configuration_guide_names_every_connector_flag(self) -> None:
        text = CONFIG_GUIDE.read_text(encoding="utf-8")
        missing = sorted(flag for flag in source_descriptors.CONNECTOR_FLAGS if flag not in text)
        self.assertEqual(missing, [])


if __name__ == "__main__":
    unittest.main()
