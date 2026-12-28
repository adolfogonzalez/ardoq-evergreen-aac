"""The source descriptors (ADR 0040): the two tables are consistent, the lists
built from them say what the tables say, and every place a source is still
written by hand agrees with them. A failure names the place to change."""

import ast
import dataclasses
import importlib
import inspect
import json
import re
import sys
import unittest
from dataclasses import dataclass
from pathlib import Path
from typing import (
    Any,
    Callable,
    Dict,
    FrozenSet,
    Iterable,
    List,
    Mapping,
    Optional,
    Set,
    Tuple,
    cast,
)
from unittest import mock

from test_bootstrap_platform import artefacts, field_specs, validators

from ardoq_sync import default_registries, registries, source_descriptors
from ardoq_sync.api.service import source_catalog
from ardoq_sync.architecture import (
    ai_products,
    ardoq_blueprint,
    ardoq_use_cases,
    cloud_network_catalogue,
    drift,
    network_exposure_catalogue,
    product_diagrams,
    resiliency_evidence,
    technology_products,
)
from ardoq_sync.canonical import (
    ai_governance,
    classification,
    hosting_exposure_sql,
    layout,
    site_rotation_views,
)
from ardoq_sync.cmdb_first import attributes as cmdb_attributes
from ardoq_sync.connectors import architecture_scorecard, kubernetes_nodes
from ardoq_sync.data_architecture import model as data_model
from ardoq_sync.declared_sources.definition import packaged_definitions
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.messaging import model as messaging_model
from ardoq_sync.security_findings import catalog as findings_catalog
from ardoq_sync.security_findings import model as findings_model
from ardoq_sync.setting_parsers import (
    DEFAULT_WORKSPACE_SOURCES,
    WORKSPACE_ID_SETTINGS,
    WORKSPACE_SETTING_SOURCES,
)
from ardoq_sync.source_descriptors import (
    SOURCES,
    SOURCES_BY_NAME,
    TRAIT_CLOUD,
    TRAIT_CMDB_NAMED,
    TRAIT_DRAWING,
    TRAIT_MACHINE_DISCOVERY,
    TRAIT_RUNTIME,
    TRAIT_WORK,
    TRAITS,
    WORKSPACES,
    Source,
    SourceDescriptorError,
    Workspace,
    bound_first,
    provider_sources,
    sources_with,
    table_tokens_with,
    validate,
    workspaces_with,
)
from ardoq_sync.sync import design_workspace, kubernetes_links, node_quality, tree_references
from ardoq_sync.utils import flag_keys

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = ROOT / "src" / "ardoq_sync"
CONNECTORS = PACKAGE / "connectors"
SCORECARD_RULES = PACKAGE / "architecture" / "scorecard_rules.json"
GUIDE = ROOT / "docs" / "adding_a_source.md"

DEFAULT = Workspace("default", "ARDOQ_WORKSPACE_ID", "Portfolio", "Default")
OWN = Workspace("crm", "CRM_ARDOQ_WORKSPACE_ID", "CRM", "CRM")
ENTRY = Source("Portal", "default", "portal", "Portal", "sales", "connector.portal.enabled")
CRM = Source("Crm", "crm", "crm", "CRM", "sales", "connector.crm.enabled")


def changed(source: Source, **values: Any) -> Source:
    described: Dict[str, Any] = {**dataclasses.asdict(source), **values}
    return Source(**described)


def workspace(**values: Any) -> Workspace:
    """The workspace ``OWN`` with ``values`` in place of its own."""
    described: Dict[str, Any] = {**dataclasses.asdict(OWN), **values}
    return Workspace(**described)


def is_cloud(source: Source) -> bool:
    return TRAIT_CLOUD in source.traits


def described(*sources: Source) -> Any:
    """The module's tables as if ``sources`` were the ones described. Lists a
    module built when it was imported keep what they were built from."""
    return mock.patch.multiple(
        source_descriptors,
        SOURCES=sources,
        SOURCES_BY_NAME={source.name: source for source in sources},
    )


# The sources of kind ``cloud`` that are no public cloud, each with the reason.
NO_PUBLIC_CLOUD: Dict[str, str] = {
    "VMware": (
        "an estate of the organisation's own hosts: it has no regions below "
        "accounts, and no network model, messaging services or findings service is read from it"
    ),
}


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
        other = Source("Other", "default", "other", "Other", "sales", "connector.other.enabled")
        for values, pattern in (
            ({"name": "Portal"}, "Source described more than once: Portal"),
            ({"name": "PORTAL"}, "Source table name described more than once: portal"),
            ({"api_id": "portal"}, "API id described more than once: portal"),
            ({"flag": "connector.portal.enabled"}, "Connector flag described more than once"),
        ):
            with self.subTest(values=values):
                self.refused(pattern, (DEFAULT,), ENTRY, changed(other, **values))


class TestTraits(unittest.TestCase):
    """What a source is, is said in its description: a description that leaves
    it out, or says two things that cannot both be true, is refused."""

    def refused(self, pattern: str, **values: Any) -> None:
        with self.assertRaisesRegex(SourceDescriptorError, pattern):
            validate((DEFAULT,), (changed(ENTRY, **values),))

    def test_a_trait_is_one_of_the_named_ones_named_once(self) -> None:
        self.refused("each trait is one of", traits=("fast",))
        self.refused(
            "each trait is one of", traits=(TRAIT_WORK, TRAIT_WORK), kind="work_management"
        )
        with self.assertRaisesRegex(SourceDescriptorError, "'fast' is not a trait"):
            sources_with("fast")

    def test_a_provider_is_named_by_the_sources_read_by_one_and_no_other(self) -> None:
        for trait in (TRAIT_CMDB_NAMED, TRAIT_MACHINE_DISCOVERY):
            with self.subTest(trait=trait):
                self.refused("a provider is named by", traits=(trait,))
                validate((DEFAULT,), (changed(ENTRY, traits=(trait,), provider="portal"),))
        self.refused("a provider is named by", provider="portal")
        self.refused("a provider is named by", traits=(TRAIT_RUNTIME,), kind="cloud")
        for provider in ("Portal", "por tal", "por_tal", "por-tal", "9", "p" * 33):
            with self.subTest(provider=provider):
                self.refused(
                    "not a lower-case token", traits=(TRAIT_CMDB_NAMED,), provider=provider
                )
        validate((DEFAULT,), (changed(ENTRY, traits=(TRAIT_CMDB_NAMED,), provider="p" * 32),))

    def test_a_provider_is_named_once(self) -> None:
        one = changed(ENTRY, traits=(TRAIT_CMDB_NAMED,), provider="portal")
        other = Source(
            "Other",
            "default",
            "other",
            "Other",
            "sales",
            "connector.other.enabled",
            provider="portal",
            traits=(TRAIT_MACHINE_DISCOVERY,),
        )
        with self.assertRaisesRegex(SourceDescriptorError, "Provider described more than once"):
            validate((DEFAULT,), (one, other))

    def test_a_source_of_a_kind_has_that_kinds_trait_and_no_other_source_has_it(self) -> None:
        for kind, trait in (
            ("cloud", TRAIT_RUNTIME),
            ("diagramming", TRAIT_DRAWING),
            ("work_management", TRAIT_WORK),
        ):
            provider = "portal" if trait == TRAIT_RUNTIME else ""
            with self.subTest(kind=kind):
                self.refused(f"a source of kind {kind} has the trait {trait}", kind=kind)
                self.refused(
                    f"a source of kind {kind} has the trait {trait}",
                    traits=(trait,),
                    provider=provider,
                )
                validate(
                    (DEFAULT,),
                    (changed(ENTRY, kind=kind, traits=(trait,), provider=provider),),
                )

    def test_a_cloud_is_a_runtime_source_and_a_drawing_or_work_nothing_else(self) -> None:
        self.refused(
            "a cloud source is a runtime source too",
            traits=(TRAIT_CLOUD, TRAIT_CMDB_NAMED),
            provider="portal",
        )
        for kind, trait in (("diagramming", TRAIT_DRAWING), ("work_management", TRAIT_WORK)):
            with self.subTest(trait=trait):
                self.refused(
                    "has no other trait",
                    kind=kind,
                    traits=(trait, TRAIT_CMDB_NAMED),
                    provider="portal",
                )

    def test_the_sources_of_kind_cloud_that_are_no_public_cloud_are_named(self) -> None:
        # The kind brings the runtime trait; the cloud trait is a judgement. A
        # new source of the kind without it is added here with the reason.
        without = {
            source.name for source in SOURCES if source.kind == "cloud" and not is_cloud(source)
        }
        self.assertEqual(without, set(NO_PUBLIC_CLOUD))
        self.assertTrue(all(NO_PUBLIC_CLOUD.values()))
        for source in SOURCES:
            if is_cloud(source):
                self.assertEqual(source.kind, "cloud", source.name)

    def test_the_bound_sources_are_in_the_order_of_their_tokens_not_their_names(self) -> None:
        # Two sources whose names and tokens sort in opposite orders.
        first = changed(ENTRY, name="Alpha", kind="cloud", traits=(TRAIT_RUNTIME,), provider="zeta")
        last = changed(CRM, name="Zulu", kind="cloud", traits=(TRAIT_RUNTIME,), provider="alpha")
        validate((DEFAULT, OWN), (first, last))
        with described(first, last):
            self.assertEqual(
                list(provider_sources().items()), [("alpha", "Zulu"), ("zeta", "Alpha")]
            )
            self.assertEqual(bound_first(TRAIT_RUNTIME), ("Zulu", "Alpha"))

    def test_a_traits_workspaces_are_roles_and_its_tokens_are_table_names(self) -> None:
        # A source whose workspace role is not its table token.
        apart = changed(
            CRM, name="Ledger", workspace="crm", kind="work_management", traits=(TRAIT_WORK,)
        )
        validate((DEFAULT, OWN), (ENTRY, apart))
        with described(ENTRY, apart):
            self.assertEqual(workspaces_with(TRAIT_WORK), ("crm",))
            self.assertEqual(table_tokens_with(TRAIT_WORK), ("ledger",))
            self.assertEqual(sources_with(TRAIT_WORK), ("Ledger",))

    def test_every_trait_is_held_by_some_source_and_read_in_the_order_described(self) -> None:
        names = [source.name for source in SOURCES]
        for trait in TRAITS:
            with self.subTest(trait=trait):
                held = sources_with(trait)
                self.assertTrue(held)
                self.assertEqual(list(held), [name for name in names if name in held])
                self.assertEqual(
                    set(held), {source.name for source in SOURCES if trait in source.traits}
                )

    def test_a_list_built_from_a_trait_holds_that_traits_sources(self) -> None:
        work, drawing = node_quality.WORK_SOURCES, node_quality.DRAWING_SOURCES
        self.assertTrue(work)
        self.assertEqual(work, frozenset(sources_with(TRAIT_WORK)))
        self.assertEqual(drawing, frozenset(sources_with(TRAIT_DRAWING)))
        self.assertFalse(work & drawing)
        network = tree_references.NETWORK_SOURCES
        self.assertEqual(set(network), set(sources_with(TRAIT_CLOUD)))
        self.assertEqual(list(network), sorted(network))

    def test_the_bound_sources_come_first_by_provider_then_the_others_as_described(self) -> None:
        bound = provider_sources()
        self.assertEqual(list(bound), sorted(bound))
        self.assertEqual(set(bound.values()), set(sources_with(TRAIT_RUNTIME)))
        for provider, name in bound.items():
            self.assertEqual(SOURCES_BY_NAME[name].provider, provider)
        for trait in TRAITS:
            with self.subTest(trait=trait):
                ordered = bound_first(trait)
                self.assertEqual(sorted(ordered), sorted(sources_with(trait)))
                first = [name for name in ordered if name in bound.values()]
                rest = [name for name in sources_with(trait) if name not in bound.values()]
                self.assertEqual(list(ordered), [*first, *rest])
                self.assertEqual(first, [name for name in bound.values() if name in ordered])
        # A source that is bound to and one that is not, so the order is tested.
        mixed = bound_first(TRAIT_CMDB_NAMED)
        self.assertGreater(len(set(mixed) - set(bound.values())), 0)
        self.assertGreater(len(set(mixed) & set(bound.values())), 1)
        self.assertNotEqual(mixed, sources_with(TRAIT_CMDB_NAMED))

    def test_the_tokens_and_workspaces_of_a_trait_are_those_of_its_sources(self) -> None:
        for trait in TRAITS:
            with self.subTest(trait=trait):
                held = [SOURCES_BY_NAME[name] for name in sources_with(trait)]
                self.assertEqual(
                    list(table_tokens_with(trait)), sorted(s.table_token for s in held)
                )
                self.assertEqual(list(workspaces_with(trait)), [s.workspace for s in held])
        self.assertNotEqual(
            table_tokens_with(TRAIT_CLOUD),
            tuple(SOURCES_BY_NAME[name].table_token for name in sources_with(TRAIT_CLOUD)),
        )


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


def handed_to_the_base(tree: ast.AST) -> List[ast.expr]:
    """What a connector module hands its base class as the source's name: the
    ``source_name`` keyword of any call, and the first positional argument of
    ``super().__init__(...)`` inside a class that defines ``create``, the
    factory every connector has and no exception or helper class does."""
    handed: List[ast.expr] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            handed.extend(k.value for k in node.keywords if k.arg == "source_name")
    for owner in ast.walk(tree):
        if not isinstance(owner, ast.ClassDef):
            continue
        if not any(isinstance(m, ast.FunctionDef) and m.name == "create" for m in owner.body):
            continue
        for node in ast.walk(owner):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "__init__"
                and isinstance(node.func.value, ast.Call)
                and isinstance(node.func.value.func, ast.Name)
                and node.func.value.func.id == "super"
                and node.args
            ):
                handed.append(node.args[0])
    return handed


def source_names_in(tree: ast.AST, constants: Mapping[str, object]) -> List[str]:
    """The names ``handed_to_the_base`` finds, a literal as it is and a name
    by the module constant it stands for."""
    names: List[str] = []
    for value in handed_to_the_base(tree):
        if isinstance(value, ast.Constant):
            names.append(str(value.value))
        elif isinstance(value, ast.Name):
            names.append(str(constants.get(value.id, "")))
    return names


def connector_source_names() -> Dict[str, str]:
    """The source name each connector module publishes under."""
    found: Dict[str, str] = {}
    for path in sorted(CONNECTORS.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        module = importlib.import_module(f"ardoq_sync.connectors.{path.stem}")
        for name in source_names_in(tree, vars(module)):
            found[path.name] = name
    return found


class TestHandWrittenPlaces(unittest.TestCase):
    """Each test names the file a new source or workspace still has to be added to."""

    def known(self, where: str, names: Iterable[str], extra: Iterable[str] = ()) -> None:
        unknown = sorted(set(names) - set(source_descriptors.SOURCE_NAMES) - set(extra))
        self.assertEqual(
            unknown, [], f"{where} names a source ardoq_sync/source_descriptors.py does not."
        )

    def test_the_flag_keys_hold_a_constant_for_each_connector_flag(self) -> None:
        constants = {
            value for name, value in vars(flag_keys).items() if name.startswith("FF_CONNECTOR_")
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
        self.assertEqual(
            without,
            [],
            "A listed source has no mapping file in ardoq_sync/declared_sources and no module of "
            "ardoq_sync/connectors that hands its name to SourceConnector.__init__, as the "
            "source_name keyword or the first argument, written as text or as a constant of "
            "the module.",
        )

    def test_a_connector_s_source_name_is_read_as_a_keyword_or_the_first_argument(self) -> None:
        constants = {"SOURCE_NAME": "Named"}
        opening = "class C(SourceConnector):\n    @classmethod\n    def create(cls): ...\n"
        cases = {
            opening + "    def __init__(self):\n        super().__init__(source_name='A')": ["A"],
            opening + "    def __init__(self):\n        super().__init__('A', flags)": ["A"],
            opening + "    def __init__(self):\n        super().__init__(SOURCE_NAME, f)": [
                "Named"
            ],
            opening
            + "    def __init__(self):\n        super().__init__(source_name=SOURCE_NAME)": [
                "Named"
            ],
            # An exception's message is no source, and nor is a helper's argument.
            "class E(Exception):\n    def __init__(self):\n        super().__init__('status')": [],
            opening + "    def __init__(self):\n        other('A')": [],
        }
        for source, expected in cases.items():
            with self.subTest(source=source):
                self.assertEqual(source_names_in(ast.parse(source), constants), expected)

    def test_the_type_registry_gives_each_source_a_component_type(self) -> None:
        # A node that no entry matches is given no component type of its own,
        # so a source with no entry at all was never mapped.
        keys = default_registries.DEFAULT_TYPE_REGISTRY
        without = sorted(
            s.name for s in SOURCES if not any(key.startswith(f"{s.name}_") for key in keys)
        )
        self.assertEqual(
            without,
            [],
            "A source has no entry in DEFAULT_TYPE_REGISTRY of ardoq_sync/default_registries.py.",
        )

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
            ("source_descriptors.RUNTIME_SOURCES", source_descriptors.RUNTIME_SOURCES),
            ("node_quality.DRAWING_SOURCES", node_quality.DRAWING_SOURCES),
            ("node_quality._TAGGED_SOURCES", node_quality._TAGGED_SOURCES),
            ("registries._CLOUDS", registries._CLOUDS),
            ("technology_products.OPEN_SOURCES", technology_products.OPEN_SOURCES),
            ("technology_products.NON_PRODUCT_SOURCES", technology_products.NON_PRODUCT_SOURCES),
            ("design_workspace.RUNNING_SOURCES", design_workspace.RUNNING_SOURCES),
            ("data_architecture DATA_STORE_SOURCES", data_model.DATA_STORE_SOURCES),
            ("product_diagrams._RESILIENCY_PROVIDERS", product_diagrams._RESILIENCY_PROVIDERS),
            ("architecture_scorecard.DERIVED_SOURCES", architecture_scorecard.DERIVED_SOURCES),
        ]
        self.assertGreater(len(groups), 10)
        for where, names in groups:
            with self.subTest(where=where):
                self.assertTrue(tuple(names))
                self.known(where, names, (source_descriptors.THREAT_INTEL_SOURCE,))

    def test_the_orders_of_trust_rank_every_runtime_source_and_the_right_provider(self) -> None:
        # The order is a judgement and stays written; who is in it is not.
        self.assertEqual(set(registries._CLOUDS), set(sources_with(TRAIT_RUNTIME)))
        for name, provider in product_diagrams._RESILIENCY_PROVIDERS.items():
            self.assertEqual(SOURCES_BY_NAME[name].provider, provider)
        self.assertTrue(product_diagrams._RESILIENCY_PROVIDERS)


def by_name(source: Source) -> str:
    return source.name


def by_role(source: Source) -> str:
    return source.workspace


def by_provider(source: Source) -> str:
    return source.provider


def by_table(source: Source) -> str:
    return source.table_token


NamedBy = Callable[[Source], str]
# A literal the sweep finds: the file, from the repository's root, and what
# holds it there (the name it is assigned to, or a path into a JSON file).
Literal = Tuple[str, str]
_PACKAGE = "src/ardoq_sync"
_BLUEPRINT = f"{_PACKAGE}/architecture/ardoq_blueprint.py"
_USE_CASES = f"{_PACKAGE}/architecture/ardoq_use_cases.py"
_EXAMPLE = "scripts/platform_parameters.example.json"
_HOSTING_RULES = f"{_PACKAGE}/hosting_exposure/rules.json"


@dataclass(frozen=True)
class CloudList:
    """A list of public clouds that is written by hand: what a failure calls
    it, what it holds, what it names a source by, the literal it is written
    as, and the words ``docs/adding_a_source.md`` names it by."""

    where: str
    members: FrozenSet[str]
    named_by: NamedBy
    literal: Literal
    guide: str


def held(
    where: str, members: Iterable[str], named_by: NamedBy, path: str, owner: str, guide: str = ""
) -> CloudList:
    return CloudList(where, frozenset(members), named_by, (path, owner), guide or f"`{owner}`")


def read_json(path: Path) -> Dict[str, Any]:
    document: Dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return document


def managed_by_code_sources() -> Tuple[str, ...]:
    """The sources whose resources carry the fields of the code that manages them."""
    (row,) = [
        sources
        for sources, attributes in ardoq_blueprint._ATTRIBUTE_SOURCES
        if attributes == default_registries.MANAGED_BY_CODE_ATTRIBUTES
    ]
    return row


def cloud_lists() -> List[CloudList]:
    """Every list of public clouds that is written by hand. ``cloud_literals``
    finds the literals; ``docs/adding_a_source.md`` names the same places under
    "A new public cloud"."""
    cases = {case.id: case for case in ardoq_use_cases.USE_CASES}
    example = read_json(ROOT / _EXAMPLE)
    cloud_fields = sys.modules["_bootstrap_servicenow_fields"]
    rules: List[Dict[str, Any]] = read_json(SCORECARD_RULES)["rules"]
    return [
        held(
            "registries._CLOUDS",
            registries._CLOUDS,
            by_name,
            f"{_PACKAGE}/registries.py",
            "_CLOUDS",
        ),
        held(
            "site_rotation_views._DISCOVERY",
            site_rotation_views._DISCOVERY,
            by_name,
            f"{_PACKAGE}/canonical/site_rotation_views.py",
            "_DISCOVERY",
        ),
        held(
            "classification.CLASS_RULES",
            classification.CLASS_RULES,
            by_table,
            f"{_PACKAGE}/canonical/classification.py",
            "CLASS_RULES",
        ),
        held(
            "messaging model._ROLES",
            messaging_model.MESSAGING_WORKSPACE_ROLES,
            by_role,
            f"{_PACKAGE}/messaging/model.py",
            "_ROLES",
        ),
        held(
            "messaging model.MESSAGING_TYPE_ROWS",
            (row[0] for row in messaging_model.MESSAGING_TYPE_ROWS),
            by_name,
            f"{_PACKAGE}/messaging/model.py",
            "MESSAGING_TYPE_ROWS",
        ),
        held(
            "messaging/rules.json, sources",
            read_json(PACKAGE / "messaging" / "rules.json")["sources"],
            by_name,
            f"{_PACKAGE}/messaging/rules.json",
            "/sources",
            "`src/ardoq_sync/messaging/rules.json`",
        ),
        held(
            "security_findings/mappings.json, providers",
            read_json(findings_model.MAPPINGS_FILE)["providers"],
            by_provider,
            f"{_PACKAGE}/security_findings/mappings.json",
            "/providers",
            "`src/ardoq_sync/security_findings/mappings.json`",
        ),
        held(
            "ardoq_blueprint.TAG_MAPPED_SOURCES",
            ardoq_blueprint.TAG_MAPPED_SOURCES,
            by_name,
            _BLUEPRINT,
            "TAG_MAPPED_SOURCES",
        ),
        held(
            "ardoq_blueprint._PRODUCT_CLASSIFIED",
            ardoq_blueprint._PRODUCT_CLASSIFIED,
            by_name,
            _BLUEPRINT,
            "_PRODUCT_CLASSIFIED",
        ),
        held(
            "ardoq_blueprint, the managed-by-code fields",
            managed_by_code_sources(),
            by_name,
            _BLUEPRINT,
            "_ATTRIBUTE_SOURCES",
            "The row of the managed-by-code fields",
        ),
        held(
            "technology_products.VENDORS",
            technology_products.VENDORS,
            by_name,
            f"{_PACKAGE}/architecture/technology_products.py",
            "VENDORS",
        ),
        held(
            "technology_products.OPEN_SOURCES",
            technology_products.OPEN_SOURCES,
            by_name,
            f"{_PACKAGE}/architecture/technology_products.py",
            "OPEN_SOURCES",
        ),
        held(
            "data_architecture DATA_STORE_SOURCES",
            data_model.DATA_STORE_SOURCES,
            by_name,
            f"{_PACKAGE}/data_architecture/model.py",
            "DATA_STORE_SOURCES",
        ),
        held(
            "data_architecture _STORE_ROLES",
            (role for role, _ in data_model._STORE_ROLES),
            by_role,
            f"{_PACKAGE}/data_architecture/model.py",
            "_STORE_ROLES",
        ),
        held(
            "cmdb_first CMDB_STATUS_CHARTS",
            cmdb_attributes.CMDB_STATUS_CHARTS,
            by_role,
            f"{_PACKAGE}/cmdb_first/attributes.py",
            "CMDB_STATUS_CHARTS",
        ),
        held(
            "drift.PROVIDER_ID_FIELDS",
            drift.PROVIDER_ID_FIELDS,
            by_provider,
            f"{_PACKAGE}/architecture/drift.py",
            "PROVIDER_ID_FIELDS",
        ),
        held(
            "drift.PROVIDER_INVENTORY_FILES",
            drift.PROVIDER_INVENTORY_FILES,
            by_provider,
            f"{_PACKAGE}/architecture/drift.py",
            "PROVIDER_INVENTORY_FILES",
        ),
        held(
            "kubernetes_nodes._INSTANCES",
            (row[1] for row in kubernetes_nodes._INSTANCES),
            by_provider,
            f"{_PACKAGE}/connectors/kubernetes_nodes.py",
            "_INSTANCES",
        ),
        held(
            "kubernetes_links.INSTANCE_TYPES",
            kubernetes_links.INSTANCE_TYPES,
            by_provider,
            f"{_PACKAGE}/sync/kubernetes_links.py",
            "INSTANCE_TYPES",
        ),
        held(
            "kubernetes_links.MANAGED_SERVICES",
            kubernetes_links.MANAGED_SERVICES,
            by_provider,
            f"{_PACKAGE}/sync/kubernetes_links.py",
            "MANAGED_SERVICES",
        ),
        held(
            "hosting_exposure_sql.PROVIDER_SOURCES",
            hosting_exposure_sql.PROVIDER_SOURCES,
            by_provider,
            f"{_PACKAGE}/canonical/hosting_exposure_sql.py",
            "PROVIDER_SOURCES",
        ),
        held(
            "hosting_exposure_sql.MANAGED_CLUSTER_TYPES",
            hosting_exposure_sql.MANAGED_CLUSTER_TYPES,
            by_provider,
            f"{_PACKAGE}/canonical/hosting_exposure_sql.py",
            "MANAGED_CLUSTER_TYPES",
        ),
        held(
            "hosting_exposure_sql._SCOPE_SQL",
            hosting_exposure_sql._SCOPE_SQL,
            by_name,
            f"{_PACKAGE}/canonical/hosting_exposure_sql.py",
            "_SCOPE_SQL",
        ),
        held(
            "hosting_exposure/rules.json, runningSources",
            read_json(ROOT / _HOSTING_RULES)["runningSources"],
            by_name,
            _HOSTING_RULES,
            "/runningSources",
            "`runningSources`",
        ),
        held(
            "ardoq_use_cases, UC-06",
            cases["UC-06"].workspaces,
            by_role,
            _USE_CASES,
            "USE_CASES",
            "The workspaces of UC-06",
        ),
        held(
            "ardoq_use_cases, UC-13",
            cases["UC-13"].workspaces,
            by_role,
            _USE_CASES,
            "USE_CASES",
            "The workspaces of UC-13",
        ),
        held(
            "ardoq_use_cases, the shadow AI broadcasts",
            (
                broadcast.workspace
                for broadcast in ardoq_use_cases.BROADCASTS
                if broadcast.name.startswith("Shadow AI candidate")
            ),
            by_role,
            _USE_CASES,
            "BROADCASTS",
            "The shadow AI broadcasts",
        ),
        held(
            "ardoq_use_cases, the managed-by-code charts",
            (
                widget.workspace
                for dashboard in ardoq_use_cases._DASHBOARDS
                for widget in dashboard.widgets
                if widget.field == "Managed_By_Code"
            ),
            by_role,
            _USE_CASES,
            "_DASHBOARDS",
            "The managed-by-code charts",
        ),
        *(
            held(
                f"scorecard_rules.json, rule {rule['id']}",
                rule["appliesTo"]["sources"],
                by_name,
                f"{_PACKAGE}/architecture/scorecard_rules.json",
                "/rules/*/appliesTo/sources",
                "`appliesTo.sources`",
            )
            for rule in rules
            if rule.get("appliesTo", {}).get("sources")
        ),
        held(
            "product_diagrams._RESILIENCY_PROVIDERS",
            product_diagrams._RESILIENCY_PROVIDERS,
            by_name,
            f"{_PACKAGE}/architecture/product_diagrams.py",
            "_RESILIENCY_PROVIDERS",
        ),
        held(
            "ai_governance.AI_CLOUD_TOKENS",
            ai_governance.AI_CLOUD_TOKENS,
            by_table,
            f"{_PACKAGE}/canonical/ai_governance.py",
            "AI_CLOUD_TOKENS",
        ),
        held(
            "scripts/_bootstrap_artefacts._NETWORK_ROLES",
            artefacts._NETWORK_ROLES,
            by_role,
            "scripts/_bootstrap_artefacts.py",
            "_NETWORK_ROLES",
        ),
        held(
            "scripts/_bootstrap_validators.SURVIVORSHIP_SOURCES",
            validators.SURVIVORSHIP_SOURCES,
            by_name,
            "scripts/_bootstrap_validators.py",
            "SURVIVORSHIP_SOURCES",
        ),
        held(
            "scripts/_bootstrap_fields.SECTIONS",
            (
                section.path[1]
                for section in field_specs.SECTIONS
                if len(section.path) == 2 and section.path[0] == "sources"
            ),
            by_provider,
            "scripts/_bootstrap_fields.py",
            "SECTIONS",
        ),
        held(
            "scripts/_bootstrap_servicenow_fields.CLOUD_FIELDS",
            (field.section for field in cloud_fields.CLOUD_FIELDS),
            by_provider,
            "scripts/_bootstrap_servicenow_fields.py",
            "CLOUD_FIELDS",
        ),
        held(
            "platform_parameters.example.json, ardoq.workspaces",
            example["ardoq"]["workspaces"],
            by_role,
            _EXAMPLE,
            "/ardoq/workspaces",
            "`ardoq.workspaces`",
        ),
        held(
            "platform_parameters.example.json, sources",
            example["sources"],
            by_provider,
            _EXAMPLE,
            "/sources",
            "the `sources` of `scripts/platform_parameters.example.json`",
        ),
    ]


@dataclass(frozen=True)
class LeftOut:
    """Why a list leaves a public cloud out, and the fact of the code that
    makes the reason true: when the fact goes, the reason is stale."""

    reason: str
    still_true: Callable[[], bool]


def no_oci_resiliency_reader() -> bool:
    return '"oci"' not in inspect.getsource(resiliency_evidence.observe)


def no_oci_ai_product() -> bool:
    return all(source != "OCI" for source, _ in ai_products.AI_PRODUCTS)


def oke_was_not_read_live() -> bool:
    text = (CONNECTORS / "kubernetes_nodes.py").read_text(encoding="utf-8")
    return "OKE was not read live" in text


def no_oci_managed_service() -> bool:
    return "oci" not in kubernetes_links.MANAGED_SERVICES


def azure_reads_as_the_engine() -> bool:
    text = (CONNECTORS / "azure.py").read_text(encoding="utf-8")
    return "DefaultAzureCredential()" in text


_NO_OCI_AI = LeftOut(
    "no OCI resource type is an AI product (ai_products.AI_PRODUCTS), so nothing "
    "read from OCI is judged for AI governance",
    no_oci_ai_product,
)
_AZURE_IS_THE_ENGINE = LeftOut(
    "the Azure source reads as the engine's own identity (DefaultAzureCredential in "
    "connectors/azure.py), so a deployment gives it nothing beside its workspace",
    azure_reads_as_the_engine,
)
# A public cloud that a list of ``cloud_lists`` leaves out on purpose: the
# list, the cloud and the reason. Anything else that is absent fails.
CLOUDS_LEFT_OUT: Dict[Tuple[str, str], LeftOut] = {
    ("product_diagrams._RESILIENCY_PROVIDERS", "OCI"): LeftOut(
        "resiliency_evidence.observe reads the resiliency of AWS, Azure, GCP and "
        "VMware resources and has no branch for an OCI one",
        no_oci_resiliency_reader,
    ),
    ("ai_governance.AI_CLOUD_TOKENS", "OCI"): _NO_OCI_AI,
    ("ardoq_use_cases, UC-13", "OCI"): _NO_OCI_AI,
    ("ardoq_use_cases, the shadow AI broadcasts", "OCI"): _NO_OCI_AI,
    ("kubernetes_links.MANAGED_SERVICES", "OCI"): LeftOut(
        "no mark of an OKE cluster was read live, so no row says how an OCI "
        "instance names its cluster; an OCI node is linked to its instance only",
        oke_was_not_read_live,
    ),
    ("hosting_exposure_sql.MANAGED_CLUSTER_TYPES", "OCI"): LeftOut(
        "the link step names no managed cluster of OCI "
        "(kubernetes_links.MANAGED_SERVICES), so no cluster record says it is one "
        "and no type of the OCI inventory is read as its cluster",
        no_oci_managed_service,
    ),
    ("scripts/_bootstrap_fields.SECTIONS", "Azure"): _AZURE_IS_THE_ENGINE,
    ("scripts/_bootstrap_servicenow_fields.CLOUD_FIELDS", "Azure"): _AZURE_IS_THE_ENGINE,
    ("platform_parameters.example.json, sources", "Azure"): _AZURE_IS_THE_ENGINE,
}

_FIELD_BY_FIELD = (
    "which sources write one field is said field by field; a field of several "
    "clouds is not asked of every cloud"
)
_BRANCHES = "branches for what one provider writes differently, not a list of clouds"
_REPORT_NAMES = (
    "the name a report says each cloud by, paired strictly with the roles built "
    "from the trait: the module refuses to load with one too few"
)
# A literal that names several clouds and is no list of clouds a new one
# belongs in: how many there are under that name (None for any number) and why
# the sweep passes them by.
LITERALS_PASSED_BY: Dict[Literal, Tuple[Optional[int], str]] = {
    (f"{_PACKAGE}/source_descriptors.py", "SOURCES"): (1, "the description itself"),
    (f"{_PACKAGE}/source_descriptors.py", "WORKSPACES"): (1, "the description itself"),
    (f"{_PACKAGE}/evidence_records.py", "SOURCE_EVIDENCE"): (
        1,
        "one row for every source, held equal to the description above",
    ),
    ("scripts/_bootstrap_fields.py", "WORKSPACES"): (
        1,
        "the bootstrap's copy of the workspaces, held equal to the description above",
    ),
    (_BLUEPRINT, "_ATTRIBUTE_SOURCES"): (3, _FIELD_BY_FIELD),
    (f"{_PACKAGE}/cmdb_first/data_elements.json", "/elements/*/enrichedBy"): (
        None,
        "which sources also read one data element is said element by element, and "
        "the loader refuses a source that is not described",
    ),
    (f"{_PACKAGE}/impact_coverage/rules.json", "/reviewAreas/*/sources"): (
        None,
        "which sources can answer one area of a review is said area by area, and "
        "the views refuse a source the tables do not know",
    ),
    (f"{_PACKAGE}/data_flows/stated_hosts.json", "/sources"): (
        1,
        "the properties in which a cloud states a resource's host name are said cloud by "
        "cloud; the search the OCI source asks answers none",
    ),
    (f"{_PACKAGE}/impact_coverage/rules.json", "/taggedSources"): (
        None,
        "the sources whose records are running resources that can carry an "
        "application key, VMware and Kubernetes among them: a judgement of the "
        "rules, and the views refuse a source the tables do not know",
    ),
    (f"{_PACKAGE}/architecture/ai_products.py", "AI_PRODUCTS"): (
        1,
        "one row for each resource type that is an AI product, not for each cloud",
    ),
    (f"{_PACKAGE}/architecture/cloud_network_catalogue.py", "_LABELS"): (1, _REPORT_NAMES),
    (f"{_PACKAGE}/architecture/network_exposure_catalogue.py", "_LABELS"): (1, _REPORT_NAMES),
    (f"{_PACKAGE}/messaging/model.py", "_DEAD_LETTER_ROLES"): (
        1,
        "the clouds with a kind that can say it has no dead-letter target; "
        "tests/test_messaging.py holds them to messaging/rules.json",
    ),
    (f"{_PACKAGE}/architecture/resiliency_evidence.py", "RESILIENCY_SOURCE_FIELDS"): (
        1,
        "the leaf paths two connectors copy; which clouds resiliency is read from "
        "is _RESILIENCY_PROVIDERS, held above",
    ),
    (f"{_PACKAGE}/architecture/resiliency_evidence.py", "observe (branches)"): (
        1,
        "the reader behind _RESILIENCY_PROVIDERS, held above",
    ),
    (f"{_PACKAGE}/architecture/drift.py", "_alias_keys (branches)"): (1, _BRANCHES),
    (f"{_PACKAGE}/architecture/drift.py", "resource_keys (branches)"): (1, _BRANCHES),
    (f"{_PACKAGE}/masking/classification.json", "/component_names/sources"): (
        1,
        "how each source's component names are masked; a source that is absent "
        "takes the default, which masks",
    ),
    (f"{_PACKAGE}/masking/names.py", "PUBLIC_WORDS"): (
        1,
        "words any text may hold (vendors, clouds, products), not sources",
    ),
    (f"{_PACKAGE}/utils/databricks_auth.py", "WORKSPACE_CLOUDS"): (
        1,
        "the clouds a Databricks workspace runs on, by its host name, not sources",
    ),
    (f"{_PACKAGE}/api/service/data.py", "SEEDED_SOURCE_IDS"): (
        1,
        "the sample sources the API serves without a warehouse, in tests and demonstrations",
    ),
}


def cloud_words() -> Tuple[FrozenSet[str], FrozenSet[str]]:
    """What a literal names a public cloud by: its name, and the lower-case
    word that is its workspace role, provider, table token and API id."""
    clouds = [source for source in SOURCES if is_cloud(source)]
    lower = {named_by(cloud) for cloud in clouds for named_by in (by_role, by_provider, by_table)}
    lower.update(cloud.api_id for cloud in clouds)
    return frozenset(cloud.name for cloud in clouds), frozenset(lower)


def names_clouds(texts: Iterable[str]) -> bool:
    """Whether ``texts`` hold two or more public clouds, by name or by word."""
    found = set(texts)
    return any(len(found & words) > 1 for words in cloud_words())


def _texts(nodes: Iterable[Optional[ast.AST]]) -> List[str]:
    return [
        node.value
        for node in nodes
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    ]


def _texts_held(node: ast.AST) -> List[str]:
    """The strings of a tuple, list or set, or the keys of a dict, with those
    of the rows written directly in it: a tuple, a list, a set or a call."""
    direct: List[Optional[ast.AST]] = []
    if isinstance(node, ast.Dict):
        direct.extend(node.keys)
    elif isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        direct.extend(node.elts)
    found = _texts(direct)
    for row in direct:
        if isinstance(row, (ast.Tuple, ast.List, ast.Set)):
            found += _texts(row.elts)
        elif isinstance(row, ast.Call):
            found += _texts([*row.args, *(keyword.value for keyword in row.keywords)])
    return found


def _texts_compared(function: ast.AST) -> List[str]:
    """The strings a function compares a value with by ``==`` or ``!=``."""
    found: List[str] = []
    for node in ast.walk(function):
        if isinstance(node, ast.Compare) and all(
            isinstance(operator, (ast.Eq, ast.NotEq)) for operator in node.ops
        ):
            found += _texts([node.left, *node.comparators])
    return found


def _owner(node: ast.AST) -> str:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return node.name
    if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
        return node.targets[0].id
    if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
        return node.target.id
    return ""


def python_cloud_literals(source: str) -> List[str]:
    """What holds each literal of ``source`` that names two or more public
    clouds: a tuple, list, set or dict, by the names it is written under, and a
    function that compares with them, marked ``(branches)``. A literal inside
    one that is found is part of it."""
    found: List[str] = []

    def visit(node: ast.AST, owners: Tuple[str, ...]) -> None:
        name = _owner(node)
        inside = (*owners, name) if name else owners
        held_here = ".".join(inside) or "<module>"
        if isinstance(node, (ast.Tuple, ast.List, ast.Set, ast.Dict)) and names_clouds(
            _texts_held(node)
        ):
            found.append(held_here)
            return
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and names_clouds(
            _texts_compared(node)
        ):
            found.append(f"{held_here} (branches)")
        for child in ast.iter_child_nodes(node):
            visit(child, inside)

    visit(ast.parse(source), ())
    return found


def json_cloud_literals(document: object, pointer: str = "") -> List[str]:
    """The path to each array or object of ``document`` that names two or more
    public clouds, an object by its keys; an array's index is written ``*``."""
    found: List[str] = []
    if isinstance(document, dict):
        entries = cast(Dict[str, object], document)
        if names_clouds(entries):
            found.append(pointer or "/")
        for key, value in entries.items():
            found += json_cloud_literals(value, f"{pointer}/{key}")
    elif isinstance(document, list):
        items = cast(List[object], document)
        if names_clouds(item for item in items if isinstance(item, str)):
            found.append(pointer or "/")
        for item in items:
            found += json_cloud_literals(item, f"{pointer}/*")
    return found


def cloud_literals() -> Dict[Literal, int]:
    """Every literal of the package and of the scripts that names two or more
    public clouds, in code and in data, with how many there are under one name."""
    found: Dict[Literal, int] = {}
    for folder in (PACKAGE, ROOT / "scripts"):
        for path in sorted(folder.rglob("*")):
            text = path.read_text(encoding="utf-8") if path.suffix in (".py", ".json") else ""
            if path.suffix == ".py":
                held_by = python_cloud_literals(text)
            elif path.suffix == ".json":
                held_by = json_cloud_literals(json.loads(text))
            else:
                continue
            for owner in held_by:
                literal = (path.relative_to(ROOT).as_posix(), owner)
                found[literal] = found.get(literal, 0) + 1
    return found


def clouds_absent() -> List[Tuple[str, str]]:
    """Each public cloud a hand-written list does not hold, as (list, cloud)."""
    clouds = [source for source in source_descriptors.SOURCES if is_cloud(source)]
    return sorted(
        (entry.where, cloud.name)
        for entry in cloud_lists()
        for cloud in clouds
        if entry.named_by(cloud) not in entry.members
    )


class TestEveryPublicCloudIsNamed(unittest.TestCase):
    """A list built from the cloud trait gains a new cloud by itself; a list
    written by hand does not. Each of those holds every public cloud, or the
    table above says why not, and no literal that names clouds is unknown."""

    def test_a_hand_written_list_of_clouds_holds_each_or_says_why_not(self) -> None:
        self.assertGreater(len(sources_with(TRAIT_CLOUD)), 1)
        self.assertEqual(
            clouds_absent(),
            sorted(CLOUDS_LEFT_OUT),
            "A public cloud is absent from a list written by hand (docs/adding_a_source.md, "
            "'A new public cloud'), or a reason is given for one that is there.",
        )

    def test_the_reason_a_cloud_is_left_out_is_still_true_of_the_code(self) -> None:
        for (where, cloud), left_out in CLOUDS_LEFT_OUT.items():
            with self.subTest(where=where, cloud=cloud):
                self.assertTrue(left_out.reason.strip())
                self.assertTrue(left_out.still_true(), left_out.reason)

    def test_a_fifth_cloud_is_reported_for_every_hand_written_list(self) -> None:
        fifth = Source(
            "Nimbus",
            "nimbus",
            "nimbus",
            "Nimbus",
            "cloud",
            "connector.nimbus.enabled",
            provider="nimbus",
            traits=source_descriptors._CLOUD,
        )
        role = Workspace("nimbus", "NIMBUS_ARDOQ_WORKSPACE_ID", "Nimbus", "Nimbus")
        validate((*WORKSPACES, role), (*SOURCES, fifth))
        places = [entry.where for entry in cloud_lists()]
        self.assertEqual(len(places), len(set(places)))
        with described(*SOURCES, fifth):
            absent = clouds_absent()
        self.assertEqual(
            sorted(set(absent) - set(CLOUDS_LEFT_OUT)),
            sorted((where, "Nimbus") for where in places),
        )

    def test_every_literal_that_names_clouds_is_a_list_above_or_passed_by_with_a_reason(
        self,
    ) -> None:
        expected: Dict[Literal, int] = {}
        for entry in cloud_lists():
            expected[entry.literal] = expected.get(entry.literal, 0) + 1
        found = cloud_literals()
        for literal, (count, reason) in LITERALS_PASSED_BY.items():
            self.assertTrue(reason.strip())
            if count is None:
                self.assertNotIn(literal, expected)
                self.assertGreater(found.get(literal, 0), 0, literal)
                expected[literal] = found[literal]
            else:
                expected[literal] = expected.get(literal, 0) + count
        self.assertEqual(
            found,
            expected,
            "A literal names two or more public clouds and is neither a list of "
            "cloud_lists() nor passed by with a reason in LITERALS_PASSED_BY, or one "
            "of those is no longer written.",
        )

    def test_the_sweep_finds_a_literal_however_it_is_written(self) -> None:
        cases = {
            'ROLES = ("azure", "aws")': ["ROLES"],
            'NAMES: Tuple[str, ...] = ("Azure", "GCP", "Other")': ["NAMES"],
            'KINDS = frozenset({"OCI", "AWS"})': ["KINDS"],
            'FIELDS = {"aws": 1, "oci": 2}': ["FIELDS"],
            'ROWS = (("azure", "Azure"), ("gcp", "Google Cloud"))': ["ROWS"],
            'ROWS = (Row("aws", 1), Row(key="gcp"))': ["ROWS"],
            'def f():\n    return [x for x in ["GCP", "OCI"]]': ["f"],
            'class C:\n    ROLES = ["aws", "gcp"]': ["C.ROLES"],
            'def f(p):\n    if p == "aws":\n        return 1\n    return p != "gcp"': [
                "f (branches)"
            ],
            'call(("aws", "azure"))': ["<module>"],
            'A = ("aws", "azure")\nA = ("aws", "gcp")': ["A", "A"],
            'OUTER = {"aws": ("azure", "gcp"), "oci": 1}': ["OUTER"],
            # One cloud, a cloud by name and another by word, or no cloud at all.
            'ROLES = ("azure", "vmware")': [],
            'MIXED = ("Azure", "aws")': [],
            'def f(p):\n    return p == "aws"': [],
            'TEXT = "aws azure gcp oci"': [],
        }
        for source, expected in cases.items():
            with self.subTest(source=source):
                self.assertEqual(python_cloud_literals(source), expected)
        document = {
            "rules": [{"sources": ["AWS", "Azure"]}, {"sources": ["AWS"]}],
            "providers": {"aws": {}, "oci": {"nested": ["gcp", "azure"]}},
            "one": ["aws", "vmware"],
        }
        self.assertEqual(
            json_cloud_literals(document),
            ["/rules/*/sources", "/providers", "/providers/oci/nested"],
        )
        self.assertEqual(json_cloud_literals(["GCP", "OCI"]), ["/"])

    def test_the_lists_built_from_the_trait_hold_exactly_the_public_clouds(self) -> None:
        clouds = [source for source in SOURCES if is_cloud(source)]
        names = tuple(source.name for source in clouds)
        roles = tuple(source.workspace for source in clouds)
        self.assertEqual(findings_catalog.SOURCES, names)
        self.assertEqual(findings_catalog.WORKSPACES, roles)
        self.assertEqual(findings_model.PROVIDERS, tuple(source.provider for source in clouds))
        self.assertEqual(
            set(findings_model.load_mappings().providers), set(findings_model.PROVIDERS)
        )
        self.assertEqual(messaging_model.MESSAGING_SOURCES, names)
        self.assertEqual(cloud_network_catalogue.NETWORK_SOURCES, names)
        self.assertEqual(cloud_network_catalogue.NETWORK_ROLES, roles)
        self.assertEqual(network_exposure_catalogue.NETWORK_EXPOSURE_ROLES, roles)
        # A report says each cloud by a name written beside the roles, in their order.
        self.assertEqual(messaging_model.MESSAGING_WORKSPACE_ROLES, roles)
        self.assertEqual(len(cloud_network_catalogue._LABELS), len(clouds))
        self.assertEqual(len(network_exposure_catalogue._LABELS), len(clouds))
        # A source the masking file does not name takes the default, which masks.
        masking = read_json(PACKAGE / "masking" / "classification.json")["component_names"]
        self.assertEqual(masking["default"], "name")

    def test_the_hand_written_lists_name_only_what_is_described(self) -> None:
        described_by: Dict[str, Set[str]] = {
            named_by.__name__: {named_by(source) for source in SOURCES}
            for named_by in (by_name, by_role, by_provider, by_table)
        }
        # The parameter file names a source's section in its own words, and a
        # list of sections or of orders of trust holds more than sources.
        beside_sources = {
            "scripts/_bootstrap_validators.SURVIVORSHIP_SOURCES": set(
                layout.THREAT_INTEL_PROVIDERS
            ),
            "scripts/_bootstrap_fields.SECTIONS": None,
            "platform_parameters.example.json, sources": None,
            "platform_parameters.example.json, ardoq.workspaces": {"$comment"},
        }
        for entry in cloud_lists():
            extra = beside_sources.get(entry.where, set())
            if extra is None:
                continue
            with self.subTest(where=entry.where):
                unknown = set(entry.members) - described_by[entry.named_by.__name__] - extra
                self.assertEqual(sorted(unknown), [])
        named = {name for sources, _ in ardoq_blueprint._ATTRIBUTE_SOURCES for name in sources}
        named.discard(source_descriptors.THREAT_INTEL_SOURCE)
        self.assertEqual(sorted(named - described_by["by_name"]), [])


def package_imports(path: Path) -> Set[str]:
    """The modules ``path`` imports that are not of the standard library."""
    found: Set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.ImportFrom):
            found.add(node.module or ".")
        elif isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
    return {name for name in found if name.split(".")[0] not in sys.stdlib_module_names}


class TestPlainDataModules(unittest.TestCase):
    """The modules of names that read the description say they import nothing
    else of the package; both sides of the trust boundary load them."""

    def test_the_description_imports_the_standard_library_alone(self) -> None:
        self.assertEqual(package_imports(PACKAGE / "source_descriptors.py"), set())

    def test_a_module_of_names_imports_only_the_description(self) -> None:
        for module in (
            "architecture/cloud_network_catalogue.py",
            "architecture/network_exposure_catalogue.py",
            "messaging/model.py",
            "security_findings/catalog.py",
        ):
            with self.subTest(module=module):
                self.assertEqual(
                    package_imports(PACKAGE / module), {"ardoq_sync.source_descriptors"}
                )

    def test_the_flag_module_imports_what_the_feature_rows_say_it_does(self) -> None:
        imported = package_imports(PACKAGE / "utils" / "feature_flags.py")
        of_the_package = {name for name in imported if name.startswith("ardoq_sync")}
        self.assertEqual(
            of_the_package, {"ardoq_sync.utils.exceptions", "ardoq_sync.utils.security"}
        )
        self.assertGreater(len(imported - of_the_package), 0)


# The functions of the description that take a trait and answer with its sources.
TRAIT_ACCESSORS = ("sources_with", "bound_first", "table_tokens_with", "workspaces_with")


def traits_read(source: str) -> Set[str]:
    """The traits the module ``source`` reads. It reads one when it uses the
    trait's constant, under its own name or one it imported it as; when it
    hands the trait's text to one of the description's accessors, whatever it
    calls the accessor; and, for the runtime trait, when it uses
    ``provider_sources``, which is built from it. Importing a name is not
    using it."""
    constants = {
        name: value for name, value in vars(source_descriptors).items() if name.startswith("TRAIT_")
    }
    tree = ast.parse(source)
    # What the module calls each name of the description: its own name, and any
    # other it was imported as.
    known: Dict[str, str] = {name: name for name in (*constants, *TRAIT_ACCESSORS)}
    known["provider_sources"] = "provider_sources"
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name in known and alias.asname:
                    known[alias.asname] = alias.name

    def named(node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return known.get(node.id, "")
        if isinstance(node, ast.Attribute):
            return known.get(node.attr, "")
        return ""

    traits: Set[str] = set()
    for node in ast.walk(tree):
        name = named(node)
        if name in constants:
            traits.add(constants[name])
        elif name == "provider_sources":
            traits.add(TRAIT_RUNTIME)
        if isinstance(node, ast.Call) and named(node.func) in TRAIT_ACCESSORS:
            handed = [*node.args, *(keyword.value for keyword in node.keywords)]
            traits.update(text for text in _texts(handed) if text in TRAITS)
    return traits


def trait_readers() -> Dict[str, Set[str]]:
    """The modules of the package that read each trait, the description itself
    left out."""
    readers: Dict[str, Set[str]] = {trait: set() for trait in TRAITS}
    for path in sorted(PACKAGE.rglob("*.py")):
        if path == PACKAGE / "source_descriptors.py":
            continue
        for trait in traits_read(path.read_text(encoding="utf-8")):
            readers[trait].add(path.relative_to(ROOT).as_posix())
    return readers


def table_rows(text: str, heading: str) -> List[Tuple[str, ...]]:
    """The rows of the table under ``heading``, without its header and rule."""
    section = text.split(f"## {heading}\n", 1)[1].split("\n## ", 1)[0]
    lines = [line for line in section.splitlines() if line.startswith("|")]
    return [
        tuple(cell.strip().strip("`") for cell in line.strip("|").split("|")) for line in lines[2:]
    ]


class TestGuide(unittest.TestCase):
    """What docs/adding_a_source.md says by hand of the description. Its tables
    of the sources and of the workspaces are written from the description
    (``tests/test_doc_tables.py``)."""

    def setUp(self) -> None:
        self.text = GUIDE.read_text(encoding="utf-8")

    def test_the_guide_names_the_modules_that_read_each_trait(self) -> None:
        self.assertEqual(
            set(TRAITS),
            {
                value
                for name, value in vars(source_descriptors).items()
                if name.startswith("TRAIT_")
            },
        )
        rows = table_rows(self.text, "What a source is: its traits")
        self.assertEqual([row[0] for row in rows], list(TRAITS))
        readers = trait_readers()
        for trait, _, read_by in rows:
            with self.subTest(trait=trait):
                named = re.findall(r"src/[\w/]+\.py", read_by)
                self.assertEqual(len(named), len(set(named)))
                self.assertEqual(sorted(named), sorted(readers[trait]))
                self.assertTrue(named)

    def test_a_module_reads_a_trait_however_it_names_it(self) -> None:
        described = "from ardoq_sync.source_descriptors import "
        cases: Dict[str, Set[str]] = {
            described + "TRAIT_CLOUD, sources_with\nA = sources_with(TRAIT_CLOUD)": {"cloud"},
            described + "TRAIT_CLOUD as _T, sources_with\nA = sources_with(_T)": {"cloud"},
            described + "sources_with\nA = sources_with('cloud')": {"cloud"},
            described + "sources_with as having\nA = having('work')": {"work"},
            described + "workspaces_with\nA = workspaces_with(trait='drawing')": {"drawing"},
            described + "bound_first, table_tokens_with\nA = bound_first('cmdb_named')\n"
            "B = table_tokens_with('machine_discovery')": {"cmdb_named", "machine_discovery"},
            "from ardoq_sync import source_descriptors as d\nA = d.sources_with(d.TRAIT_WORK)": {
                "work"
            },
            "from ardoq_sync import source_descriptors as d\nA = d.sources_with('cloud')": {
                "cloud"
            },
            described + "provider_sources\nA = provider_sources()": {"runtime"},
            described + "provider_sources as bound\nA = tuple(bound())": {"runtime"},
            # Importing is not reading, and a trait's word elsewhere is only a word.
            described + "TRAIT_CLOUD, sources_with": set(),
            described + "TRAIT_CLOUD as _T": set(),
            "KIND = 'cloud'\nA = describe('cloud')": set(),
            described + "sources_with\nA = sources_with('fast')": set(),
        }
        for source, expected in cases.items():
            with self.subTest(source=source):
                self.assertEqual(traits_read(source), expected)
        self.assertEqual(
            {name for name in vars(source_descriptors) if name.endswith("_with")} | {"bound_first"},
            set(TRAIT_ACCESSORS),
        )

    def test_the_guide_names_every_hand_written_list_of_clouds(self) -> None:
        section = self.text.split("## A new public cloud\n", 1)[1].split("\n## ", 1)[0]
        tables = section.split("The literals passed by", 1)
        rows = [line for line in tables[0].splitlines() if line.startswith("| ")][2:]
        lists = cloud_lists()
        named: List[str] = []
        for entry in lists:
            with self.subTest(where=entry.where):
                (row,) = [line for line in rows if entry.guide in line]
                self.assertIn(f"`{entry.literal[0]}`", row)
                left_out = sorted(cloud for where, cloud in CLOUDS_LEFT_OUT if where == entry.where)
                self.assertEqual(re.findall(r"(\w+) is absent", row), left_out)
                named.append(row)
        # One row for each list, the rules of the scorecard sharing theirs.
        self.assertEqual(sorted(set(named)), sorted(rows))
        passed_by = [line for line in tables[1].splitlines() if line.startswith("| ")][2:]
        explained: List[str] = []
        for path, owner in LITERALS_PASSED_BY:
            with self.subTest(passed_by=path, owner=owner):
                name = owner.split(" ")[0].rsplit("/", 1)[-1]
                (row,) = [line for line in passed_by if f"`{path}`" in line and name in line]
                self.assertIn(f"`{name}`", row)
                explained.append(row)
        self.assertEqual(sorted(set(explained)), sorted(passed_by))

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


if __name__ == "__main__":
    unittest.main()
