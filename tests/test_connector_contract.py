"""The connector contract (ADR 0066): the tree read and the read report."""

import ast
import dataclasses
import inspect
import logging
import re
import threading
import typing
import unittest
from pathlib import Path
from typing import Any, Collection, Dict, Iterator, List, Mapping, Optional, Sequence, Set, Tuple
from unittest.mock import MagicMock, patch

from _testsupport import ConfigSandbox, FakeFlags, as_mock, make_node
from test_connectors_common import CONNECTOR_CLASSES
from test_manager import StubConnector, TreeStub, bare_manager

from ardoq_sync.architecture.cloud_network_catalogue import NETWORK_REFERENCE_SETTINGS
from ardoq_sync.config import Config
from ardoq_sync.connectors import base
from ardoq_sync.connectors.architecture_scorecard import ArchitectureScorecardConnector
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.contract import (
    BindsRuntime,
    NamesUnloadedInputs,
    ReadReport,
    ReadsCosts,
    ReadsDesigns,
    StatedFields,
    StatesPolicy,
)
from ardoq_sync.connectors.estate_reads import CapabilityReads, CloudEstateReads, PlacementReads
from ardoq_sync.connectors.product_reference import ProductReferenceConnector
from ardoq_sync.models import CarriedFacet, ResourceNode
from ardoq_sync.sync.canonical_handoff import finops_rows
from ardoq_sync.sync.cmdb_first import DISCOVERY_SOURCES
from ardoq_sync.sync.design_workspace import designs_read
from ardoq_sync.sync.manager_tree_gaps import _owned  # pyright: ignore[reportPrivateUsage]
from ardoq_sync.sync.mapper import ArdoqModelMapper
from ardoq_sync.sync.posture import SERVICENOW_SOURCE
from ardoq_sync.sync.run_records import canonical_records, policy_evidence
from ardoq_sync.sync.terraform_links import TERRAFORM_SOURCE
from ardoq_sync.sync.tree_steps import TREE_STEPS_BY_NAME
from ardoq_sync.sync.unread_kinds import folds_case
from ardoq_sync.utils.flag_keys import (
    FF_FEATURE_CLOUD_NETWORK_MODEL,
    FF_FEATURE_CMDB_FIRST,
    FF_FEATURE_TERRAFORM_STATE_LINKS,
)

SOURCE = "CloudIdentity"
WS = "ws-identity"
KEY = f"{WS}|{SOURCE}"
APP, POLICY = "Application", "Policy"

# The connectors that build no tree: their records reach Ardoq as flat
# catalogue components. One more here is a source whose tree is never pushed.
FLAT_CATALOGUE = frozenset({"EntrioConnector"})

# What the base may import. A source's own reads are not the base's: they are
# in ``ardoq_sync.connectors.estate_reads``.
BASE_IMPORTS = frozenset(
    {
        "abc",
        "dataclasses",
        "logging",
        "threading",
        "typing",
        "ardoq_sync.config",
        "ardoq_sync.connectors.contract",
        "ardoq_sync.engine_settings",
        "ardoq_sync.models",
    }
)

# The connectors that say what they were asked for and did not load.
NAME_UNLOADED_INPUTS = frozenset(
    {"AWSConnector", "AzureConnector", "GCPConnector", "GitHubConnector", "OCIConnector"}
)

# The connectors that read each of the flag-gated reads.
PLACEMENT = frozenset(
    {
        "ACEConnector",
        "AWSConnector",
        "AnsibleConnector",
        "ArchitectureAsCodeConnector",
        "AzureConnector",
        "GCPConnector",
        "KubernetesConnector",
        "OCIConnector",
        "ServiceNowConnector",
        "VMwareConnector",
    }
)
CAPABILITIES = frozenset(
    {
        "AWSConnector",
        "ArchitectureScorecardConnector",
        "AzureConnector",
        "GCPConnector",
        "OCIConnector",
        "VMwareConnector",
    }
)
CLOUDS = frozenset({"AWSConnector", "AzureConnector", "GCPConnector", "OCIConnector"})

# What a report says. A field added here is one more thing the sync reads.
REPORT_FIELDS = frozenset(
    {
        "unread_resource_types",
        "unread_causes",
        "untyped_resources",
        "untold_types",
        "held_back",
        "software_held_back",
        "case_insensitive_types",
        "optional_resource_types",
        "unread_resource_types_by_root",
        "owned_reference_types",
        "carried_facets",
        "former_names",
        "names_as_read",
    }
)


def in_ardoq(name: str, kind: str) -> Dict[str, Any]:
    return {
        "_id": f"c-{name}",
        "name": name,
        "description": f"A {kind}.\n\nSource: {SOURCE} | Type: {kind}",
    }


PACKAGE = Path(base.__file__).parents[1]
GUIDE = Path(__file__).resolve().parents[1] / "docs" / "adding_a_source.md"
# The one module that may assign a connector's report: the base, in ``_state``.
STATES_THE_REPORT = "connectors/base.py"
# What a connector may not keep as an attribute of its own: a field of the
# report, or the name one of them had before the report.
NOT_AN_ATTRIBUTE = REPORT_FIELDS | {"names_before_word_cuts"}
_SETTERS = frozenset({"setattr", "__setattr__"})


def package_sources() -> Dict[str, str]:
    """Every module of the package, by its path below it."""
    return {
        path.relative_to(PACKAGE).as_posix(): path.read_text(encoding="utf-8")
        for path in sorted(PACKAGE.rglob("*.py"))
    }


def _base_names(node: ast.ClassDef) -> Set[str]:
    named: Set[str] = set()
    for inherited in node.bases:
        if isinstance(inherited, ast.Name):
            named.add(inherited.id)
        elif isinstance(inherited, ast.Attribute):
            named.add(inherited.attr)
    return named


def connector_modules(sources: Mapping[str, str]) -> Set[str]:
    """The modules of ``sources`` that define ``SourceConnector`` or a class
    that extends it at any remove, wherever in the package they are."""
    defined: List[Tuple[str, str, Set[str]]] = [
        (path, node.name, _base_names(node))
        for path, text in sources.items()
        for node in ast.walk(ast.parse(text))
        if isinstance(node, ast.ClassDef)
    ]
    connectors = {"SourceConnector"}
    grown = True
    while grown:
        found = {name for _, name, bases in defined if bases & connectors}
        grown = not found <= connectors
        connectors |= found
    return {path for path, name, _ in defined if name in connectors}


def _targets(node: ast.AST) -> Iterator[ast.expr]:
    """Every expression ``node`` assigns to, the parts of an unpacking each."""
    held: List[ast.expr] = []
    if isinstance(node, ast.Assign):
        held = list(node.targets)
    elif isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.For, ast.AsyncFor, ast.NamedExpr)):
        held = [node.target]
    elif isinstance(node, (ast.With, ast.AsyncWith)):
        held = [item.optional_vars for item in node.items if item.optional_vars is not None]
    while held:
        target = held.pop()
        if isinstance(target, (ast.Tuple, ast.List)):
            held.extend(target.elts)
        elif isinstance(target, ast.Starred):
            held.append(target.value)
        else:
            yield target


def attributes_set(text: str) -> List[Tuple[int, str]]:
    """Every attribute ``text`` assigns, by statement or through ``setattr``
    with the name written out, as ``(line, name)``."""
    found: List[Tuple[int, str]] = []
    for node in ast.walk(ast.parse(text)):
        found.extend(
            (target.lineno, target.attr)
            for target in _targets(node)
            if isinstance(target, ast.Attribute)
        )
        if isinstance(node, ast.Call):
            called = node.func
            name = called.id if isinstance(called, ast.Name) else getattr(called, "attr", "")
            if name in _SETTERS:
                found.extend(
                    (node.lineno, argument.value)
                    for argument in node.args
                    if isinstance(argument, ast.Constant) and isinstance(argument.value, str)
                )
    return sorted(found)


def report_problems(sources: Mapping[str, str]) -> List[str]:
    """Where ``sources`` state a report other than through ``_state``: a
    connector's module that sets an attribute named like a field, which
    nothing reads, and any module but the base that assigns ``_report``,
    which no lock guards."""
    of_connectors = connector_modules(sources)
    return [
        f"{path}:{line} {name}"
        for path, text in sorted(sources.items())
        for line, name in attributes_set(text)
        if (name in NOT_AN_ATTRIBUTE and path in of_connectors)
        or (name == "_report" and path != STATES_THE_REPORT)
    ]


APPS = [f"APP{number}" for number in range(8)]


def tree() -> List[ResourceNode]:
    """A tenant and its applications; the policy Ardoq holds is not among them."""
    return [
        make_node("root", "Tenant", source=SOURCE, resource_type="Tenant"),
        *(
            make_node(name.lower(), name, source=SOURCE, resource_type=APP, parent_id="root")
            for name in APPS
        ),
    ]


def held() -> List[Dict[str, Any]]:
    """What Ardoq holds: the tree, and one policy, few enough of the whole that
    the deletion breaker lets a run judge it."""
    return [
        in_ardoq("P1", POLICY),
        in_ardoq("Tenant", "Tenant"),
        *(in_ardoq(name, APP) for name in APPS),
    ]


class NoTree(TreeStub):
    """A connector that says it reads a tree and returns none."""

    def fetch_resource_tree(self) -> Any:
        return None


class TestTheTreeRead(unittest.TestCase):
    def test_only_the_named_connectors_build_no_tree(self) -> None:
        flat = {cls.__name__ for cls in CONNECTOR_CLASSES if not cls.reads_tree()}
        self.assertEqual(flat, FLAT_CATALOGUE)

    def test_a_connector_reads_a_tree_when_it_overrides_the_read(self) -> None:
        self.assertFalse(SourceConnector.reads_tree())
        self.assertFalse(StubConnector.reads_tree())
        self.assertIsNone(StubConnector().fetch_resource_tree())
        self.assertTrue(TreeStub.reads_tree())
        self.assertTrue(TreeStub([]).reads_tree())

    def test_a_source_without_a_tree_is_never_read_for_one(self) -> None:
        flat = StubConnector(SOURCE, workspace=WS)
        mgr = bare_manager([flat], FakeFlags())
        flat.fetch_resource_tree = MagicMock()  # type: ignore[method-assign]
        mgr.trees.push_model_trees()
        as_mock(flat.fetch_resource_tree).assert_not_called()
        as_mock(mgr.state.ardoq.push_model_tree).assert_not_called()
        self.assertTrue(mgr.handoff.flat_catalog(SOURCE))
        self.assertEqual(mgr.state.failed_trees, set())

    def test_a_tree_read_that_returns_none_fails_the_read_and_pushes_nothing(self) -> None:
        mgr = bare_manager([NoTree([], SOURCE, workspace=WS)], FakeFlags())
        mgr.state.orphan_marks = {}
        as_mock(mgr.state.ardoq.fetch_components).return_value = [in_ardoq("P1", POLICY)]
        with self.assertLogs(level=logging.ERROR) as logs:
            mgr.trees.push_model_trees()
        self.assertIn("Model-tree read failed", "\n".join(logs.output))
        self.assertIn(SOURCE, mgr.state.failed_trees)
        self.assertFalse(mgr.handoff.flat_catalog(SOURCE))
        self.assertEqual(mgr.state.orphan_marks, {})
        as_mock(mgr.state.ardoq.push_model_tree).assert_not_called()
        as_mock(mgr.state.ardoq.delete_owned_components).assert_not_called()


class TestTheTreeIsOneList(ConfigSandbox):
    """A tree read returns every node in one list, and a child names its
    parent in ``parent_id``: a node has no list of children."""

    def setUp(self) -> None:
        super().setUp()
        Config.TYPE_REGISTRY = {}
        Config.ARDOQ_COMPONENT_TYPE_ID = "ct-general"
        Config.ARDOQ_FALLBACK_COMPONENT_TYPE_ID = "ct-general"
        Config.ARDOQ_REFERENCE_TYPE_CONTAINS = "Contains"

    def test_a_node_holds_no_children(self) -> None:
        self.assertIn("parent_id", {spec.name for spec in dataclasses.fields(ResourceNode)})
        self.assertFalse(
            [spec.name for spec in dataclasses.fields(ResourceNode) if "child" in spec.name]
        )

    def pushed(self, nodes: List[ResourceNode]) -> Tuple[Dict[str, Any], List[Any], str]:
        """The component operations of ``nodes`` by name, the reference
        operations, and what the mapper warned of."""
        with self.assertLogs("ardoq_sync.sync.mapper", logging.INFO) as logs:
            ops = ArdoqModelMapper().build_ops(nodes, WS)
        components = {op["data"]["name"]: op["data"] for op in ops if op["type"] == "component"}
        references = [op["data"] for op in ops if op["type"] == "reference"]
        warned = "\n".join(r.getMessage() for r in logs.records if r.levelno >= logging.WARNING)
        return components, references, warned

    def test_a_child_whose_parent_is_in_the_list_is_pushed_below_it(self) -> None:
        components, references, warned = self.pushed(tree())
        self.assertEqual(len(components), 1 + len(APPS))
        self.assertNotIn("parent", components["Tenant"])
        self.assertEqual({components[name].get("parent") for name in APPS}, {"root"})
        self.assertEqual(len(references), len(APPS))
        self.assertEqual(warned, "")

    def test_a_child_whose_parent_is_not_in_the_list_is_pushed_as_a_root_with_a_warning(
        self,
    ) -> None:
        """Only the roots' children named: what the mapper does today with a
        tree whose list lacks a node a child names. The child is pushed, with
        no parent and no reference to one, and the run is told."""
        lost = [node for node in tree() if node.id != "root"]
        components, references, warned = self.pushed(lost)
        self.assertEqual(sorted(components), sorted(APPS))
        for name in APPS:
            self.assertNotIn("parent", components[name])
        self.assertEqual(references, [])
        self.assertIn(f"Pruned {len(APPS)} reference(s) to nodes outside the tree", warned)
        self.assertIn("app0 -> parent root", warned)


class Reference(ProductReferenceConnector):
    """The product reference, saying what it was asked about."""

    def __init__(self) -> None:
        SourceConnector.__init__(self, "ProductReference")
        self.asked: List[str] = []

    def unobserved(self, sources: Sequence[str]) -> List[str]:
        self.asked = sorted(sources)
        return []


class Scorecards(ArchitectureScorecardConnector):
    """The scorecards, saying what they were asked about."""

    def __init__(self) -> None:
        SourceConnector.__init__(self, "ArchitectureScorecard")
        self.asked: List[str] = []

    def take_trees(self, trees: Mapping[str, Sequence[ResourceNode]], scored_at: str = "") -> None:
        return None

    def unscored(self, sources: Sequence[str]) -> List[str]:
        self.asked = sorted(sources)
        return []

    def unsettled(
        self, unloaded: Mapping[str, Sequence[str]], answered: Collection[str] = ()
    ) -> List[str]:
        return []


# The two steps that read a tree ahead of every push.
CODE = TREE_STEPS_BY_NAME["code_coverage"]
CMDB = TREE_STEPS_BY_NAME["cmdb_coverage"]


class TestWhoIsAskedForATree(unittest.TestCase):
    """Each place the run chooses among connectors passes over one without a
    tree: it is not read, not failed and not waited for."""

    def manager(self, *connectors: SourceConnector, **flags: bool) -> Any:
        mgr = bare_manager(list(connectors), FakeFlags(**flags))
        mgr.state.excluded = []
        return mgr

    def test_a_flat_terraform_source_is_not_read_first_and_not_failed(self) -> None:
        flat = StubConnector(TERRAFORM_SOURCE, workspace=WS)
        mgr = self.manager(flat, **{FF_FEATURE_TERRAFORM_STATE_LINKS: True})
        self.assertEqual(CODE.read_ahead(mgr.trees.run, [flat]), {})
        self.assertEqual((mgr.state.failed_trees, mgr.state.failed_sources), (set(), set()))

        read = TreeStub(tree(), TERRAFORM_SOURCE, workspace=WS)
        mgr = self.manager(read, **{FF_FEATURE_TERRAFORM_STATE_LINKS: True})
        self.assertEqual(list(CODE.read_ahead(mgr.trees.run, [read])), [TERRAFORM_SOURCE])

    def test_the_cmdb_is_first_only_over_a_servicenow_tree(self) -> None:
        cloud = TreeStub(tree(), DISCOVERY_SOURCES[0], workspace=WS)
        flat = StubConnector(SERVICENOW_SOURCE, workspace="ws-cmdb")
        mgr = self.manager(flat, cloud, **{FF_FEATURE_CMDB_FIRST: True})
        with self.assertLogs(level=logging.INFO) as logs:
            self.assertEqual(CMDB.read_ahead(mgr.trees.run, [flat, cloud]), {})
        self.assertIn("no whole ServiceNow tree is read this run", "\n".join(logs.output))

    def test_a_flat_discovery_source_is_not_read_first_and_not_failed(self) -> None:
        cmdb = TreeStub([], SERVICENOW_SOURCE, workspace="ws-cmdb")
        flat = StubConnector(DISCOVERY_SOURCES[0], workspace=WS)
        mgr = self.manager(cmdb, flat, **{FF_FEATURE_CMDB_FIRST: True})
        CMDB.read_ahead(mgr.trees.run, [cmdb, flat])
        self.assertEqual((mgr.state.failed_trees, mgr.state.failed_sources), (set(), set()))
        self.assertNotIn(DISCOVERY_SOURCES[0], mgr.trees.run.unread_ahead)

    def test_the_reference_and_the_scorecards_wait_for_tree_sources_alone(self) -> None:
        flat = StubConnector("Flat", workspace=WS)
        read = TreeStub([], SOURCE, workspace=WS)
        left_out = TreeStub([], "LeftOut", workspace=WS)
        reference, scorecards = Reference(), Scorecards()
        mgr = self.manager(flat, read, scorecards)
        mgr.state.excluded = [left_out, StubConnector("FlatLeftOut", workspace=WS)]
        mgr.state.run_id = ""
        self.assertIsNone(reference.withhold_reason(mgr.trees.so_far))
        self.assertEqual(reference.asked, [SOURCE, "LeftOut"])
        self.assertIsNone(scorecards.withhold_reason(mgr.trees.so_far))
        self.assertEqual(scorecards.asked, ["ArchitectureScorecard", SOURCE, "LeftOut"])

    def test_a_flat_source_in_the_workspace_leaves_a_tree_the_only_one(self) -> None:
        read = TreeStub([], SOURCE, workspace=WS)
        mgr = self.manager(read, StubConnector("Flat", workspace=WS))
        self.assertTrue(mgr.trees.is_only_tree_source(read, WS))
        mgr.state.excluded = [TreeStub([], "Other", workspace=WS)]
        self.assertFalse(mgr.trees.is_only_tree_source(read, WS))
        mgr.state.excluded = [TreeStub([], "Elsewhere", workspace="ws-other")]
        self.assertTrue(mgr.trees.is_only_tree_source(read, WS))


class TestTheReadReport(unittest.TestCase):
    def test_a_report_says_nothing_until_a_connector_states_it(self) -> None:
        report = StubConnector().read_report()
        self.assertEqual({spec.name for spec in dataclasses.fields(report)}, REPORT_FIELDS)
        for name in REPORT_FIELDS:
            with self.subTest(field=name):
                self.assertFalse(getattr(report, name))
        self.assertEqual(report, ReadReport())

    def test_a_misspelled_field_is_refused_and_never_read_as_empty(self) -> None:
        misspelled: Dict[str, Any] = {"unread_resource_typs": frozenset({POLICY})}
        with self.assertRaises(TypeError):
            ReadReport(**misspelled)
        with self.assertRaises(TypeError):
            dataclasses.replace(ReadReport(), **misspelled)
        report: Any = ReadReport()
        for name in ("unread_resource_types", "unread_resource_typs"):
            with self.subTest(field=name), self.assertRaises(dataclasses.FrozenInstanceError):
                setattr(report, name, frozenset({POLICY}))

    def test_no_connector_states_its_report_but_through_the_base(self) -> None:
        """An attribute named like a field is read by nothing: the kind it
        names would be taken for read, and what the tree lacks of it for
        gone. A report assigned outside ``_state`` is assigned without its
        lock, and can lose what another thread stated."""
        sources = package_sources()
        self.assertEqual(report_problems(sources), [])
        # Every connector class is in a module the check reads as a
        # connector's, whatever folder it is in.
        modules = connector_modules(sources)
        classes: List[type] = [SourceConnector]
        for cls in classes:
            classes.extend(cls.__subclasses__())
        defined_in = {
            Path(inspect.getfile(cls)).relative_to(PACKAGE).as_posix()
            for cls in classes
            if cls.__module__.startswith("ardoq_sync.")
        }
        self.assertLessEqual(defined_in, modules)
        self.assertLessEqual(
            {"connectors/base.py", "connectors/estate_reads.py", "declared_sources/reader.py"},
            modules,
        )

    def test_the_check_finds_each_way_a_report_is_stated_around_the_base(self) -> None:
        connector = "from x import Reader\nclass Declared(Reader):\n    def read(self):\n"
        ways = {
            "self.unread_resource_types = frozenset()": "unread_resource_types",
            "self.unread_causes: dict = {}": "unread_causes",
            "self.untyped_resources += 1": "untyped_resources",
            "self.a, (self.former_names, *self.carried_facets) = 1, (2, 3)": "former_names",
            "setattr(self, 'optional_resource_types', frozenset())": "optional_resource_types",
            "object.__setattr__(self, 'owned_reference_types', ())": "owned_reference_types",
            "self.names_before_word_cuts = {}": "names_before_word_cuts",
            "self._report = ReadReport()": "_report",
            "self._report: ReadReport = replace(self._report)": "_report",
            "setattr(self, '_report', None)": "_report",
        }
        for statement, name in ways.items():
            with self.subTest(statement=statement):
                # A connector two removes from the base, in a folder of its own.
                sources = {
                    "connectors/base.py": "class SourceConnector:\n    pass\n",
                    "declared/base.py": "class Reader(SourceConnector):\n    pass\n",
                    "declared/reader.py": f"{connector}        {statement}\n",
                }
                self.assertIn(f"declared/reader.py:4 {name}", report_problems(sources))
        # The base alone assigns the report; a class that is no connector may
        # hold an attribute of a field's name; and reading either is no fault.
        allowed = {
            "connectors/base.py": "class SourceConnector:\n"
            "    def _state(self):\n        self._report = 1\n",
            "sync/rename.py": "class Plan:\n    def __init__(self):\n"
            "        self.former_names = {}\n",
            "connectors/one.py": "class One(SourceConnector):\n    def read(self):\n"
            "        return self._report, self.read_report().former_names\n",
        }
        self.assertEqual(report_problems(allowed), [])
        self.assertEqual(connector_modules(allowed), {"connectors/base.py", "connectors/one.py"})

    def test_the_guide_describes_each_field_and_the_one_way_to_state_it(self) -> None:
        guide = GUIDE.read_text(encoding="utf-8")
        fields = guide[guide.index("| Field | What it states |") :]
        fields = fields[: fields.index("**Reads behind a flag.**")]
        described = re.findall(r"^\| `(\w+)` \|", fields, re.MULTILINE)
        self.assertEqual(sorted(described), sorted(REPORT_FIELDS))
        self.assertIn("self._state(unread_resource_types=", guide)
        self.assertNotIn("self._report =", guide)
        # A node holds no children: the tree read returns every node.
        self.assertNotIn("roots of the tree", guide)
        self.assertIn("Every node of the tree in one list", guide)

    def test_a_connector_states_fields_and_keeps_the_others(self) -> None:
        stub = StubConnector()
        stub._state(unread_resource_types=frozenset({POLICY}))
        stub._state(untyped_resources=2, case_insensitive_types=True)
        self.assertEqual(
            stub.read_report(),
            ReadReport(
                unread_resource_types=frozenset({POLICY}),
                untyped_resources=2,
                case_insensitive_types=True,
            ),
        )
        stub._state(unread_resource_types=frozenset())
        self.assertEqual(
            stub.read_report(), ReadReport(untyped_resources=2, case_insensitive_types=True)
        )
        misspelled: Dict[str, Any] = {"unread_resource_typs": frozenset({POLICY})}
        with self.assertRaises(TypeError):
            stub._state(**misspelled)
        self.assertEqual(
            stub.read_report(), ReadReport(untyped_resources=2, case_insensitive_types=True)
        )

    def test_what_may_be_stated_is_each_field_with_its_type(self) -> None:
        names = {"CarriedFacet": CarriedFacet}
        self.assertEqual(
            typing.get_type_hints(StatedFields, localns=names),
            typing.get_type_hints(ReadReport, localns=names),
        )
        self.assertEqual(StatedFields.__required_keys__, frozenset())

    def test_two_threads_that_state_different_fields_each_keep_the_other_s(self) -> None:
        stub = StubConnector()
        entered, other_done = threading.Event(), threading.Event()
        replace = dataclasses.replace

        def state_the_kind() -> None:
            stub._state(unread_resource_types=frozenset({POLICY}))
            other_done.set()

        other = threading.Thread(target=state_the_kind)

        def slow(report: ReadReport, **stated: Any) -> ReadReport:
            # The first statement has read the report and not yet replaced
            # it: the second starts now, and is given time to finish.
            if not entered.is_set():
                entered.set()
                other.start()
                other_done.wait(0.3)
            return replace(report, **stated)

        with patch.object(base, "replace", slow):
            stub._state(untyped_resources=1)
            other.join(5)
        self.assertFalse(other.is_alive())
        self.assertEqual(
            stub.read_report(),
            ReadReport(unread_resource_types=frozenset({POLICY}), untyped_resources=1),
        )

    def test_a_report_s_value_of_another_type_is_read_as_the_default(self) -> None:
        """A report built around the type check says nothing the sync acts on:
        no case is folded and no reference type is owned."""
        stub = StubConnector()
        for said, folds in ((True, True), (False, False), (1, False), ("yes", False)):
            with self.subTest(case_insensitive_types=said):
                loose: Dict[str, Any] = {"case_insensitive_types": said}
                stub._state(**loose)
                self.assertIs(folds_case(stub), folds)
        self.assertEqual(_owned(("Peers With",)), ("Peers With",))
        for named in (["Peers With"], "Peers With", {"Peers With"}, None):
            with self.subTest(owned_reference_types=named):
                self.assertEqual(_owned(named), ())

    def run_with(self, report: Optional[ReadReport]) -> Any:
        stub = TreeStub(tree(), SOURCE, workspace=WS)
        if report is not None:
            stub.report = report
        mgr = bare_manager([stub], FakeFlags())
        mgr.state.orphan_marks = {}
        mgr.state.canonical = MagicMock()
        as_mock(mgr.state.store.read_source_raw).return_value = None
        as_mock(mgr.state.store.load_carried_kind).return_value = None
        as_mock(mgr.state.ardoq.fetch_components).return_value = held()
        with self.assertLogs(level=logging.INFO):
            logging.getLogger("test").info("run")
            mgr.trees.push_model_trees()
        return mgr

    def test_a_kind_the_report_names_unread_is_spared_and_one_it_omits_is_an_orphan(self) -> None:
        named = self.run_with(ReadReport(unread_resource_types=frozenset({POLICY})))
        self.assertEqual(named.state.orphan_marks.get(KEY, {}), {})
        marked = as_mock(named.state.ardoq.mark_unread_components).call_args.args
        self.assertEqual((marked[0], marked[1], marked[2]), (WS, ["P1"], SOURCE))

        for report in (None, ReadReport()):
            with self.subTest(report=report):
                omitted = self.run_with(report)
                self.assertEqual(set(omitted.state.orphan_marks[KEY]), {"P1"})
                as_mock(omitted.state.ardoq.mark_unread_components).assert_not_called()

    def test_the_report_is_read_after_each_read(self) -> None:
        class Changing(TreeStub):
            def fetch_resource_tree(self) -> List[ResourceNode]:
                self._state(unread_resource_types=frozenset({POLICY}))
                return super().fetch_resource_tree()

        stub = Changing(tree(), SOURCE, workspace=WS)
        self.assertEqual(stub.read_report(), ReadReport())
        mgr = bare_manager([stub], FakeFlags())
        mgr.state.orphan_marks = {}
        mgr.state.canonical = MagicMock()
        as_mock(mgr.state.store.read_source_raw).return_value = None
        as_mock(mgr.state.store.load_carried_kind).return_value = None
        as_mock(mgr.state.ardoq.fetch_components).return_value = held()
        with self.assertLogs(level=logging.INFO):
            logging.getLogger("test").info("run")
            mgr.trees.push_model_trees()
        self.assertEqual(mgr.state.orphan_marks.get(KEY, {}), {})
        as_mock(mgr.state.ardoq.mark_unread_components).assert_called_once()


class TestWhatSingleSourcesOffer(unittest.TestCase):
    """Each protocol is asked for by one collaborator, which reads nothing of a
    connector that does not offer it."""

    def test_the_base_imports_no_source_s_reads(self) -> None:
        imported: set[str] = set()
        for node in ast.walk(ast.parse(Path(base.__file__).read_text(encoding="utf-8"))):
            if isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
            elif isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
        self.assertEqual(imported, BASE_IMPORTS)

    def test_the_flag_gated_reads_belong_to_the_named_connectors(self) -> None:
        for kind, named in (
            (PlacementReads, PLACEMENT),
            (CapabilityReads, CAPABILITIES),
            (CloudEstateReads, CLOUDS),
        ):
            with self.subTest(kind=kind.__name__):
                self.assertTrue(inspect.isabstract(kind))
                found = {cls.__name__ for cls in CONNECTOR_CLASSES if issubclass(cls, kind)}
                self.assertEqual(found, named)
        for name in ("placement_on", "exposure_on", "network_model", "capability_library"):
            self.assertFalse(hasattr(SourceConnector, name), name)
        self.assertFalse(hasattr(StubConnector(), "security_findings_client"))

    def test_a_cloud_closes_its_findings_client_and_then_its_session(self) -> None:
        closed: List[str] = []

        class Cloud(CloudEstateReads, StubConnector):
            pass

        class Failing:
            def close(self) -> None:
                closed.append("findings")
                raise RuntimeError("down")

        cloud = Cloud()
        cloud.session = MagicMock()
        cloud.session.close.side_effect = lambda: closed.append("session")
        cloud.close()
        self.assertEqual(closed, ["session"])
        cloud.security_findings_client = Failing()
        with self.assertRaises(RuntimeError):
            cloud.close()
        # The session is closed whatever the findings client does.
        self.assertEqual(closed, ["session", "findings", "session"])

    def test_a_cloud_owns_the_references_of_the_latest_read_alone(self) -> None:
        class Cloud(CloudEstateReads, StubConnector):
            pass

        cloud = Cloud()
        cloud._flags = FakeFlags(**{FF_FEATURE_CLOUD_NETWORK_MODEL: True})
        cloud.network_model()
        cloud.own_network_references()
        # A tree that was not finished states nothing whole.
        self.assertEqual(cloud.read_report().owned_reference_types, ())
        # The next read is judged by its own models, not by the last one's.
        cloud.network_model()._finished = True
        cloud.own_network_references()
        self.assertTrue(cloud.read_report().owned_reference_types)
        cloud.own_network_references()
        self.assertEqual(cloud.read_report().owned_reference_types, ())

    def test_a_cloud_owns_only_what_every_tree_of_one_read_stated_whole(self) -> None:
        class Cloud(CloudEstateReads, StubConnector):
            pass

        def owned(*finished: bool) -> Tuple[Any, ...]:
            cloud = Cloud()
            cloud._flags = FakeFlags(**{FF_FEATURE_CLOUD_NETWORK_MODEL: True})
            for done in finished:
                cloud.network_model()._finished = done
            cloud.own_network_references()
            return cloud.read_report().owned_reference_types

        whole = owned(True)
        self.assertTrue(whole)
        self.assertEqual(owned(True, True), whole)
        # One tree of the read was not finished: a reference of its region
        # that the read does not state may still hold, whichever came first.
        for order in ((True, False), (False, True), (True, False, True), (False, True, True)):
            with self.subTest(order=order):
                self.assertEqual(owned(*order), ())

    def test_a_tree_that_left_one_type_unstated_takes_it_from_the_read(self) -> None:
        class Cloud(CloudEstateReads, StubConnector):
            pass

        setting = next(iter(NETWORK_REFERENCE_SETTINGS))
        for gap_first in (True, False):
            with self.subTest(gap_first=gap_first):
                cloud = Cloud()
                cloud._flags = FakeFlags(**{FF_FEATURE_CLOUD_NETWORK_MODEL: True})
                models = [cloud.network_model(), cloud.network_model()]
                for model in models:
                    model._finished = True
                gap, whole = models if gap_first else reversed(models)
                gap._unstated[setting] = None
                self.assertEqual(len(gap.stated_whole()), len(whole.stated_whole()) - 1)
                cloud.own_network_references()
                self.assertEqual(cloud.read_report().owned_reference_types, gap.stated_whole())

    def test_only_the_named_connectors_name_unloaded_inputs(self) -> None:
        named = {cls.__name__ for cls in CONNECTOR_CLASSES if issubclass(cls, NamesUnloadedInputs)}
        self.assertEqual(named, NAME_UNLOADED_INPUTS)
        self.assertNotIsInstance(StubConnector(), NamesUnloadedInputs)

    def test_cost_rows_are_taken_from_a_source_that_reads_costs_alone(self) -> None:
        class Costs(StubConnector):
            def __init__(self, read: bool) -> None:
                super().__init__("ServiceNow")
                self.last_finops_records: Any = []
                self.finops_read = read

        class Misspelled(StubConnector):
            def __init__(self) -> None:
                super().__init__("Collibra")
                self.last_finop_records = [{"amount": "1"}]
                self.finops_read = True

        self.assertIsInstance(Costs(True), ReadsCosts)
        self.assertEqual(finops_rows([Costs(True)]), {"ServiceNow": []})
        self.assertEqual(finops_rows([Costs(False), StubConnector(), Misspelled()]), {})
        self.assertNotIsInstance(Misspelled(), ReadsCosts)

    def test_the_designs_are_read_from_a_source_built_to_read_them_alone(self) -> None:
        class Designs(StubConnector):
            design_kits_skipped = 0

            def __init__(self, on: bool) -> None:
                super().__init__("Lucidchart")
                self.design_workspace = on

        class WithoutTheKitCount(StubConnector):
            def __init__(self) -> None:
                super().__init__("Lucidchart")
                self.design_workspace = True

        self.assertIsInstance(Designs(True), ReadsDesigns)
        self.assertTrue(designs_read([Designs(True)]))
        self.assertFalse(designs_read([Designs(False)]))
        # Half the protocol is none of it, and a value that is not the
        # decision itself is no decision to read the designs.
        self.assertNotIsInstance(WithoutTheKitCount(), ReadsDesigns)
        self.assertFalse(designs_read([WithoutTheKitCount()]))
        for said in (1, "yes", MagicMock()):
            with self.subTest(said=said):
                undecided: Any = said
                self.assertFalse(designs_read([Designs(undecided)]))
        self.assertFalse(designs_read([StubConnector("Lucidchart")]))
        self.assertFalse(designs_read([StubConnector("Azure")]))

    def test_policy_results_and_bindings_are_read_from_a_source_that_states_them(self) -> None:
        class Architecture(StubConnector):
            def __init__(self) -> None:
                super().__init__("ArchitectureAsCode")
                self.last_policy_report = MagicMock()
                self.last_policy_report.to_dict.return_value = {"passed": True}
                self.last_risk_summary = {"elevated": 1}
                self.last_risk_violations: List[Dict[str, str]] = []
                self.last_canonical_bindings = {"n1": {"runtime": "aws"}}

        node = make_node("n1", "Node")
        source = Architecture()
        self.assertIsInstance(source, StatesPolicy)
        self.assertIsInstance(source, BindsRuntime)
        self.assertEqual(
            policy_evidence(source, "run"),
            {
                "runId": "run",
                "passed": True,
                "riskPolicy": {"elevated": 1},
                "riskPolicyViolations": [],
            },
        )
        self.assertEqual(canonical_records(source, [node])[0]["runtime"], "aws")
        plain = StubConnector()
        self.assertIsNone(policy_evidence(plain, "run"))
        self.assertNotIn("runtime", canonical_records(plain, [node])[0])
