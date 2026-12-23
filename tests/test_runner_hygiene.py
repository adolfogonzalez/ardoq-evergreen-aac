"""What the runners of a sync may not say of a single source (ADR 0066).

The modules in ``RUNNERS`` order the run, run the steps, push the trees and
write to Ardoq. This test reads their text and fails when one of them names a
source in a form listed below. What differs by source is a step, a field of
the source's descriptor or a method of the connector contract.

The forms it finds, in a runner:

- an import of a connector module, absolute or relative, of the connectors
  package itself, or of ``importlib``, and a call of ``__import__``;
- the name of a connector class other than the abstract one, wherever it
  stands: an import under any alias, an ``isinstance`` or ``issubclass`` under
  any alias, ``type(c) is``, a ``match`` on the class, or the name as text;
- an imported name whose value is a source's name, a collection of sources'
  names short of all of them, or a connector class, whatever it is called;
- a name spelled ``SOURCE``, ``SOURCE_NAME``, ``*_SOURCE``, ``*_SOURCE_NAME``
  or ``*_SOURCES``, bound in the module or read off something it imported;
- a feature flag: a constant of the flag module, any imported ``FF_*`` name,
  or the text of a flag key;
- a source's name as text, in any case, and a connector module's name as text;
- a class's ``__module__`` or ``__qualname__``, and the ``__name__`` of
  ``type(x)`` or ``x.__class__`` where it is compared, matched on or used as
  a key;
- a push stage: ``stage_of``, ``PUSH_STAGES`` or a ``STAGE_*`` constant, and
  a stage's value as text where it is compared or matched on. A stage holds
  few sources and some hold one, so a runner that asks for a stage asks for
  them. ``push_order.py`` sorts by the stages and is excepted by name;
- ``getattr``, ``hasattr``, ``setattr`` or ``delattr`` with the name of a
  member of the connector contract as text: a connector is asked through
  the contract, not probed.

Five of these are wider than a source on purpose, and what they find that is
legitimate belongs in ``EXCEPTED`` with its reason, not in a narrower rule:
any dotted text that starts ``feature.`` or ``connector.`` is taken for a
flag key, so an audit event or a settings key of that shape is found; any
class named ``*Connector`` is taken for a connector; any ``*_SOURCE`` or
``*_SOURCES`` name the module binds is taken for a source constant unless it
is bound to a number; a provider's label in lower case that is a source's
name in another case is taken for the source; and a probe by the name of a
member of the contract is found whatever object is probed, a member named as
plainly as ``close`` or ``settings`` among them.

What it does not find, and so does not claim:

- a source reached through a collaborator that is not a connector. Three
  stand today and are outside this test: ``manager.py`` keeps the one
  connector that is read as changes and builds its enrichment, and
  ``flat_catalogues.py`` builds its alert reader; ``aligner.py`` holds
  ``RETIRED_SOURCES``, an owner no source writes under any more, excepted
  by name in ``EXCEPTED``; and
  ``manager_trees.py`` asks its design collaborator about the one source
  whose tree is the designs;
- the lists themselves. ``tree_steps.py``, ``tree_stamps.py`` and
  ``cmdb_steps.py`` are where a step names its source and are not runners.
  ``link_steps.py`` is a list and the function that runs it in one module:
  it is checked, its two steps named as their sources are excepted, and the
  link classes it lists, each about one source, are of the kind below;
- a name put together at run time: two texts joined (``"Service" + "Now"``),
  ``getattr`` with a name that is worked out, a flag fetched as
  ``getattr(flag_keys, "FF_" + name)``, ``globals()``, and ``isinstance``
  fetched from ``builtins`` by such a name;
- a test of how a name starts or ends (``source_name.startswith("AWS")`` is
  found, because the text is a source's name; ``startswith("Azure ")`` or
  ``startswith("Service")``, with a prefix that is no source's whole name, is
  not);
- a source's name inside a longer text, such as a log message;
- a helper, a class or a module outside the connectors package that is about
  one source and is no connector, named for it in lower case or in a class
  name that does not end in ``Connector``;
- a probe of a connector for an attribute the contract does not declare
  (``hasattr(c, "something_one_source_has")``): only the contract's own
  members are known by name;
- the text of an owner or of a workspace role that only one source writes
  under, where it is not also a source's name.

A provider's label that is spelled as its source is taken for the source,
as a key of a mapping too: a mapping keyed by such labels and read with a
source's name would be a table of sources, and the two cannot be told apart
from the text."""

import ast
import importlib
import re
import unittest
from pathlib import Path
from typing import Collection, Dict, Iterator, List, Mapping, Optional, Set, Tuple, cast

from ardoq_sync.connectors import contract
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.source_descriptors import PUSH_STAGES, SOURCE_NAMES
from ardoq_sync.utils import flag_keys

SYNC = Path(__file__).resolve().parent.parent / "src" / "ardoq_sync" / "sync"
PACKAGE = "ardoq_sync"
SYNC_PACKAGE = f"{PACKAGE}.sync"
RUNNERS = (
    "manager.py",
    "manager_trees.py",
    "tree_alignment.py",
    "aligner.py",
    "multi_client.py",
    "masked_client.py",
    "tree_step.py",
    "push_order.py",
    "trees_so_far.py",
    "tree_copy.py",
    "link_steps.py",
    "flat_catalogues.py",
)
# The modules of the catalogue path: they ask the store and the lifecycle for
# what ``sync/catalog_contract.py`` names, and never what class either is.
CATALOGUE_PATH = (
    "manager.py",
    "manager_handoff.py",
    "flat_catalogues.py",
    "lifecycle.py",
    "native_delta.py",
)
COLLABORATOR_CLASSES = frozenset({"DatabricksStore", "LifecycleOrchestrator"})
# Two more that call a collaborator through what it declares: the aligner its
# destination (``ArdoqTarget``), the canonical stager its store.
DECLARED_CALLERS = (SYNC / "aligner.py", SYNC.parent / "canonical" / "orchestrator.py")
# A finding that stands, by module, with why. One that is no longer found
# fails the test, so the list cannot outlive what it excuses.
EXCEPTED: Mapping[str, Mapping[str, str]] = {
    "aligner.py": {
        "names the source constant RETIRED_SOURCES": (
            "an owner no source writes under any more, whose components go "
            "with any tree's orphans; it is no source of the run"
        ),
    },
    # The module that sorts the trees by their stages.
    "push_order.py": {
        f"names the push stage {name}": (
            "the order of the push is the order of the stages, and this module sorts by it"
        )
        for name in ("PUSH_STAGES", "STAGE_DESIGNS", "STAGE_ESTATE", "stage_of")
    },
    # The list of link steps and the function that runs it are one module.
    "link_steps.py": {
        "holds the source name 'ServiceNow' as 'servicenow'": (
            "the name of a link step in the list, which the list's own test pins"
        ),
        "holds the source name 'Kubernetes' as 'kubernetes'": (
            "the name of a link step in the list, which the list's own test pins"
        ),
    },
}
CONNECTORS = f"{PACKAGE}.connectors"
# What every connector is, and what the sync may ask of one.
CONTRACT_MODULES = frozenset({f"{CONNECTORS}.base", f"{CONNECTORS}.contract"})
ABSTRACT_CONNECTOR = "SourceConnector"
_SOURCE_CONSTANT = re.compile(r"^(?:(?:[A-Z0-9_]+_)?SOURCE(?:_NAME)?|[A-Z0-9_]+_SOURCES)$")
_CONNECTOR_CLASS = re.compile(r"^_?[A-Z][A-Za-z0-9_]*Connector$")
_FLAG_NAME = re.compile(r"^FF_")
_FLAG_KEY = re.compile(r"^(?:feature|connector)\.[a-z0-9_.]+$")
FLAG_CONSTANTS: Mapping[str, str] = {
    name: value
    for name, value in vars(flag_keys).items()
    if _FLAG_NAME.match(name) and isinstance(value, str)
}
FLAG_KEYS = frozenset(FLAG_CONSTANTS.values())
SOURCES_BY_FOLDED_NAME: Mapping[str, str] = {name.casefold(): name for name in SOURCE_NAMES}
_CLASS_NAMES = frozenset({"__module__", "__qualname__"})
_KEYED_BY = frozenset({"get", "startswith", "endswith", "pop", "setdefault"})

_STAGE_NAME = re.compile(r"^(?:STAGE_[A-Z0-9_]+|PUSH_STAGES|stage_of)$")
_PROBES = frozenset({"getattr", "hasattr", "setattr", "delattr"})


def _contract_members() -> Set[str]:
    """The public members of the abstract connector, of the read report and
    of each protocol of the contract."""
    classes = [SourceConnector] + [
        value
        for value in vars(contract).values()
        if isinstance(value, type) and value.__module__ == contract.__name__
    ]
    members: Set[str] = set()
    for cls in classes:
        members.update(vars(cls))
        members.update(getattr(cls, "__annotations__", {}))
    return {name for name in members if not name.startswith("_")}


CONTRACT_MEMBERS = frozenset(_contract_members())

Finding = Tuple[int, str]


def _absolute(node: ast.ImportFrom, module: str) -> str:
    """The module ``node`` imports from, a relative import resolved against
    ``module``, the dotted name of the module that holds it."""
    if not node.level:
        return node.module or ""
    package = module.split(".")[: -node.level]
    return ".".join([*package, *([node.module] if node.module else [])])


def _imports(tree: ast.AST, module: str) -> Iterator[Tuple[int, str, Optional[str], str]]:
    """Every import: its line, the module, the name taken from it (none for
    ``import m``) and the name it is bound to."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield node.lineno, alias.name, None, alias.asname or alias.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom):
            source = _absolute(node, module)
            for alias in node.names:
                yield node.lineno, source, alias.name, alias.asname or alias.name


def _import_findings(tree: ast.AST, module: str) -> Iterator[Finding]:
    for line, source, name, _ in _imports(tree, module):
        if source == "importlib" or source.startswith("importlib."):
            yield line, "imports importlib, which imports by a name worked out at run time"
        # ``from ardoq_sync.connectors import aws`` names a module too.
        taken = f"{source}.{name}" if name is not None else source
        reached = taken if source in (PACKAGE, CONNECTORS) or name is None else source
        if reached == CONNECTORS:
            yield line, f"imports the package {CONNECTORS}, which reaches every connector"
        elif reached.startswith(f"{CONNECTORS}.") and reached not in CONTRACT_MODULES:
            yield line, f"imports the connector module {reached}"


def _held(value: object) -> Optional[str]:
    """What an imported value says of single sources, or nothing."""
    if isinstance(value, str):
        return f"holds the source name {value!r}" if value in SOURCE_NAMES else None
    if isinstance(value, type):
        if issubclass(value, SourceConnector) and value is not SourceConnector:
            return "is a connector class"
        return None
    if isinstance(value, (set, frozenset, tuple, list, dict)):
        names = [item for item in cast(Collection[object], value) if isinstance(item, str)]
        if not names or len(names) != len(cast(Collection[object], value)):
            return None
        if set(names) <= set(SOURCE_NAMES) and set(names) != set(SOURCE_NAMES):
            return f"holds the source names {', '.join(sorted(names))}"
    return None


def _value_findings(tree: ast.AST, module: str) -> Iterator[Finding]:
    """The names imported from this package whose value is a source's."""
    for line, source, name, _ in _imports(tree, module):
        if name is None or not (source == PACKAGE or source.startswith(f"{PACKAGE}.")):
            continue
        try:
            value: object = getattr(importlib.import_module(source), name, None)
        except ImportError:
            continue
        held = _held(value)
        if held is not None:
            yield line, f"imports {name}, which {held}"


def _root(node: ast.expr) -> Optional[str]:
    """The name an attribute is read off, at the start of its chain."""
    while isinstance(node, ast.Attribute):
        node = node.value
    return node.id if isinstance(node, ast.Name) else None


def _names(tree: ast.AST, imported: Set[str]) -> Iterator[Tuple[int, str, bool]]:
    """Every name the module binds, reads or imports, with its line and
    whether it is the module's own or comes of something it imported: an
    attribute of an object the module was handed is neither."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            yield node.lineno, node.id, True
        elif isinstance(node, ast.Attribute):
            yield node.lineno, node.attr, _root(node) in imported
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                yield node.lineno, alias.name.rsplit(".", 1)[-1], True
                if alias.asname:
                    yield node.lineno, alias.asname, True
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            yield node.lineno, node.name, True
        elif isinstance(node, ast.arg):
            yield node.lineno, node.arg, True
        elif isinstance(node, ast.keyword) and node.arg:
            yield node.lineno, node.arg, False
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
            yield node.lineno, node.name, True


def _counts(tree: ast.AST) -> Set[str]:
    """The names the module binds to a number: a count of sources is no source."""
    counts: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets, value = [node.target], node.value
        else:
            continue
        if isinstance(value, ast.Constant) and type(value.value) in (int, float):
            counts.update(
                target.id
                for target in targets
                if isinstance(target, ast.Name) and target.id.endswith("S")
            )
    return counts


def _name_findings(tree: ast.AST, module: str) -> Iterator[Finding]:
    imported = {bound for _, _, _, bound in _imports(tree, module)}
    taken = {name or "" for _, _, name, _ in _imports(tree, module)} | imported
    flags_imported = {name for name in taken if _FLAG_NAME.match(name)}
    counts = _counts(tree) - taken
    for line, name, own in _names(tree, imported):
        if _CONNECTOR_CLASS.match(name) and name != ABSTRACT_CONNECTOR:
            yield line, f"names the connector class {name}"
        elif own and _SOURCE_CONSTANT.match(name) and name not in counts:
            yield line, f"names the source constant {name}"
        elif name in FLAG_CONSTANTS or name in flags_imported:
            yield line, f"names the feature flag {name}"
        elif name == "__import__":
            yield line, "imports by a name worked out at run time"
        elif name in _CLASS_NAMES:
            yield line, f"reads a class's {name}"


def _text_findings(tree: ast.AST) -> Iterator[Finding]:
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Constant) and isinstance(node.value, str)):
            continue
        text = node.value
        if text in SOURCE_NAMES:
            yield node.lineno, f"holds the source name {text!r}"
        elif text.casefold() in SOURCES_BY_FOLDED_NAME:
            source = SOURCES_BY_FOLDED_NAME[text.casefold()]
            yield node.lineno, f"holds the source name {source!r} as {text!r}"
        elif text in FLAG_KEYS or _FLAG_KEY.match(text):
            yield node.lineno, f"holds the flag key {text!r}"
        elif text.startswith(f"{CONNECTORS}.") and text not in CONTRACT_MODULES:
            yield node.lineno, f"holds the connector module name {text!r}"
        elif _CONNECTOR_CLASS.match(text) and text != ABSTRACT_CONNECTOR:
            yield node.lineno, f"holds the connector class name {text!r}"


def _is_class_name(node: ast.AST) -> bool:
    """Whether ``node`` is ``type(x).__name__`` or ``x.__class__.__name__``."""
    if not (isinstance(node, ast.Attribute) and node.attr == "__name__"):
        return False
    of = node.value
    if isinstance(of, ast.Attribute) and of.attr == "__class__":
        return True
    return isinstance(of, ast.Call) and isinstance(of.func, ast.Name) and of.func.id == "type"


def _deciding(tree: ast.AST) -> Iterator[ast.AST]:
    """The expressions a module decides by: what it compares, matches on,
    looks up by or tests the start or end of."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Compare):
            yield node
        elif isinstance(node, ast.Match):
            yield node.subject
        elif isinstance(node, ast.Subscript):
            yield node.slice
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr in _KEYED_BY:
                yield func.value
                yield from node.args


def _class_name_findings(tree: ast.AST) -> Iterator[Finding]:
    for deciding in _deciding(tree):
        for node in ast.walk(deciding):
            if _is_class_name(node):
                yield (
                    cast(ast.Attribute, node).lineno,
                    "decides by the name of an object's class",
                )


def _stage_findings(tree: ast.AST, module: str) -> Iterator[Finding]:
    imported = {bound for _, _, _, bound in _imports(tree, module)}
    for line, name, own in _names(tree, imported):
        if own and _STAGE_NAME.match(name):
            yield line, f"names the push stage {name}"
    compared: List[ast.AST] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Compare):
            compared.append(node)
        elif isinstance(node, ast.match_case):
            compared.append(node.pattern)
    for deciding in compared:
        for node in ast.walk(deciding):
            if (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and node.value in PUSH_STAGES
            ):
                yield node.lineno, f"compares with the push stage {node.value!r}"


def _probe_findings(tree: ast.AST) -> Iterator[Finding]:
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)):
            continue
        if node.func.id not in _PROBES or len(node.args) < 2:
            continue
        named = node.args[1]
        if (
            isinstance(named, ast.Constant)
            and isinstance(named.value, str)
            and named.value in CONTRACT_MEMBERS
        ):
            yield node.lineno, f"probes for the connector member {named.value} by name"


def source_names_in(source: str, module: str = f"{SYNC_PACKAGE}.runner") -> List[Finding]:
    """What ``source``, the text of ``module``, names of a single source: each
    finding with its line."""
    tree = ast.parse(source)
    found: Set[Finding] = set()
    found.update(_import_findings(tree, module))
    found.update(_value_findings(tree, module))
    found.update(_name_findings(tree, module))
    found.update(_text_findings(tree))
    found.update(_class_name_findings(tree))
    found.update(_stage_findings(tree, module))
    found.update(_probe_findings(tree))
    return sorted(found)


def findings_of(name: str) -> List[Finding]:
    """The findings in the runner ``name``."""
    text = (SYNC / name).read_text(encoding="utf-8")
    return source_names_in(text, f"{SYNC_PACKAGE}.{name.removesuffix('.py')}")


def _is_call_of(node: ast.AST, name: str) -> bool:
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == name


def _literal_name(call: ast.Call) -> str:
    """The member a ``getattr`` or ``hasattr`` call names by a literal, or ''."""
    if len(call.args) < 2:
        return ""
    named = call.args[1]
    return named.value if isinstance(named, ast.Constant) and isinstance(named.value, str) else ""


def _checked_classes(call: ast.Call) -> Iterator[str]:
    """The class names an ``isinstance`` call checks against."""
    if not (isinstance(call.func, ast.Name) and call.func.id == "isinstance"):
        return
    if len(call.args) < 2:
        return
    second = call.args[1]
    for checked in second.elts if isinstance(second, ast.Tuple) else [second]:
        if isinstance(checked, ast.Name):
            yield checked.id
        elif isinstance(checked, ast.Attribute):
            yield checked.attr


def collaborator_probes_in(source: str) -> List[Tuple[int, str]]:
    """Where ``source``, the text of a module, asks what one of its
    collaborators is, which is how a test double was told from the real thing:
    a comparison of its exact type, an ``isinstance`` of a collaborator's
    class, or a look for a member by its name."""
    found: List[Tuple[int, str]] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Compare):
            sides = [node.left, *node.comparators]
            classes = [
                side.id for side in sides if isinstance(side, ast.Name) and side.id[:1].isupper()
            ]
            if classes and any(_is_call_of(side, "type") for side in sides):
                found.append((node.lineno, f"compares an exact type with {classes[0]}"))
        elif isinstance(node, ast.Call):
            for name in _checked_classes(node):
                if name in COLLABORATOR_CLASSES:
                    found.append((node.lineno, f"checks for the collaborator class {name}"))
            if _is_call_of(node, "hasattr") and _literal_name(node):
                found.append((node.lineno, f"looks for the member {_literal_name(node)!r}"))
            if _is_call_of(node, "getattr") and len(node.args) == 3 and _literal_name(node):
                found.append((node.lineno, f"looks for the member {_literal_name(node)!r}"))
    return sorted(set(found))


class RunnersNameNoSourceTest(unittest.TestCase):
    def test_no_runner_names_a_source_in_a_form_this_test_finds(self) -> None:
        for name in RUNNERS:
            with self.subTest(module=name):
                self.assertGreater(len((SYNC / name).read_text(encoding="utf-8")), 1000)
                excepted = EXCEPTED.get(name, {})
                unexpected = [
                    (line, said) for line, said in findings_of(name) if said not in excepted
                ]
                self.assertEqual(unexpected, [])

    def test_every_exception_is_still_needed_and_says_why(self) -> None:
        self.assertLessEqual(set(EXCEPTED), set(RUNNERS))
        for name, excepted in EXCEPTED.items():
            said = {finding for _, finding in findings_of(name)}
            for finding, reason in excepted.items():
                with self.subTest(module=name, finding=finding):
                    self.assertIn(finding, said)
                    self.assertGreater(len(reason), 20)

    def test_the_runners_are_checked_and_do_use_the_contract(self) -> None:
        imported: Set[str] = set()
        for name in RUNNERS:
            tree = ast.parse((SYNC / name).read_text(encoding="utf-8"))
            imported.update(module for _, module, _, _ in _imports(tree, SYNC_PACKAGE))
        self.assertLessEqual(CONTRACT_MODULES, imported)

    def test_each_way_of_naming_a_source_is_found(self) -> None:
        aws = f"imports the connector module {CONNECTORS}.aws"
        package = f"imports the package {CONNECTORS}, which reaches every connector"
        run_time = "imports importlib, which imports by a name worked out at run time"
        cases: Dict[str, List[Finding]] = {
            # Connector modules, however they are imported.
            "from ardoq_sync.connectors.aws import collect\n": [(1, aws)],
            "import ardoq_sync.connectors.aws\n": [(1, aws)],
            "import ardoq_sync.connectors.aws as cloud\n": [(1, aws)],
            "from ardoq_sync.connectors import aws\n": [(1, aws)],
            "from ardoq_sync.connectors import aws as cloud\n": [(1, aws)],
            "from ..connectors import aws\n": [(1, aws)],
            "from ..connectors.aws import collect\n": [(1, aws)],
            "from .. import connectors\n": [(1, package)],
            "from ardoq_sync import connectors\n": [(1, package)],
            "from ardoq_sync import connectors as every\n": [(1, package)],
            "import ardoq_sync.connectors\n": [(1, package)],
            "import importlib\n": [(1, run_time)],
            "from importlib import import_module as load\n": [(1, run_time)],
            'def f():\n    return __import__("os")\n': [
                (2, "imports by a name worked out at run time")
            ],
            'NAME = "ardoq_sync.connectors.aws"\n': [
                (1, "holds the connector module name 'ardoq_sync.connectors.aws'")
            ],
            # Connector classes, however they are checked for.
            "from ardoq_sync.connectors.aws import AWSConnector as Cloud\n": [
                (1, "imports AWSConnector, which is a connector class"),
                (1, aws),
                (1, "names the connector class AWSConnector"),
            ],
            "def f(c):\n    return isinstance(c, ProductReferenceConnector)\n": [
                (2, "names the connector class ProductReferenceConnector")
            ],
            "def f(c):\n    return isinstance(c, (int, scorecards.ScoreConnector))\n": [
                (2, "names the connector class ScoreConnector")
            ],
            "def f(c):\n    return issubclass(type(c), VMwareConnector)\n": [
                (2, "names the connector class VMwareConnector")
            ],
            "check = isinstance\ndef f(c):\n    return check(c, VMwareConnector)\n": [
                (3, "names the connector class VMwareConnector")
            ],
            "def f(c):\n    return type(c) is VMwareConnector\n": [
                (2, "names the connector class VMwareConnector")
            ],
            "def f(c):\n    match c:\n        case VMwareConnector():\n            return 1\n": [
                (3, "names the connector class VMwareConnector")
            ],
            "def f(c):\n    match c:\n        case kinds.VMwareConnector():\n            pass\n": [
                (3, "names the connector class VMwareConnector")
            ],
            'def f(c):\n    return type(c).__name__ == "VMwareConnector"\n': [
                (2, "decides by the name of an object's class"),
                (2, "holds the connector class name 'VMwareConnector'"),
            ],
            "def f(c, table):\n    return table[c.__class__.__name__]\n": [
                (2, "decides by the name of an object's class")
            ],
            "def f(c, table):\n    return table.get(type(c).__name__)\n": [
                (2, "decides by the name of an object's class")
            ],
            "def f(c):\n    match type(c).__name__:\n        case _:\n            return 1\n": [
                (2, "decides by the name of an object's class")
            ],
            'def f(c):\n    return type(c).__module__.endswith(".vmware")\n': [
                (2, "reads a class's __module__")
            ],
            "def f(c):\n    return type(c).__qualname__\n": [(2, "reads a class's __qualname__")],
            # A source's name, as a constant or as text.
            "from ardoq_sync.sync.posture import SERVICENOW_SOURCE\n": [
                (1, "imports SERVICENOW_SOURCE, which holds the source name 'ServiceNow'"),
                (1, "names the source constant SERVICENOW_SOURCE"),
            ],
            "from ardoq_sync.sync.posture import SERVICENOW_SOURCE as CMDB\n": [
                (1, "imports SERVICENOW_SOURCE, which holds the source name 'ServiceNow'"),
                (1, "names the source constant SERVICENOW_SOURCE"),
            ],
            "from ardoq_sync.lucid_design_attributes import SOURCE as DESIGNS\n": [
                (1, "imports SOURCE, which holds the source name 'Lucidchart'"),
                (1, "names the source constant SOURCE"),
            ],
            "from ardoq_sync.architecture.product_reference import SOURCE_NAME\n": [
                (1, "imports SOURCE_NAME, which holds the source name 'ProductReference'"),
                (1, "names the source constant SOURCE_NAME"),
            ],
            "from ..architecture.product_reference import SOURCE_NAME as REFERENCE\n": [
                (1, "imports SOURCE_NAME, which holds the source name 'ProductReference'"),
                (1, "names the source constant SOURCE_NAME"),
            ],
            "from ardoq_sync.connectors.product_reference import BUILT_AFTER\n": [
                (1, "imports BUILT_AFTER, which holds the source names ArchitectureScorecard"),
                (1, f"imports the connector module {CONNECTORS}.product_reference"),
            ],
            "from ..architecture.network_exposure_catalogue import NETWORK_EXPOSURE_SOURCES\n": [
                (
                    1,
                    "imports NETWORK_EXPOSURE_SOURCES, which holds the source names "
                    "AWS, Azure, GCP, OCI",
                ),
                (1, "names the source constant NETWORK_EXPOSURE_SOURCES"),
            ],
            "from x import NAME as TERRAFORM_SOURCE\n": [
                (1, "names the source constant TERRAFORM_SOURCE")
            ],
            "from x import links\ndef f(c):\n    return c.source_name == links.CLUSTER_SOURCE\n": [
                (3, "names the source constant CLUSTER_SOURCE")
            ],
            "import x.links\ndef f(c):\n    return c.source_name in x.links.CLOUD_SOURCES\n": [
                (3, "names the source constant CLOUD_SOURCES")
            ],
            "DESIGN_SOURCE = 1\n": [(1, "names the source constant DESIGN_SOURCE")],
            "RETIRED_SOURCES = frozenset()\n": [(1, "names the source constant RETIRED_SOURCES")],
            "LATE_SOURCES: int = count()\n": [(1, "names the source constant LATE_SOURCES")],
            "class Runner:\n    OWN_SOURCE_NAME = 1\n": [
                (2, "names the source constant OWN_SOURCE_NAME")
            ],
            'def f(c):\n    return c.source_name == "ServiceNow"\n': [
                (2, "holds the source name 'ServiceNow'")
            ],
            'def f(c):\n    return c.source_name.lower() == "servicenow"\n': [
                (2, "holds the source name 'ServiceNow' as 'servicenow'")
            ],
            'LABELS = {"AWS": "Amazon"}\n': [(1, "holds the source name 'AWS'")],
            # A push stage, which stands for the few sources in it.
            "def f(c):\n    return stage_of(c.source_name) == STAGE_CMDB\n": [
                (2, "names the push stage STAGE_CMDB"),
                (2, "names the push stage stage_of"),
            ],
            "from ardoq_sync.source_descriptors import PUSH_STAGES as ORDER\n": [
                (1, "names the push stage PUSH_STAGES")
            ],
            'def f(c, described):\n    return described[c.source_name].stage == "scorecards"\n': [
                (2, "compares with the push stage 'scorecards'")
            ],
            'def f(stage):\n    match stage:\n        case "cmdb" | "code":\n            pass\n': [
                (3, "compares with the push stage 'cmdb'"),
                (3, "compares with the push stage 'code'"),
            ],
            # A probe of a connector for what the contract declares.
            'def f(c):\n    return hasattr(c, "fetch_resource_tree")\n': [
                (2, "probes for the connector member fetch_resource_tree by name")
            ],
            'def f(c):\n    return getattr(c, "unread_causes", None)\n': [
                (2, "probes for the connector member unread_causes by name")
            ],
            'def f(c):\n    setattr(c, "withhold_reason", None)\n': [
                (2, "probes for the connector member withhold_reason by name")
            ],
            # A feature flag, by its constant or by its key.
            "def f(flags):\n    return flags.is_enabled(FF_FEATURE_MODEL_ALIGNER)\n": [
                (2, "names the feature flag FF_FEATURE_MODEL_ALIGNER")
            ],
            "from ardoq_sync.utils.flag_keys import FF_CONNECTOR_AWS as ON\n": [
                (1, "names the feature flag FF_CONNECTOR_AWS")
            ],
            "from ardoq_sync.utils import flag_keys\nON = flag_keys.FF_CONNECTOR_AWS\n": [
                (2, "names the feature flag FF_CONNECTOR_AWS")
            ],
            "from x import FF_OF_ANOTHER_MODULE\n": [
                (1, "names the feature flag FF_OF_ANOTHER_MODULE")
            ],
            'def f(flags):\n    return flags.is_enabled("feature.cmdb_first.enabled")\n': [
                (2, "holds the flag key 'feature.cmdb_first.enabled'")
            ],
            'def f(flags):\n    return flags.is_enabled("connector.of_a_new_source.enabled")\n': [
                (2, "holds the flag key 'connector.of_a_new_source.enabled'")
            ],
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(source_names_in(text), expected)

    def test_what_the_contract_offers_is_not_taken_for_a_source(self) -> None:
        allowed = (
            "from ardoq_sync.connectors.base import SourceConnector\n"
            "from ardoq_sync.connectors.contract import TakesTrees\n"
            "from ardoq_sync.connectors import base, contract\n"
            "from ..connectors.base import SourceConnector as Any\n"
            "from ardoq_sync.source_descriptors import SOURCES, SOURCE_NAMES, sources_with\n"
            "from ardoq_sync.utils.feature_flags import FeatureFlags\n"
            "def f(c, flags: FeatureFlags, table, e):\n"
            "    held = [isinstance(c, SourceConnector), isinstance(c, TakesTrees)]\n"
            "    kind = type(c) is dict or issubclass(type(c), SourceConnector)\n"
            '    said = ("%s failed", type(e).__name__, f"{__name__}.Runner")\n'
            '    return held, kind, said, c.source_name, "[%s] ServiceNow was not read", SOURCES\n'
        )
        self.assertEqual(source_names_in(allowed), [])

    def test_a_name_that_only_looks_like_a_source_s_is_not_taken_for_one(self) -> None:
        # An attribute of an object the module was handed is a field of that
        # object's contract; a name that starts as a flag's does is no flag
        # unless it is one or was imported; and a word of a sentence is no key.
        allowed = (
            "def f(run, step):\n"
            "    FF_COUNT = 2\n"
            "    kept = getattr(run.client, 'held_as_modelled', None)\n"
            "    words = ['the estate', 'code', run.stage, 'designs'.title()]\n"
            "    MAX_PARALLEL_SOURCES = 6\n"
            "    step.DATA_SOURCE = run.state.LAST_SOURCE\n"
            "    held = (FF_COUNT, kept, words, run.descriptor.SOURCE_NAME)\n"
            "    return held, 'a feature. Of the run'\n"
        )
        self.assertEqual(source_names_in(allowed), [])


class NothingAsksWhatACollaboratorIsTest(unittest.TestCase):
    def test_the_catalogue_path_asks_no_collaborator_what_it_is(self) -> None:
        for name in CATALOGUE_PATH:
            with self.subTest(module=name):
                text = (SYNC / name).read_text(encoding="utf-8")
                self.assertGreater(len(text), 1000)
                self.assertEqual(collaborator_probes_in(text), [])

    def test_the_aligner_and_the_stager_look_for_no_member_by_name(self) -> None:
        for path in DECLARED_CALLERS:
            with self.subTest(module=path.name):
                text = path.read_text(encoding="utf-8")
                self.assertGreater(len(text), 1000)
                self.assertEqual(collaborator_probes_in(text), [])

    def test_each_way_of_asking_is_found(self) -> None:
        cases = {
            "def f(self):\n    return type(self.store) is DatabricksStore\n": [
                (2, "compares an exact type with DatabricksStore")
            ],
            "def f(self):\n    return LifecycleOrchestrator is not type(self.lifecycle)\n": [
                (2, "compares an exact type with LifecycleOrchestrator")
            ],
            "def f(x):\n    return type(x) == Stager\n": [
                (2, "compares an exact type with Stager")
            ],
            "def f(x):\n    return x if isinstance(x, LifecycleOrchestrator) else None\n": [
                (2, "checks for the collaborator class LifecycleOrchestrator")
            ],
            "def f(x):\n    return isinstance(x, (dict, databricks.DatabricksStore))\n": [
                (2, "checks for the collaborator class DatabricksStore")
            ],
            'def f(self):\n    return hasattr(self.store, "_batches")\n': [
                (2, "looks for the member '_batches'")
            ],
            'def f(self):\n    return getattr(self.lifecycle, "has_staged_catalog", None)\n': [
                (2, "looks for the member 'has_staged_catalog'")
            ],
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(collaborator_probes_in(text), expected)

    def test_what_is_no_probe_is_not_taken_for_one(self) -> None:
        allowed = (
            "def f(x, name, count):\n"
            "    kinds = [type(count) is int, type(x).__name__, isinstance(x, dict)]\n"
            "    delta = x if isinstance(x, EntrioDeltaSource) else None\n"
            "    return kinds, delta, getattr(x, name), getattr(x, name, None)\n"
            # A member read by its name is no look for it: it fails when it is missing.
            'def g(x):\n    return getattr(x, "has_staged_catalog")\n'
        )
        self.assertEqual(collaborator_probes_in(allowed), [])


if __name__ == "__main__":
    unittest.main()
