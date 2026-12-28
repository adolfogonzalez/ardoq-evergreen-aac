"""Imports point one way (ADR 0066).

The package is a stack of layers. A module imports from its own layer and from
the layers below it, never from one above. The API and the MCP server stand
beside the stack, on the other side of the trust boundary: they import the
lower layers and a named few of the engine's parts, and nothing of the sync,
the connectors or the engine's configuration.

``LAYERS`` is the whole rule, bottom first. A package is placed by its name,
and a module that belongs lower than its package by its own (``canonical`` is
an engine part, a field catalogue such as ``messaging.model`` a description).
There is no list of exceptions: an import that breaks the rule is fixed by
moving the name it needs to a lower layer.
"""

import ast
import re
import unittest
from pathlib import Path
from typing import Dict, List, Mapping, Optional, Tuple

PACKAGE = "ardoq_sync"
SRC = Path(__file__).resolve().parent.parent / "src" / PACKAGE

LEAVES = "leaves"
MODELS = "models"
DESCRIPTIONS = "descriptions"
ENGINE_PARTS = "engine parts"
SYNC = "sync"
ENTRY_POINTS = "entry points"

# Bottom first: (layer, what belongs in it, the packages and modules it holds).
LAYERS: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
    (
        LEAVES,
        "utilities and vocabularies: names, limits and pure functions that import "
        "nothing of the package but each other",
        (
            "utils",
            "application_build",
            "architecture_decisions",
            "architecture_findings",
            "aws_iam_attributes",
            "azure_migrate_fields",
            "catalog_identity",
            "csdm",
            "data_flows",
            "entra_attributes",
            "entrio_attributes",
            "field_model",
            "gcp_identity_attributes",
            "hosting_exposure",
            "identity_attributes",
            "impact_coverage",
            "kubernetes_attributes",
            "lucid_design_attributes",
            "merged_attributes",
            "oci_identity_attributes",
            "openshift_attributes",
            "publish_target",
            "quality_bands",
            "read_surface",
            "review_pack",
            "servicenow_vocabulary",
            "vmware_property_fields",
        ),
    ),
    (MODELS, "the one shape every source's records take", ("models",)),
    (
        DESCRIPTIONS,
        "each source and each feature described once, with the field catalogues "
        "the descriptions are built from",
        (
            "source_descriptors",
            "collibra_relation_rules",
            "architecture.cloud_network_catalogue",
            "architecture.network_exposure_catalogue",
            "architecture.scorecard_fields",
            "cmdb_first.attributes",
            "data_architecture.model",
            "declared_sources.definition",
            "messaging.model",
            "security_findings.catalog",
            "default_registries",
            "feature_manifest",
            "evidence_records",
            "doc_tables",
        ),
    ),
    (
        ENGINE_PARTS,
        "what the sync is assembled from: the settings, the connectors, the store, "
        "masking, the canonical model, the architecture checks and each domain",
        (
            "settings_sources",
            "setting_parsers",
            "engine_settings",
            "config",
            "registries",
            "registry_validator",
            "architecture",
            "canonical",
            "cmdb_first",
            "connectors",
            "data_architecture",
            "declared_sources",
            "entrio",
            "intel",
            "masking",
            "messaging",
            "security_findings",
            "store",
        ),
    ),
    (SYNC, "the run: the manager, the Ardoq clients and what they push", ("sync",)),
    (ENTRY_POINTS, "the programs that start a run", ("main", "migration", "cli_arguments")),
)
# The other side of the trust boundary. They import each other, every layer up
# to the descriptions, and these of the engine's parts: none holds an Ardoq
# token or a connector's client.
API_SIDE: Tuple[str, ...] = ("api", "mcp")
API_SIDE_BELOW: Tuple[str, ...] = (LEAVES, MODELS, DESCRIPTIONS)
API_SIDE_PARTS: Tuple[str, ...] = (
    "architecture",
    "canonical",
    "engine_settings",
    "intel",
    "registries",
    "settings_sources",
    "store",
)
WHERE_TO_READ = "docs/ardoq_sync_architecture.md, 'Which way imports point', and ADR 0066"
ARCHITECTURE_DOC = SRC.parent.parent / "docs" / "ardoq_sync_architecture.md"
# The functions that import a module by a name given as text.
IMPORTS_BY_NAME = frozenset({"import_module", "__import__", "optional"})


def placed(module: str) -> Optional[Tuple[int, str, str]]:
    """The layer of ``module`` (a dotted name inside the package): its place in
    the stack, the layer's name and the entry that placed it. The longest entry
    that names the module or a package above it wins. None for a module of the
    API's side or of no layer."""
    parts = module.split(".")
    for length in range(len(parts), 0, -1):
        prefix = ".".join(parts[:length])
        for place, (layer, _, names) in enumerate(LAYERS):
            if prefix in names:
                return place, layer, prefix
    return None


def on_api_side(module: str) -> bool:
    return module.split(".")[0] in API_SIDE


def _named_as_text(node: ast.Call) -> Optional[str]:
    """The module ``node`` imports by a name written out as text, when it is
    a call of ``import_module``, ``__import__`` or ``optional``, however the
    function is reached. A name that is worked out is not read."""
    func = node.func
    called = func.id if isinstance(func, ast.Name) else getattr(func, "attr", "")
    if called not in IMPORTS_BY_NAME or not node.args:
        return None
    first = node.args[0]
    if isinstance(first, ast.Constant) and isinstance(first.value, str):
        return first.value
    return None


def _imports(module: str, is_package: bool, source: str) -> List[Tuple[int, str]]:
    """Every import ``source`` makes of the package, wherever it makes it: at the
    top, in a function, for the type checker alone, or by a name written out
    as text and handed to ``import_module``, ``__import__`` or ``optional``.
    (line, dotted name inside the package); the root package itself is the
    empty name."""
    found: List[Tuple[int, str]] = []
    here = module.split(".") if module else []
    package = here if is_package else here[:-1]
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base = package[: len(package) - (node.level - 1)]
                stem = ".".join(
                    [PACKAGE, *base, *((node.module or "").split(".") if node.module else [])]
                )
            else:
                stem = node.module or ""
            # ``from package import module`` names a module as well as its package.
            names = [f"{stem}.{alias.name}" for alias in node.names] if stem else []
        elif isinstance(node, ast.Call):
            named = _named_as_text(node)
            names = [named] if named else []
        else:
            continue
        for name in names:
            if name == PACKAGE or name.startswith(PACKAGE + "."):
                found.append((node.lineno, name[len(PACKAGE) + 1 :]))
    return found


def _known(target: str, modules: Mapping[str, str]) -> str:
    """``target`` cut back to the module that holds it: ``from a.b import NAME``
    names ``a.b.NAME``, which is a name inside the module ``a.b``."""
    parts = target.split(".")
    while parts and ".".join(parts) not in modules:
        parts.pop()
    return ".".join(parts)


def violations(modules: Mapping[str, str], packages: Tuple[str, ...] = ()) -> List[str]:
    """What is wrong with the imports of ``modules``, a mapping of dotted module
    names inside the package to their source; ``packages`` are those of them
    that are packages. One sentence for each, saying which rule it broke and
    what to do; none when every import points down or sideways."""
    wrong: List[str] = []
    for module in sorted(modules):
        if not module:
            continue
        own = placed(module)
        api = on_api_side(module)
        if own is None and not api:
            wrong.append(
                f"{PACKAGE}.{module} is in no layer. Add '{module.split('.')[0]}' to LAYERS in "
                f"tests/test_import_direction.py, in the lowest layer whose rule it can keep "
                f"({WHERE_TO_READ})."
            )
            continue
        seen: Dict[str, int] = {}
        for line, name in _imports(module, module in packages, modules[module]):
            target = _known(name, modules)
            if target and target not in seen and target.split(".")[0] != module.split(".")[0]:
                seen[target] = line
            elif target and target not in seen and placed(target) != own:
                seen[target] = line
        for target, line in sorted(seen.items()):
            fault = _fault(module, own, target)
            if fault:
                wrong.append(
                    f"{PACKAGE}.{module}, line {line}, imports {PACKAGE}.{target}. {fault}"
                )
    return wrong


def _fault(module: str, own: Optional[Tuple[int, str, str]], target: str) -> str:
    """Why ``module`` may not import ``target``, or '' when it may."""
    theirs = placed(target)
    if on_api_side(module):
        if on_api_side(target):
            return ""
        if theirs is None:
            return f"'{target.split('.')[0]}' is in no layer; add it to LAYERS first."
        _, layer, entry = theirs
        if layer in API_SIDE_BELOW or entry in API_SIDE_PARTS:
            return ""
        return (
            f"The API and the MCP server stand on the other side of the trust boundary from "
            f"the engine: of the layer '{layer}' they import only "
            f"{', '.join(API_SIDE_PARTS)}, and '{entry}' is none of them. They never import "
            f"the sync, a connector or the engine's configuration. Read what you need "
            f"through the data source, or move a plain name to a leaf module such as "
            f"{PACKAGE}.read_surface ({WHERE_TO_READ})."
        )
    if own is None:
        return ""
    if on_api_side(target):
        return (
            f"The engine never imports the API or the MCP server: they run in another "
            f"process, across the trust boundary ({WHERE_TO_READ})."
        )
    if theirs is None:
        return f"'{target.split('.')[0]}' is in no layer; add it to LAYERS first."
    if theirs[0] <= own[0]:
        return ""
    return (
        f"'{own[2]}' is in the layer '{own[1]}' and '{theirs[2]}' is in the layer "
        f"'{theirs[1]}', which is above it: a module imports from its own layer or a "
        f"lower one, never a higher. Move the name it needs down, to a module of the layer "
        f"'{own[1]}' or lower, and import it from there in both places ({WHERE_TO_READ})."
    )


def _as_entry(written: str) -> str:
    """A path as the guide writes it (``utils/``, ``messaging/model.py``) as
    the table names it (``utils``, ``messaging.model``)."""
    return written.rstrip("/").removesuffix(".py").replace("/", ".")


def documented_table(text: str) -> Tuple[Dict[str, Tuple[str, ...]], Tuple[str, ...]]:
    """The table of "Which way imports point" in ``text``, the architecture
    guide: by the first cell of each row, the modules and packages its second
    cell names, and the engine parts the last row lets the API's side import."""
    section = text.split("### 4.1. Which way imports point", 1)[1].split("\n## ", 1)[0]
    rows: Dict[str, Tuple[str, ...]] = {}
    parts: Tuple[str, ...] = ()
    for line in section.splitlines():
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if not line.startswith("| ") or len(cells) != 3 or set(cells[0]) <= {"-", " "}:
            continue
        rows[cells[0]] = tuple(_as_entry(name) for name in re.findall(r"`([^`]+)`", cells[1]))
        allowed = re.search(r"of the engine parts only ([^.]*)\.", cells[2])
        if allowed:
            parts = tuple(re.findall(r"`([^`]+)`", allowed.group(1)))
    return rows, parts


def package_modules() -> Tuple[Dict[str, str], Tuple[str, ...]]:
    """Every module of the package by its dotted name inside it, with its
    source, and which of them are packages."""
    modules: Dict[str, str] = {}
    packages: List[str] = []
    for path in sorted(SRC.rglob("*.py")):
        parts = list(path.relative_to(SRC).with_suffix("").parts)
        if parts[-1] == "__init__":
            parts.pop()
            packages.append(".".join(parts))
        modules[".".join(parts)] = path.read_text(encoding="utf-8")
    return modules, tuple(packages)


class ImportDirectionTest(unittest.TestCase):
    def test_every_import_of_the_package_points_down_or_sideways(self) -> None:
        modules, packages = package_modules()
        self.assertGreater(len(modules), 350)
        self.assertEqual(violations(modules, packages), [])

    def test_the_table_names_what_exists_once_and_leaves_nothing_out(self) -> None:
        modules, _ = package_modules()
        named = [name for _, _, names in LAYERS for name in names]
        self.assertEqual(sorted(name for name in named if named.count(name) > 1), [])
        self.assertEqual(sorted(name for name in named if name not in modules), [])
        self.assertEqual(sorted(name for name in API_SIDE if name not in modules), [])
        # A part the API's side may import is a whole entry of the engine's parts.
        parts = next(names for layer, _, names in LAYERS if layer == ENGINE_PARTS)
        self.assertEqual(sorted(set(API_SIDE_PARTS) - set(parts)), [])
        top = {module.split(".")[0] for module in modules if module}
        self.assertEqual(sorted(top - {name.split(".")[0] for name in named} - set(API_SIDE)), [])
        self.assertEqual([layer for layer, _, _ in LAYERS][-1], ENTRY_POINTS)

    def test_the_guide_s_table_is_this_one(self) -> None:
        rows, parts = documented_table(ARCHITECTURE_DOC.read_text(encoding="utf-8"))
        titles = {
            "Leaves": LEAVES,
            "Models": MODELS,
            "Descriptions": DESCRIPTIONS,
            "Engine parts": ENGINE_PARTS,
            "The sync": SYNC,
            "Entry points": ENTRY_POINTS,
        }
        self.assertEqual(
            list(rows), ["Layer, bottom first", *titles, "The API's side"], "the rows, bottom first"
        )
        for title, layer in titles.items():
            with self.subTest(layer=layer):
                names = next(names for name, _, names in LAYERS if name == layer)
                self.assertEqual(sorted(rows[title]), sorted(names))
        self.assertEqual(sorted(rows["The API's side"]), sorted(API_SIDE))
        self.assertEqual(sorted(parts), sorted(API_SIDE_PARTS))

    def test_the_leaves_import_nothing_above_them(self) -> None:
        # Said apart, since the API's side rests on it: a leaf brings no part of
        # the engine with it.
        modules, packages = package_modules()
        leaves = {name: text for name, text in modules.items() if (placed(name) or (9,))[0] == 0}
        self.assertGreater(len(leaves), 30)
        for module, source in sorted(leaves.items()):
            for line, name in _imports(module, module in packages, source):
                target = _known(name, modules)
                if target:
                    with self.subTest(module=module, line=line):
                        self.assertEqual((placed(target) or (9, "", ""))[1], LEAVES)


class TheCheckTest(unittest.TestCase):
    """The check itself, over modules made up for it."""

    BASE: Mapping[str, str] = {
        "utils": "",
        "utils.text": "",
        "models": "from ardoq_sync.utils import text\n",
        "source_descriptors": "import ardoq_sync.models\n",
        "connectors": "",
        "connectors.base": "from ardoq_sync.models import ResourceNode\n",
        "canonical": "",
        "canonical.layout": "from ardoq_sync import source_descriptors\n",
        "messaging": "",
        "messaging.model": "from ardoq_sync.source_descriptors import SOURCES\n",
        "messaging.stamps": "from ardoq_sync.messaging.model import TYPES\n",
        "store": "",
        "store.sql_warehouse": "",
        "sync": "",
        "sync.manager": "from ardoq_sync.connectors.base import SourceConnector\n",
        "main": "from ardoq_sync.sync.manager import SyncManager\n",
        "api": "",
        "api.app": "from ardoq_sync.store.sql_warehouse import SqlWarehouseClient\n",
        "mcp": "",
        "mcp.server": "from ardoq_sync.api import app\nfrom ardoq_sync.models import C4Level\n",
    }
    PACKAGES = ("utils", "connectors", "canonical", "messaging", "store", "sync", "api", "mcp")

    def found(self, **changed: str) -> List[str]:
        modules = {**self.BASE, **{name.replace("__", "."): text for name, text in changed.items()}}
        return violations(modules, self.PACKAGES)

    def test_imports_that_point_down_or_sideways_are_allowed(self) -> None:
        self.assertEqual(self.found(), [])
        self.assertEqual(
            self.found(
                canonical__finops="from ardoq_sync.connectors.base import SourceConnector\n"
            ),
            [],
        )

    def test_an_import_of_a_higher_layer_says_which_rule_it_broke(self) -> None:
        (message,) = self.found(
            canonical__finops="import json\n\nfrom ardoq_sync.sync.manager import SyncManager\n"
        )
        self.assertEqual(
            message,
            "ardoq_sync.canonical.finops, line 3, imports ardoq_sync.sync.manager. 'canonical' "
            "is in the layer 'engine parts' and 'sync' is in the layer 'sync', which is above "
            "it: a module imports from its own layer or a lower one, never a higher. Move the "
            "name it needs down, to a module of the layer 'engine parts' or lower, and import "
            "it from there in both places (docs/ardoq_sync_architecture.md, 'Which way imports "
            "point', and ADR 0066).",
        )

    def test_an_import_is_found_wherever_it_is_made(self) -> None:
        ways = {
            "in a function": (
                "def f():\n    from ardoq_sync.sync import manager\n    return manager\n"
            ),
            "for the type checker": (
                "from typing import TYPE_CHECKING\n\nif TYPE_CHECKING:\n"
                "    from ardoq_sync.sync.manager import SyncManager\n"
            ),
            "as a module": "import ardoq_sync.sync.manager\n",
            "of its package": "from ardoq_sync import sync\n",
            "relative": "from ..sync import manager\n",
            "relative to a name": "from ..sync.manager import SyncManager\n",
        }
        for way, source in ways.items():
            with self.subTest(way=way):
                (message,) = self.found(connectors__aws=source)
                self.assertIn("ardoq_sync.connectors.aws, line", message)
                self.assertIn("is in the layer 'sync', which is above it", message)

    def test_an_import_by_a_name_written_as_text_is_found(self) -> None:
        ways = {
            "optional": (
                "from ardoq_sync.utils.optional_imports import optional\n\n"
                '_m = optional("ardoq_sync.sync.manager")\n'
            ),
            "optional with an attribute": 'x = optional("ardoq_sync.sync.manager", "Run")\n',
            "import_module": 'import importlib\n\nm = importlib.import_module("ardoq_sync.sync")\n',
            "import_module by its own name": (
                "from importlib import import_module\n\n"
                'm = import_module("ardoq_sync.sync.manager")\n'
            ),
            "__import__": '_m = __import__("ardoq_sync.sync.manager")\n',
        }
        for way, source in ways.items():
            with self.subTest(way=way):
                (message,) = self.found(canonical__layout=source, utils__optional_imports="")
                self.assertIn("ardoq_sync.canonical.layout, line", message)
                self.assertIn("is in the layer 'sync', which is above it", message)
        (api,) = self.found(api__service='_m = __import__("ardoq_sync.connectors.base")\n')
        self.assertIn("'connectors' is none of them", api)
        # A name that points down is an import like any other, and one that is
        # worked out, or is handed to something else, is not read.
        allowed = (
            'a = optional("ardoq_sync.utils.text")\nb = optional("requests")\n'
            'c = import_module(f"ardoq_sync.connectors.{name}")\n'
            'd = describe("ardoq_sync.sync.manager")\n'
        )
        self.assertEqual(self.found(canonical__layout=allowed), [])

    def test_the_guide_s_table_is_read_as_it_is_written(self) -> None:
        text = (
            "### 4.1. Which way imports point\n\n"
            "| Layer, bottom first | What is in it | May import |\n| --- | --- | --- |\n"
            "| Leaves | `utils/`, `read_surface.py` and (`a/b.py`) | Each other only |\n"
            "| The API's side | `api/`, `mcp/` | Each other; and of the engine parts only "
            "`store` and `intel`. Never `config.py` |\n\n## 5. Next\n| Other | `x.py` | y |\n"
        )
        rows, parts = documented_table(text)
        self.assertEqual(
            rows,
            {
                "Layer, bottom first": (),
                "Leaves": ("utils", "read_surface", "a.b"),
                "The API's side": ("api", "mcp"),
            },
        )
        self.assertEqual(parts, ("store", "intel"))

    def test_a_module_placed_lower_than_its_package_keeps_the_lower_rule(self) -> None:
        # messaging.model is a description; the rest of messaging is an engine part.
        (message,) = self.found(messaging__model="from ardoq_sync.messaging.stamps import stamp\n")
        self.assertIn(
            "ardoq_sync.messaging.model, line 1, imports ardoq_sync.messaging.stamps", message
        )
        self.assertIn("'messaging.model' is in the layer 'descriptions'", message)
        self.assertIn("'messaging' is in the layer 'engine parts', which is above it", message)
        self.assertEqual(
            self.found(messaging__azure="from ardoq_sync.messaging.model import TYPES\n"), []
        )
        # A relative import is resolved before it is judged.
        (relative,) = self.found(messaging__model="from .stamps import stamp\n")
        self.assertIn("imports ardoq_sync.messaging.stamps", relative)
        (sibling,) = self.found(messaging__model="from . import stamps\n")
        self.assertIn("imports ardoq_sync.messaging.stamps", sibling)

    def test_a_leaf_or_the_models_may_import_nothing_above_them(self) -> None:
        (leaf,) = self.found(utils__dog_tag="from ardoq_sync.models import KEYS\n")
        self.assertIn(
            "'utils' is in the layer 'leaves' and 'models' is in the layer 'models'", leaf
        )
        (models,) = self.found(models="from ardoq_sync.source_descriptors import SOURCES\n")
        self.assertIn("'models' is in the layer 'models' and 'source_descriptors' is in", models)

    def test_the_api_s_side_is_held_to_the_trust_boundary(self) -> None:
        for target in ("sync.manager", "connectors.base", "main"):
            with self.subTest(target=target):
                (message,) = self.found(api__service=f"import ardoq_sync.{target}\n")
                self.assertIn(
                    f"ardoq_sync.api.service, line 1, imports ardoq_sync.{target}.", message
                )
                self.assertIn("the other side of the trust boundary", message)
                self.assertIn(f"'{target.split('.')[0]}' is none of them", message)
                self.assertIn("They never import the sync, a connector", message)
        (mcp,) = self.found(mcp__tools="from ardoq_sync.sync.manager import SyncManager\n")
        self.assertIn("ardoq_sync.mcp.tools, line 1", mcp)
        allowed = (
            "from ardoq_sync.store import sql_warehouse\nfrom ardoq_sync.canonical import layout\n"
            "from ardoq_sync.mcp import server\nfrom ardoq_sync.messaging.model import TYPES\n"
            "from ardoq_sync.utils.text import one_line\n"
        )
        self.assertEqual(self.found(api__service=allowed), [])
        # A part of the engine the API's side is not named for, even a harmless one.
        (part,) = self.found(api__service="from ardoq_sync.messaging.stamps import stamp\n")
        self.assertIn("'messaging' is none of them", part)

    def test_the_engine_never_imports_the_api_s_side(self) -> None:
        for module in ("sync__read_model", "utils__names", "main"):
            with self.subTest(module=module):
                (message,) = self.found(**{module: "from ardoq_sync.api import app\n"})
                self.assertIn("The engine never imports the API or the MCP server", message)

    def test_a_module_of_no_layer_is_named_with_what_to_do(self) -> None:
        (message,) = self.found(reports="import json\n")
        self.assertEqual(
            message,
            "ardoq_sync.reports is in no layer. Add 'reports' to LAYERS in "
            "tests/test_import_direction.py, in the lowest layer whose rule it can keep "
            "(docs/ardoq_sync_architecture.md, 'Which way imports point', and ADR 0066).",
        )
        (importer,) = [
            message
            for message in self.found(
                reports="import json\n", sync__manager="from ardoq_sync import reports\n"
            )
            if "sync.manager" in message
        ]
        self.assertIn("'reports' is in no layer; add it to LAYERS first.", importer)

    def test_what_is_no_import_of_the_package_is_passed_over(self) -> None:
        source = (
            "import json\nimport ardoq_sync_tools\nfrom requests import Session\n"
            "from ardoq_sync.utils.text import one_line\nNAME = 'ardoq_sync.sync.manager'\n"
        )
        self.assertEqual(self.found(connectors__aws=source), [])
        # Each import is reported once, at its first line.
        twice = (
            "from ardoq_sync.sync import manager\nfrom ardoq_sync.sync.manager import SyncManager\n"
        )
        (message,) = self.found(connectors__aws=twice)
        self.assertIn("line 1,", message)

    def test_placement_goes_by_the_longest_name(self) -> None:
        self.assertEqual(placed("messaging.model"), (2, DESCRIPTIONS, "messaging.model"))
        self.assertEqual(placed("messaging.stamps"), (3, ENGINE_PARTS, "messaging"))
        self.assertEqual(placed("utils.text"), (0, LEAVES, "utils"))
        self.assertEqual(placed("sync.manager"), (4, SYNC, "sync"))
        self.assertIsNone(placed("api.app"))
        self.assertIsNone(placed("reports"))
        self.assertTrue(on_api_side("mcp.server"))
        self.assertFalse(on_api_side("sync.manager"))


if __name__ == "__main__":
    unittest.main()
