"""The published JSON Schema for architecture declaration files: valid Draft 2020-12,
closed on every object, the same contract as the loader's allowlists, met by every
example declaration file, and seeded unchanged by the bootstrap."""

import json
import re
import unittest
from pathlib import Path
from typing import Any, Dict, Iterator, List, Set, Tuple

from jsonschema import Draft202012Validator
from test_bootstrap_platform import artefacts

from ardoq_sync.architecture import c4, policy_config, risk, technology
from ardoq_sync.architecture.yaml_loader import load_yaml_document
from ardoq_sync.models import C4Level
from ardoq_sync.utils.json_types import is_json_array, is_json_object

REPO_ROOT = Path(__file__).resolve().parent.parent
EXAMPLE_REPOSITORY = REPO_ROOT / "examples" / "architecture-repository"
SCHEMA_PATH = EXAMPLE_REPOSITORY / ".schema" / "architecture-v2.schema.json"
SCHEMA: Dict[str, Any] = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
DEFS: Dict[str, Any] = SCHEMA["$defs"]
# Objects that are maps by design: their keys are names, their values are checked.
OPEN_MAPS = {"fields", "properties", "roleBindings"}


def properties(name: str) -> Set[str]:
    return set(DEFS[name]["properties"])


def objects(node: Any, path: str = "#") -> Iterator[Tuple[str, Dict[str, Any]]]:
    """Every object schema in ``node`` with its JSON pointer."""
    if is_json_object(node):
        if node.get("type") == "object":
            yield path, node
        for key, value in node.items():
            yield from objects(value, f"{path}/{key}")
    elif is_json_array(node):
        for index, value in enumerate(node):
            yield from objects(value, f"{path}/{index}")


def schema_errors(document: Any) -> List[str]:
    """What the published schema reports for ``document``; empty when it is valid."""
    # Typed loosely: jsonschema's stubs leave the validator's instance type open.
    validator: Any = Draft202012Validator(SCHEMA)
    return [str(error.message) for error in validator.iter_errors(document)]


class TestSchemaDocument(unittest.TestCase):
    def test_the_schema_is_valid_draft_2020_12(self) -> None:
        self.assertEqual(SCHEMA["$schema"], "https://json-schema.org/draft/2020-12/schema")
        Draft202012Validator.check_schema(SCHEMA)

    def test_every_object_is_closed_or_a_checked_map(self) -> None:
        for pointer, schema in objects(SCHEMA):
            with self.subTest(pointer=pointer):
                if pointer.rsplit("/", 1)[-1] in OPEN_MAPS:
                    continue
                self.assertIs(schema.get("additionalProperties"), False)

    def test_the_root_lists_every_declaration_and_manifest_key(self) -> None:
        self.assertEqual(
            set(SCHEMA["properties"]),
            {
                "schemaVersion",
                "components",
                "elements",
                "deployments",
                "risks",
                "policyExceptions",
                "interfaces",
                "technologies",
                "policies",
            },
        )


class TestSameContractAsTheLoader(unittest.TestCase):
    def test_object_keys_match_the_loader_allowlists(self) -> None:
        cases: Dict[str, Set[str]] = {
            "element": set(c4.ALLOWED_COMPONENT_KEYS),
            "relationship": set(c4.RELATIONSHIP_KEYS),
            "runtime": set(c4._RUNTIME_KEYS),
            "nfr": set(c4._NFR_BOOLEAN_KEYS) | set(c4._NFR_INTEGER_RANGES),
            "interface": set(c4._INTERFACE_KEYS),
            "policyException": set(c4._EXCEPTION_KEYS),
            "implementsPattern": set(c4._IMPLEMENTS_PATTERN_KEYS),
            "deployment": {"elementId", "nodeId", "typeId"},
            "threatModelComponent": {"project", "component"},
            "technology": set(technology._ALLOWED_KEYS),
            "risk": set(risk._REQUIRED_KEYS) | set(risk._OPTIONAL_KEYS),
            "riskException": set(risk._EXCEPTION_KEYS),
            "catalogTechnology": set(c4.CATALOG_KEYS),
        }
        for name, expected in cases.items():
            with self.subTest(definition=name):
                self.assertEqual(properties(name), expected)

    def test_required_keys_match_the_loader(self) -> None:
        self.assertEqual(set(DEFS["element"]["required"]), {"id", "name", "type"})
        self.assertEqual(set(DEFS["risk"]["required"]), set(risk._REQUIRED_KEYS))
        self.assertEqual(set(DEFS["interface"]["required"]), set(c4._INTERFACE_REQUIRED_KEYS))

    def test_each_policy_kind_takes_the_engine_s_parameters(self) -> None:
        variants: List[Dict[str, Any]] = DEFS["policy"]["oneOf"]
        by_kind = {variant["properties"]["kind"]["const"]: variant for variant in variants}
        self.assertEqual(set(by_kind), set(policy_config.RULE_KINDS))
        for kind, variant in by_kind.items():
            with self.subTest(kind=kind):
                parameters = set(variant["properties"]) - {"id", "description"}
                self.assertEqual(
                    parameters,
                    set(policy_config._ALWAYS_ALLOWED_KEYS)
                    | set(policy_config._RULE_PARAMETERS[kind]),
                )

    def test_enumerations_match_the_loader(self) -> None:
        element = DEFS["element"]["properties"]
        self.assertEqual(element["c4Level"]["enum"], [level.value for level in C4Level])
        self.assertEqual(element["exposure"]["enum"], list(c4._INTERFACE_EXPOSURES))
        self.assertEqual(
            DEFS["runtime"]["properties"]["provider"]["enum"], list(c4.RUNTIME_PROVIDERS)
        )
        self.assertEqual(DEFS["interface"]["properties"]["tlp"]["enum"], list(c4._TLP_LEVELS))
        self.assertEqual(
            DEFS["catalogTechnology"]["properties"]["status"]["enum"], list(c4.CATALOG_STATUSES)
        )


class TestExamplesMeetTheSchema(unittest.TestCase):
    def test_every_example_declaration_file_validates(self) -> None:
        paths = [
            path
            for path in sorted(EXAMPLE_REPOSITORY.rglob("*.json"))
            if ".schema" not in path.parts
        ]
        self.assertTrue(paths)
        for path in paths + [REPO_ROOT / "examples" / "architecture-as-code" / "manifest-v2.json"]:
            with self.subTest(path=path.name):
                document = json.loads(path.read_text(encoding="utf-8"))
                self.assertEqual(schema_errors(document), [])

    def test_a_misspelt_key_fails_the_schema(self) -> None:
        document = {"elements": [{"id": "shop", "name": "Shop", "type": "System", "parentID": "x"}]}
        self.assertTrue(schema_errors(document))
        self.assertTrue(schema_errors({"elements": [], "notes": "draft"}))
        self.assertEqual(
            schema_errors({"elements": [{"id": "shop", "name": "Shop", "type": "System"}]}), []
        )


class TestDocumentedYaml(unittest.TestCase):
    def test_the_example_readme_yaml_loads_and_meets_the_schema(self) -> None:
        readme = (EXAMPLE_REPOSITORY / "README.md").read_text(encoding="utf-8")
        blocks = re.findall(r"```yaml\n(.*?)```", readme, re.DOTALL)
        self.assertTrue(blocks)
        for block in blocks:
            with self.subTest(block=block[:40]):
                document = load_yaml_document(block)
                self.assertEqual(schema_errors(document), [])


class TestSeededByTheBootstrap(unittest.TestCase):
    def test_the_baseline_repository_carries_the_schema_unchanged(self) -> None:
        seeded = artefacts.baseline_repository()[artefacts.ARCHITECTURE_SCHEMA_PATH]
        self.assertEqual(seeded, SCHEMA_PATH.read_text(encoding="utf-8"))

    def test_the_baseline_repository_meets_the_schema(self) -> None:
        for relative, content in artefacts.baseline_repository().items():
            if not relative.endswith(".json") or relative.startswith(".schema/"):
                continue
            with self.subTest(file=relative):
                self.assertEqual(schema_errors(json.loads(content)), [])


if __name__ == "__main__":
    unittest.main()
