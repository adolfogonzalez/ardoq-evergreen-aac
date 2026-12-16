"""Holds the tag enforcement examples to the tagging strategy: each refuses a
resource that lacks the two required tags, and the strategy names each control."""

import json
import unittest
from pathlib import Path
from typing import Any, Dict, List

REPO_ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = REPO_ROOT / "examples" / "tag-enforcement"
STRATEGY = REPO_ROOT / "docs" / "tagging_strategy.md"
REQUIRED = ("dog-tag", "Owner")
AWS_ACTIONS = {"ec2:RunInstances", "rds:CreateDBInstance", "lambda:CreateFunction"}


def _load(name: str) -> Dict[str, Any]:
    loaded: Dict[str, Any] = json.loads((EXAMPLES / name).read_text(encoding="utf-8"))
    return loaded


class TagEnforcementExamplesTest(unittest.TestCase):
    def test_the_aws_policy_denies_each_action_without_each_tag(self) -> None:
        statements: List[Dict[str, Any]] = _load("aws-require-tags.json")["Statement"]
        denied = {}
        for statement in statements:
            self.assertEqual(statement["Effect"], "Deny")
            self.assertEqual(set(statement["Action"]), AWS_ACTIONS)
            self.assertNotIn("*", statement["Resource"])
            (key, value), *others = statement["Condition"]["Null"].items()
            self.assertEqual(others, [])
            denied[key] = value
        self.assertEqual(denied, {f"aws:RequestTag/{tag}": "true" for tag in REQUIRED})

    def test_azure_assigns_the_built_in_policy_once_for_each_tag(self) -> None:
        example = _load("azure-require-tags.json")
        self.assertEqual(example["policyDefinition"], "Require a tag on resources")
        tags = [entry["parameters"]["tagName"]["value"] for entry in example["assignments"]]
        self.assertEqual(sorted(tags), sorted(REQUIRED))
        names = [entry["name"] for entry in example["assignments"]]
        self.assertEqual(len(set(names)), len(names))

    def test_oci_requires_a_value_for_each_tag(self) -> None:
        example = _load("oci-required-tags.json")
        self.assertTrue(example["namespace"])
        self.assertEqual(sorted(tag["name"] for tag in example["tags"]), sorted(REQUIRED))
        self.assertTrue(all(tag["isRequired"] is True for tag in example["tags"]))

    def test_the_strategy_and_the_examples_name_each_other(self) -> None:
        strategy = STRATEGY.read_text(encoding="utf-8")
        readme = (EXAMPLES / "README.md").read_text(encoding="utf-8")
        self.assertIn("examples/tag-enforcement/", strategy)
        self.assertIn("docs/tagging_strategy.md", readme)
        for path in sorted(EXAMPLES.glob("*.json")):
            with self.subTest(file=path.name):
                self.assertIn(f"`{path.name}`", readme)
        for tag in REQUIRED:
            self.assertIn(f"`{tag}`", strategy)


if __name__ == "__main__":
    unittest.main()
