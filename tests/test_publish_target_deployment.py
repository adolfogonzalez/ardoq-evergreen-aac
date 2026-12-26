"""How a deployment is given its publishing target (ADR 0072): the bootstrap
writes ``PUBLISH_TARGET`` for the sync and ``publish_target`` for Terraform
from ``ardoq.publishTarget``, Terraform hands the API ``ARDOQ_API_PUBLISH_TARGET``
only where the target is ``none``, and a parameter file with no target names
no Ardoq environment, no address and no token."""

import re
import unittest
from typing import Any, Dict, List, Tuple
from unittest.mock import patch

from test_bootstrap_platform import BootstrapCase, bootstrap, example, validators
from test_infra_terraform import read

from ardoq_sync.api.settings import ApiSettings
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.publish_target import (
    API_PUBLISH_TARGET_SETTING,
    PUBLISH_TARGET_SETTING,
    TARGET_ARDOQ,
    TARGET_NONE,
    TARGETS,
)

ARDOQ_SECRET = re.compile(r"^ARDOQ_(BASE_URL|API_TOKEN|ORG_LABEL)")


def unpublished() -> Dict[str, Any]:
    """The example for a deployment with no Ardoq environment."""
    document = example()
    ardoq = document["ardoq"]
    ardoq["publishTarget"] = TARGET_NONE
    for key in ("environments", "workspaces", "componentTypeId", "fallbackComponentTypeId"):
        ardoq.pop(key, None)
    return document


def no_answer(prompt: str) -> str:
    return ""


def named(parameters: Any) -> Dict[str, Any]:
    return {name: value for name, value, _ in bootstrap.named_values(parameters)}


class TestBootstrap(BootstrapCase):
    def test_the_example_names_the_default_target(self) -> None:
        self.assertEqual(example()["ardoq"]["publishTarget"], TARGET_ARDOQ)
        parameters = self.validated()
        self.assertEqual(named(parameters)[PUBLISH_TARGET_SETTING], TARGET_ARDOQ)
        self.assertIn('publish_target = "ardoq"', re.sub(r" +", " ", bootstrap.tfvars(parameters)))

    def test_a_file_that_says_nothing_of_a_target_writes_ardoq(self) -> None:
        # Written, not left out: a named value an earlier run of the bootstrap
        # set to none would otherwise stay none, and the sync with it.
        document = example()
        del document["ardoq"]["publishTarget"]
        parameters = self.validated(document)
        self.assertEqual(named(parameters)[PUBLISH_TARGET_SETTING], TARGET_ARDOQ)
        self.assertIn('publish_target = "ardoq"', re.sub(r" +", " ", bootstrap.tfvars(parameters)))

    def test_the_two_words_are_the_engines(self) -> None:
        self.assertEqual(validators.PUBLISH_TARGETS, TARGETS)
        for given in ("NONE", " none "):
            document = unpublished()
            document["ardoq"]["publishTarget"] = given
            self.assertEqual(named(self.validated(document))[PUBLISH_TARGET_SETTING], TARGET_NONE)
        for wrong in ("off", "", 0, None, "ardoq,none"):
            document = example()
            document["ardoq"]["publishTarget"] = wrong
            with self.subTest(wrong=wrong):
                if wrong is None:
                    # Left out: the default, written as it is.
                    self.assertEqual(
                        named(self.validated(document))[PUBLISH_TARGET_SETTING], TARGET_ARDOQ
                    )
                    continue
                with self.assertRaises(bootstrap.ParameterError):
                    self.validated(document)

    def test_no_target_needs_no_environment_workspace_or_type(self) -> None:
        parameters = self.validated(unpublished())
        values = named(parameters)
        self.assertEqual(values[PUBLISH_TARGET_SETTING], TARGET_NONE)
        self.assertEqual([name for name in values if ARDOQ_SECRET.match(name)], [])
        self.assertNotIn("ARDOQ_WORKSPACE_ID", values)
        self.assertNotIn("ARDOQ_COMPONENT_TYPE_ID", values)
        self.assertEqual(
            [key for key in parameters.sections if key in bootstrap.ENVIRONMENT_PRIORITIES], []
        )
        self.assertIn('publish_target = "none"', re.sub(r" +", " ", bootstrap.tfvars(parameters)))

    def test_no_target_with_an_environment_is_refused(self) -> None:
        # The target is never a fallback: a token given is a token held.
        for kept in ("production", "development"):
            document = unpublished()
            document["ardoq"]["environments"] = {kept: example()["ardoq"]["environments"][kept]}
            with self.subTest(kept=kept), self.assertRaises(bootstrap.ParameterError) as refused:
                self.validated(document)
            self.assertIn("ardoq.publishTarget is none", str(refused.exception))
            self.assertIn(kept, str(refused.exception))

    def test_a_deployment_that_publishes_still_needs_its_environment(self) -> None:
        for missing in ("environments", "componentTypeId"):
            document = example()
            del document["ardoq"][missing]
            with self.subTest(missing=missing), self.assertRaises(bootstrap.ParameterError):
                self.validated(document)
        document = example()
        del document["ardoq"]["workspaces"]["default"]
        with self.assertRaises(bootstrap.ParameterError) as refused:
            self.validated(document)
        self.assertIn("ardoq.workspaces.default is required", str(refused.exception))

    def test_a_dry_run_reports_that_nothing_is_published(self) -> None:
        self.assertEqual(self.run_config(unpublished(), "--dry-run"), 0, self.err.getvalue())
        self.assertIn("none: nothing is published to Ardoq", self.unwrapped_report())

    def wizard(self, target: str) -> Tuple[Dict[str, Any], List[str]]:
        """The document the wizard builds when only the target is answered,
        and the parameters it asked for."""
        asked: List[str] = []

        def ask_field(item: Any, *_: Any) -> Any:
            asked.append(".".join(item.path))
            return target if item.path == ("ardoq", "publishTarget") else None

        with (
            patch.object(bootstrap, "_ask_field", ask_field),
            patch.object(bootstrap, "_ask_yes_no", return_value=True),
        ):
            document: Dict[str, Any] = bootstrap.run_wizard(no_answer, self.out, self.root)
        return document, asked

    def test_the_wizard_asks_for_no_environment_once_the_target_is_none(self) -> None:
        document, asked = self.wizard(TARGET_NONE)
        self.assertEqual(document["ardoq"]["publishTarget"], TARGET_NONE)
        self.assertNotIn("environments", document["ardoq"])
        self.assertEqual([path for path in asked if path.startswith("ardoq.environments")], [])
        self.assertNotIn("[Ardoq PROD (priority 4)]", self.out.getvalue())
        self.assertIn("ardoq.workspaces.github", asked)
        # And every environment where the deployment publishes.
        _, asked = self.wizard(TARGET_ARDOQ)
        self.assertIn("ardoq.environments.production.apiToken", asked)
        self.assertIn("[Ardoq PROD (priority 4)]", self.out.getvalue())

    def test_the_wizard_does_not_insist_on_a_workspace_with_no_target(self) -> None:
        required: Dict[str, bool] = {}

        def ask_field(item: Any, *_: Any) -> Any:
            required[".".join(item.path)] = item.required
            return TARGET_NONE if item.path == ("ardoq", "publishTarget") else None

        with (
            patch.object(bootstrap, "_ask_field", ask_field),
            patch.object(bootstrap, "_ask_yes_no", return_value=False),
        ):
            bootstrap.run_wizard(no_answer, self.out, self.root)
        self.assertFalse(required["ardoq.workspaces.default"])
        self.assertFalse(required["ardoq.componentTypeId"])
        self.assertTrue(required["azure.subscriptionId"])


class TestTerraform(unittest.TestCase):
    def test_the_variable_takes_the_two_words_and_defaults_to_ardoq(self) -> None:
        variable = re.search(r'variable "publish_target" \{(.*?)\n\}', read("variables.tf"), re.S)
        assert variable is not None
        self.assertIn('default     = "ardoq"', variable.group(1))
        self.assertIn('contains(["ardoq", "none"], var.publish_target)', variable.group(1))

    def test_the_api_is_told_only_where_nothing_is_published(self) -> None:
        self.assertRegex(
            read("kubernetes.tf"),
            r'var\.publish_target == "none" \? \{\n\s+ARDOQ_API_PUBLISH_TARGET = "none"'
            r"\n\s+\} : \{\}",
        )
        self.assertEqual(API_PUBLISH_TARGET_SETTING, "ARDOQ_API_PUBLISH_TARGET")

    def test_neither_process_is_given_an_ardoq_secret_by_the_setting(self) -> None:
        # The trust boundary stands: the API's settings hold nothing of Ardoq
        # but the target's name, and the engine's hold no token with no target.
        self.assertEqual(ApiSettings.__dataclass_fields__["publish_target"].default, TARGET_ARDOQ)
        self.assertEqual(EngineSettings().publish_target, TARGET_ARDOQ)
        self.assertNotIn("ARDOQ_API_TOKEN", read("kubernetes.tf"))


if __name__ == "__main__":
    unittest.main()
