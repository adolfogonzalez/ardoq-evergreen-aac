"""requirements*.txt must match the dependencies declared in pyproject.toml."""

import tomllib
import unittest
from pathlib import Path
from typing import Any, Dict, Set

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent

# Extras that are not runtime connector SDKs.
NON_CONNECTOR_EXTRAS = {"dev", "all-connectors", "api"}


def _requirement_lines(path: Path) -> Set[str]:
    found: Set[str] = set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if line and not line.startswith("-"):
            found.add(line.replace(" ", ""))
    return found


def _normalise(specs: Any) -> Set[str]:
    return {spec.replace(" ", "") for spec in specs}


class RequirementsMatchPyprojectTest(unittest.TestCase):
    pyproject: Dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        with (REPO_ROOT / "pyproject.toml").open("rb") as handle:
            cls.pyproject = tomllib.load(handle)

    def test_the_licence_is_an_spdx_expression_with_its_file(self) -> None:
        # A table here is refused by setuptools from February 2027.
        project = self.pyproject["project"]
        self.assertEqual(project["license"], "Apache-2.0")
        self.assertEqual(project["license-files"], ["LICENSE"])
        self.assertTrue((REPO_ROOT / "LICENSE").is_file())
        (setuptools,) = [
            requirement
            for requirement in self.pyproject["build-system"]["requires"]
            if requirement.startswith("setuptools")
        ]
        # The first setuptools that reads an expression and license-files.
        self.assertEqual(setuptools, "setuptools>=77")

    def test_core_requirements_match_project_dependencies(self) -> None:
        expected = _normalise(self.pyproject["project"]["dependencies"])
        self.assertEqual(_requirement_lines(REPO_ROOT / "requirements.txt"), expected)

    def test_connector_requirements_match_connector_extras(self) -> None:
        extras = self.pyproject["project"]["optional-dependencies"]
        expected: Set[str] = set()
        for name, specs in extras.items():
            if name not in NON_CONNECTOR_EXTRAS:
                expected |= _normalise(specs)
        self.assertEqual(_requirement_lines(REPO_ROOT / "requirements-connectors.txt"), expected)

    def test_api_requirements_match_api_extra(self) -> None:
        expected = _normalise(self.pyproject["project"]["optional-dependencies"]["api"])
        self.assertEqual(_requirement_lines(REPO_ROOT / "requirements-api.txt"), expected)

    def test_connector_requirements_include_core_file(self) -> None:
        text = (REPO_ROOT / "requirements-connectors.txt").read_text(encoding="utf-8")
        self.assertIn("-r requirements.txt", text)


class TypeCheckerPinsTest(unittest.TestCase):
    def test_pyright_and_the_yaml_stubs_are_pinned_and_bumped_together(self) -> None:
        with (REPO_ROOT / "pyproject.toml").open("rb") as handle:
            dev = tomllib.load(handle)["project"]["optional-dependencies"]["dev"]
        for package in ("pyright", "types-PyYAML"):
            with self.subTest(package=package):
                self.assertEqual(len([spec for spec in dev if spec.startswith(f"{package}==")]), 1)
        dependabot = yaml.safe_load((REPO_ROOT / ".github" / "dependabot.yml").read_text())
        pip = next(u for u in dependabot["updates"] if u["package-ecosystem"] == "pip")
        group = pip["groups"]["type-checking"]["patterns"]
        self.assertEqual(sorted(group), ["pyright", "types-*"])


if __name__ == "__main__":
    unittest.main()
