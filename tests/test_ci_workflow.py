"""Guards the CI workflow's security properties, so a later edit cannot weaken them
(the live exposure gate blocking, pinned actions and pull requests off the
self-hosted runner)."""

import re
import unittest
from pathlib import Path

import conftest

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "ci.yml"
PYPROJECT = REPO_ROOT / "pyproject.toml"


class CiWorkflowTest(unittest.TestCase):
    def setUp(self):
        self.text = WORKFLOW.read_text(encoding="utf-8")

    def test_no_job_reads_repository_secrets(self):
        # Pull-request jobs run unmerged code; they must never hold Ardoq or provider
        # credentials. Real evidence reaches CI through a repository variable instead.
        self.assertNotIn("secrets.", self.text)
        for name in ("ARDOQ_API_TOKEN", "ARDOQ_CONTRACT_TOKEN", "GTI_API_KEY", "HMAC_SALT_KEY"):
            self.assertNotIn(name, self.text)

    def test_untrusted_triggers_are_not_used(self):
        # pull_request_target runs fork code with the base repository's privileges.
        self.assertNotIn("pull_request_target", self.text)

    def test_the_token_is_read_only(self):
        self.assertRegex(self.text, r"(?m)^permissions:\n  contents: read$")
        self.assertNotRegex(self.text, r"(?m)^\s+\w+: write$")

    def test_pull_request_text_never_reaches_a_shell_directly(self):
        for line in self.text.splitlines():
            if "github.event.pull_request" in line:
                self.assertRegex(line, r"^\s+[A-Z_]+: \$\{\{", line)

    def test_quality_gates_are_present(self):
        for command in (
            "ruff check .",
            "ruff check --select S src",
            "ruff format --check src tests scripts",
            "mypy",
            "pyright",
            "coverage report --fail-under=90",
            "ardoq_sync.architecture.policy_engine",
            "ardoq_sync.architecture.diagrams",
            "ardoq_sync.architecture.pr_policy",
            "ardoq_sync.intel.exposure_check",
            "python -m ardoq_sync.doc_tables --check\n",
            "scripts/bootstrap_platform.py --config scripts/platform_parameters.example.json"
            " --dry-run",
        ):
            with self.subTest(command=command):
                self.assertIn(command, self.text)

    def test_the_generated_tables_are_checked_before_a_commit_too(self):
        hooks = (REPO_ROOT / ".pre-commit-config.yaml").read_text(encoding="utf-8")
        self.assertIn("        entry: python -m ardoq_sync.doc_tables --check\n", hooks)

    def test_the_gate_sees_a_renamed_file_under_its_old_path(self):
        # Without --no-renames a moved security decorator is listed only where it went.
        (diff,) = re.findall(r"git [^\n]*diff --name-only[^\n]*", self.text)
        self.assertIn("--no-renames", diff)

    def test_every_exposure_check_blocks_on_exploited_vulnerabilities(self):
        # Without --fail-on the gate defaults to reporting only and always exits 0.
        steps = self.text.split("ardoq_sync.intel.exposure_check")[1:]
        self.assertEqual(len(steps), 2)
        for step in steps:
            with self.subTest(step=step[:80]):
                invocation = step.split("done", 1)[0]
                self.assertIn("--fail-on exploited", invocation)

    def test_every_action_is_pinned_to_a_commit(self):
        # A tag can be moved to other code; a full commit SHA cannot.
        uses = re.findall(r"(?m)^\s+- uses: (\S+)", self.text)
        self.assertTrue(uses)
        for action in uses:
            with self.subTest(action=action):
                self.assertRegex(action, r"^[\w.-]+/[\w.-]+@[0-9a-f]{40}$")

    def test_unmerged_code_never_runs_on_a_self_hosted_runner(self):
        # A pull request's code must not reach a persistent machine: each job either
        # always runs on an ephemeral GitHub-hosted runner or sends pull requests to one.
        runs_on = re.findall(r"(?m)^    runs-on: (.+)$", self.text)
        jobs = re.findall(r"(?m)^  [a-z][\w-]*:$", self.text.split("\njobs:\n", 1)[1])
        self.assertGreaterEqual(len(jobs), 2)
        self.assertEqual(len(runs_on), len(jobs))
        for value in runs_on:
            with self.subTest(runs_on=value):
                if "self-hosted" in value:
                    self.assertIn("github.event_name == 'pull_request' && 'ubuntu-latest'", value)
                else:
                    self.assertEqual(value, "ubuntu-latest")

    def step(self, name: str) -> str:
        """The text of the step called ``name``, up to the step after it."""
        found = re.search(
            rf"(?ms)^      - name: {re.escape(name)}\n(.*?)(?=^      (?:- |# )|\Z)", self.text
        )
        assert found is not None, name
        return found.group(1)

    def test_the_coverage_floor_is_the_one_the_package_configures(self):
        floors = set(re.findall(r"--fail-under=(\d+)", self.text))
        configured = re.search(r"(?m)^fail_under = (\d+)$", PYPROJECT.read_text(encoding="utf-8"))
        assert configured is not None
        self.assertEqual(floors, {configured.group(1)})
        self.assertGreaterEqual(int(configured.group(1)), 90)
        floor = configured.group(1)
        # Each runner measures the share of the tests it ran, and the coverage job
        # adds the shares up: the whole package measured, a shortfall failing it.
        self.assertIn("          coverage run -m pytest -v --durations=25\n", self.step("Test"))
        self.assertTrue(
            self.step("Coverage").startswith(
                "        run: |\n"
                "          coverage combine coverage-data\n"
                f"          coverage report --fail-under={floor}\n\n"
            )
        )
        coverage_job = self.text[self.text.index("\n  coverage:\n") :].split("\n  # ", 1)[0]
        self.assertIn("    needs: test\n", coverage_job)
        # Every other place that states the number.
        for path, statement in (
            ("CONTRIBUTING.md", f"The floor is {floor}%."),
            ("README.md", f"coverage-%E2%89%A5{floor}%25-brightgreen"),
            (
                "scripts/bootstrap_platform.py",
                f'"pytest --cov=ardoq_sync --cov-fail-under={floor}",',
            ),
            ("docs/non_functional_requirements.md", f"| At least {floor}% |"),
        ):
            with self.subTest(path=path):
                self.assertIn(statement, (REPO_ROOT / path).read_text(encoding="utf-8"))

    def test_every_run_splits_its_tests_across_runners_and_leaves_out_no_part(self):
        shards = re.findall(r"(?m)^        shard: (.+)$", self.text)
        self.assertTrue(shards)
        for value in shards:
            with self.subTest(shard=value):
                parts = re.findall(r'"([^"]+)"', value)
                self.assertGreaterEqual(len(parts), 4)
                self.assertEqual(parts, [f"{n + 1}/{len(parts)}" for n in range(len(parts))])
        test = self.step("Test")
        self.assertIn("          TEST_SHARD: ${{ matrix.shard }}\n", test)
        # One data file a runner, in a folder the next step uploads.
        self.assertIn(
            "          COVERAGE_FILE: coverage-data/.coverage.${{ strategy.job-index }}\n", test
        )
        self.assertIn("          path: coverage-data/\n", self.text)
        self.assertIn("          include-hidden-files: true\n", self.text)
        self.assertIn("          pattern: coverage-${{ matrix.python-version }}-*\n", self.text)

    def test_the_shares_are_the_whole_suite_and_no_two_overlap(self):
        modules = [f"tests/test_{name}.py" for name in "hgfedcba"] + ["tests/test_a.py"]
        shares = [conftest.groups_of_shard(modules, index, 3, {}) for index in (1, 2, 3)]
        self.assertEqual(sorted(m for share in shares for m in share), sorted(set(modules)))
        self.assertEqual(shares[0], ["tests/test_a.py", "tests/test_d.py", "tests/test_g.py"])
        self.assertEqual(conftest.groups_of_shard(modules, 1, 1, {}), sorted(set(modules)))
        group = "tests/test_a.py::TestOne"
        self.assertEqual(conftest.group_of(group + "::test_it"), group)
        self.assertEqual(conftest.group_of(group + "::test_it[x::y]"), group)
        self.assertEqual(conftest.group_of("tests/test_a.py::test_it"), "tests/test_a.py")
        classes = [f"tests/test_slow.py::Test{name}" for name in "ABCD"]
        spread = [conftest.groups_of_shard(classes, index, 4, {}) for index in (1, 2, 3, 4)]
        self.assertEqual(spread, [[c] for c in classes])
        self.assertEqual(conftest.shard_of(" 2/4 "), (2, 4))
        for value in ("", "2", "0/4", "5/4", "a/4", "2/b", "1/65", "-1/4", "1/4/2"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    conftest.shard_of(value)

    def test_a_slow_group_has_a_share_with_little_else(self):
        groups = [f"tests/test_{name}.py" for name in "abcdefgh"]
        seconds = {groups[0]: 6.0, groups[5]: 4.0, "tests/test_gone.py": 900.0}
        shares = [conftest.groups_of_shard(groups, index, 3, seconds) for index in (1, 2, 3)]
        self.assertEqual(sorted(g for share in shares for g in share), groups)
        # Sixteen seconds of tests over three runners: six, five and five.
        cost = [sum(seconds.get(g, conftest.OTHER_SECONDS) for g in share) for share in shares]
        self.assertEqual(cost, [6.0, 5.0, 5.0])
        self.assertEqual(shares[0], [groups[0]])

    def test_the_seconds_name_modules_that_exist_and_keep_the_shares_even(self):
        seconds = conftest.seconds_of_groups()
        for group, took in seconds.items():
            with self.subTest(group=group):
                self.assertGreater(took, conftest.OTHER_SECONDS)
                self.assertTrue((REPO_ROOT / group.partition("::")[0]).is_file())
        shares = [conftest.groups_of_shard(list(seconds), n, 4, seconds) for n in range(1, 5)]
        cost = [sum(seconds[group] for group in share) for share in shares]
        self.assertLess(max(cost), 1.1 * min(cost))

    def job(self, name: str) -> str:
        """The text of the job called ``name``, up to the job after it."""
        found = re.search(
            rf"(?ms)^  {re.escape(name)}:\n(.*?)(?=^  (?:[a-z][\w-]*:|# )|\Z)", self.text
        )
        assert found is not None, name
        return found.group(1)

    def test_what_no_share_of_the_tests_changes_runs_once_for_each_python_version(self):
        # The wheel, the examples and the generated documents are the same
        # whichever tests a runner takes: a job of their own runs them on every
        # Python version the tests run on, and no runner of the tests repeats them.
        package, test = self.job("package"), self.job("test")
        # The one condition of the whole job: a merge that was just tested.
        package = package.replace("    if: ${{ !cancelled() && needs.tested.outputs.same", "", 1)
        versions = re.findall(r"(?m)^        python-version: (\[.+\])$", self.text)
        self.assertEqual(len(versions), 3)
        self.assertEqual(len(set(versions)), 1)
        self.assertIn(f"        python-version: {versions[0]}\n", package)
        self.assertIn("          python-version: ${{ matrix.python-version }}\n", package)
        self.assertNotIn("shard", package)
        self.assertIn("          pip install -e '.[dev]'\n", package)
        once = (
            "python -m build --sdist --wheel",
            "- name: Wheel smoke test (core install)",
            "- name: Wheel smoke test (api extra)",
            "scripts/bootstrap_platform.py --config scripts/platform_parameters.example.json",
            "python -m ardoq_sync.connectors.architecture_as_code",
            "ardoq_sync.architecture.policy_engine",
            "ardoq_sync.architecture.diagrams",
            "python -m ardoq_sync.doc_tables --check",
            "--snapshot examples/threat-intel/example-snapshot.json",
        )
        for command in once:
            with self.subTest(command=command):
                self.assertIn(command, package)
                self.assertNotIn(command, test)
        # Nothing there is skipped for one version or allowed to fail.
        for tolerant in ("if:", "continue-on-error"):
            self.assertNotIn(tolerant, package)

    def test_pyright_is_given_the_heap_its_whole_check_needs(self):
        # Short of heap pyright empties its type cache as it goes, and has then
        # reported an import that is used as unused.
        step = self.step("Type check (pyright)")
        self.assertIn("        env:\n          NODE_OPTIONS: --max-old-space-size=4096\n", step)
        self.assertIn("        run: pyright\n", step)

    def test_the_wheel_is_built_before_it_is_smoke_tested(self):
        build = self.text.index("python -m build --sdist --wheel")
        core = self.text.index("- name: Wheel smoke test (core install)")
        api = self.text.index("- name: Wheel smoke test (api extra)")
        self.assertLess(build, core)
        self.assertLess(core, api)

    def test_each_smoke_test_runs_the_wheel_from_an_environment_of_its_own(self):
        for name, venv, install in (
            ("Wheel smoke test (core install)", "wheel-core", 'install --quiet "$wheel"'),
            ("Wheel smoke test (api extra)", "wheel-api", 'install --quiet "${wheel}[api]"'),
        ):
            with self.subTest(step=name):
                step = self.step(name)
                self.assertIn("shell: bash", step)
                self.assertIn(f'python -m venv "$RUNNER_TEMP/{venv}"', step)
                self.assertIn(f'"$RUNNER_TEMP/{venv}/bin/pip" {install}', step)
                # Run from outside the checkout: the source tree must not be importable.
                self.assertLess(
                    step.index('cd "$RUNNER_TEMP"'), step.index(f"{venv}/bin/ardoq-sync")
                )
                self.assertNotIn("pip install -e", step)
                # Nothing that would let the step pass without running, or run
                # against packages the wheel did not bring.
                for tolerant in ("continue-on-error", "if:", "set +e", "--system-site-packages"):
                    self.assertNotIn(tolerant, step)
                self.assertEqual(step.count("||"), 2 if venv == "wheel-core" else 0)

    def test_the_core_install_runs_the_sync_command_and_names_the_extra_for_mcp(self):
        step = self.step("Wheel smoke test (core install)")
        self.assertIn("wheel-core/bin/ardoq-sync --help", step)
        refused = (
            'wheel-core/bin/ardoq-sync-mcp --architecture-path "$model" < /dev/null '
            "2> mcp-core.err || status=$?"
        )
        self.assertIn(refused, step)
        # Exit code 1 exactly, with what the command wrote shown in the log.
        self.assertLess(step.index(refused), step.index('test "$status" -eq 1'))
        self.assertIn("cat mcp-core.err >&2", step)
        self.assertIn("""grep -F "pip install 'ardoq-sync[api]'" mcp-core.err""", step)
        # The API command too: a plain install is told what to install.
        unserved = "wheel-core/bin/ardoq-sync-api 2> api-core.err || status=$?"
        self.assertLess(step.index(unserved), step.rindex('test "$status" -eq 1'))
        self.assertEqual(step.count('test "$status" -eq 1'), 2)
        self.assertEqual(step.count("status=0\n"), 2)
        self.assertIn("""grep -F "pip install 'ardoq-sync[api]'" api-core.err""", step)

    def test_the_api_extra_runs_every_console_script(self):
        step = self.step("Wheel smoke test (api extra)")
        scripts = re.search(r"(?ms)^\[project\.scripts\]\n(.*?)^\[", PYPROJECT.read_text("utf-8"))
        assert scripts is not None
        names = re.findall(r"(?m)^([\w-]+) = ", scripts.group(1))
        self.assertEqual(len(names), 4)
        for name in names:
            with self.subTest(script=name):
                self.assertIn(f"wheel-api/bin/{name} ", step)
                if name != "ardoq-sync-mcp":
                    self.assertIn(f"wheel-api/bin/{name} --help > /dev/null\n", step)
        self.assertIn('"method":"initialize"', step)
        self.assertIn('calm="$PWD/examples/calm-architecture"', step)
        for served in (
            '--architecture-path "$model"',
            '--architecture-path "$calm"',
            "--dev-seeded",
        ):
            with self.subTest(served=served):
                command = next(line for line in step.splitlines() if served in line)
                self.assertTrue(command.strip().startswith('echo "$initialize" |'), command)
        self.assertEqual(step.count("""grep -F '"serverInfo"'"""), 3)

    def test_every_example_is_validated(self):
        self.assertTrue(re.search(r"examples/architecture-as-code/\*\.json", self.text))
        self.assertIn("examples/architecture-repository", self.text)

    def test_the_calm_example_is_validated_gated_drawn_and_checked_for_exposures(self):
        self.assertIn(
            "python -m ardoq_sync.connectors.architecture_as_code examples/calm-architecture\n",
            self.text,
        )
        self.assertIn(
            "examples/architecture-repository \\\n            examples/calm-architecture\n",
            self.text,
        )
        self.assertIn(
            "python -m ardoq_sync.architecture.diagrams examples/calm-architecture \\\n"
            '            --out examples/calm-architecture/11-diagrams --name "Payments Platform" '
            "--check\n",
            self.text,
        )
        self.assertIn(
            "python -m ardoq_sync.architecture.diagrams --design-kit \\\n"
            "            --out examples/lucid-design-kit --check\n",
            self.text,
        )
        # The two exposure checks: the example snapshot's and the latest signed one's.
        loops = re.findall(r"for manifest in [^\n]*; do\n[^\n]*exposure_check", self.text)
        self.assertEqual(len(loops), 2)
        for loop in loops:
            with self.subTest(loop=loop):
                self.assertIn(" examples/calm-architecture; do", loop)


if __name__ == "__main__":
    unittest.main()
