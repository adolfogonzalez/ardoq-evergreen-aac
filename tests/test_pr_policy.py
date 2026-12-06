import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any, Callable, Dict
from unittest.mock import patch

from _calm_support import OfflineCase

from ardoq_sync.architecture.pr_policy import (
    changed_manifests,
    changed_policies,
    changed_repositories,
    evaluate,
    main,
    policy_change_problem,
    repository_roots,
    split_changed_paths,
    unquoted_git_path,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
MANIFEST = "examples/architecture-as-code/manifest.json"


class TestEvaluate(unittest.TestCase):
    def test_no_manifest_changes_need_nothing(self):
        self.assertIsNone(evaluate("", [], set()))

    def test_citing_a_declared_risk_passes(self):
        self.assertIsNone(evaluate("Touches RISK-0001.", [MANIFEST], {"RISK-0001"}))

    def test_explicit_no_risk_impact_passes(self):
        body = "Summary\n\nNo risk impact: renames a component label only."
        self.assertIsNone(evaluate(body, [MANIFEST], set()))

    def test_bare_no_risk_marker_without_reason_fails(self):
        self.assertIsNotNone(evaluate("No risk impact: n/a", [MANIFEST], set()))

    def test_citing_an_undeclared_risk_fails_with_both_lists(self):
        problem = evaluate("See RISK-9999", [MANIFEST], {"RISK-0001"})
        assert problem is not None
        self.assertIn("RISK-9999", problem)
        self.assertIn("RISK-0001", problem)

    def test_silence_fails(self):
        self.assertIn("cites no risk ID", evaluate("Updates fields.", [MANIFEST], set()) or "")


class TestPolicyChanges(unittest.TestCase):
    def test_changing_the_policies_the_gate_uses_needs_a_stated_reason(self):
        # A pull request could relax policies/ and pass the gate
        # those relaxed policies defined.
        changed = ["arch/policies/resiliency.json", "arch/01-context/x.md", "policies/y.json"]
        self.assertEqual(changed_policies(changed, ["arch"]), ["arch/policies/resiliency.json"])
        self.assertEqual(changed_policies(changed, ["."]), ["policies/y.json"])
        problem = policy_change_problem("Tidy up.", ["arch/policies/resiliency.json"])
        self.assertIn("Policy change:", problem or "")
        self.assertIsNone(
            policy_change_problem(
                "Policy change: tier 2 needs no multi-zone, per ADR 0030.",
                ["arch/policies/resiliency.json"],
            )
        )
        self.assertIsNone(policy_change_problem("", []))


class TestManifestDiscovery(unittest.TestCase):
    def test_only_matching_paths_count(self):
        paths = [MANIFEST, "README.md", "  examples/architecture-as-code/manifest-v2.json ", ""]
        self.assertEqual(
            changed_manifests(paths, ["examples/architecture-as-code/*.json"]),
            ["examples/architecture-as-code/manifest-v2.json", MANIFEST],
        )

    def test_paths_and_globs_are_compared_in_one_normal_form(self):
        spellings = [
            "./examples/architecture-as-code/manifest.json",
            "examples//architecture-as-code/manifest.json",
            "docs/../examples/architecture-as-code/manifest.json",
            "examples\\architecture-as-code\\manifest.json",
        ]
        for pattern in (
            "examples/architecture-as-code/*.json",
            "./examples/architecture-as-code/*.json",
        ):
            for spelling in spellings:
                with self.subTest(pattern=pattern, path=spelling):
                    self.assertEqual(changed_manifests([spelling], [pattern]), [MANIFEST])

    def test_a_repository_root_matches_however_it_is_written(self):
        # "./arch" used to match no changed path, so the gate passed without checking.
        changed = ["arch/02-containers/api.json", "./arch/policies/p.json", "docs/readme.md"]
        for root in ("arch", "./arch", "arch/", "docs/../arch", os.path.abspath("arch")):
            with self.subTest(root=root):
                self.assertEqual(changed_repositories(changed, [root]), ["arch"])
        self.assertEqual(changed_repositories(["archive/x.json"], ["arch"]), [])
        self.assertEqual(changed_repositories(changed, ["."]), ["."])
        self.assertEqual(changed_repositories(changed, ["", "../arch", "/"]), [])

    def test_a_path_git_prints_quoted_is_read_as_the_path_it_names(self):
        # As git prints "arch/policies/w<e acute>.json", a tab and a quote in a name.
        quoted = [
            '"arch/policies/w\\303\\251.json"',
            '"arch/06-security/a\\tb.json"',
            '"arch/06-security/say \\"hi\\".json"',
            '"arch/06-security/back\\\\slash.json"',
            "arch/02-containers/plain.json",
        ]
        self.assertEqual(unquoted_git_path(quoted[0]), "arch/policies/w\u00e9.json")
        self.assertEqual(unquoted_git_path(quoted[1]), "arch/06-security/a\tb.json")
        self.assertEqual(unquoted_git_path(quoted[2]), 'arch/06-security/say "hi".json')
        self.assertEqual(unquoted_git_path(quoted[4]), quoted[4])
        self.assertEqual(unquoted_git_path('"'), '"')
        # Unread, the quoted policy file matched no root and needed no reason.
        self.assertIn("arch/policies/w\u00e9.json", changed_policies(quoted, ["arch"]))
        self.assertEqual(changed_policies(quoted[:1], ["arch"]), ["arch/policies/w\u00e9.json"])
        self.assertEqual(changed_repositories(quoted, ["arch"]), ["arch"])
        self.assertEqual(changed_repositories(quoted[:1], ["arch"]), ["arch"])
        # A quoted path cannot climb out of the tree unseen either.
        inside, outside = split_changed_paths(['"../arch/\\303\\251.json"'])
        self.assertEqual((inside, len(outside)), ([], 1))

    def test_paths_that_leave_the_working_tree_are_set_aside(self):
        inside, outside = split_changed_paths(
            [
                "arch/a.json",
                "",
                "  ",
                "../arch/a.json",
                "arch/../../b.json",
                "/etc/passwd",
                "..\\arch\\a.json",
            ]
        )
        self.assertEqual(inside, ["arch/a.json"])
        self.assertEqual(
            outside, ["../arch/a.json", "arch/../../b.json", "/etc/passwd", "..\\arch\\a.json"]
        )

    def test_repository_roots_must_be_inside_the_working_tree(self):
        self.assertEqual(repository_roots(["./b/", "a", "b"]), ["a", "b"])
        for root in ("..", "../arch", "/", ""):
            with self.subTest(root=root), self.assertRaisesRegex(ValueError, "--repository"):
                repository_roots(["arch", root])


class TestMain(unittest.TestCase):
    def run_main(self, changed: str, body: str):
        out = io.StringIO()
        # The changed paths are relative to the checkout, wherever the tests run from.
        cwd = os.getcwd()
        os.chdir(REPO_ROOT)
        try:
            with (
                patch.dict(os.environ, {"PR_BODY": body}),
                patch("sys.stdin", io.StringIO(changed)),
                redirect_stdout(out),
            ):
                code = main(["--body-env", "PR_BODY"])
        finally:
            os.chdir(cwd)
        return code, out.getvalue()

    def test_passes_against_the_checked_in_v2_example(self):
        code, _ = self.run_main("examples/architecture-as-code/manifest-v2.json\n", "RISK-0001")
        self.assertEqual(code, 0)

    def test_fails_with_a_github_error_annotation(self):
        with self.assertLogs("ardoq_sync.audit", "INFO") as audit:
            code, out = self.run_main("examples/architecture-as-code/manifest-v2.json\n", "tweak")
        self.assertEqual(code, 1)
        self.assertTrue(out.startswith("::error title=Risk links::"))
        event = json.loads(audit.records[-1].getMessage())
        self.assertEqual((event["event"], event["policy"]), ("policy.violation", "pr-risk-link"))


class TestArchitectureGate(unittest.TestCase):
    """Changes inside an architecture repository, policy failures and expired exceptions."""

    def setUp(self):
        import shutil
        from pathlib import Path

        self.temp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.temp, ignore_errors=True)
        self.root = os.path.join(self.temp, "arch")
        self.patterns = os.path.join(self.temp, "patterns")
        examples = Path(__file__).resolve().parents[1] / "examples"
        shutil.copytree(examples / "architecture-repository", self.root)
        shutil.copytree(examples / "reference-architectures", self.patterns)

    def edit(self, relative: str, change: Callable[[Dict[str, Any]], object]) -> None:
        path = os.path.join(self.root, relative)
        with open(path, encoding="utf-8") as handle:
            document = json.load(handle)
        change(document)
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(document, handle)

    def run_gate(
        self,
        body: str,
        changed: str = "arch/02-containers/customer-platform.json",
        repository: str = "arch",
    ):
        out = io.StringIO()
        cwd = os.getcwd()
        os.chdir(self.temp)
        try:
            with (
                patch.dict(os.environ, {"PR_BODY": body}),
                patch("sys.stdin", io.StringIO(changed + "\n")),
                redirect_stdout(out),
            ):
                code = main(
                    [
                        "--body-env",
                        "PR_BODY",
                        "--repository",
                        repository,
                        "--patterns",
                        self.patterns,
                    ]
                )
        finally:
            os.chdir(cwd)
        return code, out.getvalue()

    def test_a_compliant_repository_change_passes(self):
        code, out = self.run_gate("Adds caching. Covers RISK-0101.")
        self.assertEqual(code, 0, out)
        self.assertIn("1 changed source(s)", out)

    def test_repository_changes_still_need_a_risk_link(self):
        code, out = self.run_gate("Tweak.")
        self.assertEqual(code, 1)
        self.assertIn("::error title=Risk links::", out)

    def test_a_policy_failure_fails_the_gate_with_a_file_annotation(self):
        self.edit(
            "05-infrastructure/azure.json",
            lambda d: d["elements"][0]["nfr"].update({"multiZone": False}),
        )
        with self.assertLogs("ardoq_sync.audit", "INFO") as audit:
            code, out = self.run_gate("Covers RISK-0101.")
        self.assertEqual(code, 1)
        self.assertIn(
            "::error file=arch/02-containers/customer-platform.json,title=nfr-resiliency::", out
        )
        events = [json.loads(r.getMessage()) for r in audit.records]
        self.assertIn("nfr-resiliency", {e.get("policy") for e in events})

    def test_an_expired_risk_exception_fails_the_gate(self):
        def expire(document: Dict[str, Any]):
            risk = document["risks"][0]
            risk.pop("controlRefs")
            risk["exception"] = {"reason": "r", "expires": "2020-01-01", "approvedBy": "arb"}

        self.edit("06-security/risks.json", expire)
        code, out = self.run_gate("Covers RISK-0101.")
        self.assertEqual(code, 1)
        self.assertIn("title=Architecture source::", out)
        self.assertIn("expired on 2020-01-01", out)

    def test_an_uncontrolled_elevated_risk_fails_the_gate(self):
        self.edit("06-security/risks.json", lambda d: d["risks"][0].pop("controlRefs"))
        code, out = self.run_gate("Covers RISK-0101.")
        self.assertEqual(code, 1)
        self.assertIn("title=Architecture source::", out)
        self.assertIn("cites no controlRefs", out)

    def test_an_expired_policy_exception_fails_the_gate(self):
        self.edit(
            "06-security/risks.json",
            lambda d: d.update(
                policyExceptions=[
                    {
                        "rule": "naming-standards",
                        "reason": "r",
                        "expires": "2020-01-01",
                        "approvedBy": "arb",
                    }
                ]
            ),
        )
        code, out = self.run_gate("Covers RISK-0101.")
        self.assertEqual(code, 1)
        self.assertIn("title=policy-exceptions::", out)

    def test_changes_outside_the_repository_are_ignored(self):
        code, out = self.run_gate("Tweak.", changed="docs/readme.md")
        self.assertEqual(code, 0, out)

    def test_the_gate_applies_however_the_root_and_the_paths_are_written(self):
        # Each of these used to match nothing: the gate reported 0 changed sources and passed.
        cases = [
            ("./arch", "arch/02-containers/customer-platform.json"),
            ("arch/", "./arch/02-containers/customer-platform.json"),
            (self.root, "arch/policies/../02-containers/customer-platform.json"),
        ]
        for repository, changed in cases:
            with self.subTest(repository=repository, changed=changed):
                code, out = self.run_gate("Tweak.", changed=changed, repository=repository)
                self.assertEqual(code, 1, out)
                self.assertIn("::error title=Risk links::", out)
                code, out = self.run_gate(
                    "Covers RISK-0101.", changed=changed, repository=repository
                )
                self.assertEqual(code, 0, out)
                self.assertIn("1 changed source(s)", out)

    def test_a_policy_failure_is_annotated_on_the_normal_path(self):
        self.edit(
            "05-infrastructure/azure.json",
            lambda d: d["elements"][0]["nfr"].update({"multiZone": False}),
        )
        with self.assertLogs("ardoq_sync.audit", "INFO"):
            code, out = self.run_gate("Covers RISK-0101.", repository="./arch/")
        self.assertEqual(code, 1)
        self.assertIn("::error file=arch/02-containers/customer-platform.json,", out)

    def test_a_changed_path_outside_the_working_tree_fails_the_gate(self):
        with self.assertLogs("ardoq_sync.audit", "INFO") as audit:
            code, out = self.run_gate(
                "Covers RISK-0101.", changed="../arch/02-containers/customer-platform.json"
            )
        self.assertEqual(code, 1)
        self.assertIn("::error title=Changed paths::1 changed path(s) point outside", out)
        event = json.loads(audit.records[-1].getMessage())
        self.assertEqual((event["event"], event["policy"]), ("policy.violation", "changed-paths"))

    def test_a_repository_outside_the_working_tree_is_refused(self):
        with self.assertRaises(SystemExit) as stopped, patch("sys.stderr", io.StringIO()) as err:
            self.run_gate("Covers RISK-0101.", repository="../arch")
        self.assertEqual(stopped.exception.code, 2)
        self.assertIn("--repository must be inside the working directory", err.getvalue())

    def test_a_library_given_as_an_absolute_path_still_rechecks_every_source(self):
        # self.patterns is absolute; a change inside it used to go unnoticed.
        path = os.path.join(self.patterns, "resilient-web-api", "pattern.json")
        with open(path, encoding="utf-8") as handle:
            document = json.load(handle)
        document["pattern"]["minimumResiliency"]["maxRtoMinutes"] = 10
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(document, handle)
        with self.assertLogs("ardoq_sync.audit", "INFO"):
            code, out = self.run_gate(
                "Covers RISK-0101.", changed="patterns/resilient-web-api/pattern.json"
            )
        self.assertEqual(code, 1, out)
        self.assertIn("rtoMinutes 30 exceeds 10", out)


class TestCalmBundleGate(OfflineCase):
    """A FINOS CALM bundle is gated like a repository; a security decorator, or a
    decorator that is gone or unreadable, needs a 'Policy change:' reason."""

    def setUp(self) -> None:
        import shutil

        super().setUp()
        self.temp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.temp, ignore_errors=True)
        shutil.copytree(REPO_ROOT / "examples" / "calm-architecture", Path(self.temp) / "calm")
        shutil.copytree(
            REPO_ROOT / "examples" / "reference-architectures", Path(self.temp) / "patterns"
        )
        cwd = os.getcwd()
        os.chdir(self.temp)
        self.addCleanup(os.chdir, cwd)

    def gate(self, body: str, changed: str) -> tuple[int, str]:
        out = io.StringIO()
        with (
            patch.dict(os.environ, {"PR_BODY": body}),
            patch("sys.stdin", io.StringIO(changed + "\n")),
            redirect_stdout(out),
        ):
            code = main(["--body-env", "PR_BODY", "--repository", "calm", "--patterns", "patterns"])
        return code, out.getvalue()

    def test_the_example_bundle_is_a_default_root(self) -> None:
        from ardoq_sync.architecture.pr_policy import DEFAULT_REPOSITORY_ROOTS

        self.assertIn("examples/calm-architecture", DEFAULT_REPOSITORY_ROOTS)

    def test_which_decorator_changes_need_a_policy_reason(self) -> None:
        Path("calm/decorators/broken.json").write_text("{", encoding="utf-8")
        Path("calm/decorators/notes.md").write_text("Prose.\n", encoding="utf-8")
        changed = [
            "calm/decorators/security-api.json",
            "calm/decorators/governance-gateway.json",
            "calm/decorators/gone.json",
            "calm/decorators/broken.json",
            "calm/decorators/notes.md",
            "calm/architectures/payments.calm.json",
        ]
        self.assertEqual(
            changed_policies(changed, ["calm"]),
            [
                "calm/decorators/broken.json",
                "calm/decorators/gone.json",
                "calm/decorators/security-api.json",
            ],
        )

    def test_a_decorator_the_loader_would_refuse_needs_a_reason(self) -> None:
        governance = Path("calm/decorators/governance-gateway.json")
        Path("calm/decorators/linked.json").symlink_to(governance.resolve())
        Path("calm/decorators/folder.json").mkdir()
        Path("calm/decorators/latin1.json").write_bytes(b'{"type": "\xe9"}')
        with patch("ardoq_sync.architecture.pr_policy.MAX_FILE_BYTES", 10):
            oversized = changed_policies([str(governance)], ["calm"])
        self.assertEqual(oversized, [str(governance)])
        self.assertEqual(
            changed_policies(
                [
                    "calm/decorators/linked.json",
                    "calm/decorators/folder.json",
                    "calm/decorators/latin1.json",
                    str(governance),
                ],
                ["calm"],
            ),
            [
                "calm/decorators/folder.json",
                "calm/decorators/latin1.json",
                "calm/decorators/linked.json",
            ],
        )

    def test_a_security_decorator_change_fails_without_a_reason(self) -> None:
        changed = "calm/decorators/security-api.json"
        code, out = self.gate("Covers RISK-0301.", changed)
        self.assertEqual(code, 1, out)
        self.assertIn("Policy change:", out)
        code, out = self.gate(
            "Covers RISK-0301.\n\nPolicy change: the API's risk review cadence is unchanged.",
            changed,
        )
        self.assertEqual(code, 0, out)

    def test_a_governance_decorator_change_needs_only_a_risk_link(self) -> None:
        code, out = self.gate("Covers RISK-0301.", "calm/decorators/governance-gateway.json")
        self.assertEqual(code, 0, out)
        code, out = self.gate("Tweak.", "calm/decorators/governance-gateway.json")
        self.assertEqual(code, 1, out)

    def test_retyping_a_security_decorator_to_archive_it_needs_a_policy_reason(self) -> None:
        sec_path = Path("calm/decorators/security-api.json")
        doc = json.loads(sec_path.read_text(encoding="utf-8"))
        doc["type"] = "other/archived"
        doc.pop("$schema", None)
        sec_path.write_text(json.dumps(doc), encoding="utf-8")
        code, out = self.gate("Covers RISK-0301.", "calm/decorators/security-api.json")
        self.assertEqual(code, 1, out)
        self.assertIn("Policy change:", out)

    @unittest.skipIf(not hasattr(os, "symlink"), "symlinks unavailable")
    def test_a_symlinked_repository_root_is_refused(self) -> None:
        Path("linked-calm").symlink_to(Path("calm"))
        with self.assertRaisesRegex(ValueError, "--repository"):
            repository_roots(["linked-calm"])

    def test_invalid_utf8_in_security_directory_does_not_crash_changed_policies(self) -> None:
        Path("calm/06-security").mkdir(exist_ok=True)
        Path("calm/06-security/broken.json").write_bytes(b"\xff\xfe{}")
        self.assertEqual(
            changed_policies(["calm/06-security/broken.json"], ["calm"]),
            ["calm/06-security/broken.json"],
        )
