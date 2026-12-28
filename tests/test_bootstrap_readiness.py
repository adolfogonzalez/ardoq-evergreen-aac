"""scripts/bootstrap_platform.py --discover-ardoq and --audit-ardoq-readiness, against
a fake of the three Ardoq v2 GETs they send, per environment (ADR 0031)."""

import http.client
import importlib
import io
import json
import unittest
import urllib.error
import urllib.request
from email.message import Message
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qs, unquote, urlsplit

from test_ardoq_readiness import complete_context
from test_bootstrap_platform import (
    EVERY_TYPE,
    FAKE_TOKEN,
    BootstrapCase,
    FakeOpener,
    artefacts,
    bootstrap,
    context_response,
    example,
    tree,
)

from ardoq_sync.architecture import ardoq_blueprint, ardoq_judgement
from ardoq_sync.architecture.ardoq_blueprint import (
    DEFAULT_WORKSPACE_ROLES,
    REFERENCE_TYPE_KEYS,
    ROLE_NAMES,
    ROLES,
    effective_reference_types,
    requirement_for,
    source_component_types,
)
from ardoq_sync.architecture.ardoq_judgement import (
    KIND_COMPONENT_TYPE,
    KIND_FIELD,
    KIND_REFERENCE_TYPE,
    KIND_REPORT,
    KIND_SURVEY_FIELD,
    KIND_WORKSPACE,
)
from ardoq_sync.architecture.ardoq_use_cases import EXPECTED_REPORT_NAMES
from ardoq_sync.setting_parsers import (
    DEFAULT_WORKSPACE_SOURCES,
    WORKSPACE_SETTING_SOURCES,
    parse_reference_type,
)

readiness = importlib.import_module("_bootstrap_readiness")

ENVIRON = {f"ARDOQ_API_TOKEN_{priority}": FAKE_TOKEN for priority in (1, 2, 3, 4)}
HOSTS = {
    "production": "acme.ardoq.com",
    "uat": "acme-uat.ardoq.com",
    "qa": "acme-qa.ardoq.com",
    "development": "acme-dev.ardoq.com",
}
WORKSPACES_PATH = "/api/v2/workspaces"
REPORTS_PATH = "/api/v2/reports"
# The types each example environment holds, named as the blueprint expects them
# and numbered as the example parameter file gives the dedicated links.
REFERENCE_TYPES: List[Dict[str, Any]] = [
    {"type": 1, "name": "Contains"},
    {"type": 2, "name": "Connects"},
    {"type": 3, "name": "ConformsTo"},
    {"type": 4, "name": "Affects"},
    {"type": 5, "name": "Targets"},
    {"type": 6, "name": "Uses"},
    {"type": 14, "name": "Flows To"},
    {"type": 7, "name": "Repository Link"},
    {"type": 8, "name": "Threat Model Link"},
    {"type": 10, "name": "Runtime Link"},
    {"type": 9, "name": "Threat Engine Link"},
    {"type": 11, "name": "Discovered As"},
    {"type": 12, "name": "Dog-Tag Application"},
    {"type": 13, "name": "Dog-Tag Technology Product"},
    {"type": 15, "name": "Managed By Code"},
    {"type": 16, "name": "Runs On"},
    {"type": 17, "name": "Is Identity Of"},
    {"type": 18, "name": "Is The Identity Of"},
    {"type": 19, "name": "Admits"},
    {"type": 20, "name": "Located In"},
    {"type": 21, "name": "Peers With"},
    {"type": 22, "name": "Attached To"},
    {"type": 23, "name": "Routes Through"},
    {"type": 24, "name": "Governed By"},
    {"type": 25, "name": "Depends On"},
    {"type": 26, "name": "Designs"},
    {"type": 27, "name": "Governs"},
]
DISCOVERED_REFERENCE_TYPES = {
    "contains": "Contains",
    "connects": "Connects",
    "conformsTo": "ConformsTo",
    "affects": "Affects",
    "targets": "Targets",
    "uses": "Uses",
    "calmUses": "Uses",
    "calmFlowsTo": "Flows To",
    "repositoryLink": 7,
    "threatLink": 8,
    "architectureRuntimeLink": 10,
    "threatEngineLink": 9,
    "servicenowDiscoveryRuntimeLink": 11,
    "servicenowDogTagAppLink": 12,
    "servicenowDogTagTechProductLink": 13,
    "terraformManagedLink": 15,
    "kubernetesCloudLink": 16,
    "awsIamResourceLink": 17,
    "gcpIdentityResourceLink": 18,
    "ociIdentityResourceLink": 19,
    "networkLocationLink": "Located In",
    "networkPeeringLink": "Peers With",
    "networkAttachmentLink": "Attached To",
    "networkRouteLink": "Routes Through",
    "networkRuleLink": "Governed By",
    "vmwareDependencyLink": "Depends On",
    "servicenowDecisionLink": "Governs",
    "designRunningLink": 26,
}


def production_ids() -> Dict[str, str]:
    workspaces = example()["ardoq"]["workspaces"]
    return {role: workspaces[role] for role in ROLE_NAMES}


def uat_ids() -> Dict[str, str]:
    own = example()["ardoq"]["environments"]["uat"]["workspaces"]
    return {**production_ids(), **{role: own[role] for role in ("default", "architecture")}}


def role_context(role: str) -> Dict[str, Any]:
    context = complete_context(role)
    context["referenceTypes"] = [dict(entry) for entry in REFERENCE_TYPES]
    return context


def body(data: Any) -> io.BytesIO:
    return io.BytesIO(json.dumps(data).encode())


class FakeArdoq:
    """Answers the workspace list, a workspace's context and the report list for
    each host, a page at a time when ``page_size`` is set."""

    def __init__(self, page_size: int = 0) -> None:
        self.workspaces: Dict[str, List[Dict[str, Any]]] = {}
        self.contexts: Dict[Tuple[str, str], Any] = {}
        self.reports: Dict[str, List[str]] = {}
        self.failures: Dict[str, Exception] = {}
        self.next_links: Dict[str, str] = {}
        self.page_size = page_size
        self.requests: List[urllib.request.Request] = []

    def seed(self, environment: str, ids: Dict[str, str]) -> None:
        host = HOSTS[environment]
        self.workspaces[host] = [
            {"_id": ids[role.role], "name": role.expected_name} for role in ROLES
        ]
        for role in ROLES:
            self.contexts[(host, ids[role.role])] = role_context(role.role)
        self.reports[host] = list(EXPECTED_REPORT_NAMES)

    def __call__(self, request: urllib.request.Request, timeout: float) -> io.BytesIO:
        self.requests.append(request)
        parts = urlsplit(request.full_url)
        host, path = parts.netloc, parts.path
        failure = self.failures.get(host + path)
        if failure is not None:
            raise failure
        if path == WORKSPACES_PATH:
            return self._page(host, path, parts.query, self.workspaces.get(host, []))
        if path == REPORTS_PATH:
            reports = [
                {"_id": f"r{number}", "name": name}
                for number, name in enumerate(self.reports.get(host, []))
            ]
            return self._page(host, path, parts.query, reports)
        workspace = unquote(path.removeprefix(WORKSPACES_PATH + "/").removesuffix("/context"))
        context = self.contexts.get((host, workspace))
        if context is None:
            raise urllib.error.HTTPError(request.full_url, 404, "Not Found", Message(), None)
        return body(context)

    def _page(self, host: str, path: str, query: str, items: List[Dict[str, Any]]) -> io.BytesIO:
        override = self.next_links.get(host + path)
        if not self.page_size:
            data: Dict[str, Any] = {"values": items}
            if override:
                data["_links"] = {"next": {"href": override}}
            return body(data)
        page = int(parse_qs(query).get("page", ["0"])[0])
        start = page * self.page_size
        data = {"values": items[start : start + self.page_size]}
        if start + self.page_size < len(items):
            data["_links"] = {"next": {"href": f"{path}?page={page + 1}"}}
        return body(data)


def fake_estate(page_size: int = 0) -> FakeArdoq:
    fake = FakeArdoq(page_size)
    fake.seed("production", production_ids())
    fake.seed("uat", uat_ids())
    fake.seed("qa", production_ids())
    fake.seed("development", production_ids())
    return fake


class ReadinessCase(BootstrapCase):
    def run_command(
        self,
        *args: str,
        fake: Optional[FakeArdoq] = None,
        document: Optional[Dict[str, Any]] = None,
        environ: Optional[Dict[str, str]] = None,
    ) -> int:
        self.fake = fake or fake_estate()
        return self.run_config(
            document or example(),
            *args,
            environ=ENVIRON if environ is None else environ,
            opener=self.fake,  # type: ignore[arg-type]
        )

    def assert_only_gets_without_the_token_printed(self) -> None:
        self.assertTrue(self.fake.requests)
        self.assertEqual({request.get_method() for request in self.fake.requests}, {"GET"})
        self.assertNotIn(FAKE_TOKEN, self.out.getvalue() + self.err.getvalue())


class TestDiscovery(ReadinessCase):
    def discovered_block(self) -> Dict[str, Any]:
        text = self.out.getvalue()
        start = text.index("Candidate block for the parameter file:\n")
        block: Dict[str, Any] = json.loads(text[start:].split("\n", 1)[1])
        return block

    def test_every_role_and_reference_type_is_matched_by_name(self) -> None:
        code = self.run_command("--discover-ardoq")
        self.assertEqual(code, 0, self.err.getvalue())
        block = self.discovered_block()
        self.assertEqual(block["ardoq"]["workspaces"], production_ids())
        self.assertEqual(block["ardoq"]["referenceTypes"], DISCOVERED_REFERENCE_TYPES)
        self.assertNotIn("Unmapped", self.out.getvalue())
        self.assert_only_gets_without_the_token_printed()

    def test_an_environment_with_its_own_ids_gets_only_those(self) -> None:
        self.run_command("--discover-ardoq")
        own = {role: uat_ids()[role] for role in ("default", "architecture")}
        self.assertEqual(
            self.discovered_block()["ardoq"]["environments"], {"uat": {"workspaces": own}}
        )

    def test_the_block_validates_as_part_of_the_parameter_file(self) -> None:
        self.run_command("--discover-ardoq")
        merged = readiness.merged(example(), self.discovered_block())
        parameters = bootstrap.validate_parameters(merged)
        self.assertEqual(parameters.get(("ardoq", "referenceTypes", "repositoryLink")), 7)

    def test_the_block_holds_no_secret(self) -> None:
        self.run_command("--discover-ardoq")
        text = json.dumps(self.discovered_block())
        for forbidden in (FAKE_TOKEN, "https://", "keyVault", "apiToken"):
            self.assertNotIn(forbidden, text)

    def test_two_workspaces_of_one_name_leave_the_role_ambiguous_and_unmapped(self) -> None:
        fake = fake_estate()
        fake.workspaces[HOSTS["production"]].append({"_id": "dupe0001", "name": " azure "})
        code = self.run_command("--discover-ardoq", fake=fake)
        self.assertEqual(code, 0, self.err.getvalue())
        self.assertIn(
            "production: azure ambiguous: 2 workspaces are named 'Azure'", self.out.getvalue()
        )
        self.assertNotIn("azure", self.discovered_block()["ardoq"]["workspaces"])

    def test_a_role_without_a_workspace_of_its_name_is_unmapped(self) -> None:
        fake = fake_estate()
        fake.workspaces[HOSTS["production"]] = [
            entry for entry in fake.workspaces[HOSTS["production"]] if entry["name"] != "GCP"
        ]
        self.run_command("--discover-ardoq", fake=fake)
        self.assertIn("production: gcp unmapped: no workspace named 'GCP'", self.out.getvalue())
        self.assertNotIn("gcp", self.discovered_block()["ardoq"]["workspaces"])

    def test_the_parameter_file_names_replace_the_expected_names(self) -> None:
        document = example()
        document["ardoq"]["readiness"]["workspaceNames"]["github"] = "Source Code"
        fake = fake_estate()
        for entries in fake.workspaces.values():
            for entry in entries:
                if entry["name"] == "GitHub":
                    entry["name"] = "SOURCE CODE"
        self.run_command("--discover-ardoq", fake=fake, document=document)
        self.assertEqual(
            self.discovered_block()["ardoq"]["workspaces"]["github"], production_ids()["github"]
        )

    def test_a_reference_type_of_two_names_or_no_number_is_left_unmapped(self) -> None:
        fake = fake_estate()
        architecture = (HOSTS["production"], production_ids()["architecture"])
        context = fake.contexts[architecture]
        context["referenceTypes"].append({"type": 40, "name": "conformsto"})
        for entry in context["referenceTypes"]:
            if entry["name"] == "Repository Link":
                entry["type"] = "7"
        self.run_command("--discover-ardoq", fake=fake)
        types = self.discovered_block()["ardoq"]["referenceTypes"]
        self.assertNotIn("conformsTo", types)
        self.assertNotIn("repositoryLink", types)
        self.assertIn("conformsTo ambiguous: 2 reference types", self.out.getvalue())
        self.assertIn("repositoryLink unmapped: no usable reference type", self.out.getvalue())

    def test_a_missing_report_is_listed(self) -> None:
        fake = fake_estate()
        fake.reports[HOSTS["qa"]] = list(EXPECTED_REPORT_NAMES[1:])
        self.run_command("--discover-ardoq", fake=fake)
        self.assertIn(f"qa: report '{EXPECTED_REPORT_NAMES[0]}' missing", self.out.getvalue())

    def test_an_environment_without_a_token_is_not_read_and_the_others_are(self) -> None:
        environ = {key: value for key, value in ENVIRON.items() if key != "ARDOQ_API_TOKEN_2"}
        code = self.run_command("--discover-ardoq", environ=environ)
        self.assertEqual(code, 0, self.err.getvalue())
        self.assertIn("qa: not read; set ARDOQ_API_TOKEN_2", self.out.getvalue())
        self.assertFalse(any(HOSTS["qa"] in r.full_url for r in self.fake.requests))

    def test_with_no_environment_read_nothing_is_discovered(self) -> None:
        code = self.run_command("--discover-ardoq", environ={})
        self.assertEqual(code, 1)
        self.assertIn("No Ardoq environment could be read", self.err.getvalue())

    def test_an_id_the_parameter_file_would_refuse_fails_the_discovery(self) -> None:
        fake = fake_estate()
        for entry in fake.workspaces[HOSTS["production"]]:
            if entry["name"] == "AWS":
                entry["_id"] = "not an id!"
        code = self.run_command("--discover-ardoq", fake=fake)
        self.assertEqual(code, 1)
        self.assertIn("does not validate", self.err.getvalue())
        self.assertNotIn("Candidate block", self.out.getvalue())

    def test_the_block_is_written_only_with_out_and_the_parameter_file_is_not_changed(
        self,
    ) -> None:
        params = self.write_params(example())
        before = params.read_bytes()
        self.fake = fake_estate()
        code = self.run_script(
            "--config",
            str(params),
            "--discover-ardoq",
            environ=ENVIRON,
            opener=self.fake,  # type: ignore[arg-type]
        )
        self.assertEqual(code, 0)
        self.assertEqual(tree(self.root), [])
        code = self.run_script(
            "--config",
            str(params),
            "--discover-ardoq",
            "--out",
            "discovered.json",
            environ=ENVIRON,
            opener=self.fake,  # type: ignore[arg-type]
        )
        self.assertEqual(code, 0)
        self.assertEqual(params.read_bytes(), before)
        written = json.loads((self.root / "discovered.json").read_text(encoding="utf-8"))
        self.assertEqual(written["ardoq"]["workspaces"], production_ids())

    def test_out_respects_dry_run_and_overwrite(self) -> None:
        self.run_command("--discover-ardoq", "--out", "discovered.json", "--dry-run")
        self.assertEqual(tree(self.root), [])
        self.assertIn("would create   discovered.json", self.out.getvalue())
        (self.root / "discovered.json").write_text("{}\n", encoding="utf-8")
        self.run_command("--discover-ardoq", "--out", "discovered.json")
        self.assertEqual((self.root / "discovered.json").read_text(encoding="utf-8"), "{}\n")

    def test_out_outside_the_target_directory_is_refused(self) -> None:
        code = self.run_command("--discover-ardoq", "--out", "../escaped.json")
        self.assertEqual(code, 1)
        self.assertIn("Unsafe path", self.err.getvalue())


class TestAudit(ReadinessCase):
    def gap_lines(self) -> List[str]:
        text = self.out.getvalue()
        if "Gaps (" not in text:
            return []
        section = text.split("Gaps (", 1)[1].split("\nChecks: ", 1)[0]
        return [line for line in section.splitlines()[1:] if line.startswith("- ")]

    def test_a_complete_estate_has_no_gap(self) -> None:
        code = self.run_command("--audit-ardoq-readiness")
        self.assertEqual(code, 0, self.out.getvalue())
        self.assertIn("No gaps.", self.out.getvalue())
        self.assertIn("0 missing, 0 ambiguous, 0 unreachable", self.out.getvalue())
        self.assert_only_gets_without_the_token_printed()

    def test_each_check_has_its_own_line_in_every_environment(self) -> None:
        self.run_command("--audit-ardoq-readiness")
        lines = self.out.getvalue().splitlines()
        for environment in HOSTS:
            with self.subTest(environment=environment):
                self.assertTrue(any(line.startswith(f"{environment} ") for line in lines))
        self.assertTrue(any("report" in line and "present" in line for line in lines))

    def test_each_environment_is_read_under_its_own_workspace_ids(self) -> None:
        self.run_command("--audit-ardoq-readiness")
        uat = [r.full_url for r in self.fake.requests if HOSTS["uat"] in r.full_url]
        self.assertIn(
            f"https://{HOSTS['uat']}/api/v2/workspaces/{uat_ids()['default']}/context", uat
        )
        self.assertNotIn(
            f"https://{HOSTS['uat']}/api/v2/workspaces/{production_ids()['default']}/context",
            uat,
        )

    def test_a_missing_component_type_is_a_gap_of_its_environment_and_workspace(self) -> None:
        fake = fake_estate()
        context = fake.contexts[(HOSTS["qa"], production_ids()["servicenow"])]
        removed = context["componentTypes"].pop(0)["name"]
        code = self.run_command("--audit-ardoq-readiness", fake=fake)
        self.assertEqual(code, 1)
        gaps = self.gap_lines()
        self.assertTrue(
            any(
                line.startswith(f"- qa servicenow component_type {removed}: missing")
                for line in gaps
            ),
            gaps,
        )

    def test_a_missing_dedicated_reference_type_is_a_gap(self) -> None:
        fake = fake_estate()
        context = fake.contexts[(HOSTS["production"], production_ids()["iriusrisk"])]
        context["referenceTypes"] = [e for e in context["referenceTypes"] if e["type"] != 9]
        code = self.run_command("--audit-ardoq-readiness", fake=fake)
        self.assertEqual(code, 1)
        self.assertTrue(
            any(
                "production iriusrisk reference_type threatEngineLink" in g
                for g in self.gap_lines()
            )
        )

    def test_an_unreachable_workspace_is_a_gap_and_the_rest_are_still_audited(self) -> None:
        fake = fake_estate()
        aws = production_ids()["aws"]
        del fake.contexts[(HOSTS["development"], aws)]
        code = self.run_command("--audit-ardoq-readiness", fake=fake)
        self.assertEqual(code, 1)
        gaps = self.gap_lines()
        self.assertTrue(
            any("- development aws workspace" in g and "unreachable" in g for g in gaps)
        )
        self.assertTrue(any("HTTP 404" in g for g in gaps))
        self.assertTrue(
            any(line.startswith("development azure") for line in self.out.getvalue().splitlines())
        )

    def test_missing_and_duplicated_reports_are_gaps(self) -> None:
        fake = fake_estate()
        names = list(EXPECTED_REPORT_NAMES)
        fake.reports[HOSTS["production"]] = names[1:] + [names[1].upper()]
        code = self.run_command("--audit-ardoq-readiness", fake=fake)
        self.assertEqual(code, 1)
        gaps = self.gap_lines()
        self.assertTrue(any(f"report {names[0]}: missing" in g for g in gaps), gaps)
        self.assertTrue(any(f"report {names[1]}: ambiguous" in g for g in gaps), gaps)

    def test_an_unreadable_report_list_makes_every_report_unreachable(self) -> None:
        fake = fake_estate()
        fake.failures[HOSTS["uat"] + REPORTS_PATH] = urllib.error.URLError("timed out")
        code = self.run_command("--audit-ardoq-readiness", fake=fake)
        self.assertEqual(code, 1)
        unreachable = [g for g in self.gap_lines() if g.startswith("- uat reports report")]
        self.assertEqual(len(unreachable), len(EXPECTED_REPORT_NAMES))

    def test_a_source_the_parameter_file_does_not_configure_is_not_a_gap(self) -> None:
        document = example()
        del document["ardoq"]["workspaces"]["gcp"]
        code = self.run_command("--audit-ardoq-readiness", document=document)
        self.assertEqual(code, 0, self.out.getvalue())
        self.assertTrue(
            any(
                line.split()[:4] == ["production", "gcp", "workspace", "not_configured"]
                for line in self.out.getvalue().splitlines()
            )
        )

    def test_without_threat_intelligence_its_types_and_links_are_not_required(self) -> None:
        intel_types = set(source_component_types("ThreatIntel"))
        intel_keys = {"affects", "targets", "uses"}

        def audited(document: Dict[str, Any]) -> Set[Tuple[str, str, str]]:
            """Each check's role, kind and name, from its line of the audit."""
            self.out.truncate(0)
            self.out.seek(0)
            self.run_command("--audit-ardoq-readiness", document=document)
            checks: Set[Tuple[str, str, str]] = set()
            for line in self.out.getvalue().split("\n\n", 1)[0].splitlines():
                _, role, kind, _, *name = line.split()
                checks.add((role, kind, " ".join(name)))
            return checks

        with_intel = audited(example())
        self.assertIn(("github", KIND_REFERENCE_TYPE, "affects"), with_intel)
        self.assertLessEqual({("github", KIND_COMPONENT_TYPE, t) for t in intel_types}, with_intel)
        document = example()
        del document["threatIntel"]
        without = audited(document)
        self.assertFalse(
            {name for _, kind, name in without if kind == KIND_REFERENCE_TYPE} & intel_keys
        )
        self.assertFalse({("github", KIND_COMPONENT_TYPE, t) for t in intel_types} & without)
        # What another source sends is still required.
        self.assertIn(("github", KIND_REFERENCE_TYPE, "connects"), without)

    def test_the_products_of_the_parameter_file_add_their_checks_and_only_those(self) -> None:
        # The estate holds what was needed before the products: with VR named, only
        # what VR adds is missing.
        document = example()
        document["ardoq"]["readiness"]["servicenowProducts"] = ["vr"]
        code = self.run_command("--audit-ardoq-readiness", document=document)
        self.assertEqual(code, 1)
        gaps = self.gap_lines()
        for environment in HOSTS:
            with self.subTest(environment=environment):
                self.assertIn(
                    f"- {environment} reports report Vulnerability Response Posture: missing",
                    "\n".join(gaps),
                )
        for line in gaps:
            with self.subTest(gap=line):
                self.assertRegex(
                    line,
                    r"^- \w+ (servicenow field VR_\w+|reports report Vulnerability Response "
                    r"Posture): missing",
                )
        self.assertNotIn("IT Asset Lifecycle", self.out.getvalue())
        self.assertNotIn("Serial_Number", self.out.getvalue())
        self.out.truncate(0)
        self.out.seek(0)
        self.run_command("--discover-ardoq", document=document)
        self.assertIn("qa: report 'Vulnerability Response Posture' missing", self.out.getvalue())

    def test_rotation_in_the_parameter_file_adds_uc_17_s_report_and_fields(self) -> None:
        document = example()
        document["ardoq"]["readiness"]["servicenowProducts"] = ["rotation"]
        code = self.run_command("--audit-ardoq-readiness", document=document)
        self.assertEqual(code, 1)
        gaps = self.gap_lines()
        self.assertTrue(gaps)
        for environment in HOSTS:
            with self.subTest(environment=environment):
                self.assertIn(
                    f"- {environment} reports report Workload Rotation Posture: missing",
                    "\n".join(gaps),
                )
        fields = (
            "Active_State|Hosting_Site|Hosting_Unit|Active_Sites|Active_Hosts|"
            "Last_Rotation_At|Rotation_Compliance_Status|Days_Since_Last_Rotation"
        )
        for line in gaps:
            with self.subTest(gap=line):
                self.assertRegex(
                    line,
                    rf"^- \w+ (\w+ field ({fields})|reports report Workload Rotation "
                    r"Posture): missing",
                )
        self.assertNotIn("Vulnerability Response Posture", self.out.getvalue())
        self.assertNotIn("DR_Plan_Verified", "\n".join(gaps))

    def test_an_environment_without_a_token_is_not_verified_and_fails_the_audit(self) -> None:
        environ = {key: value for key, value in ENVIRON.items() if key != "ARDOQ_API_TOKEN_3"}
        code = self.run_command("--audit-ardoq-readiness", environ=environ)
        self.assertEqual(code, 1)
        self.assertIn("- uat: not verified; set ARDOQ_API_TOKEN_3", self.out.getvalue())
        self.assertTrue(any(HOSTS["qa"] in r.full_url for r in self.fake.requests))

    def test_pages_are_followed_on_the_same_host(self) -> None:
        code = self.run_command("--audit-ardoq-readiness", fake=fake_estate(page_size=4))
        self.assertEqual(code, 0, self.out.getvalue())
        pages = [r.full_url for r in self.fake.requests if REPORTS_PATH in r.full_url]
        self.assertIn(f"https://{HOSTS['production']}{REPORTS_PATH}?page=3", pages)

    def test_a_next_page_on_another_host_is_not_followed(self) -> None:
        fake = fake_estate()
        fake.next_links[HOSTS["production"] + REPORTS_PATH] = "https://elsewhere.example/r"
        code = self.run_command("--audit-ardoq-readiness", fake=fake)
        self.assertEqual(code, 1)
        self.assertFalse(any("elsewhere.example" in r.full_url for r in fake.requests))
        self.assertIn("the next page is on another host", self.out.getvalue())

    def test_a_next_page_that_does_not_advance_is_refused(self) -> None:
        fake = fake_estate()
        fake.next_links[HOSTS["production"] + REPORTS_PATH] = REPORTS_PATH
        code = self.run_command("--audit-ardoq-readiness", fake=fake)
        self.assertEqual(code, 1)
        self.assertIn("the pages do not advance", self.out.getvalue())

    def test_one_gap_of_each_kind_is_audited_to_exactly_those_gaps(self) -> None:
        fake = fake_estate()
        ids = production_ids()
        production, names = HOSTS["production"], list(EXPECTED_REPORT_NAMES)
        del fake.contexts[(HOSTS["development"], ids["aws"])]
        servicenow = fake.contexts[(HOSTS["qa"], ids["servicenow"])]
        removed_type = servicenow["componentTypes"].pop(0)["name"]
        github = fake.contexts[(production, ids["github"])]
        github["customFields"] = [
            field
            for field in github["customFields"]
            if field["apiKey"] != "Dependabot_Highest_Severity"
        ]
        azure = fake.contexts[(production, ids["azure"])]
        for field in azure["customFields"]:
            if field["apiKey"] == "AI_Governance_Posture":
                field["readOnly"] = True
        default = fake.contexts[(production, ids["default"])]
        default["customFields"] = [
            field for field in default["customFields"] if field["apiKey"] != "DR_Plan_Verified"
        ]
        iriusrisk = fake.contexts[(production, ids["iriusrisk"])]
        iriusrisk["referenceTypes"] = [
            entry for entry in iriusrisk["referenceTypes"] if entry["type"] != 9
        ]
        fake.reports[production] = names[1:] + [names[1].upper()]

        code = self.run_command("--audit-ardoq-readiness", fake=fake)

        self.assertEqual(code, 1)
        found = sorted(line.split(". ", 1)[0] for line in self.gap_lines())
        self.assertEqual(
            found,
            sorted(
                [
                    f"- development aws {KIND_WORKSPACE} {requirement_for('aws').expected_name}"
                    ": unreachable",
                    f"- qa servicenow {KIND_COMPONENT_TYPE} {removed_type}: missing",
                    f"- production github {KIND_FIELD} Dependabot_Highest_Severity: missing",
                    f"- production azure {KIND_FIELD} AI_Governance_Posture: missing",
                    f"- production default {KIND_SURVEY_FIELD} DR_Plan_Verified: missing",
                    f"- production iriusrisk {KIND_REFERENCE_TYPE} threatEngineLink: missing",
                    f"- production reports {KIND_REPORT} {names[0]}: missing",
                    f"- production reports {KIND_REPORT} {names[1]}: ambiguous",
                ]
            ),
        )
        self.assertIn(f"Gaps ({len(found)}):", self.out.getvalue())


class TestReader(ReadinessCase):
    def reader(self, opener: Any) -> Any:
        return readiness.ArdoqReader("https://acme.ardoq.com", FAKE_TOKEN, "acme", opener)

    def test_failures_name_what_was_read_and_never_the_token(self) -> None:
        cases = (
            (b"<html>", "not JSON"),
            (json.dumps({"values": {}}).encode(), "no list of objects"),
            (json.dumps({"values": [1]}).encode(), "no list of objects"),
            (b"[]", "no list of objects"),
            (b" " * (readiness.MAX_RESPONSE_BYTES + 1), "larger than expected"),
        )
        for payload, message in cases:

            def answer(
                request: urllib.request.Request, timeout: float, payload: bytes = payload
            ) -> io.BytesIO:
                return io.BytesIO(payload)

            with self.subTest(message=message):
                with self.assertRaises(bootstrap.ConnectivityError) as caught:
                    self.reader(answer).workspaces()
                self.assertIn(message, str(caught.exception))
                self.assertNotIn(FAKE_TOKEN, str(caught.exception))

    def test_a_list_of_more_pages_than_the_limit_is_refused(self) -> None:
        calls: List[str] = []

        def endless(request: urllib.request.Request, timeout: float) -> io.BytesIO:
            calls.append(request.full_url)
            return body({"values": [], "_links": {"next": {"href": f"?page={len(calls)}"}}})

        with self.assertRaisesRegex(bootstrap.ConnectivityError, "more than 200 pages"):
            self.reader(endless).report_names()
        self.assertEqual(len(calls), readiness.MAX_PAGES)

    def test_the_request_carries_the_org_label_and_a_quoted_workspace_id(self) -> None:
        seen: List[urllib.request.Request] = []

        def answer(request: urllib.request.Request, timeout: float) -> io.BytesIO:
            seen.append(request)
            return body({})

        self.reader(answer).context("a/b?c")
        self.assertEqual(
            seen[0].full_url, "https://acme.ardoq.com/api/v2/workspaces/a%2Fb%3Fc/context"
        )
        self.assertEqual(seen[0].get_header("X-org"), "acme")
        self.assertEqual(seen[0].get_header("Authorization"), f"Bearer {FAKE_TOKEN}")

    def test_a_workspace_id_that_would_climb_the_path_sends_no_request(self) -> None:
        seen: List[urllib.request.Request] = []

        def answer(request: urllib.request.Request, timeout: float) -> io.BytesIO:
            seen.append(request)
            return body({})

        for workspace_id in ("", ".", ".."):
            with self.subTest(workspace_id=workspace_id):
                with self.assertRaisesRegex(bootstrap.ConnectivityError, "not a path segment"):
                    self.reader(answer).context(workspace_id)
        self.assertEqual(seen, [])

    def test_a_connection_cut_mid_response_names_only_its_kind(self) -> None:
        partial = b'{"values": [{"name": "partial-body-text"'

        def cut(request: urllib.request.Request, timeout: float) -> io.BytesIO:
            raise http.client.IncompleteRead(partial)

        with self.assertRaises(bootstrap.ConnectivityError) as caught:
            self.reader(cut).workspaces()
        self.assertIn("workspace list: IncompleteRead", str(caught.exception))
        self.assertNotIn("partial-body-text", str(caught.exception))
        self.assertNotIn(FAKE_TOKEN, str(caught.exception))

    def test_a_next_link_that_is_not_a_url_fails_the_list(self) -> None:
        def answer(request: urllib.request.Request, timeout: float) -> io.BytesIO:
            return body({"values": [], "_links": {"next": {"href": "https://[bad/next"}}})

        with self.assertRaisesRegex(bootstrap.ConnectivityError, "the next page is not a URL"):
            self.reader(answer).report_names()


class TestConnectivityParity(BootstrapCase):
    """--verify-connectivity reads the standard library only, so its copies of the
    engine's tables and rules are held equal to the engine's here."""

    def configured(self, document: Dict[str, Any]) -> Dict[str, object]:
        types: Dict[str, object] = document["ardoq"]["referenceTypes"]
        return {key: value for key, value in types.items() if not key.startswith("$")}

    def test_the_effective_reference_types_are_the_blueprint_s(self) -> None:
        trimmed = example()
        for key in ("affects", "uses", "threatEngineLink", "servicenowDogTagAppLink"):
            del trimmed["ardoq"]["referenceTypes"][key]
        numbered = example()
        numbered["ardoq"]["referenceTypes"]["contains"] = 1
        for document in (example(), trimmed, numbered):
            with self.subTest(keys=sorted(self.configured(document))):
                self.assertEqual(
                    artefacts._effective_reference_types(self.validated(document)),
                    effective_reference_types(self.configured(document)),
                )

    def test_the_reference_type_tables_are_the_blueprint_s(self) -> None:
        def keys_of(roles: Tuple[str, ...]) -> set[str]:
            return {entry.key for entry in ardoq_blueprint.REFERENCE_TYPES if entry.roles == roles}

        self.assertEqual(set(artefacts._EVERY_WORKSPACE_TYPES), keys_of(("*",)))
        self.assertEqual(set(artefacts._ARCHITECTURE_TYPES), keys_of(("architecture",)))
        intel_roles = ("architecture", "github", "servicenow")
        self.assertEqual(set(artefacts._THREAT_INTEL_TYPES), keys_of(intel_roles))
        self.assertEqual(set(artefacts._IRIUSRISK_TYPES), keys_of(("iriusrisk",)))
        self.assertEqual(
            set(artefacts._SERVICENOW_TYPES + artefacts._DECISION_TYPES), keys_of(("servicenow",))
        )
        self.assertEqual(set(artefacts._TERRAFORM_TYPES), keys_of(("terraform_cloud",)))
        self.assertEqual(set(artefacts._KUBERNETES_TYPES), keys_of(("kubernetes",)))
        self.assertEqual(
            set(
                artefacts._AWS_IAM_TYPES
                + artefacts._GCP_IDENTITY_TYPES
                + artefacts._OCI_IDENTITY_TYPES
            ),
            keys_of(("identity",)),
        )
        self.assertEqual(set(artefacts._DESIGN_TYPES), keys_of(("lucidchart",)))
        every = (
            artefacts._EVERY_WORKSPACE_TYPES
            + artefacts._ARCHITECTURE_TYPES
            + artefacts._THREAT_INTEL_TYPES
            + artefacts._IRIUSRISK_TYPES
            + artefacts._SERVICENOW_TYPES
            + artefacts._TERRAFORM_TYPES
            + artefacts._KUBERNETES_TYPES
            + artefacts._AWS_IAM_TYPES
            + artefacts._GCP_IDENTITY_TYPES
            + artefacts._OCI_IDENTITY_TYPES
            + artefacts._DESIGN_TYPES
            + artefacts._NETWORK_TYPES
            + artefacts._VMWARE_DEPENDENCY_TYPES
            + artefacts._DECISION_TYPES
        )
        self.assertEqual(set(artefacts._NETWORK_TYPES), keys_of(artefacts._NETWORK_ROLES))
        self.assertEqual(set(artefacts._VMWARE_DEPENDENCY_TYPES), keys_of(("vmware",)))
        self.assertEqual(sorted(every), sorted(REFERENCE_TYPE_KEYS))
        self.assertEqual(artefacts._DEFAULT_REFERENCE_NAMES, ardoq_blueprint._DEFAULT_NAMES)
        self.assertEqual(artefacts._FALLBACK_REFERENCE_KEYS, ardoq_blueprint._FALLBACK_KEYS)

    def test_the_default_workspace_roles_are_the_engine_s(self) -> None:
        self.assertEqual(artefacts._DEFAULT_WORKSPACE_ROLES, DEFAULT_WORKSPACE_ROLES)
        falling_back = {
            source
            for role in ROLES
            if role.role in DEFAULT_WORKSPACE_ROLES
            for source in WORKSPACE_SETTING_SOURCES[role.setting]
        }
        self.assertEqual(falling_back, DEFAULT_WORKSPACE_SOURCES)

    def test_an_unset_servicenow_workspace_is_not_checked_in_the_default(self) -> None:
        document = example()
        del document["ardoq"]["workspaces"]["servicenow"]
        servicenow_types = {11, 12, 13}
        opener = FakeOpener(
            context_response([t for t in EVERY_TYPE if t["type"] not in servicenow_types])
        )
        lines = bootstrap.verify_connectivity(self.validated(document), ENVIRON, opener)
        # Default, architecture, IriusRisk, HCP Terraform, Kubernetes, identity,
        # design and GitHub in each of the four environments.
        self.assertEqual(len(lines), 32)

    def test_the_decisions_type_is_looked_for_only_when_it_is_named(self) -> None:
        without = [t for t in EVERY_TYPE if t["name"] != "Governs"]
        lines = bootstrap.verify_connectivity(
            self.validated(example()), ENVIRON, FakeOpener(context_response(without))
        )
        self.assertTrue(lines)
        named = example()
        named["ardoq"]["referenceTypes"]["servicenowDecisionLink"] = "Governs"
        with self.assertRaisesRegex(
            bootstrap.ConnectivityError, "lacks reference types servicenowDecisionLink=Governs"
        ):
            bootstrap.verify_connectivity(
                self.validated(named), ENVIRON, FakeOpener(context_response(without))
            )

    def test_a_setting_is_an_id_or_a_name_as_the_engine_reads_it(self) -> None:
        reference_types = [
            {"type": 7, "name": "Uses"},
            {"type": 10, "name": "Flows To"},
            {"type": 11, "name": "+8"},
        ]
        ids, names = {7, 10, 11}, {"Uses", "Flows To", "+8"}
        # Found as an ID, found as a name, and neither: a sign, an underscore or
        # a digit of another script is a name to all three readers, so `+8` is
        # the type of that name and `+7` is not the type 7.
        found = {"7": True, " 7 ": True, "07": True, "Uses": True, " Uses ": True, "+8": True}
        absent = ("+7", "1_0", "-7", "8", "\u0667", "1" * 19, "")
        for value, expected in (*found.items(), *((value, False) for value in absent)):
            engine = parse_reference_type(value, "unset", "KEY")
            with self.subTest(value=value):
                self.assertEqual(
                    engine in ids if isinstance(engine, int) else engine in names, expected
                )
                self.assertEqual(artefacts._reference_type_found(value, ids, names), expected)
                self.assertEqual(
                    ardoq_judgement._reference_type_found(
                        value, {"referenceTypes": reference_types}
                    ),
                    expected,
                )

    def test_a_parameter_file_name_is_never_one_the_engine_reads_as_an_id(self) -> None:
        for value in ("1", "+7", "1_0", " 7"):
            document = example()
            document["ardoq"]["referenceTypes"]["contains"] = value
            with self.subTest(value=value):
                with self.assertRaisesRegex(bootstrap.ParameterError, "reference type id or name"):
                    self.validated(document)

    def test_verify_connectivity_output_and_exit_codes_are_unchanged(self) -> None:
        code = self.run_config(
            example(), "--dry-run", "--verify-connectivity", environ=ENVIRON, opener=FakeOpener()
        )
        self.assertEqual(code, 0, self.err.getvalue())
        self.assertEqual(self.out.getvalue().count("reachable; reference types present"), 36)
        self.assertNotIn(FAKE_TOKEN, self.out.getvalue() + self.err.getvalue())
        self.out.truncate(0)
        self.err.truncate(0)
        missing = FakeOpener(context_response([t for t in EVERY_TYPE if t["type"] != 7]))
        code = self.run_config(
            example(), "--dry-run", "--verify-connectivity", environ=ENVIRON, opener=missing
        )
        self.assertEqual(code, 1)
        self.assertIn("Connectivity check failed:", self.err.getvalue())
        self.assertIn("lacks reference types repositoryLink=7", self.err.getvalue())
        self.assertEqual(tree(self.root), [])


class TestSameHost(unittest.TestCase):
    """A next-page link carries the token only where the engine's rule would let
    it: the standard-library copy of utils.security.is_same_host."""

    BASE = "https://acme.ardoq.com"

    def test_a_link_on_the_host_and_under_the_path_is_followed(self) -> None:
        for base, url in (
            (self.BASE, "https://acme.ardoq.com/api/v2/reports?page=2"),
            (self.BASE, "https://ACME.ardoq.com:443/api/v2/reports"),
            (self.BASE + "/", "https://acme.ardoq.com./api/v2/reports"),
            ("https://acme.example/ardoq", "https://acme.example/ardoq/api/v2/reports"),
            ("https://acme.example/ardoq/", "https://acme.example/ardoq"),
        ):
            with self.subTest(url=url):
                self.assertTrue(readiness._same_host(base, url))

    def test_any_other_link_is_refused(self) -> None:
        for base, url in (
            (self.BASE, "https://elsewhere.example/api/v2/reports"),
            (self.BASE, "http://acme.ardoq.com/api/v2/reports"),
            (self.BASE, "https://user@acme.ardoq.com/api/v2/reports"),
            (self.BASE, "https://acme.ardoq.com:8443/api/v2/reports"),
            (self.BASE, "https://acme.ardoq.com/api/../v2/reports"),
            (self.BASE, "https://acme.ardoq.com/api/%2e%2e/v2/reports"),
            (self.BASE, "https://acme.ardoq.com/api/%252e%252e/v2/reports"),
            (self.BASE, "https://acme.ardoq.com\\@elsewhere.example/api"),
            (self.BASE, "https://acme.ardoq.com/api/v2/reports\x00"),
            (self.BASE, "https://acme.ardoq.com/api/v2/re ports"),
            (self.BASE, "https://acme.ardoq.com:99999/api"),
            (self.BASE, "https://\u0430cme.ardoq.com/api"),
            (self.BASE, "https://acme.ardoq.com/" + "a" * readiness.MAX_URL_LENGTH),
            (self.BASE, ""),
            ("https://acme.example/ardoq", "https://acme.example/api/v2/reports"),
            ("https://acme.example/ardoq", "https://acme.example/ardoqx/api/v2/reports"),
        ):
            with self.subTest(url=url[:80]):
                self.assertFalse(readiness._same_host(base, url))
        self.assertFalse(readiness._same_host(self.BASE, None))

    def test_pages_under_a_base_path_are_followed_and_others_are_not(self) -> None:
        pages = [
            body(
                {
                    "values": [{"name": "A"}],
                    "_links": {"next": {"href": "/ardoq/api/v2/reports?page=2"}},
                }
            ),
            body({"values": [{"name": "B"}], "_links": {"next": {"href": "/other/r"}}}),
        ]
        seen: List[str] = []

        def answer(request: urllib.request.Request, timeout: float) -> io.BytesIO:
            seen.append(request.full_url)
            return pages[len(seen) - 1]

        reader = readiness.ArdoqReader("https://acme.example/ardoq", FAKE_TOKEN, None, answer)
        with self.assertRaisesRegex(bootstrap.ConnectivityError, "another host"):
            reader.report_names()
        self.assertEqual(
            seen,
            [
                "https://acme.example/ardoq/api/v2/reports",
                "https://acme.example/ardoq/api/v2/reports?page=2",
            ],
        )
