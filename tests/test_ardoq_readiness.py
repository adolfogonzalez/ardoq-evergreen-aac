"""The engine's Ardoq readiness check: every environment under its own workspace
IDs, GET requests only, a signed envelope without a credential, and a post-sync
check that cannot fail a sync (ADR 0031)."""

import inspect
import json
import logging
import threading
import unittest
from typing import Any, Dict, List, Optional, Set, Tuple
from unittest.mock import MagicMock, patch

import requests
from _ardoq_doubles import calls_of
from _fake_ardoq import FakeArdoq, FakeArdoqAdapter
from _testsupport import ConfigSandbox, FakeFlags, as_mock, make_node
from test_manager import TreeStub, bare_manager

from ardoq_sync.architecture.ardoq_blueprint import (
    environment_label,
    environment_name,
    environment_named,
    requirement_for,
    workspace_requirements,
)
from ardoq_sync.architecture.ardoq_judgement import (
    EVIDENCE_CATEGORY,
    EVIDENCE_SOURCE,
    KIND_FIELD,
    KIND_REFERENCE_TYPE,
    KIND_REPORT,
    KIND_WORKSPACE,
    STATUS_MISSING,
    STATUS_NOT_CONFIGURED,
    STATUS_PRESENT,
    STATUS_UNREACHABLE,
    ReadinessCheck,
)
from ardoq_sync.architecture.ardoq_use_cases import (
    EXPECTED_REPORT_NAMES,
    SERVICENOW_PRODUCTS,
    expected_report_names,
)
from ardoq_sync.config import Config
from ardoq_sync.default_registries import (
    PRODUCT_HAM,
    PRODUCT_ROTATION,
    PRODUCT_SAM,
    PRODUCT_VR,
)
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.sync import ardoq_readiness, manager_handoff
from ardoq_sync.sync.ardoq_readiness import (
    CHECK_DEADLINE_SECONDS,
    REFERENCE_TYPE_SETTINGS,
    STOPPED_AFTER_FAILURE,
    STOPPED_AT_DEADLINE,
    STOPPED_ON_ERROR,
    ArdoqReadinessAuditor,
    ReadinessTransport,
    audit_after_sync,
    auditor_for,
    configured_reference_types,
    configured_workspaces,
    environment_clients,
)
from ardoq_sync.sync.manager import SyncManager
from ardoq_sync.sync.manager_handoff import SyncHandoffPublisher
from ardoq_sync.sync.multi_client import ArdoqMultiClient
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.flag_keys import (
    FF_CONNECTOR_AWS_IAM,
    FF_CONNECTOR_ENTRA_ID,
    FF_FEATURE_ARDOQ_READINESS_AUDIT,
    FF_FEATURE_DATA_ARCHITECTURE,
    FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE,
    FF_FEATURE_MODEL_ALIGNER,
    FF_FEATURE_NETWORK_EXPOSURE,
    FF_FEATURE_SERVICENOW_BUSINESS_ARCHITECTURE,
    FF_FEATURE_SERVICENOW_HAM,
    FF_FEATURE_SERVICENOW_SAM,
    FF_FEATURE_SERVICENOW_VR,
    FF_FEATURE_SITE_ROTATION_ATTESTATION,
    FF_FEATURE_THREAT_INTEL_GTI,
)

PROD_URL = "https://prod.ardoq.test"
UAT_URL = "https://uat.ardoq.test"
PROD_TOKEN = "prod-secret-token-value"
UAT_TOKEN = "uat-secret-token-value"
SIGNING_KEY = "k" * 40


def same_id(workspace_id: str) -> str:
    return workspace_id


class Client:
    """One environment's Ardoq client, as the check sees it."""

    def __init__(
        self,
        server: FakeArdoq,
        base_url: str,
        token: str,
        routes: Optional[Dict[str, str]] = None,
    ) -> None:
        self.base_url = base_url
        self.headers: Dict[str, str] = {"Authorization": f"Bearer {token}"}
        self.session = requests.Session()
        self.session.mount(base_url, FakeArdoqAdapter(server))
        self._routes = routes or {}

    def resolve_workspace(self, workspace_id: str) -> str:
        return self._routes.get(workspace_id, workspace_id)


class Store:
    def __init__(self) -> None:
        self.written: List[Tuple[str, str, Dict[str, Any], Optional[str]]] = []

    def write_evidence(
        self,
        category: str,
        source: str,
        content: Dict[str, Any],
        signing_key: Optional[str] = None,
    ) -> str:
        self.written.append((category, source, content, signing_key))
        return f"evidence/{category}/1.json"


def complete_context(*roles: str) -> Dict[str, Any]:
    """A workspace context that holds everything ``roles`` need."""
    keys: List[str] = []
    types: List[str] = []
    for role in roles:
        requirement = requirement_for(role)
        keys += [field.name for field in requirement.fields] + list(requirement.survey_fields)
        types += list(requirement.component_types)
    return {
        "customFields": [{"apiKey": key} for key in dict.fromkeys(keys)],
        "componentTypes": [
            {"typeId": f"p{n}", "name": name, "customFields": keys}
            for n, name in enumerate(dict.fromkeys(types))
        ],
        "referenceTypes": [
            {"type": 1, "name": "contains"},
            {"type": 2, "name": "connects"},
            {"type": 41, "name": "Repository link"},
        ],
    }


def settings(**values: Any) -> EngineSettings:
    defaults: Dict[str, Any] = {
        "ardoq_workspace_id": "ws-default",
        "architecture_as_code_ardoq_workspace_id": "ws-arch",
        "github_ardoq_workspace_id": "ws-github",
        "ardoq_reference_type_contains": "contains",
        "ardoq_reference_type_connects": "connects",
        "architecture_repository_reference_type": 41,
        "hmac_salt_key": SIGNING_KEY,
    }
    return EngineSettings(**{**defaults, **values})


def find(checks: Tuple[ReadinessCheck, ...], **wanted: str) -> List[ReadinessCheck]:
    return [
        check
        for check in checks
        if all(getattr(check, key) == value for key, value in wanted.items())
    ]


class ReadinessCase(unittest.TestCase):
    def setUp(self) -> None:
        self.prod = FakeArdoq()
        self.uat = FakeArdoq()
        for server in (self.prod, self.uat):
            server.read_only = True
            for name in EXPECTED_REPORT_NAMES:
                server.add_report(name, [("name", "Name")])
        self.prod.contexts = {
            "ws-default": complete_context("default"),
            "ws-arch": complete_context("architecture", "iriusrisk", "lucidchart"),
            "ws-github": complete_context("github"),
        }
        # UAT is an organisation of its own: it knows the architecture workspace by
        # another ID, and its GitHub workspace lacks a field.
        github = complete_context("github")
        github["customFields"] = [
            entry for entry in github["customFields"] if entry["apiKey"] != "Dependabot_Open_Alerts"
        ]
        self.uat.contexts = {
            "ws-default": complete_context("default"),
            "uat-arch": complete_context("architecture", "iriusrisk", "lucidchart"),
            "ws-github": github,
        }
        self.clients: List[Tuple[int, ReadinessTransport]] = [
            (3, Client(self.uat, UAT_URL, UAT_TOKEN, {"ws-arch": "uat-arch"})),
            (4, Client(self.prod, PROD_URL, PROD_TOKEN)),
        ]


class CheckTest(ReadinessCase):
    def test_each_environment_is_checked_under_its_own_workspace_ids(self) -> None:
        result = ArdoqReadinessAuditor(settings()).check(self.clients)
        self.assertEqual(result.environments, ("production", "uat"))
        for environment in ("production", "uat"):
            workspaces = find(result.checks, environment=environment, kind=KIND_WORKSPACE)
            by_role = {check.workspace_role: check.status for check in workspaces}
            with self.subTest(environment=environment):
                self.assertEqual(by_role["architecture"], STATUS_PRESENT)
                self.assertEqual(by_role["github"], STATUS_PRESENT)
                self.assertEqual(by_role["azure"], STATUS_NOT_CONFIGURED)
        self.assertIn(("GET", "/api/v2/workspaces/uat-arch/context"), self.uat.request_log)
        self.assertNotIn(("GET", "/api/v2/workspaces/ws-arch/context"), self.uat.request_log)

    def test_a_workspace_two_roles_share_is_read_once(self) -> None:
        ArdoqReadinessAuditor(settings()).check(self.clients[1:])
        reads = [path for _, path in self.prod.request_log if path.endswith("/context")]
        self.assertEqual(len(reads), len(set(reads)))
        # The IriusRisk and Lucidchart roles use the architecture workspace's
        # default, ws-default, without settings of their own.
        self.assertEqual(
            sorted(reads),
            [
                "/api/v2/workspaces/ws-arch/context",
                "/api/v2/workspaces/ws-default/context",
                "/api/v2/workspaces/ws-github/context",
            ],
        )

    def test_a_gap_in_one_environment_is_reported_there_only(self) -> None:
        result = ArdoqReadinessAuditor(settings()).check(self.clients)
        alerts = find(result.checks, kind=KIND_FIELD, name="Dependabot_Open_Alerts")
        self.assertEqual(
            {check.environment: check.status for check in alerts},
            {"production": STATUS_PRESENT, "uat": STATUS_MISSING},
        )
        self.assertTrue(all(check.workspace_role == "github" for check in alerts))

    def test_reference_types_are_judged_against_their_settings(self) -> None:
        result = ArdoqReadinessAuditor(settings()).check(self.clients[1:])
        references = {
            check.name: check.status
            for check in find(
                result.checks, kind=KIND_REFERENCE_TYPE, workspace_role="architecture"
            )
        }
        self.assertEqual(references["repositoryLink"], STATUS_PRESENT)
        self.assertEqual(references["contains"], STATUS_PRESENT)
        self.assertEqual(references["threatLink"], STATUS_NOT_CONFIGURED)
        self.assertEqual(references["calmUses"], STATUS_MISSING)

    def test_reports_are_listed_and_judged_per_environment(self) -> None:
        self.uat.reports.clear()
        result = ArdoqReadinessAuditor(settings()).check(self.clients)
        prod = find(result.checks, environment="production", kind=KIND_REPORT)
        uat = find(result.checks, environment="uat", kind=KIND_REPORT)
        self.assertEqual({check.status for check in prod}, {STATUS_PRESENT})
        self.assertEqual({check.status for check in uat}, {STATUS_MISSING})
        self.assertEqual(len(prod), len(EXPECTED_REPORT_NAMES))

    def test_expected_report_names_may_be_replaced(self) -> None:
        replaced = settings(ardoq_expected_reports=("Runtime Drift", "Not There"))
        result = ArdoqReadinessAuditor(replaced).check(self.clients[1:])
        reports = {check.name: check.status for check in find(result.checks, kind=KIND_REPORT)}
        self.assertEqual(reports, {"Runtime Drift": STATUS_PRESENT, "Not There": STATUS_MISSING})

    def test_without_threat_intelligence_its_reference_types_are_not_checked(self) -> None:
        def keys(threat_intel: bool) -> Set[str]:
            auditor = ArdoqReadinessAuditor(settings(), threat_intel=threat_intel)
            result = auditor.check(self.clients[1:])
            return {check.name for check in find(result.checks, kind=KIND_REFERENCE_TYPE)}

        self.assertLessEqual({"affects", "targets", "uses"}, keys(True))
        self.assertFalse({"affects", "targets", "uses"} & keys(False))

    def test_the_auditor_requires_threat_intelligence_only_when_a_provider_is_set(self) -> None:
        cases: Tuple[Tuple[Dict[str, bool], Dict[str, str], bool], ...] = (
            ({}, {}, False),
            ({FF_FEATURE_THREAT_INTEL_GTI: True}, {}, False),
            ({FF_FEATURE_THREAT_INTEL_GTI: True}, {"gti_api_key": "configured"}, True),
            ({}, {"gti_api_key": "configured"}, False),
        )
        for flags, values, expected in cases:
            with self.subTest(flags=flags, values=sorted(values)):
                auditor = auditor_for(FakeFlags(**flags), settings(**values))
                self.assertIs(auditor._threat_intel, expected)

    def test_the_auditor_derives_the_servicenow_products_from_their_flags(self) -> None:
        cases: Tuple[Tuple[Dict[str, bool], Tuple[str, ...]], ...] = (
            ({}, ()),
            ({FF_FEATURE_SERVICENOW_HAM: True}, (PRODUCT_HAM,)),
            ({FF_FEATURE_SERVICENOW_SAM: True}, (PRODUCT_SAM,)),
            ({FF_FEATURE_SERVICENOW_VR: True, FF_FEATURE_SERVICENOW_HAM: True}, ("ham", "vr")),
            ({FF_FEATURE_SERVICENOW_VR: False}, ()),
            ({FF_FEATURE_SITE_ROTATION_ATTESTATION: True}, (PRODUCT_ROTATION,)),
            (
                {FF_FEATURE_SITE_ROTATION_ATTESTATION: True, FF_FEATURE_SERVICENOW_SAM: True},
                ("sam", "rotation"),
            ),
            ({FF_FEATURE_SITE_ROTATION_ATTESTATION: False}, ()),
            ({FF_FEATURE_DATA_ARCHITECTURE: True}, ("data",)),
            (
                {FF_FEATURE_DATA_ARCHITECTURE: True, FF_FEATURE_SERVICENOW_HAM: True},
                ("ham", "data"),
            ),
            ({FF_FEATURE_SERVICENOW_BUSINESS_ARCHITECTURE: True}, ("business",)),
            (
                {
                    FF_FEATURE_SERVICENOW_BUSINESS_ARCHITECTURE: True,
                    FF_FEATURE_SERVICENOW_HAM: True,
                },
                ("ham", "business"),
            ),
            # ADR 0047: Entra ID's reports and fields are wanted only with its source on.
            ({FF_CONNECTOR_ENTRA_ID: True}, ("identity",)),
            ({FF_CONNECTOR_ENTRA_ID: False}, ()),
            # ADR 0054: AWS IAM is a product of its own, beside Entra ID or without it.
            ({FF_CONNECTOR_AWS_IAM: True}, ("aws_identity",)),
            (
                {FF_CONNECTOR_AWS_IAM: True, FF_CONNECTOR_ENTRA_ID: True},
                ("identity", "aws_identity"),
            ),
            ({FF_CONNECTOR_AWS_IAM: False}, ()),
            # Network exposure is switched on the same way (ADR 0049).
            ({FF_FEATURE_NETWORK_EXPOSURE: True}, ("exposure",)),
            (
                {FF_FEATURE_NETWORK_EXPOSURE: True, FF_FEATURE_SERVICENOW_HAM: True},
                ("ham", "exposure"),
            ),
            ({FF_FEATURE_NETWORK_EXPOSURE: False}, ()),
        )
        for flags, expected in cases:
            with self.subTest(flags=flags):
                self.assertEqual(auditor_for(FakeFlags(**flags), settings())._products, expected)

    def test_a_flag_the_run_decided_on_is_not_read_again(self) -> None:
        # The design flag is read once, as the Lucidchart connector is built
        # (ADR 0065); the other products' flags are read as before.
        flags = FakeFlags(
            **{FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE: False, FF_FEATURE_SERVICENOW_HAM: True}
        )
        for on, expected in ((True, ("ham", "design")), (False, ("ham",))):
            with self.subTest(on=on):
                decided = {FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE: on}
                self.assertEqual(auditor_for(flags, settings(), decided)._products, expected)
        self.assertNotIn(FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE, flags.calls)
        self.assertIn(FF_FEATURE_SERVICENOW_HAM, flags.calls)

    def test_network_exposure_off_asks_a_tenant_for_nothing_more(self) -> None:
        # ADR 0049: the four reports, the fields and the use case are checked
        # only while the flag is on; off, the checks are the ones without it.
        def wanted_by(**flags: bool) -> Tuple[List[str], List[Tuple[str, List[str]]]]:
            products = auditor_for(FakeFlags(**flags), settings())._products
            requirements = workspace_requirements(False, products)
            fields = [(r.role, sorted(f.name for f in r.fields)) for r in requirements]
            return list(expected_report_names(products)), fields

        bare = wanted_by()
        self.assertEqual(wanted_by(**{FF_FEATURE_NETWORK_EXPOSURE: False}), bare)
        self.assertFalse(any("Internet Exposure" in name for name in bare[0]))
        self.assertFalse(any("Exposure_Role" in names for _, names in bare[1]))
        reports, fields = wanted_by(**{FF_FEATURE_NETWORK_EXPOSURE: True})
        self.assertEqual(
            [name for name in reports if name not in bare[0]],
            [
                "Internet Exposure - Azure",
                "Internet Exposure - AWS",
                "Internet Exposure - Google Cloud",
                "Internet Exposure - OCI",
            ],
        )
        changed = [
            role
            for (role, names), (_, before) in zip(fields, bare[1], strict=True)
            if names != before
        ]
        self.assertEqual(sorted(changed), ["aws", "azure", "gcp", "oci"])

    def test_rotation_adds_uc_17_and_only_what_it_owns(self) -> None:
        self.prod.contexts["ws-snow"] = complete_context("servicenow")
        configured = settings(servicenow_ardoq_workspace_id="ws-snow")
        clients = self.clients[1:]
        bare = ArdoqReadinessAuditor(configured).check(clients).checks
        self.assertNotIn("UC-17", {name for c in bare for name in c.use_cases})
        kept = ArdoqReadinessAuditor(configured, products=(PRODUCT_ROTATION,)).check(clients)
        known = {(c.workspace_role, c.kind, c.name) for c in bare if c.is_gap}
        gaps = [
            c for c in kept.checks if c.is_gap and (c.workspace_role, c.kind, c.name) not in known
        ]
        self.assertEqual({c.kind for c in gaps}, {KIND_FIELD, KIND_REPORT})
        self.assertEqual({c.use_cases for c in gaps}, {("UC-17",)})
        self.assertEqual(
            {c.name for c in gaps},
            {
                "Workload Rotation Posture",
                "Active_State",
                "Hosting_Site",
                "Hosting_Unit",
                "Active_Sites",
                "Active_Hosts",
                "Last_Rotation_At",
                "Rotation_Compliance_Status",
                "Days_Since_Last_Rotation",
            },
        )
        # No survey answer is looked for, and every earlier check keeps its status:
        # it serves UC-17 as well at most.
        self.assertNotIn("DR_Plan_Verified", {c.name for c in gaps})
        before = {(c.workspace_role, c.kind, c.name): c for c in bare}
        after = {(c.workspace_role, c.kind, c.name): c for c in kept.checks}
        for key, check in before.items():
            self.assertEqual(after[key].status, check.status)
            self.assertLessEqual(set(after[key].use_cases) - set(check.use_cases), {"UC-17"})

    def test_a_product_adds_its_checks_and_with_none_on_the_checks_are_unchanged(self) -> None:
        # The ServiceNow workspace holds what it needed before the products.
        self.prod.contexts["ws-snow"] = complete_context("servicenow")
        configured = settings(servicenow_ardoq_workspace_id="ws-snow")
        clients = self.clients[1:]

        def checks(*products: str) -> Tuple[ReadinessCheck, ...]:
            return ArdoqReadinessAuditor(configured, products=products).check(clients).checks

        bare = ArdoqReadinessAuditor(configured).check(clients).checks
        self.assertEqual(bare, checks())
        self.assertFalse({"UC-15", "UC-16"} & {name for c in bare for name in c.use_cases})
        with_vr = checks(PRODUCT_VR)
        known = {(c.workspace_role, c.kind, c.name) for c in bare if c.is_gap}
        gaps = [c for c in with_vr if c.is_gap and (c.workspace_role, c.kind, c.name) not in known]
        self.assertEqual({c.kind for c in gaps}, {KIND_FIELD, KIND_REPORT})
        self.assertEqual({c.use_cases for c in gaps}, {("UC-16",)})
        self.assertIn("Vulnerability Response Posture", {c.name for c in gaps})
        self.assertIn("VR_Exposure_Posture", {c.name for c in gaps})
        # Nothing of HAM or SAM is looked for with VR alone.
        names = {check.name for check in with_vr}
        self.assertFalse(names & {"Serial_Number", "Hardware Asset", "IT Asset Lifecycle"})
        # Every check made without the product is made with it, under more use cases
        # at most.
        before = {(c.workspace_role, c.kind, c.name): c for c in bare}
        for check in with_vr:
            earlier = before.get((check.workspace_role, check.kind, check.name))
            if earlier is not None:
                self.assertEqual(earlier.status, check.status)
                self.assertLessEqual(set(earlier.use_cases), set(check.use_cases))
        self.assertLessEqual(set(before), {(c.workspace_role, c.kind, c.name) for c in with_vr})

    def test_only_get_requests_are_sent(self) -> None:
        ArdoqReadinessAuditor(settings()).check(self.clients)
        log = self.prod.request_log + self.uat.request_log
        self.assertTrue(log)
        self.assertEqual({method for method, _ in log}, {"GET"})

    def test_the_fake_refuses_anything_but_a_read(self) -> None:
        client = Client(self.prod, PROD_URL, PROD_TOKEN)
        answer = client.session.post(
            f"{PROD_URL}/api/v2/batch", headers=client.headers, json={}, timeout=5
        )
        self.assertEqual(answer.status_code, 405)


class UnreachableTest(ReadinessCase):
    def test_an_unreachable_environment_is_recorded_and_the_others_are_checked(self) -> None:
        down = MagicMock()
        down.base_url = UAT_URL
        down.headers = {"Authorization": f"Bearer {UAT_TOKEN}"}
        down.session.get.side_effect = requests.ConnectionError(f"refused {UAT_TOKEN}")
        down.resolve_workspace.side_effect = same_id
        with self.assertLogs("ardoq_sync.sync.ardoq_readiness", "WARNING") as logs:
            result = ArdoqReadinessAuditor(settings()).check([(3, down), self.clients[1]])
        uat = find(result.checks, environment="uat")
        self.assertEqual(
            {check.status for check in uat}, {STATUS_UNREACHABLE, STATUS_NOT_CONFIGURED}
        )
        self.assertTrue(find(result.checks, environment="production", status=STATUS_PRESENT))
        self.assertNotIn(UAT_TOKEN, json.dumps([check.as_dict() for check in result.checks]))
        self.assertNotIn(UAT_TOKEN, "\n".join(logs.output))

    def test_after_a_failed_request_nothing_more_is_sent_to_that_environment(self) -> None:
        down = MagicMock()
        down.base_url = UAT_URL
        down.headers = {}
        down.session.get.side_effect = requests.ConnectTimeout("timed out")
        down.resolve_workspace.side_effect = same_id
        with self.assertLogs("ardoq_sync.sync.ardoq_readiness", "WARNING"):
            result = ArdoqReadinessAuditor(settings()).check([(3, down)])
        # One context request, not one per workspace and another for the reports.
        self.assertEqual(down.session.get.call_count, 1)
        unreachable = find(result.checks, status=STATUS_UNREACHABLE)
        self.assertEqual(
            [check.message for check in unreachable[:2]],
            [
                "The workspace could not be read: the request failed.",
                f"The workspace could not be read: {STOPPED_AFTER_FAILURE}.",
            ],
        )
        reports = find(result.checks, kind=KIND_REPORT)
        self.assertEqual({check.status for check in reports}, {STATUS_UNREACHABLE})
        self.assertTrue(all(STOPPED_AFTER_FAILURE in check.message for check in reports))

    def test_past_the_deadline_nothing_more_is_requested(self) -> None:
        # The deadline is set at 0; the first read is at 200, the next at 400.
        ticks = iter(range(0, 100_000, 200))
        auditor = ArdoqReadinessAuditor(settings(), clock=lambda: float(next(ticks)))
        self.assertLess(200, CHECK_DEADLINE_SECONDS)
        self.assertGreater(400, CHECK_DEADLINE_SECONDS)
        result = auditor.check(self.clients[1:])
        reads = [path for _, path in self.prod.request_log]
        self.assertEqual(reads, ["/api/v2/workspaces/ws-default/context"])
        late = [check for check in result.checks if STOPPED_AT_DEADLINE in check.message]
        self.assertTrue(late)
        self.assertEqual({check.status for check in late}, {STATUS_UNREACHABLE})
        self.assertTrue(find(result.checks, kind=KIND_REPORT, status=STATUS_UNREACHABLE))

    def test_a_report_list_stops_at_the_deadline_between_its_pages(self) -> None:
        self.prod.report_page_size = 1

        def listed() -> bool:
            return any(path.startswith("/api/v2/reports") for _, path in self.prod.request_log)

        # The deadline passes once the first page of the report list was asked for.
        auditor = ArdoqReadinessAuditor(settings(), clock=lambda: 1e9 if listed() else 0.0)
        result = auditor.check(self.clients[1:])
        pages = [path for _, path in self.prod.request_log if path.startswith("/api/v2/reports")]
        self.assertEqual(len(pages), 1)
        reports = find(result.checks, kind=KIND_REPORT)
        self.assertEqual(len(reports), len(EXPECTED_REPORT_NAMES))
        self.assertEqual({check.status for check in reports}, {STATUS_UNREACHABLE})
        self.assertTrue(all(STOPPED_AT_DEADLINE in check.message for check in reports))

    def test_one_environment_s_unexpected_failure_leaves_the_others_checked(self) -> None:
        broken = MagicMock()
        broken.base_url = UAT_URL
        broken.headers = {}
        broken.resolve_workspace.side_effect = RuntimeError(f"boom {UAT_TOKEN}")
        with self.assertLogs("ardoq_sync.sync.ardoq_readiness", "ERROR") as logs:
            result = ArdoqReadinessAuditor(settings()).check([(3, broken), self.clients[1]])
        uat = find(result.checks, environment="uat")
        self.assertEqual(
            {check.status for check in uat}, {STATUS_UNREACHABLE, STATUS_NOT_CONFIGURED}
        )
        self.assertTrue(
            all(STOPPED_ON_ERROR in c.message for c in uat if c.status == STATUS_UNREACHABLE)
        )
        self.assertTrue(find(result.checks, environment="production", status=STATUS_PRESENT))
        self.assertNotIn(UAT_TOKEN, "\n".join(logs.output))

    def test_the_environments_are_read_at_the_same_time(self) -> None:
        # Each environment's first read waits for the other's: read one after the
        # other, the barrier would break and both would be unreachable.
        both = threading.Barrier(2, timeout=5)
        clients: List[Tuple[int, ReadinessTransport]] = []
        for priority, (server, url) in ((4, (self.prod, PROD_URL)), (3, (self.uat, UAT_URL))):
            client = Client(server, url, PROD_TOKEN)
            real_get = client.session.get

            def waiting_get(*args: Any, _get: Any = real_get, **kwargs: Any) -> Any:
                both.wait()
                return _get(*args, **kwargs)

            client.session.get = waiting_get  # type: ignore[method-assign]
            clients.append((priority, client))
        result = ArdoqReadinessAuditor(settings()).check(clients)
        self.assertEqual(result.environments, ("production", "uat"))
        self.assertTrue(find(result.checks, environment="uat", status=STATUS_PRESENT))
        self.assertTrue(find(result.checks, environment="production", status=STATUS_PRESENT))

    def test_a_workspace_that_answers_an_error_is_unreachable(self) -> None:
        del self.prod.contexts["ws-github"]
        result = ArdoqReadinessAuditor(settings()).check(self.clients[1:])
        github = find(result.checks, workspace_role="github")
        self.assertEqual([check.status for check in github], [STATUS_UNREACHABLE])
        self.assertIn("status 404", github[0].message)

    def test_a_body_that_is_not_json_is_unreachable(self) -> None:
        client = MagicMock()
        client.base_url = PROD_URL
        client.headers = {}
        answer = MagicMock(status_code=200)
        answer.json.side_effect = ValueError("not json")
        client.session.get.return_value = answer
        client.resolve_workspace.side_effect = same_id
        result = ArdoqReadinessAuditor(settings()).check([(4, client)])
        default = find(result.checks, workspace_role="default")
        self.assertEqual(default[0].status, STATUS_UNREACHABLE)
        self.assertIn("not JSON", default[0].message)
        self.assertEqual(
            {check.status for check in find(result.checks, kind=KIND_REPORT)},
            {STATUS_UNREACHABLE},
        )

    def test_a_workspace_id_that_is_no_path_segment_is_not_requested(self) -> None:
        result = ArdoqReadinessAuditor(settings(github_ardoq_workspace_id="..")).check(
            self.clients[1:]
        )
        github = find(result.checks, workspace_role="github")
        self.assertEqual(github[0].status, STATUS_UNREACHABLE)
        self.assertFalse(any("/../" in path for _, path in self.prod.request_log))

    def test_no_environment_gives_an_empty_result(self) -> None:
        result = ArdoqReadinessAuditor(settings()).check([])
        self.assertEqual((result.checks, result.environments), ((), ()))
        self.assertEqual(sum(result.summary.values()), 0)


class EvidenceTest(ReadinessCase):
    def test_the_envelope_is_signed_and_holds_no_credential_or_url(self) -> None:
        store = Store()
        result = ArdoqReadinessAuditor(settings()).run(self.clients, store, "run-1")
        self.assertEqual(result.evidence, f"evidence/{EVIDENCE_CATEGORY}/1.json")
        [(category, source, content, key)] = store.written
        self.assertEqual((category, source, key), (EVIDENCE_CATEGORY, EVIDENCE_SOURCE, SIGNING_KEY))
        self.assertEqual(
            sorted(content),
            [
                "blueprintVersion",
                "checks",
                "environments",
                "generatedAt",
                "runId",
                "summary",
            ],
        )
        self.assertEqual(content["runId"], "run-1")
        self.assertEqual(len(content["checks"]), len(result.checks))
        self.assertEqual(sum(content["summary"].values()), len(result.checks))
        text = json.dumps(content)
        for secret in (PROD_TOKEN, UAT_TOKEN, SIGNING_KEY, "Bearer", PROD_URL, UAT_URL):
            self.assertNotIn(secret, text)

    def test_with_no_environment_reachable_the_envelope_is_still_written(self) -> None:
        down: List[Tuple[int, ReadinessTransport]] = []
        for priority, url, token in ((3, UAT_URL, UAT_TOKEN), (4, PROD_URL, PROD_TOKEN)):
            client = MagicMock()
            client.base_url = url
            client.headers = {"Authorization": f"Bearer {token}"}
            client.session.get.side_effect = requests.ConnectionError(f"refused {token}")
            client.resolve_workspace.side_effect = same_id
            down.append((priority, client))
        store = Store()
        result = ArdoqReadinessAuditor(settings()).run(down, store, "run-down")
        [(category, _, content, key)] = store.written
        self.assertEqual((category, key), (EVIDENCE_CATEGORY, SIGNING_KEY))
        self.assertEqual(content["environments"], ["production", "uat"])
        statuses = {check["status"] for check in content["checks"]}
        self.assertEqual(statuses, {STATUS_UNREACHABLE, STATUS_NOT_CONFIGURED})
        for environment in ("production", "uat"):
            for kind in (KIND_WORKSPACE, KIND_REPORT):
                with self.subTest(environment=environment, kind=kind):
                    self.assertTrue(
                        find(
                            result.checks,
                            environment=environment,
                            kind=kind,
                            status=STATUS_UNREACHABLE,
                        )
                    )
        self.assertEqual(content["summary"][STATUS_PRESENT], 0)
        self.assertEqual(sum(content["summary"].values()), len(content["checks"]))
        self.assertNotIn(PROD_TOKEN, json.dumps(content))
        self.assertNotIn(UAT_TOKEN, json.dumps(content))

    def test_the_run_is_audited_with_its_counts(self) -> None:
        with patch.object(ardoq_readiness, "AuditLogger") as audit:
            ArdoqReadinessAuditor(settings()).run(self.clients, Store(), "run-2")
        event, details = (
            audit.return_value.log.call_args.args[0],
            audit.return_value.log.call_args.kwargs,
        )
        self.assertEqual(event, "ardoq.readiness.completed")
        self.assertEqual(details["environments"], "production,uat")
        self.assertGreater(details["gaps"], 0)


class AfterSyncTest(ReadinessCase):
    def multi(self) -> MagicMock:
        source = MagicMock()
        source.environments.return_value = [
            MagicMock(priority=priority, client=client) for priority, client in self.clients
        ]
        return source

    def test_with_the_flag_off_no_request_is_sent(self) -> None:
        store = Store()
        result = audit_after_sync(FakeFlags(), settings(), self.multi(), store, "run-3")
        self.assertIsNone(result)
        self.assertEqual(self.prod.request_log + self.uat.request_log, [])
        self.assertEqual(store.written, [])

    def test_with_the_flag_on_the_envelope_is_written(self) -> None:
        store = Store()
        flags = FakeFlags(**{FF_FEATURE_ARDOQ_READINESS_AUDIT: True})
        result = audit_after_sync(flags, settings(), self.multi(), store, "run-4")
        assert result is not None
        self.assertEqual(len(store.written), 1)
        self.assertEqual(result.environments, ("production", "uat"))

    def test_a_failure_is_audited_and_swallowed(self) -> None:
        source = MagicMock()
        source.environments.side_effect = RuntimeError(f"boom {PROD_TOKEN}")
        flags = FakeFlags(**{FF_FEATURE_ARDOQ_READINESS_AUDIT: True})
        with (
            patch.object(ardoq_readiness, "AuditLogger") as audit,
            self.assertLogs("ardoq_sync.sync.ardoq_readiness", "WARNING") as logs,
        ):
            result = audit_after_sync(flags, settings(), source, Store(), "run-5")
        self.assertNotIn(PROD_TOKEN, "\n".join(logs.output))
        self.assertIsNone(result)
        audit.return_value.log.assert_called_once_with(
            "ardoq.readiness.failed", run_id="run-5", error="RuntimeError"
        )

    def test_a_flag_that_cannot_be_evaluated_does_not_fail_the_sync(self) -> None:
        flags = MagicMock()
        flags.is_enabled.side_effect = ConfigurationError("the flag client is closed")
        with (
            patch.object(ardoq_readiness, "AuditLogger") as audit,
            self.assertLogs("ardoq_sync.sync.ardoq_readiness", "WARNING"),
        ):
            result = audit_after_sync(flags, settings(), self.multi(), Store(), "run-6")
        self.assertIsNone(result)
        self.assertEqual(self.prod.request_log + self.uat.request_log, [])
        audit.return_value.log.assert_called_once_with(
            "ardoq.readiness.failed", run_id="run-6", error="ConfigurationError"
        )

    def test_the_sync_hands_its_own_flags_settings_clients_and_store_over(self) -> None:
        state = MagicMock()
        with patch.object(manager_handoff, "audit_after_sync") as audit:
            SyncHandoffPublisher(state).record_ardoq_readiness()
        audit.assert_called_once_with(
            state.flags,
            state.settings,
            state.ardoq,
            state.store,
            state.run_id,
            state.decided_flags,
        )

    def test_a_sync_whose_check_fails_still_finishes(self) -> None:
        state = MagicMock()
        state.flags = FakeFlags(**{FF_FEATURE_ARDOQ_READINESS_AUDIT: True})
        state.settings = settings()
        state.ardoq.environments.side_effect = requests.ConnectionError("down")
        with self.assertLogs("ardoq_sync.sync.ardoq_readiness", "WARNING"):
            SyncHandoffPublisher(state).record_ardoq_readiness()
        state.store.write_evidence.assert_not_called()

    def test_the_check_runs_after_the_data_quality_evidence(self) -> None:
        source = inspect.getsource(SyncManager._run)
        self.assertLess(
            source.index("record_data_quality_evidence()"),
            source.index("record_ardoq_readiness()"),
        )


class InTheRunTest(ConfigSandbox):
    """A whole sync with the check off, and on while every Ardoq environment fails:
    the same sources, the same outcome, and the envelope before the read model."""

    def run_sync(self, enabled: bool) -> Tuple[SyncManager, List[str], Dict[str, Any]]:
        Config.ARDOQ_WORKSPACE_ID = "ws-default"
        flags = FakeFlags(
            **{FF_FEATURE_ARDOQ_READINESS_AUDIT: enabled, FF_FEATURE_MODEL_ALIGNER: False}
        )
        tree = TreeStub([make_node("az#rg", "rg", depth=0, source="Azure")], name="Azure")
        mgr = bare_manager([tree], flags)
        mgr.state.read_model = MagicMock()
        order: List[str] = []
        seen: Dict[str, Any] = {}
        down = MagicMock()
        down.base_url = PROD_URL
        down.headers = {}
        down.session.get.side_effect = requests.ConnectionError("refused")
        down.resolve_workspace.side_effect = same_id

        def environments() -> List[Any]:
            seen["trees"] = dict(mgr.state.pushed_trees)
            seen["index"] = mgr.state.runtime_index.providers
            return [MagicMock(priority=4, client=down)]

        def write_evidence(category: str, *_: object, **__: object) -> str:
            order.append(category)
            return f"evidence/{category}/1.json"

        def publish_evidence() -> None:
            order.append("read model")

        calls_of(mgr.state.ardoq).environments.side_effect = environments
        as_mock(mgr.state.store.write_evidence).side_effect = write_evidence
        as_mock(mgr.state.read_model.publish_evidence).side_effect = publish_evidence
        with self.assertNoLogs("ardoq_sync.sync.ardoq_readiness", "ERROR"):
            logging.disable(logging.WARNING)
            self.addCleanup(logging.disable, logging.NOTSET)
            mgr.run()
        return mgr, order, seen

    def test_the_check_changes_nothing_the_sync_reports(self) -> None:
        off, off_order, _ = self.run_sync(False)
        on, on_order, seen = self.run_sync(True)
        self.assertEqual(on.state.failed_sources, off.state.failed_sources)
        self.assertEqual(len(as_mock(on.state.ardoq.push_model_tree).call_args_list), 1)
        self.assertEqual(on.state.push_failures, off.state.push_failures)
        completed = [call.args[0] for call in as_mock(on.state.audit.log).call_args_list]
        self.assertIn("run.complete", completed)
        self.assertNotIn(EVIDENCE_CATEGORY, off_order)
        self.assertLess(on_order.index(EVIDENCE_CATEGORY), on_order.index("read model"))
        # The trees were let go before the check, which may wait on an environment.
        self.assertEqual((seen["trees"], seen["index"]), ({}, frozenset()))


class HeaderRecordingAdapter(FakeArdoqAdapter):
    """The fake Ardoq, keeping the headers of every request it answers."""

    def __init__(self, server: FakeArdoq) -> None:
        super().__init__(server)
        self.headers: List[Dict[str, str]] = []

    def send(self, request: requests.PreparedRequest, *args: Any, **kwargs: Any) -> Any:
        self.headers.append({key: str(value) for key, value in request.headers.items()})
        return super().send(request, *args, **kwargs)


class RealClientTest(ReadinessCase):
    """The check through the engine's own multi-environment client, not a stand-in:
    a renamed client attribute fails here."""

    def test_the_engine_s_clients_are_checked_under_their_own_routes(self) -> None:
        engine = settings(
            ardoq_environments={
                4: {"url": PROD_URL, "token": PROD_TOKEN, "org_label": "acme"},
                3: {"url": UAT_URL, "token": UAT_TOKEN, "org_label": "acme-uat"},
            },
            ardoq_workspace_routes={3: {"ws-arch": "uat-arch"}},
        )
        multi = ArdoqMultiClient(FakeFlags(), settings=engine)
        self.addCleanup(multi.close)
        adapters: Dict[str, HeaderRecordingAdapter] = {}
        for environment in multi.environments():
            server = self.prod if environment.priority == 4 else self.uat
            adapter = HeaderRecordingAdapter(server)
            environment.client.session.mount(environment.client.base_url, adapter)
            adapters[environment.label] = adapter
        store = Store()
        result = ArdoqReadinessAuditor(engine).run(environment_clients(multi), store, "run-7")
        self.assertEqual(result.environments, ("production", "uat"))
        self.assertIn(("GET", "/api/v2/workspaces/uat-arch/context"), self.uat.request_log)
        self.assertNotIn(("GET", "/api/v2/workspaces/ws-arch/context"), self.uat.request_log)
        self.assertEqual(
            {method for method, _ in self.prod.request_log + self.uat.request_log}, {"GET"}
        )
        self.assertEqual({h["X-org"] for h in adapters["PROD"].headers}, {"acme"})
        self.assertEqual({h["X-org"] for h in adapters["UAT"].headers}, {"acme-uat"})
        self.assertEqual(len(store.written), 1)


class SettingsTest(unittest.TestCase):
    def test_every_reference_type_key_has_a_setting(self) -> None:
        keys = {
            entry.key
            # With every product on: a product's link type is needed only with it.
            for requirement in workspace_requirements(products=SERVICENOW_PRODUCTS)
            for entry in requirement.reference_types
        }
        self.assertEqual(set(REFERENCE_TYPE_SETTINGS), keys)
        fields = set(EngineSettings.__dataclass_fields__)
        self.assertTrue(set(REFERENCE_TYPE_SETTINGS.values()) <= fields)

    def test_every_role_reads_its_own_workspace_setting(self) -> None:
        ids = configured_workspaces(settings())
        self.assertEqual(len(ids), 22)
        self.assertEqual(ids["default"], "ws-default")
        self.assertEqual(ids["architecture"], "ws-arch")
        self.assertIsNone(ids["azure"])

    def test_only_configured_reference_types_are_listed(self) -> None:
        configured = configured_reference_types(settings())
        self.assertEqual(configured["repositoryLink"], 41)
        self.assertNotIn("threatLink", configured)
        self.assertNotIn("conformsTo", configured)

    def test_environment_names_follow_the_priorities(self) -> None:
        self.assertEqual(
            [environment_name(p) for p in (4, 3, 2, 1, 9)],
            ["production", "uat", "qa", "development", "env-9"],
        )

    def test_an_environment_label_of_the_api_names_the_same_environment(self) -> None:
        for priority in (4, 3, 2, 1, 7):
            with self.subTest(priority=priority):
                self.assertEqual(
                    environment_named(environment_label(priority)), environment_name(priority)
                )
        self.assertEqual(environment_named("uat"), "uat")
        self.assertEqual(environment_named("ENV-x"), "ENV-x")

    def test_environment_clients_lists_each_priority_and_client(self) -> None:
        client = object()
        source = MagicMock()
        source.environments.return_value = [MagicMock(priority=4, client=client)]
        self.assertEqual(environment_clients(source), [(4, client)])


if __name__ == "__main__":
    unittest.main()
