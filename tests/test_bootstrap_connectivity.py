"""scripts/bootstrap_platform.py --verify-connectivity, and each environment's own
workspace IDs: their named values, cross-field checks and connectivity."""

import copy
import unittest
import urllib.error
from email.message import Message
from typing import Any, Dict

from test_bootstrap_platform import (
    EVERY_TYPE,
    FAKE_TOKEN,
    BootstrapCase,
    FakeOpener,
    artefacts,
    bootstrap,
    context_response,
    example,
    field_specs,
    tree,
)


class TestConnectivity(BootstrapCase):
    ENVIRON = {f"ARDOQ_API_TOKEN_{p}": FAKE_TOKEN for p in (1, 2, 3, 4)}

    def test_each_environment_is_checked_against_the_workspace_context(self):
        opener = FakeOpener()
        lines = bootstrap.verify_connectivity(self.validated(), self.ENVIRON, opener)
        # Four environments; default, architecture, IriusRisk, ServiceNow, GitHub,
        # HCP Terraform, Kubernetes, identity and design workspaces each.
        self.assertEqual(len(lines), 36)
        request, timeout = opener.requests[0]
        self.assertEqual(
            request.full_url,
            "https://acme.ardoq.com/api/v2/workspaces/a1b2c3d4e5f6a7b8c9d0e1f2/context",
        )
        self.assertEqual(request.get_method(), "GET")
        self.assertEqual(request.get_header("Authorization"), f"Bearer {FAKE_TOKEN}")
        self.assertEqual(request.get_header("X-org"), "acme")
        self.assertEqual(timeout, artefacts.HTTP_TIMEOUT_SECONDS)

    def test_one_workspace_is_checked_for_every_type_when_there_is_no_architecture_workspace(self):
        document = example()
        del document["ardoq"]["workspaces"]["architecture"]
        del document["ardoq"]["workspaces"]["iriusrisk"]
        del document["ardoq"]["workspaces"]["servicenow"]
        del document["threatIntel"]
        del document["ardoq"]["referenceTypes"]["terraformManagedLink"]
        del document["ardoq"]["referenceTypes"]["kubernetesCloudLink"]
        del document["ardoq"]["referenceTypes"]["awsIamResourceLink"]
        del document["ardoq"]["referenceTypes"]["gcpIdentityResourceLink"]
        del document["ardoq"]["referenceTypes"]["ociIdentityResourceLink"]
        del document["ardoq"]["referenceTypes"]["designRunningLink"]
        for name in ("uat", "qa", "development"):
            del document["ardoq"]["environments"][name]
        opener = FakeOpener(context_response(EVERY_TYPE[:2]))
        with self.assertRaises(bootstrap.ConnectivityError) as caught:
            bootstrap.verify_connectivity(self.validated(document), self.ENVIRON, opener)
        self.assertIn("conformsTo=ConformsTo", str(caught.exception))
        self.assertIn("threatEngineLink=9", str(caught.exception))
        self.assertEqual(len(opener.requests), 1)

    def test_a_missing_reference_type_fails_the_run_before_any_write(self):
        opener = FakeOpener(context_response([t for t in EVERY_TYPE if t["type"] != 7]))
        code = self.run_config(
            example(), "--verify-connectivity", environ=self.ENVIRON, opener=opener
        )
        self.assertEqual(code, 1)
        self.assertIn("lacks reference types repositoryLink=7", self.err.getvalue())
        self.assertEqual(tree(self.root), [])

    def test_threat_engine_links_are_checked_in_the_iriusrisk_workspace(self):
        iriusrisk = example()["ardoq"]["workspaces"]["iriusrisk"]
        opener = FakeOpener(context_response([t for t in EVERY_TYPE if t["type"] != 9]))
        with self.assertRaises(bootstrap.ConnectivityError) as caught:
            bootstrap.verify_connectivity(self.validated(), self.ENVIRON, opener)
        failures = str(caught.exception).splitlines()
        self.assertEqual(len(failures), 4)
        for line in failures:
            self.assertIn(f"workspace {iriusrisk} lacks reference types threatEngineLink=9", line)
        checked = {request.full_url for request, _ in opener.requests}
        self.assertIn(f"https://acme.ardoq.com/api/v2/workspaces/{iriusrisk}/context", checked)

    def test_without_its_own_workspace_threat_engine_links_are_checked_in_the_default(self):
        document = example()
        del document["ardoq"]["workspaces"]["iriusrisk"]
        default = document["ardoq"]["workspaces"]["default"]
        opener = FakeOpener(context_response([t for t in EVERY_TYPE if t["type"] != 9]))
        with self.assertRaises(bootstrap.ConnectivityError) as caught:
            bootstrap.verify_connectivity(self.validated(document), self.ENVIRON, opener)
        self.assertIn(
            f"production: workspace {default} lacks reference types threatEngineLink=9",
            str(caught.exception),
        )
        # Default, architecture, ServiceNow, GitHub, HCP Terraform, Kubernetes,
        # identity and design in each of the four environments.
        self.assertEqual(len(opener.requests), 32)

    def test_without_a_threat_engine_type_the_iriusrisk_workspace_is_not_read(self):
        document = example()
        del document["ardoq"]["referenceTypes"]["threatEngineLink"]
        iriusrisk = document["ardoq"]["workspaces"]["iriusrisk"]
        opener = FakeOpener()
        lines = bootstrap.verify_connectivity(self.validated(document), self.ENVIRON, opener)
        self.assertEqual(len(lines), 32)
        self.assertFalse(any(iriusrisk in request.full_url for request, _ in opener.requests))

    def test_threat_intel_links_are_checked_in_each_workspace_threat_intel_reaches(self):
        workspaces = example()["ardoq"]["workspaces"]
        opener = FakeOpener(context_response([t for t in EVERY_TYPE if t["type"] != 4]))
        with self.assertRaises(bootstrap.ConnectivityError) as caught:
            bootstrap.verify_connectivity(self.validated(), self.ENVIRON, opener)
        production = [line for line in str(caught.exception).splitlines() if "production:" in line]
        for role in ("architecture", "github", "servicenow"):
            with self.subTest(role=role):
                self.assertTrue(
                    any(
                        f"workspace {workspaces[role]} lacks reference types affects=Affects"
                        in line
                        for line in production
                    )
                )
        self.assertFalse(any(workspaces["default"] in line for line in production))

    def test_without_threat_intel_the_github_workspace_is_not_read(self):
        document = example()
        del document["threatIntel"]
        github = document["ardoq"]["workspaces"]["github"]
        opener = FakeOpener()
        lines = bootstrap.verify_connectivity(self.validated(document), self.ENVIRON, opener)
        self.assertEqual(len(lines), 32)
        self.assertFalse(any(github in request.full_url for request, _ in opener.requests))

    def test_servicenow_link_types_are_checked_in_the_servicenow_workspace(self):
        servicenow = example()["ardoq"]["workspaces"]["servicenow"]
        opener = FakeOpener(context_response([t for t in EVERY_TYPE if t["type"] != 12]))
        with self.assertRaises(bootstrap.ConnectivityError) as caught:
            bootstrap.verify_connectivity(self.validated(), self.ENVIRON, opener)
        failures = str(caught.exception).splitlines()
        self.assertEqual(len(failures), 4)
        for line in failures:
            self.assertIn(
                f"workspace {servicenow} lacks reference types servicenowDogTagAppLink=12", line
            )

    def test_a_missing_token_names_the_variable_to_set(self):
        with self.assertRaisesRegex(bootstrap.ConnectivityError, "set ARDOQ_API_TOKEN_4"):
            bootstrap.verify_connectivity(self.validated(), {}, FakeOpener())

    def test_transport_and_payload_failures_are_reported_without_the_token(self):
        refused = urllib.error.HTTPError("u", 401, "no", Message(), None)
        # HTTPError holds a body stream of its own, even without one given.
        self.addCleanup(refused.close)
        cases = (
            (FakeOpener(error=refused), "HTTP 401"),
            (FakeOpener(error=urllib.error.URLError("timed out")), "timed out"),
            (FakeOpener(b"<html>"), "not JSON"),
            (FakeOpener(b'{"referenceTypes": {}}'), "no referenceTypes"),
            (FakeOpener(b" " * (artefacts.MAX_RESPONSE_BYTES + 1)), "larger than expected"),
        )
        for opener, message in cases:
            with self.subTest(message=message):
                with self.assertRaises(bootstrap.ConnectivityError) as caught:
                    bootstrap.verify_connectivity(self.validated(), self.ENVIRON, opener)
                self.assertIn(message, str(caught.exception))
                self.assertNotIn(FAKE_TOKEN, str(caught.exception))

    def test_numeric_reference_types_match_by_id(self):
        document = copy.deepcopy(example())
        document["ardoq"]["referenceTypes"]["contains"] = 1
        bootstrap.verify_connectivity(self.validated(document), self.ENVIRON, FakeOpener())

    def test_redirects_are_refused_so_the_token_stays_with_the_validated_host(self):
        handler = artefacts._RefuseRedirects()
        self.assertIsNone(
            handler.redirect_request(None, None, 302, "Found", {}, "https://evil.example.com")
        )


class TestEnvironmentWorkspaces(BootstrapCase):
    """An environment that is its own Ardoq organisation gives its own workspace IDs."""

    ENVIRON = TestConnectivity.ENVIRON

    def with_uat(self, **workspaces: str) -> Dict[str, Any]:
        document = example()
        document["ardoq"]["environments"]["uat"]["workspaces"] = workspaces
        return document

    def problems(self, document: Dict[str, Any]) -> str:
        with self.assertRaises(bootstrap.ParameterError) as caught:
            self.validated(document)
        return str(caught.exception)

    def test_each_override_becomes_the_named_value_of_its_priority(self) -> None:
        entries = {name: value for name, value, _ in bootstrap.named_values(self.validated())}
        uat = example()["ardoq"]["environments"]["uat"]["workspaces"]
        self.assertEqual(entries["ARDOQ_WORKSPACE_ID_3"], uat["default"])
        self.assertEqual(entries["ARCHITECTURE_AS_CODE_ARDOQ_WORKSPACE_ID_3"], uat["architecture"])
        self.assertNotIn("ARDOQ_WORKSPACE_ID_4", entries)
        self.assertNotIn("AZURE_ARDOQ_WORKSPACE_ID_3", entries)

    def test_every_workspace_has_an_override_field_in_every_environment(self) -> None:
        paths = {field.path for field in bootstrap.FIELDS}
        for name in bootstrap.ENVIRONMENT_PRIORITIES:
            for key, _, _ in field_specs.WORKSPACES:
                with self.subTest(environment=name, workspace=key):
                    self.assertIn(("ardoq", "environments", name, "workspaces", key), paths)

    def test_an_override_needs_the_workspace_it_overrides(self) -> None:
        document = self.with_uat(collibra="5c6d7e8f9a0b1c2d3e4f5a6b")
        del document["ardoq"]["workspaces"]["collibra"]
        self.assertIn("uat.workspaces.collibra is set but", self.problems(document))

    def test_an_override_may_not_be_another_workspace_s_id(self) -> None:
        aws = example()["ardoq"]["workspaces"]["aws"]
        self.assertIn("another workspace", self.problems(self.with_uat(azure=aws)))

    def test_two_workspaces_may_not_share_an_id_in_one_environment(self) -> None:
        document = self.with_uat(
            default="6d7e8f9a0b1c2d3e4f5a6b7c", azure="6d7e8f9a0b1c2d3e4f5a6b7c"
        )
        self.assertIn("two workspaces one ID", self.problems(document))

    def test_one_workspace_may_not_get_two_ids_in_one_environment(self) -> None:
        document = self.with_uat(default="7e8f9a0b1c2d3e4f5a6b7c8d", ace="8f9a0b1c2d3e4f5a6b7c8d9e")
        document["ardoq"]["workspaces"]["ace"] = document["ardoq"]["workspaces"]["default"]
        self.assertIn("two different IDs", self.problems(document))

    def test_an_unknown_workspace_key_is_refused(self) -> None:
        self.assertIn("Unknown parameter", self.problems(self.with_uat(mainframe="ws")))

    def test_connectivity_checks_each_environment_under_its_own_ids(self) -> None:
        opener = FakeOpener()
        bootstrap.verify_connectivity(self.validated(), self.ENVIRON, opener)
        uat = example()["ardoq"]["environments"]["uat"]["workspaces"]
        checked = [request.full_url for request, _ in opener.requests]
        self.assertIn(
            f"https://acme-uat.ardoq.com/api/v2/workspaces/{uat['default']}/context", checked
        )
        self.assertIn(
            f"https://acme-uat.ardoq.com/api/v2/workspaces/{uat['architecture']}/context", checked
        )
        default = example()["ardoq"]["workspaces"]["default"]
        self.assertIn(f"https://acme-qa.ardoq.com/api/v2/workspaces/{default}/context", checked)


if __name__ == "__main__":
    unittest.main()
