"""Enforces the API design rules in docs/api/README.md against docs/api/openapi.yaml.

Also checks that the FastAPI implementation and the contract agree.
"""

import re
import unittest
import uuid
from pathlib import Path
from typing import Any, Dict, Iterator, Tuple

import yaml
from _api_support import ADMIN, INTEL, OPERATE, READ, ApiTestCase, auth
from fastapi.routing import APIRoute
from openapi_spec_validator import validate

from ardoq_sync.api.app import OPTIONAL_ROUTERS, ROUTERS
from ardoq_sync.api.core.idempotency import POLICY_READ_ONLY, POLICY_REQUIRED, UNSAFE_METHODS
from ardoq_sync.api.core.jobs import JobStatus
from ardoq_sync.api.core.querying import OPS_BY_TYPE, ResourceQuerySpec
from ardoq_sync.api.service.ardoq_readiness import READINESS_SPEC
from ardoq_sync.api.service.jobs import JOB_SPEC
from ardoq_sync.api.service.quality import EXCEPTION_SPEC
from ardoq_sync.api.service.records import BACKUP_SPEC, EVIDENCE_SPEC
from ardoq_sync.api.service.site_rotations import (
    COMPLIANCE_SPEC,
    COMPLIANCE_STATUSES,
    ROTATION_SPEC,
    ROTATION_TYPES,
)
from ardoq_sync.api.service.sources import CATALOG_SPEC, SOURCE_SPEC
from ardoq_sync.api.settings import API_VERSION
from ardoq_sync.architecture.ardoq_use_cases import USE_CASE_IDS
from ardoq_sync.canonical.dq_exceptions import ANOMALY_CODES
from ardoq_sync.canonical.exposure_and_assets import (
    EXPOSURE_AND_ASSET_ANOMALY_CODES,
    VR_ANOMALY_CODES,
)
from ardoq_sync.canonical.name_quality import NAME_ANOMALY_CODES
from ardoq_sync.canonical.site_rotation_views import ROTATION_ANOMALY_CODES
from ardoq_sync.mcp.http_transport import MCP_PATH
from ardoq_sync.utils.json_types import is_json_object

SPEC_PATH = Path(__file__).resolve().parent.parent / "docs" / "api" / "openapi.yaml"
HTTP_METHODS = ("get", "put", "post", "patch", "delete")
PUBLIC_PATHS = {"/healthz", "/readyz"}
# POSTs that only read: JSON-RPC over HTTP, which has no other verb.
READ_ONLY_POSTS = {MCP_PATH}
PROBLEM_JSON = "application/problem+json"
LEADING_VERBS = frozenset(
    {
        "add",
        "cancel",
        "check",
        "create",
        "delete",
        "disable",
        "enable",
        "execute",
        "fetch",
        "get",
        "list",
        "migrate",
        "purge",
        "remove",
        "restore",
        "run",
        "search",
        "set",
        "start",
        "stop",
        "trigger",
        "update",
        "validate",
        "verify",
    }
)
QUERY_SPECS: Dict[str, ResourceQuerySpec] = {
    "listSources": SOURCE_SPEC,
    "listCatalogItems": CATALOG_SPEC,
    "listJobs": JOB_SPEC,
    "listBackups": BACKUP_SPEC,
    "listEvidence": EVIDENCE_SPEC,
    "listDataQualityExceptions": EXCEPTION_SPEC,
    "listArdoqReadinessChecks": READINESS_SPEC,
    "listSiteRotations": ROTATION_SPEC,
    "listSiteRotationCompliance": COMPLIANCE_SPEC,
}
# Defined ahead of the first deprecation so the versioning rules can cite them.
RESERVED_COMPONENTS = {("headers", "Deprecation"), ("headers", "Sunset")}
_SPEC_TEXT = SPEC_PATH.read_text(encoding="utf-8")
_SPEC: Dict[str, Any] = yaml.safe_load(_SPEC_TEXT)


def _resolve(node: Any) -> Any:
    while is_json_object(node) and "$ref" in node:
        target: Any = _SPEC
        for part in node["$ref"].removeprefix("#/").split("/"):
            target = target[part]
        node = target
    return node


def _operations() -> Iterator[Tuple[str, str, Dict[str, Any]]]:
    for path, item in _SPEC["paths"].items():
        for method in HTTP_METHODS:
            if method in item:
                yield path, method, item[method]


def _parameters(operation: Dict[str, Any]) -> Dict[Tuple[str, str], Dict[str, Any]]:
    params = (_resolve(p) for p in operation.get("parameters", []))
    return {(p["in"], p["name"]): p for p in params}


def _page_pagination(operation: Dict[str, Any]) -> Any:
    """The pagination schema of a 200 collection response, or None for single resources."""
    ok = _resolve(operation["responses"].get("200", {}))
    schema = _resolve(ok.get("content", {}).get("application/json", {}).get("schema", {}))
    pagination = schema.get("properties", {}).get("pagination")
    return _resolve(pagination) if pagination else None


class TestContractIsValid(unittest.TestCase):
    def test_document_is_valid_openapi_3_1(self):
        self.assertTrue(_SPEC["openapi"].startswith("3.1"))
        validate(_SPEC)

    def test_operation_ids_are_unique(self):
        ids = [op["operationId"] for _, _, op in _operations()]
        self.assertEqual(len(ids), len(set(ids)))


class TestDataQualityExceptionCodes(unittest.TestCase):
    def test_the_contract_lists_every_code_the_canonical_model_reports(self):
        schema = _SPEC["components"]["schemas"]["DataQualityException"]
        listed = schema["properties"]["anomaly_code"]["enum"]
        self.assertEqual(listed, list(ANOMALY_CODES))
        self.assertEqual(len(listed), 31)
        for code in (
            "SHADOW_AI_RESOURCE",
            "UNAPPROVED_AI_IN_PROD",
            "RESTRICTED_DATA_TO_EXTERNAL_AI",
            *EXPOSURE_AND_ASSET_ANOMALY_CODES,
            *ROTATION_ANOMALY_CODES,
        ):
            self.assertIn(code, listed)
        # Each family is one run of the list, in its own order, wherever it stands.
        for family in (ROTATION_ANOMALY_CODES, NAME_ANOMALY_CODES):
            first = listed.index(family[0])
            self.assertEqual(tuple(listed[first : first + len(family)]), family)

    def test_the_vulnerability_codes_are_described_as_needing_intel_read(self):
        operation = _SPEC["paths"]["/api/v1/data-quality-exceptions"]["get"]
        text = " ".join(operation["description"].split())
        for code in EXPOSURE_AND_ASSET_ANOMALY_CODES:
            self.assertIn(f"`{code}`", text)
        for code in VR_ANOMALY_CODES:
            self.assertIn(f"`{code}`", text)
        self.assertIn("without `intel.read`", text)
        self.assertIn("'403'", str(operation["responses"].keys()))

    def test_the_rotation_codes_are_described_with_their_decision(self):
        operation = _SPEC["paths"]["/api/v1/data-quality-exceptions"]["get"]
        text = " ".join(operation["description"].split())
        for code in ROTATION_ANOMALY_CODES:
            self.assertIn(f"`{code}`", text)
        self.assertIn("ADR 0033", text)

    def test_the_readiness_resource_names_every_use_case_of_the_catalogue(self):
        span = f"`{USE_CASE_IDS[0]}` to `{USE_CASE_IDS[-1]}`"
        self.assertEqual(span, "`UC-01` to `UC-25`")
        operation = _SPEC["paths"]["/api/v1/ardoq-readiness"]["get"]
        self.assertIn(span, " ".join(operation["description"].split()))
        self.assertIn(span, _SPEC["components"]["parameters"]["UseCase"]["description"])


class TestContractHygiene(unittest.TestCase):
    def test_every_component_is_referenced(self):
        referenced = set(re.findall(r"#/components/(\w+)/([\w-]+)", _SPEC_TEXT))
        for section, entries in _SPEC["components"].items():
            if section == "securitySchemes":
                continue
            for name in entries:
                with self.subTest(component=f"{section}/{name}"):
                    self.assertTrue(
                        (section, name) in referenced or (section, name) in RESERVED_COMPONENTS
                    )

    def test_every_tag_is_used(self):
        used = {tag for _, _, op in _operations() for tag in op.get("tags", [])}
        self.assertEqual({tag["name"] for tag in _SPEC["tags"]}, used)


class TestResourceOrientedDesign(unittest.TestCase):
    def test_paths_are_versioned_nouns(self):
        for path, _, _ in _operations():
            with self.subTest(path=path):
                if path in PUBLIC_PATHS:
                    continue
                self.assertTrue(path.startswith(f"/api/{API_VERSION}/"))
                for segment in path.split("/"):
                    if segment.startswith("{"):
                        continue
                    self.assertRegex(segment, r"^[a-z0-9-]*$")
                    self.assertNotIn(segment.split("-")[0], LEADING_VERBS)

    def test_reads_have_no_request_body(self):
        for path, method, operation in _operations():
            if method == "get":
                with self.subTest(path=path):
                    self.assertNotIn("requestBody", operation)


class TestPaginationAndQuerying(unittest.TestCase):
    def test_collections_declare_paging_sorting_and_field_selection(self):
        for path, method, operation in _operations():
            pagination = _page_pagination(operation) if method == "get" else None
            if pagination is None:
                continue
            with self.subTest(path=path):
                params = {name for (where, name) in _parameters(operation) if where == "query"}
                self.assertTrue({"limit", "sort", "fields"} <= params)
                cursor_mode = "has_more" in pagination["properties"]
                self.assertEqual("cursor" in params, cursor_mode)
                self.assertEqual("offset" in params, not cursor_mode)

    def test_filter_parameters_use_the_deep_object_grammar(self):
        for path, _, operation in _operations():
            for (where, name), param in _parameters(operation).items():
                if where != "query" or param.get("style") != "deepObject":
                    continue
                with self.subTest(path=path, filter=name):
                    self.assertTrue(param["explode"])
                    self.assertFalse(_resolve(param["schema"]).get("additionalProperties", True))

    def test_implemented_filters_match_the_query_specs(self):
        documented = {op["operationId"]: op for _, _, op in _operations()}
        for operation_id, query_spec in QUERY_SPECS.items():
            operation = documented[operation_id]
            documented_filters = {
                name: param
                for (_, name), param in _parameters(operation).items()
                if param.get("style") == "deepObject"
            }
            implemented_filters = {
                name for name, field in query_spec.fields.items() if field.filterable
            }
            with self.subTest(operation=operation_id):
                self.assertEqual(set(documented_filters), implemented_filters)
            for name, param in documented_filters.items():
                with self.subTest(operation=operation_id, filter=name):
                    field = query_spec.fields[name]
                    documented_ops = set(_resolve(param["schema"])["properties"])
                    implemented_ops = {op.value for op in OPS_BY_TYPE[field.type]}
                    self.assertTrue(documented_ops)
                    self.assertLessEqual(documented_ops, implemented_ops)


class TestIdempotency(unittest.TestCase):
    def test_every_unsafe_operation_requires_an_idempotency_key(self):
        for path, method, operation in _operations():
            if method.upper() not in UNSAFE_METHODS or path in READ_ONLY_POSTS:
                continue
            with self.subTest(method=method, path=path):
                self.assertEqual(operation.get("x-idempotency"), POLICY_REQUIRED)
                key = _parameters(operation).get(("header", "Idempotency-Key"))
                self.assertIsNotNone(key)
                assert key is not None
                self.assertTrue(key["required"])
                self.assertTrue({"400", "409", "422"} <= set(operation["responses"]))

    def test_a_post_that_only_reads_says_so_and_takes_no_key(self):
        # A JSON-RPC read is sent with POST and changes nothing: replaying it is
        # harmless, so it carries no key. Only the paths named here may claim that.
        documented = {
            path
            for path, method, operation in _operations()
            if method == "post" and operation.get("x-idempotency") == POLICY_READ_ONLY
        }
        self.assertEqual(documented, READ_ONLY_POSTS)
        for path in READ_ONLY_POSTS:
            operation = _SPEC["paths"][path]["post"]
            self.assertNotIn(("header", "Idempotency-Key"), _parameters(operation))
        declared = {
            route.path
            for router in (*ROUTERS, *OPTIONAL_ROUTERS)
            for route in router.routes
            if isinstance(route, APIRoute)
            and (route.openapi_extra or {}).get("x-idempotency") == POLICY_READ_ONLY
        }
        self.assertEqual(declared, READ_ONLY_POSTS)
        # The idempotency middleware matches the always-mounted routers only.
        self.assertFalse(
            any(
                isinstance(route, APIRoute) and route.path in READ_ONLY_POSTS
                for router in ROUTERS
                for route in router.routes
            )
        )

    def test_implemented_unsafe_routes_declare_the_requirement(self):
        for router in ROUTERS:
            for route in router.routes:
                if isinstance(route, APIRoute) and (route.methods or set()) & UNSAFE_METHODS:
                    with self.subTest(path=route.path):
                        extra = route.openapi_extra or {}
                        self.assertEqual(extra.get("x-idempotency"), POLICY_REQUIRED)


class TestErrorsAndSecurity(unittest.TestCase):
    def test_errors_are_rfc_9457_problem_details(self):
        for path, method, operation in _operations():
            for status, response in operation["responses"].items():
                if not status.startswith(("4", "5")):
                    continue
                with self.subTest(path=path, method=method, status=status):
                    content = _resolve(response)["content"]
                    self.assertEqual(set(content), {PROBLEM_JSON})

    def test_operations_are_authenticated_and_declare_gateway_errors(self):
        for path, method, operation in _operations():
            with self.subTest(path=path, method=method):
                if path in PUBLIC_PATHS:
                    self.assertEqual(operation["security"], [])
                    continue
                self.assertTrue(operation["security"])
                self.assertTrue({"401", "403", "429", "500"} <= set(operation["responses"]))


class TestAsynchronousJobs(unittest.TestCase):
    def test_accepted_responses_point_at_a_pollable_job(self):
        for path, method, operation in _operations():
            accepted = operation["responses"].get("202")
            # A read-only POST starts no job: its 202 answers a body of notifications.
            if accepted is None or path in READ_ONLY_POSTS:
                continue
            with self.subTest(path=path, method=method):
                response = _resolve(accepted)
                self.assertTrue({"Location", "Retry-After"} <= set(response["headers"]))
                schema = response["content"]["application/json"]["schema"]
                self.assertEqual(schema["$ref"], "#/components/schemas/JobEnvelope")

    def test_job_statuses_match_the_implementation(self):
        documented = _SPEC["components"]["schemas"]["JobStatus"]["enum"]
        self.assertEqual(documented, [s.value for s in JobStatus])

    def test_job_status_endpoint_exists(self):
        self.assertIn("get", _SPEC["paths"][f"/api/{API_VERSION}/jobs/{{job_id}}"])


class TestClientAggregation(unittest.TestCase):
    def test_mobile_and_web_aggregates_are_separate_resources(self):
        mobile = _SPEC["paths"][f"/api/{API_VERSION}/mobile/dashboard"]["get"]
        web = _SPEC["paths"][f"/api/{API_VERSION}/web/operations-overview"]["get"]
        self.assertIn("ETag", _resolve(mobile["responses"]["200"])["headers"])
        self.assertIn("304", mobile["responses"])
        self.assertNotEqual(mobile["operationId"], web["operationId"])


class TestVersioning(unittest.TestCase):
    def test_contract_major_version_matches_the_uri_version(self):
        self.assertEqual(f"v{_SPEC['info']['version'].split('.')[0]}", API_VERSION)
        self.assertEqual(
            _SPEC["components"]["schemas"]["Meta"]["properties"]["api_version"]["const"],
            API_VERSION,
        )

    def test_deprecation_headers_are_defined(self):
        self.assertTrue({"Deprecation", "Sunset"} <= set(_SPEC["components"]["headers"]))


class TestImplementationMatchesContract(unittest.TestCase):
    def test_implemented_routes_and_contract_agree(self):
        implemented = {
            (method.lower(), route.path)
            for router in (*ROUTERS, *OPTIONAL_ROUTERS)
            for route in router.routes
            if isinstance(route, APIRoute)
            for method in route.methods or ()
            if method != "HEAD"
        }
        documented = {
            (method, path)
            for path, method, op in _operations()
            if op.get("x-implementation-status") == "implemented"
        }
        self.assertEqual(implemented, documented)

    def test_every_operation_has_an_implementation_status(self):
        for path, method, operation in _operations():
            with self.subTest(path=path, method=method):
                self.assertIn(operation.get("x-implementation-status"), ("implemented", "planned"))


class TestRefusalsAreDeclared(ApiTestCase):
    """What the API answers a request it refuses before any handler runs is a
    status the contract declares for that operation."""

    @staticmethod
    def _url(path: str, value: str) -> str:
        return re.sub(r"{[a-z_]+}", value, path)

    async def test_a_malformed_identifier_is_answered_as_the_contract_says(self) -> None:
        for path, method, operation in _operations():
            if method != "get" or "{" not in path:
                continue
            with self.subTest(path=path):
                answer = await self.client.get(self._url(path, "not an id"), headers=auth(READ))
                self.assertEqual(answer.status_code, 422, answer.text)
                self.assertIn("422", operation["responses"])

    async def test_a_body_past_the_bound_is_answered_as_the_contract_says(self) -> None:
        body = b'{"padding": "' + b"x" * (2 * 1024 * 1024) + b'"}'
        headers = {**auth(READ, OPERATE, ADMIN, INTEL), "Content-Type": "application/json"}
        for path, method, operation in _operations():
            # The MCP route is mounted only when it is enabled; its own tests hold its bound.
            if method != "post" or path in READ_ONLY_POSTS:
                continue
            with self.subTest(path=path):
                headers["Idempotency-Key"] = uuid.uuid4().hex
                url = self._url(path, "job_" + "0" * 32 if "job_id" in path else "unknown")
                answer = await self.client.post(url, headers=headers, content=body)
                self.assertEqual(answer.status_code, 413, answer.text)
                self.assertIn("413", operation["responses"])
                self.assertEqual(answer.headers["content-type"], PROBLEM_JSON)


if __name__ == "__main__":
    unittest.main()


class TestSiteRotationResources(unittest.TestCase):
    """The two rotation collections (ADR 0033) as the contract documents them."""

    OPERATIONS = {
        "/api/v1/site-rotations": ("listSiteRotations", ROTATION_SPEC, "SiteRotation"),
        "/api/v1/site-rotation-compliance": (
            "listSiteRotationCompliance",
            COMPLIANCE_SPEC,
            "SiteRotationCompliance",
        ),
    }

    def test_each_needs_sync_read_alone_and_pages_by_cursor(self):
        for path, (operation_id, _, _) in self.OPERATIONS.items():
            operation = _SPEC["paths"][path]["get"]
            with self.subTest(path=path):
                self.assertEqual(operation["operationId"], operation_id)
                self.assertEqual(operation["security"], [{"entraId": ["sync.read"]}])
                self.assertEqual(operation["x-implementation-status"], "implemented")
                self.assertIn(("query", "cursor"), _parameters(operation))
                self.assertIn(("query", "limit"), _parameters(operation))
                self.assertIn("400", operation["responses"])
                self.assertNotIn("intel.read", operation["description"])

    def test_the_schema_documents_exactly_the_fields_the_api_serves(self):
        for path, (_, query_spec, schema_name) in self.OPERATIONS.items():
            schema = _SPEC["components"]["schemas"][schema_name]
            with self.subTest(path=path):
                self.assertEqual(set(schema["properties"]), set(query_spec.fields))
                self.assertLessEqual(set(schema["required"]), set(schema["properties"]))

    def test_the_vocabularies_are_those_the_api_holds_filters_to(self):
        schemas = _SPEC["components"]["schemas"]
        rotation = schemas["SiteRotation"]["properties"]["rotation_type"]["enum"]
        self.assertEqual(tuple(rotation), ROTATION_TYPES)
        status = schemas["SiteRotationCompliance"]["properties"]["rotation_compliance_status"]
        self.assertEqual(tuple(status["enum"]), COMPLIANCE_STATUSES)

    def test_no_field_holds_an_address_or_a_payload(self):
        for _, (_, _, schema_name) in self.OPERATIONS.items():
            for name in _SPEC["components"]["schemas"][schema_name]["properties"]:
                for word in ("ip", "address", "payload", "secret", "token"):
                    self.assertNotIn(word, name.split("_"))
