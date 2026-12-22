"""The MCP server on the API (``POST /api/v1/mcp``) and as a process on stdin and
stdout: off by default, behind the gateway's authentication, scopes, rate limit
and body bound when on, and never needing an Idempotency-Key (ADR 0028)."""

import json
import subprocess
import sys
import unittest
from pathlib import Path
from typing import Any, AsyncIterator, Dict, List, Optional

from _api_support import INTEL, OPERATE, READ, ApiTestCase, auth
from fastapi.routing import APIRoute
from starlette.requests import Request
from test_mcp_server import DATA_TOOLS

from ardoq_sync.api.app import OPTIONAL_ROUTERS, ROUTERS, create_app
from ardoq_sync.api.problems import ApiProblem
from ardoq_sync.api.settings import ApiSettings
from ardoq_sync.mcp.http_transport import MCP_PATH, refuse_foreign_origin
from ardoq_sync.mcp.protocol import INVALID_REQUEST, METHOD_NOT_FOUND

REPO_ROOT = Path(__file__).resolve().parents[1]
PROBLEM = "application/problem+json"
INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-03-26",
        "capabilities": {},
        "clientInfo": {"name": "test", "version": "1"},
    },
}


def call(
    name: str, arguments: Optional[Dict[str, Any]] = None, request_id: int = 2
) -> Dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments or {}},
    }


class TestOffByDefault(ApiTestCase):
    async def test_the_path_does_not_exist_until_it_is_turned_on(self) -> None:
        self.assertFalse(self.settings.expose_mcp)
        self.assertFalse(ApiSettings.from_env(_environment()).expose_mcp)
        self.assertTrue(
            ApiSettings.from_env(_environment(ARDOQ_API_EXPOSE_MCP=" True ")).expose_mcp
        )
        response = await self.client.post(MCP_PATH, headers=auth(READ, INTEL), json=INITIALIZE)
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.headers["content-type"], PROBLEM)
        self.assertFalse(hasattr(self.app.state, "mcp_server"))

    async def test_an_unauthenticated_caller_learns_nothing_of_it(self) -> None:
        response = await self.client.post(MCP_PATH, json=INITIALIZE)
        self.assertEqual(response.status_code, 401)

    def test_the_route_is_never_among_the_always_mounted_ones(self) -> None:
        always = {r.path for router in ROUTERS for r in router.routes if isinstance(r, APIRoute)}
        optional = {
            r.path for router in OPTIONAL_ROUTERS for r in router.routes if isinstance(r, APIRoute)
        }
        self.assertNotIn(MCP_PATH, always)
        self.assertEqual(optional, {MCP_PATH})


def _environment(**extra: str) -> Dict[str, str]:
    return {
        "ARDOQ_API_JWT_ISSUER": "https://login.example.test/tenant/v2.0",
        "ARDOQ_API_JWT_AUDIENCE": "api://ardoq-sync",
        "ARDOQ_API_JWKS_URL": "https://login.example.test/keys",
        "ARDOQ_API_CURSOR_SECRET": "c" * 44,
        "ARDOQ_API_DEV_SEEDED": "true",
        **extra,
    }


class McpHttpCase(ApiTestCase):
    expose_mcp = True

    async def send(self, message: Any, *scopes: str, **headers: str) -> Any:
        return await self.client.post(
            MCP_PATH, headers={**auth(*(scopes or (READ,))), **headers}, json=message
        )

    async def tool(self, tool_name: str, /, *scopes: str, **arguments: Any) -> Dict[str, Any]:
        response = await self.send(call(tool_name, arguments), *scopes)
        self.assertEqual(response.status_code, 200, response.text)
        result: Dict[str, Any] = response.json()["result"]
        return {"isError": result["isError"], **json.loads(result["content"][0]["text"])}


class TestProtocolOverHttp(McpHttpCase):
    async def test_a_request_is_answered_as_json_without_an_idempotency_key(self) -> None:
        response = await self.send(INITIALIZE)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["content-type"], "application/json")
        self.assertNotIn("mcp-session-id", response.headers)
        result = response.json()["result"]
        self.assertEqual(result["protocolVersion"], "2025-03-26")
        # The gateway's headers are on this response as on any other.
        self.assertIn("x-request-id", response.headers)
        self.assertIn("ratelimit", response.headers)

    async def test_a_body_of_notifications_is_accepted_with_no_body(self) -> None:
        for message in (
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            [{"jsonrpc": "2.0", "method": "notifications/initialized"}],
        ):
            response = await self.send(message)
            self.assertEqual((response.status_code, response.content), (202, b""))

    async def test_a_batch_and_a_json_rpc_error_are_answered_in_a_200(self) -> None:
        batch = [
            {"jsonrpc": "2.0", "id": 1, "method": "ping"},
            {"jsonrpc": "2.0", "id": 2, "method": "sync/start"},
        ]
        response = await self.send(batch)
        self.assertEqual(response.status_code, 200)
        first, second = response.json()
        self.assertEqual(first["result"], {})
        self.assertEqual(second["error"]["code"], METHOD_NOT_FOUND)
        invalid = await self.send({"id": 1})
        self.assertEqual(invalid.status_code, 200)
        self.assertEqual(invalid.json()["error"]["code"], INVALID_REQUEST)

    async def test_a_body_that_is_not_json_is_a_problem(self) -> None:
        response = await self.client.post(
            MCP_PATH, headers={**auth(READ), "content-type": "application/json"}, content=b"{nope"
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.headers["content-type"], PROBLEM)
        self.assertEqual(response.json()["code"], "invalid-json")

    async def test_the_server_offers_no_stream(self) -> None:
        response = await self.client.get(MCP_PATH, headers=auth(READ))
        self.assertEqual(response.status_code, 405)
        self.assertEqual(response.headers["content-type"], PROBLEM)
        for method in ("put", "delete", "patch"):
            other = await self.client.request(method, MCP_PATH, headers=auth(READ))
            self.assertEqual(other.status_code, 405, method)

    async def test_a_page_of_another_origin_is_refused(self) -> None:
        refused = await self.send(INITIALIZE, origin="https://evil.example")
        self.assertEqual(refused.status_code, 403)
        self.assertEqual(refused.json()["code"], "origin-not-allowed")
        same = await self.send(INITIALIZE, origin="http://testserver")
        self.assertEqual(same.status_code, 200)

    async def test_an_origin_must_match_the_host_its_port_and_the_scheme(self) -> None:
        for origin, host in (
            # No Host to compare with: an origin of "null" or of nothing matched "".
            ("null", ""),
            ("http://", ""),
            ("http://testserver", ""),
            # Another port of the same name is another origin.
            ("http://testserver:8443", "testserver"),
            ("http://testserver", "testserver:8443"),
            # The request came over http; a page served over another scheme did not.
            ("https://testserver", "testserver"),
            ("ftp://testserver", "testserver"),
            ("testserver", "testserver"),
        ):
            with self.subTest(origin=origin, host=host):
                refused = await self.send(INITIALIZE, origin=origin, host=host)
                self.assertEqual(refused.status_code, 403, refused.text)
                self.assertEqual(refused.json()["code"], "origin-not-allowed")
        for origin, host in (
            ("http://TestServer", "testserver"),
            ("http://testserver:8443", "testserver:8443"),
        ):
            with self.subTest(origin=origin, host=host):
                allowed = await self.send(INITIALIZE, origin=origin, host=host)
                self.assertEqual(allowed.status_code, 200, allowed.text)

    async def test_a_rebound_name_passes_the_origin_check_and_still_needs_a_token(self) -> None:
        # A page whose name was rebound to the API sends that name as Origin and as
        # Host. It is the bearer token, which such a page does not hold, that stops it.
        rebound = {"origin": "http://evil.example", "host": "evil.example"}
        self.assertEqual((await self.send(INITIALIZE, **rebound)).status_code, 200)
        anonymous = await self.client.post(MCP_PATH, headers=rebound, json=INITIALIZE)
        self.assertEqual(anonymous.status_code, 401)

    def test_in_production_only_an_https_origin_is_the_api_s_own(self) -> None:
        # TLS ends at the gateway there, so the request itself arrives over http.
        def refused(origin: str, production: bool) -> bool:
            request = Request(
                {
                    "type": "http",
                    "method": "POST",
                    "scheme": "http",
                    "path": MCP_PATH,
                    "query_string": b"",
                    "server": ("api.example.com", 80),
                    "headers": [(b"host", b"api.example.com"), (b"origin", origin.encode())],
                }
            )
            try:
                refuse_foreign_origin(request, production)
            except ApiProblem as problem:
                self.assertEqual((problem.status, problem.code), (403, "origin-not-allowed"))
                return True
            return False

        self.assertFalse(refused("https://api.example.com", True))
        self.assertTrue(refused("http://api.example.com", True))
        self.assertTrue(refused("https://evil.example", True))
        self.assertFalse(refused("http://api.example.com", False))
        self.assertTrue(refused("https://api.example.com", False))


class TestBatchesAndTheRateLimit(McpHttpCase):
    rate_limit = 10

    async def test_a_batch_costs_one_request_for_each_message_it_holds(self) -> None:
        ping = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
        single = await self.send(ping)
        self.assertEqual(single.status_code, 200)
        self.assertIn("r=9;", single.headers["ratelimit"])
        batch = await self.send([{**ping, "id": n} for n in range(6)])
        self.assertEqual(batch.status_code, 200)
        self.assertEqual(len(batch.json()), 6)
        # Three left: a batch of four is refused whole, as a fourth request would be.
        refused = await self.send([{**ping, "id": n} for n in range(4)])
        self.assertEqual(refused.status_code, 429)
        self.assertEqual(refused.headers["content-type"], PROBLEM)
        self.assertEqual(refused.json()["code"], "rate-limited")
        # Three left and four needed, and the gateway takes one when it is sent
        # again: two more at six seconds a token.
        self.assertEqual(int(refused.headers["retry-after"]), 12)
        self.assertIn("q=10;", refused.headers["ratelimit-policy"])
        # The refused batch spent its own request and none of the rest.
        self.assertEqual((await self.send([ping, ping])).status_code, 200)
        self.assertEqual((await self.send(ping)).status_code, 429)

    async def test_the_answer_to_a_batch_says_what_the_batch_left(self) -> None:
        ping = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
        batch = await self.send([{**ping, "id": n} for n in range(6)])
        self.assertIn("r=4;", batch.headers["ratelimit"])

    async def test_a_refused_batch_is_audited_as_any_refused_request(self) -> None:
        ping = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
        await self.send([{**ping, "id": n} for n in range(8)])
        with self.assertLogs("ardoq_sync.audit", "INFO") as logs:
            refused = await self.send([ping] * 4)
        self.assertEqual(refused.status_code, 429)
        self.assertTrue(
            any("gateway.rate_limit.exceeded" in r.getMessage() for r in logs.records),
            [r.getMessage() for r in logs.records],
        )

    async def test_a_batch_no_wait_could_pay_for_is_not_told_to_wait(self) -> None:
        note = {"jsonrpc": "2.0", "method": "notifications/initialized"}
        refused = await self.send([note] * 11)
        self.assertEqual(refused.status_code, 429)
        self.assertNotIn("retry-after", refused.headers)
        self.assertIn("fewer messages", refused.json()["detail"])
        # Ten is the whole limit, and a full bucket pays for it.
        self.assertEqual((await self.send([note] * 9)).status_code, 202)

    async def test_notifications_in_a_batch_are_charged_too(self) -> None:
        note = {"jsonrpc": "2.0", "method": "notifications/initialized"}
        self.assertEqual((await self.send([note] * 10)).status_code, 202)
        self.assertEqual((await self.send(note)).status_code, 429)

    async def test_a_batch_past_the_protocol_s_bound_is_charged_as_one_of_that_size(self) -> None:
        huge = [{"jsonrpc": "2.0", "method": "notifications/initialized"}] * 5_000
        self.assertEqual((await self.send(huge)).status_code, 429)


class TestScopes(McpHttpCase):
    async def test_every_message_needs_the_read_scope(self) -> None:
        unauthenticated = await self.client.post(MCP_PATH, json=INITIALIZE)
        self.assertEqual(unauthenticated.status_code, 401)
        self.assertEqual(unauthenticated.headers["content-type"], PROBLEM)
        for scopes in ((OPERATE,), (INTEL,), (OPERATE, INTEL)):
            with self.subTest(scopes=scopes):
                response = await self.send(INITIALIZE, *scopes)
                self.assertEqual(response.status_code, 403)
                self.assertEqual(response.headers["content-type"], PROBLEM)
                self.assertEqual(response.json()["code"], "insufficient-scope")
                self.assertIn("sync.read", response.headers["www-authenticate"])

    async def test_tools_read_what_the_rest_api_reads(self) -> None:
        listed = await self.tool("list_sources")
        self.assertFalse(listed["isError"])
        rest = await self.client.get("/api/v1/sources", headers=auth(READ))
        self.assertEqual(
            sorted(s["id"] for s in listed["sources"]), sorted(s["id"] for s in rest.json()["data"])
        )
        entities = await self.tool("search_canonical_entities", name="customer")
        self.assertEqual(len(entities["items"]), 2)

    async def test_exposures_need_the_intelligence_scope_as_the_evidence_routes_do(self) -> None:
        refused = await self.tool("list_threat_exposures")
        self.assertTrue(refused["isError"])
        self.assertEqual(refused["error"], "insufficient-scope")
        rest = await self.client.get("/api/v1/evidence", headers=auth(READ))
        self.assertEqual(rest.status_code, 403)

        allowed = await self.tool("list_threat_exposures", READ, INTEL)
        self.assertFalse(allowed["isError"])
        self.assertEqual(len(allowed["items"]), 4)

        entity = await self.tool("get_canonical_entity", entity_id="ENT-customer-api")
        self.assertEqual(entity["exposures"], {"withheld": "Requires scope: intel.read."})
        seen = await self.tool("get_canonical_entity", READ, INTEL, entity_id="ENT-customer-api")
        self.assertEqual(len(seen["exposures"]["items"]), 1)

    async def test_the_listed_tools_are_all_read_only_and_none_runs_an_operation(self) -> None:
        response = await self.send({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        tools: List[Dict[str, Any]] = response.json()["result"]["tools"]
        # The data and Gold tools and the use-case readiness tool (ADR 0031).
        self.assertTrue(tools)
        self.assertEqual(sorted(tool["name"] for tool in tools), sorted(DATA_TOOLS))
        self.assertTrue(all(tool["annotations"]["readOnlyHint"] for tool in tools))
        self.assertNotIn("inspect_architecture_model", {tool["name"] for tool in tools})
        before = len(await self.container.jobs.all())
        for tool in tools:
            await self.send(call(tool["name"]), READ, INTEL)
        self.assertEqual(len(await self.container.jobs.all()), before)


class TestBodyBound(McpHttpCase):
    max_body_bytes = 2_048

    async def test_a_body_past_the_bound_is_refused(self) -> None:
        large = call("search_canonical_entities", {"name": "x" * 150})
        large["params"]["padding"] = "p" * 4_096
        response = await self.send(large)
        self.assertEqual(response.status_code, 413)
        self.assertEqual(response.headers["content-type"], PROBLEM)
        self.assertEqual(response.json()["code"], "payload-too-large")

    async def test_a_body_that_understates_its_length_is_still_bounded(self) -> None:
        async def chunks() -> AsyncIterator[bytes]:
            for _ in range(8):
                yield b"x" * 1_024

        response = await self.client.post(MCP_PATH, headers=auth(READ), content=chunks())
        self.assertEqual(response.status_code, 413)

    async def test_a_body_within_the_bound_is_answered(self) -> None:
        self.assertEqual((await self.send(INITIALIZE)).status_code, 200)

    async def declaring(self, length: str) -> Any:
        """The answer to a message sent with ``length`` as its Content-Length, in
        the bytes a server hands the application: a header is read as Latin-1."""
        headers = [
            (name.encode("ascii"), value.encode("ascii")) for name, value in auth(READ).items()
        ]
        return await self.client.post(
            MCP_PATH,
            headers=[*headers, (b"content-length", length.encode("latin-1"))],
            content=json.dumps(INITIALIZE),
        )

    async def test_a_length_that_is_no_number_declares_nothing(self) -> None:
        # A superscript two is a digit to ``str.isdigit`` and no number to ``int``.
        for declared in ("abc", "\u00b2", "1\u00b2", "-1"):
            with self.subTest(declared=declared):
                response = await self.declaring(declared)
                self.assertEqual(response.status_code, 200, response.text)

    async def test_a_length_past_the_bound_is_refused_before_the_body_is_read(self) -> None:
        # The last is longer than ``int`` reads, and so more than any bound.
        for declared in ("2049", "0" * 19 + "2049", "9" * 19, "9" * 5_000):
            with self.subTest(digits=len(declared)):
                response = await self.declaring(declared)
                self.assertEqual(response.status_code, 413)
                self.assertEqual(response.json()["code"], "payload-too-large")

    async def test_a_length_within_the_bound_is_read(self) -> None:
        # Leading zeros count for nothing, however many.
        for declared in ("2048", "0002048", "0" * 19 + "2048"):
            with self.subTest(declared=declared):
                response = await self.declaring(declared)
                self.assertEqual(response.status_code, 200, response.text)


class TestRateLimit(McpHttpCase):
    rate_limit = 2

    async def test_calls_are_counted_against_the_caller_s_limit(self) -> None:
        for _ in range(2):
            self.assertEqual((await self.send(INITIALIZE)).status_code, 200)
        limited = await self.send(INITIALIZE)
        self.assertEqual(limited.status_code, 429)
        self.assertEqual(limited.headers["content-type"], PROBLEM)
        self.assertGreaterEqual(int(limited.headers["retry-after"]), 1)


class TestProductionWithoutGold(unittest.IsolatedAsyncioTestCase):
    async def test_seeded_gold_rows_never_stand_in_for_a_missing_gold_schema(self) -> None:
        from _api_support import SIGNING_KEY

        from ardoq_sync.api.app import Backends
        from ardoq_sync.api.service.data import ServiceData

        settings = ApiSettings(
            jwt_issuer="https://login.example.test/tenant/v2.0",
            jwt_audience="api://ardoq-sync",
            jwks_url="https://login.example.test/keys",
            cursor_secret=b"c" * 32,
            expose_mcp=True,
            databricks_host="https://adb-1234567890123456.7.azuredatabricks.net",
        )
        app = create_app(
            settings,
            key_resolver=lambda token: SIGNING_KEY.public_key(),
            backends=Backends(data=ServiceData.seeded(catalog_items_per_source=5)),
        )
        from ardoq_sync.mcp.protocol import Caller

        answer = await app.state.mcp_server.handle(
            call("search_canonical_entities"), Caller("c", frozenset({READ}))
        )
        self.assertTrue(answer["result"]["isError"])
        self.assertIn("Gold schema is not configured", answer["result"]["content"][0]["text"])


class TestStdioProcess(unittest.TestCase):
    def test_the_server_answers_on_stdout_and_logs_only_to_stderr(self) -> None:
        messages = [
            INITIALIZE,
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            call("get_sync_health", request_id=3),
            call("list_threat_exposures", request_id=4),
            "not json",
        ]
        lines = [m if isinstance(m, str) else json.dumps(m) for m in messages]
        completed = subprocess.run(  # noqa: S603
            [sys.executable, "-m", "ardoq_sync.mcp.server", "--dev-seeded"],
            input="\n".join(lines) + "\n",
            capture_output=True,
            text=True,
            timeout=120,
            cwd=str(REPO_ROOT),
            env={"PATH": "", "PYTHONPATH": str(REPO_ROOT / "src")},
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        answers = [json.loads(line) for line in completed.stdout.splitlines()]
        # Nothing but messages on stdout: every line parsed, one per request.
        self.assertEqual([a.get("id") for a in answers], [1, 2, 3, 4, None])
        self.assertEqual(answers[0]["result"]["serverInfo"]["name"], "ardoq-sync")
        listed = sorted(tool["name"] for tool in answers[1]["result"]["tools"])
        self.assertEqual(listed, sorted(DATA_TOOLS))
        self.assertFalse(answers[2]["result"]["isError"])
        # The local caller was not allowed exposures.
        self.assertTrue(answers[3]["result"]["isError"])
        self.assertEqual(answers[4]["error"]["code"], -32700)
        self.assertIn("Serving 15 tool(s)", completed.stderr)

    def test_the_process_refuses_to_start_with_nothing_to_serve(self) -> None:
        completed = subprocess.run(  # noqa: S603
            [sys.executable, "-m", "ardoq_sync.mcp.server"],
            input="",
            capture_output=True,
            text=True,
            timeout=120,
            cwd=str(REPO_ROOT),
            env={"PATH": "", "PYTHONPATH": str(REPO_ROOT / "src")},
            check=False,
        )
        self.assertEqual((completed.returncode, completed.stdout), (1, ""))
        self.assertIn("Nothing to serve", completed.stderr)


if __name__ == "__main__":
    unittest.main()
