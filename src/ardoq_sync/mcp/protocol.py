"""The Model Context Protocol as this server speaks it: JSON-RPC 2.0 messages, the
initialize handshake, and tools, resources and prompts, for protocol versions
2025-03-26 and 2024-11-05.

``McpServer.handle`` takes one decoded message, or a batch, and returns what to
send back, or None when nothing is owed (a notification, or a response from the
client). It keeps no session: every request carries what it needs, so one server
object serves the stdio transport and any number of HTTP requests.

Only stdlib and pydantic are used; no MCP SDK is a dependency.
"""

import asyncio
import json
import logging
from dataclasses import dataclass, field
from typing import (
    Any,
    Awaitable,
    Callable,
    Dict,
    FrozenSet,
    List,
    Mapping,
    Optional,
    Sequence,
    Type,
)

from pydantic import BaseModel, ValidationError

from ardoq_sync.api.core.store_pin import one_store
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.security import redact_sensitive_fields, sanitize_for_log

JSONRPC_VERSION = "2.0"
# Newest first: the first is offered to a client that asks for a version not here.
SUPPORTED_PROTOCOL_VERSIONS = ("2025-03-26", "2024-11-05")
SERVER_NAME = "ardoq-sync"

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
RESOURCE_NOT_FOUND = -32002

# One message, and one batch, are bounded: a client cannot make the server hold or
# answer an unbounded one.
MAX_MESSAGE_BYTES = 1024 * 1024
MAX_BATCH_MESSAGES = 50
MAX_ERROR_LENGTH = 500

# Every tool reads and none writes; these are sent with each tool so a client can
# tell without trusting the description.
READ_ONLY_ANNOTATIONS: Mapping[str, bool] = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}


class McpError(Exception):
    """A JSON-RPC error to answer a request with."""

    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class ToolError(Exception):
    """A tool that could not answer: reported in its result, with ``isError``."""


@dataclass(frozen=True)
class Caller:
    """Who a request is from: the scopes the gateway verified for an HTTP caller, or
    the ones the operator granted the local process."""

    subject: str
    scopes: FrozenSet[str] = field(default_factory=frozenset[str])


ToolHandler = Callable[[Any, Caller], Awaitable[object]]


@dataclass(frozen=True)
class Tool:
    """One read-only tool. ``arguments`` is the model its arguments are validated
    with, and the source of its input schema. ``scope`` is a scope the caller needs
    beyond the one every call needs."""

    name: str
    title: str
    description: str
    arguments: Type[BaseModel]
    handler: ToolHandler
    scope: Optional[str] = None

    def definition(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "inputSchema": self.arguments.model_json_schema(),
            "annotations": {"title": self.title, **READ_ONLY_ANNOTATIONS},
        }


@dataclass(frozen=True)
class Resource:
    """A document the server serves whole, built when it is read."""

    uri: str
    name: str
    description: str
    read: Callable[[], object]
    mime_type: str = "application/json"

    def definition(self) -> Dict[str, Any]:
        return {
            "uri": self.uri,
            "name": self.name,
            "description": self.description,
            "mimeType": self.mime_type,
        }


@dataclass(frozen=True)
class PromptArgument:
    name: str
    description: str
    required: bool = False


@dataclass(frozen=True)
class Prompt:
    """A prompt template: its text, with ``{name}`` for each argument."""

    name: str
    description: str
    text: str
    arguments: Sequence[PromptArgument] = ()

    def definition(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "arguments": [
                {"name": a.name, "description": a.description, "required": a.required}
                for a in self.arguments
            ],
        }


def as_text(value: object) -> str:
    """``value`` as the JSON text of a tool result or a resource: credential-named
    fields redacted, keys sorted, dates and decimals as text."""
    return json.dumps(redact_sensitive_fields(value), sort_keys=True, default=str)


def error_response(request_id: object, code: int, message: str) -> Dict[str, Any]:
    return {
        "jsonrpc": JSONRPC_VERSION,
        "id": request_id,
        "error": {"code": code, "message": message},
    }


def parse_error() -> Dict[str, Any]:
    """The answer to text that is not JSON; no request ID could be read from it."""
    return error_response(None, PARSE_ERROR, "Parse error: the message is not valid JSON.")


class McpServer:
    """Answers MCP requests from the tools, resources and prompts it is given."""

    def __init__(
        self,
        tools: Sequence[Tool],
        resources: Sequence[Resource],
        prompts: Sequence[Prompt],
        version: str,
        instructions: str,
    ) -> None:
        self._log = logging.getLogger(f"{__name__}.McpServer")
        self._tools = {tool.name: tool for tool in tools}
        self._resources = {resource.uri: resource for resource in resources}
        self._prompts = {prompt.name: prompt for prompt in prompts}
        self._version = version
        self._instructions = instructions
        self._methods: Mapping[str, Callable[[Mapping[str, Any], Caller], Awaitable[object]]] = {
            "initialize": self._initialize,
            "ping": self._ping,
            "tools/list": self._list_tools,
            "tools/call": self._call_tool,
            "resources/list": self._list_resources,
            "resources/templates/list": self._list_resource_templates,
            "resources/read": self._read_resource,
            "prompts/list": self._list_prompts,
            "prompts/get": self._get_prompt,
        }

    @property
    def tool_names(self) -> List[str]:
        return list(self._tools)

    async def handle(self, message: object, caller: Caller) -> Optional[object]:
        """The response to one message or one batch; None when none is owed."""
        if is_json_array(message):
            if not message or len(message) > MAX_BATCH_MESSAGES:
                return error_response(
                    None,
                    INVALID_REQUEST,
                    f"A batch holds 1 to {MAX_BATCH_MESSAGES} messages.",
                )
            answers = await asyncio.gather(
                *(self._handle_one(item, caller, batched=True) for item in message)
            )
            return [answer for answer in answers if answer is not None] or None
        return await self._handle_one(message, caller, batched=False)

    async def _handle_one(
        self, message: object, caller: Caller, batched: bool
    ) -> Optional[Dict[str, Any]]:
        if not is_json_object(message) or message.get("jsonrpc") != JSONRPC_VERSION:
            return error_response(None, INVALID_REQUEST, "Not a JSON-RPC 2.0 message.")
        method = message.get("method")
        if method is None and ("result" in message or "error" in message):
            # A response from the client: this server sends no request to answer.
            return None
        is_notification = "id" not in message
        request_id = message.get("id")
        if not isinstance(method, str) or not (
            # bool is a subclass of int, and neither true nor false is an ID.
            is_notification
            or isinstance(request_id, (str, int))
            and not isinstance(request_id, bool)
        ):
            return error_response(None, INVALID_REQUEST, "A request needs a method and an ID.")
        if is_notification:
            # notifications/initialized, notifications/cancelled and any other: no
            # request is long enough to cancel, and a notification is never answered.
            return None
        params = message.get("params", {})
        if not is_json_object(params):
            return error_response(request_id, INVALID_PARAMS, "params must be an object.")
        handler = self._methods.get(method)
        if handler is None:
            return error_response(
                request_id, METHOD_NOT_FOUND, f"Unknown method: {sanitize_for_log(method, 80)}"
            )
        if batched and method == "initialize":
            return error_response(request_id, INVALID_REQUEST, "initialize cannot be batched.")
        try:
            result = await handler(params, caller)
        except McpError as e:
            return error_response(request_id, e.code, e.message)
        except Exception as e:
            self._log.error(
                "MCP method %s failed: %s", sanitize_for_log(method, 80), sanitize_for_log(e)
            )
            return error_response(request_id, INTERNAL_ERROR, "Internal error.")
        return {"jsonrpc": JSONRPC_VERSION, "id": request_id, "result": result}

    async def _initialize(self, params: Mapping[str, Any], caller: Caller) -> object:
        requested = params.get("protocolVersion")
        if not isinstance(requested, str):
            raise McpError(INVALID_PARAMS, "initialize needs a protocolVersion.")
        version = (
            requested
            if requested in SUPPORTED_PROTOCOL_VERSIONS
            else SUPPORTED_PROTOCOL_VERSIONS[0]
        )
        return {
            "protocolVersion": version,
            # Nothing here changes while the server runs, and nothing is subscribed to.
            "capabilities": {
                "tools": {"listChanged": False},
                "resources": {"listChanged": False, "subscribe": False},
                "prompts": {"listChanged": False},
            },
            "serverInfo": {"name": SERVER_NAME, "version": self._version},
            "instructions": self._instructions,
        }

    async def _ping(self, params: Mapping[str, Any], caller: Caller) -> object:
        return {}

    async def _list_tools(self, params: Mapping[str, Any], caller: Caller) -> object:
        return {"tools": [tool.definition() for tool in self._tools.values()]}

    async def _call_tool(self, params: Mapping[str, Any], caller: Caller) -> object:
        name = params.get("name")
        tool = self._tools.get(name) if isinstance(name, str) else None
        if tool is None:
            raise McpError(INVALID_PARAMS, f"Unknown tool: {sanitize_for_log(name, 80)}")
        raw = params.get("arguments", {})
        if not is_json_object(raw):
            raise McpError(INVALID_PARAMS, "arguments must be an object.")
        try:
            arguments = tool.arguments.model_validate(raw)
        except ValidationError as e:
            problems = "; ".join(
                f"{'.'.join(str(part) for part in error['loc']) or 'arguments'}: {error['msg']}"
                for error in e.errors(include_url=False, include_input=False)
            )
            raise McpError(
                INVALID_PARAMS, sanitize_for_log(f"Invalid arguments: {problems}", MAX_ERROR_LENGTH)
            ) from e
        if tool.scope is not None and tool.scope not in caller.scopes:
            return _tool_result(
                {"error": "insufficient-scope", "detail": f"Requires scope: {tool.scope}."},
                is_error=True,
            )
        try:
            # Every read of one tool call is answered by one store (ADR 0057).
            with one_store():
                found = await tool.handler(arguments, caller)
            return _tool_result(found, is_error=False)
        except ToolError as e:
            return _tool_result({"error": sanitize_for_log(e, MAX_ERROR_LENGTH)}, is_error=True)
        except Exception as e:
            self._log.error("MCP tool %s failed: %s", tool.name, sanitize_for_log(e))
            return _tool_result({"error": "The tool could not read its data."}, is_error=True)

    async def _list_resources(self, params: Mapping[str, Any], caller: Caller) -> object:
        return {"resources": [resource.definition() for resource in self._resources.values()]}

    async def _list_resource_templates(self, params: Mapping[str, Any], caller: Caller) -> object:
        return {"resourceTemplates": []}

    async def _read_resource(self, params: Mapping[str, Any], caller: Caller) -> object:
        uri = params.get("uri")
        resource = self._resources.get(uri) if isinstance(uri, str) else None
        if resource is None:
            raise McpError(RESOURCE_NOT_FOUND, "Resource not found.")
        return {
            "contents": [
                {
                    "uri": resource.uri,
                    "mimeType": resource.mime_type,
                    "text": as_text(resource.read()),
                }
            ]
        }

    async def _list_prompts(self, params: Mapping[str, Any], caller: Caller) -> object:
        return {"prompts": [prompt.definition() for prompt in self._prompts.values()]}

    async def _get_prompt(self, params: Mapping[str, Any], caller: Caller) -> object:
        name = params.get("name")
        prompt = self._prompts.get(name) if isinstance(name, str) else None
        if prompt is None:
            raise McpError(INVALID_PARAMS, f"Unknown prompt: {sanitize_for_log(name, 80)}")
        given = params.get("arguments", {})
        if not is_json_object(given) or not all(isinstance(v, str) for v in given.values()):
            raise McpError(INVALID_PARAMS, "Prompt arguments are an object of strings.")
        known = {argument.name for argument in prompt.arguments}
        unknown = sorted(set(given) - known)
        missing = sorted(a.name for a in prompt.arguments if a.required and a.name not in given)
        if unknown or missing:
            raise McpError(
                INVALID_PARAMS,
                sanitize_for_log(
                    f"Prompt arguments: unknown {unknown or 'none'}, missing {missing or 'none'}.",
                    MAX_ERROR_LENGTH,
                ),
            )
        values = {name: sanitize_for_log(given.get(name, ""), MAX_ERROR_LENGTH) for name in known}
        return {
            "description": prompt.description,
            "messages": [
                {"role": "user", "content": {"type": "text", "text": prompt.text.format(**values)}}
            ],
        }


def _tool_result(value: object, is_error: bool) -> Dict[str, Any]:
    return {"content": [{"type": "text", "text": as_text(value)}], "isError": is_error}
