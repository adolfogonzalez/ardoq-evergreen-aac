"""``ardoq-sync-mcp``: the MCP server over standard input and output.

One JSON-RPC message per line is read from stdin and each answer is written as
one line to stdout; nothing else is ever written there, and logs go to stderr.
It reads from one of:

- ``--dev-seeded``: data held in memory, for trying the server out;
- the Unity Catalog read model, named by ``ARDOQ_API_DATABRICKS_HOST``,
  ``ARDOQ_API_SQL_WAREHOUSE_ID`` and ``ARDOQ_API_UNITY_CATALOG_SCHEMA``, with the
  canonical model's Gold views when ``ARDOQ_API_CANONICAL_GOLD_SCHEMA`` is set,
  as the service principal ``ARDOQ_API_DATABRICKS_CLIENT_ID`` and
  ``ARDOQ_API_DATABRICKS_CLIENT_SECRET`` name or, for an Azure workspace without
  them, the identity ``DefaultAzureCredential`` finds. With
  ``ARDOQ_API_SERVING_STORE=lakebase`` and the ``ARDOQ_API_LAKEBASE_*`` settings
  the same views are read from their copy in Lakebase Postgres, as the API reads
  them, with the warehouse behind it (ADR 0057);

and, with ``--architecture-path`` or ``ARDOQ_MCP_ARCHITECTURE_PATH``, a local C4
architecture model, which can also be served on its own.

The local process is the caller. It may read threat exposures only when
``ARDOQ_MCP_ALLOW_EXPOSURES=true``.
"""

import argparse
import asyncio
import json
import logging
import os
import sys
from dataclasses import replace
from importlib import metadata
from typing import (
    TYPE_CHECKING,
    BinaryIO,
    Callable,
    List,
    Mapping,
    Optional,
    Sequence,
    TextIO,
    Tuple,
)

from ardoq_sync.api import SCOPE_INTEL, SCOPE_READ
from ardoq_sync.api.settings import lakebase_serving_from_env, validate_gold_schema
from ardoq_sync.mcp import API_EXTRA_INSTALL, architecture_model
from ardoq_sync.mcp.prompts import PROMPTS
from ardoq_sync.mcp.protocol import (
    INVALID_REQUEST,
    MAX_MESSAGE_BYTES,
    Caller,
    McpServer,
    error_response,
    parse_error,
)
from ardoq_sync.mcp.resources import build_resources
from ardoq_sync.publish_target import (
    API_PUBLISH_TARGET_SETTING,
    TARGET_NONE,
    parse_publish_target,
)
from ardoq_sync.store.sql_warehouse import (
    SqlWarehouseClient,
    validate_schema_name,
    validate_warehouse_id,
    validate_workspace_url,
)
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.security import sanitize_for_log

if TYPE_CHECKING:
    # The data source and the Gold views are read through the API's query layer,
    # which the web framework of the api extra comes with. They are imported where
    # a server over data is built, so one over a local model alone needs neither.
    from ardoq_sync.api.service.data import DataSource
    from ardoq_sync.mcp.gold_queries import GoldViews

logger = logging.getLogger(__name__)

PACKAGE = "ardoq-sync"
LOCAL_SUBJECT = "local"
ARCHITECTURE_PATH_VARIABLE = "ARDOQ_MCP_ARCHITECTURE_PATH"
ALLOW_EXPOSURES_VARIABLE = "ARDOQ_MCP_ALLOW_EXPOSURES"
WAREHOUSE_MAX_WAIT_SECONDS = 60
INSTRUCTIONS = (
    "Read-only access to what ardoq-sync knows about the estate: its sources and their "
    "catalogues, the canonical entities with the source of each attribute, drift, policy "
    "and exposure findings from signed evidence, and data quality. Nothing here starts a "
    "sync or changes Ardoq, a source or a record."
)
Closer = Callable[[], None]


def package_version() -> str:
    try:
        return metadata.version(PACKAGE)
    except metadata.PackageNotFoundError:
        return "0"


def build_server(
    data: Optional["DataSource"],
    gold: Optional["GoldViews"],
    architecture_path: Optional[str] = None,
    gold_schema: Optional[str] = None,
    read_schema: Optional[str] = None,
    publishing_off: bool = False,
    review_pack_seconds: Optional[float] = None,
) -> McpServer:
    """The server over ``data`` and ``gold``; either transport serves it.
    ``publishing_off`` is true where the deployment publishes to no Ardoq
    environment: the readiness tool then says so instead of answering.
    ``review_pack_seconds`` is how long one review pack may take, the tools'
    own bound when None; a ``ValueError`` where it is no time above zero."""
    if data is None and gold is None:
        tools = [architecture_model.tool(architecture_path)] if architecture_path else []
    else:
        from ardoq_sync.api.service.review_pack import checked_seconds
        from ardoq_sync.mcp.tools import ToolData, build_tools

        held = ToolData(data, gold, architecture_path, publishing_off=publishing_off)
        if review_pack_seconds is not None:
            held = replace(held, review_pack_seconds=checked_seconds(review_pack_seconds))
        tools = build_tools(held)
    return McpServer(
        tools,
        build_resources(gold_schema, read_schema),
        PROMPTS,
        package_version(),
        INSTRUCTIONS,
    )


def _architecture_path(raw: Optional[str]) -> Optional[str]:
    if not raw:
        return None
    path = os.path.realpath(raw)
    if not os.path.exists(path):
        raise ConfigurationError("The architecture model path does not exist.")
    return path


def configured_server(
    env: Mapping[str, str], dev_seeded: bool, architecture_path: Optional[str]
) -> Tuple[McpServer, Sequence[Closer]]:
    """The server the environment and options describe, and what to close when it
    stops. A setting that is missing or refused raises ConfigurationError, and so
    does a server over data where the api extra is not installed."""
    model_path = _architecture_path(architecture_path or env.get(ARCHITECTURE_PATH_VARIABLE))
    host = env.get("ARDOQ_API_DATABRICKS_HOST", "").strip()
    if dev_seeded and host:
        raise ConfigurationError(
            "--dev-seeded serves seeded data; unset ARDOQ_API_DATABRICKS_HOST to use it."
        )
    if not dev_seeded and not host:
        if model_path is None:
            raise ConfigurationError(
                "Nothing to serve: set the ARDOQ_API_DATABRICKS_HOST settings, give "
                "--architecture-path, or pass --dev-seeded."
            )
        return build_server(None, None, model_path), ()
    try:
        return _server_over_data(env, host, model_path)
    except ModuleNotFoundError as e:
        raise ConfigurationError(
            f"Serving data needs the api extra ({sanitize_for_log(e.name)} is not "
            f"installed): {API_EXTRA_INSTALL}. A local model alone "
            "(--architecture-path) is served without it."
        ) from e


def _server_over_data(
    env: Mapping[str, str], host: str, model_path: Optional[str]
) -> Tuple[McpServer, Sequence[Closer]]:
    """Seeded data without ``host``; otherwise the Unity Catalog read model there."""
    from ardoq_sync.api.service.data import ServiceData
    from ardoq_sync.mcp.gold_queries import GoldViews

    off = (
        parse_publish_target(env.get(API_PUBLISH_TARGET_SETTING), API_PUBLISH_TARGET_SETTING)
        == TARGET_NONE
    )
    if not host:
        seeded = build_server(
            ServiceData.seeded(), GoldViews.seeded(), model_path, publishing_off=off
        )
        return seeded, ()
    from ardoq_sync.api.service.unity_catalog_data import UnityCatalogData
    from ardoq_sync.utils.databricks_auth import workspace_credential

    schema = validate_schema_name(env.get("ARDOQ_API_UNITY_CATALOG_SCHEMA", "").strip())
    raw_gold = env.get("ARDOQ_API_CANONICAL_GOLD_SCHEMA", "").strip()
    gold_schema = validate_gold_schema(raw_gold) if raw_gold else None
    workspace = validate_workspace_url(host, "ARDOQ_API_DATABRICKS_HOST")
    serving = lakebase_serving_from_env(env)
    credential = workspace_credential(
        workspace,
        env.get("ARDOQ_API_DATABRICKS_CLIENT_ID", "").strip() or None,
        env.get("ARDOQ_API_DATABRICKS_CLIENT_SECRET") or None,
    )
    warehouse = SqlWarehouseClient(
        workspace,
        validate_warehouse_id(env.get("ARDOQ_API_SQL_WAREHOUSE_ID", "").strip()),
        credential,
        max_wait_seconds=WAREHOUSE_MAX_WAIT_SECONDS,
    )
    gold = GoldViews.over_warehouse(warehouse.execute, gold_schema) if gold_schema else None
    warehouse_data = UnityCatalogData(warehouse, schema, gold_schema)
    data: "DataSource" = warehouse_data
    closers: Tuple[Closer, ...] = (warehouse.close,)
    if serving is not None:
        # The same switch as the API's: the copy answers, the warehouse stays
        # behind it, and the identity that reads both is the one above.
        from ardoq_sync.api.service.serving_store import SwitchedData, lakebase_backend

        copy = lakebase_backend(
            workspace, credential, serving, schema, gold_schema, True, warehouse_data
        )
        data = SwitchedData(copy.switch, copy.data, data)
        if gold is not None and gold_schema:
            gold = GoldViews.switched(
                copy.switch,
                GoldViews.over_warehouse(copy.client.execute, gold_schema, copy.dialect),
                gold,
            )
        closers = (*copy.closers, *closers)
    server = build_server(data, gold, model_path, gold_schema, schema, off)
    return server, closers


def local_caller(env: Mapping[str, str]) -> Caller:
    scopes = {SCOPE_READ}
    if env.get(ALLOW_EXPOSURES_VARIABLE, "").strip().lower() == "true":
        scopes.add(SCOPE_INTEL)
    return Caller(LOCAL_SUBJECT, frozenset(scopes))


def read_message(stream: BinaryIO) -> Optional[bytes]:
    """The next line of ``stream`` without its newline; None at its end. A line past
    MAX_MESSAGE_BYTES is read to its end and returned as that many bytes and one
    more, so the caller can tell it was refused without holding it."""
    line = stream.readline(MAX_MESSAGE_BYTES + 1)
    if not line:
        return None
    if len(line) > MAX_MESSAGE_BYTES and not line.endswith(b"\n"):
        while True:
            rest = stream.readline(MAX_MESSAGE_BYTES)
            if not rest or rest.endswith(b"\n"):
                return line
    return line.rstrip(b"\r\n")


async def answer_line(server: McpServer, line: bytes, caller: Caller) -> Optional[str]:
    """What to write for one line read: its answer as one line of JSON, or None."""
    if len(line) > MAX_MESSAGE_BYTES:
        response: object = error_response(
            None, INVALID_REQUEST, f"A message is at most {MAX_MESSAGE_BYTES} bytes."
        )
    else:
        try:
            message: object = json.loads(line)
        except (ValueError, RecursionError):
            response = parse_error()
        else:
            response = await server.handle(message, caller)
    if response is None:
        return None
    # ASCII and no newline inside: one message is one line.
    return json.dumps(response, ensure_ascii=True, separators=(",", ":"))


async def serve(server: McpServer, caller: Caller, source: BinaryIO, sink: TextIO) -> None:
    """Answers the messages of ``source`` until it ends."""
    while True:
        line = await asyncio.to_thread(read_message, source)
        if line is None:
            return
        if not line.strip():
            continue
        answer = await answer_line(server, line, caller)
        if answer is not None:
            sink.write(answer + "\n")
            sink.flush()


def _log_to_stderr() -> None:
    root = logging.getLogger()
    for handler in list(root.handlers):
        root.removeHandler(handler)
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    root.addHandler(handler)
    root.setLevel(logging.INFO)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ardoq-sync-mcp",
        description="A read-only MCP server over the ardoq-sync read model, on stdin and stdout.",
    )
    parser.add_argument(
        "--dev-seeded", action="store_true", help="Serve data held in memory, for development."
    )
    parser.add_argument(
        "--architecture-path",
        default="",
        help=f"A local C4 architecture repository or manifest ({ARCHITECTURE_PATH_VARIABLE}).",
    )
    args = parser.parse_args(argv)
    _log_to_stderr()
    try:
        server, closers = configured_server(os.environ, args.dev_seeded, args.architecture_path)
    except ConfigurationError as e:
        logger.error("Cannot start the MCP server: %s", sanitize_for_log(e))
        return 1
    logger.info("Serving %d tool(s) on stdin and stdout.", len(server.tool_names))
    try:
        asyncio.run(serve(server, local_caller(os.environ), sys.stdin.buffer, sys.stdout))
    except KeyboardInterrupt:
        logger.info("Interrupted - shutting down.")
    finally:
        for close in closers:
            close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
