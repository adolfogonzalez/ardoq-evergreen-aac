"""A read-only Model Context Protocol server over the API's data source and the
canonical model's Gold views (ADR 0028). It holds no Ardoq token and no connector
secret, starts no operation and writes nothing.

``main`` is the ``ardoq-sync-mcp`` command. The protocol validates every tool's
arguments with pydantic, which the api extra installs and a plain install does
not hold, so the command checks for it before it imports the server and says
what to install when it is missing.
"""

import sys
from importlib import util
from typing import List, Optional

from ardoq_sync.utils.exceptions import ConfigurationError

API_EXTRA_INSTALL = "pip install 'ardoq-sync[api]'"
# What every server needs beyond a plain install, the one over a local model too.
REQUIRED_MODULES = ("pydantic",)


def require_api_extra(modules: tuple[str, ...] = REQUIRED_MODULES) -> None:
    """Raises ConfigurationError naming the extra when one of ``modules`` cannot
    be imported."""
    missing = [name for name in modules if util.find_spec(name) is None]
    if missing:
        raise ConfigurationError(
            f"ardoq-sync-mcp needs {', '.join(missing)}, which the api extra installs: "
            f"{API_EXTRA_INSTALL}"
        )


def main(argv: Optional[List[str]] = None) -> int:
    try:
        require_api_extra()
    except ConfigurationError as e:
        # Logging is set up by the server, which could not be imported.
        sys.stderr.write(f"Cannot start the MCP server: {e}\n")
        return 1
    from ardoq_sync.mcp.server import main as serve

    return serve(argv)
