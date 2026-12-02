"""HTTP control-plane API for ardoq-sync (ADR 0007; contract in docs/api/openapi.yaml).

The scope names live here, in a module that imports nothing, so code that only
needs to name a scope (the MCP server on stdin and stdout) does not load the web
framework the routes are written with.
"""

SCOPE_READ = "sync.read"
SCOPE_OPERATE = "sync.operate"
SCOPE_ADMIN = "workspaces.admin"
SCOPE_INTEL = "intel.read"
