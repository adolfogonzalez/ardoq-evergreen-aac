"""The views the API and the MCP server read, and so the tables the Lakebase copy
holds (ADR 0057): the allow-list a Postgres statement may name.

They are declared once, in ``serving_tables.json`` beside the API package. The
Terraform that creates the synced tables reads the same file, so a view added
there is copied and may be read, and one that is not there is neither.
"""

import json
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from typing import FrozenSet, Tuple

from ardoq_sync.api.core.lakebase import validate_postgres_identifier
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.json_types import is_json_array, is_json_object

LAYER_READ_MODEL = "read_model"
LAYER_GOLD = "gold"
LAYERS = (LAYER_READ_MODEL, LAYER_GOLD)
# The only mode a view can be copied in: a snapshot needs nothing of its source
# but SELECT, while the incremental modes need a change data feed, which a view
# has none of.
SCHEDULING_POLICY = "SNAPSHOT"
_FILE = "serving_tables.json"


@dataclass(frozen=True)
class ServedTable:
    """One view and its copy, which has the view's own name."""

    view: str
    layer: str
    primary_key: Tuple[str, ...]
    # Read by the MCP tools alone: copied, and readable, only where they are on.
    mcp: bool = False


def _table(entry: object) -> ServedTable:
    if not is_json_object(entry):
        raise ConfigurationError("Each served table is an object.")
    view: object = entry.get("view")
    layer: object = entry.get("layer")
    keys: object = entry.get("primary_key")
    mcp: object = entry.get("mcp", False)
    if not isinstance(view, str) or layer not in LAYERS or not is_json_array(keys) or not keys:
        raise ConfigurationError("A served table names its view, layer and primary key.")
    if not isinstance(mcp, bool) or (mcp and layer != LAYER_GOLD):
        raise ConfigurationError("Only a Gold view may be marked as the MCP tools' alone.")
    columns = tuple(validate_postgres_identifier(str(key), "A primary key column") for key in keys)
    return ServedTable(
        validate_postgres_identifier(view, "A served table"), str(layer), columns, mcp
    )


@lru_cache(maxsize=1)
def served_tables() -> Tuple[ServedTable, ...]:
    """Every served table, in the order the file lists them."""
    text = resources.files("ardoq_sync.api").joinpath(_FILE).read_text(encoding="utf-8")
    document: object = json.loads(text)
    entries: object = document.get("tables") if is_json_object(document) else None
    if not is_json_array(entries) or not entries:
        raise ConfigurationError("serving_tables.json lists no table.")
    tables = tuple(_table(entry) for entry in entries)
    if len({table.view for table in tables}) != len(tables):
        raise ConfigurationError("serving_tables.json names a view twice.")
    return tables


def served_views(gold: bool, mcp: bool) -> FrozenSet[str]:
    """The names a statement may read: the read model's views and, when ``gold``
    says a Gold schema is configured, the Gold views; of those, the ones only
    the MCP tools read when ``mcp`` says the tools are served."""
    return frozenset(
        table.view
        for table in served_tables()
        if table.layer == LAYER_READ_MODEL or (gold and (mcp or not table.mcp))
    )
