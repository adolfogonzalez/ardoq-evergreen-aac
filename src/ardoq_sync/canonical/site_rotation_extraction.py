"""How a cleansed record supplies where a workload is active (ADR 0033).

The expression survivorship and data quality read each placement and rotation
attribute with. A site and a unit are at most ``MAX_TEXT_LENGTH`` characters,
as the connectors write them (``ardoq_sync.connectors.placement_names``). A
site, and the unit of a source the placement ledger reads a zone or an ESXi
host from, is cut at the limit wherever it falls: the ledger compares the text
of two runs to tell a move and makes its row IDs of it. Any other source's unit
is a name alone and is cut between two words, to the character as the connector
cuts it (ADR 0068). Statement text is built only from constants.
"""

from typing import Callable, Dict, Tuple

from ardoq_sync.canonical.layout import SOURCE_TABLE_TOKENS
from ardoq_sync.canonical.site_rotation_views import (
    ACTIVE_STATE,
    ARCHITECTURE_SOURCE_TABLE,
    DECLARED_ATTRIBUTES,
    HOST_SOURCE,
    HOSTING_SITE,
    HOSTING_UNIT,
    MAX_TEXT_LENGTH,
    PLACEMENT_ATTRIBUTES,
    REGION_SOURCES,
    SERVICENOW_SOURCE_TABLE,
)
from ardoq_sync.masking.views import sql_pattern

_NO_VALUE = "CAST(NULL AS STRING)"
# The sources whose unit the placement ledger reads a zone or a host from
# (``site_rotation_moves``). Their unit is compared between two runs and hashed
# into row IDs, so it is never cut otherwise than it was.
KEYED_UNIT_SOURCES: Tuple[str, ...] = (*REGION_SOURCES, HOST_SOURCE)

# Every character Python's ``str.isspace`` takes for a space, by its number, as a
# class of a regular expression that Databricks SQL and DuckDB read alike: the
# ``s`` class of either is ASCII's alone, and each leaves out some of these.
SPACE_CLASS = (
    r"\x{9}-\x{d}\x{1c}-\x{20}\x{85}\x{a0}\x{1680}\x{2000}-\x{200a}"
    r"\x{2028}-\x{2029}\x{202f}\x{205f}\x{3000}"
)
# Of a text's first characters, one more than the limit: all that ends in a
# character that is no space and stands before a space. So the last space that
# keeps the text within the limit ends it, with the spaces before that one.
_WHOLE_WORDS = f"(?s)^(.*[^{SPACE_CLASS}])[{SPACE_CLASS}]"
# All of a text from its first character that is no space to its last. The
# character after the leading spaces is no space, so a text of spaces alone is
# given up in one pass: an engine that backtracks tries no second way to read it.
_STRIPPED = f"(?s)^[{SPACE_CLASS}]*([^{SPACE_CLASS}](?:.*[^{SPACE_CLASS}])?)"


def cut_at_the_limit_sql(text: str) -> str:
    """``text`` cut at the limit, wherever it falls."""
    return f"substr({text}, 1, {MAX_TEXT_LENGTH})"


def stripped_sql(text: str) -> str:
    """``text`` without the spaces around it, of every kind ``str.strip`` takes:
    ``trim`` takes the space character alone on a warehouse."""
    return f"regexp_extract({text}, {sql_pattern(_STRIPPED)}, 1)"


def words_within_sql(text: str) -> str:
    """``text`` without the spaces around it: whole within the limit, else ended
    at the last space within it; one longer word is cut at the limit, and a text
    of spaces alone is none. ``placement_names.unit_named`` in SQL: for a text of
    one line that is no IP address both are held to the same answers, character
    for character. The reader alone writes a space for a run of control
    characters and answers nothing for an address; the statement keeps both."""
    whole = stripped_sql(text)
    words = (
        f"regexp_extract(substr({whole}, 1, {MAX_TEXT_LENGTH + 1}), {sql_pattern(_WHOLE_WORDS)}, 1)"
    )
    return (
        f"nullif(CASE WHEN length({whole}) <= {MAX_TEXT_LENGTH} THEN {whole} "
        f"ELSE coalesce(nullif({words}, ''), {cut_at_the_limit_sql(whole)}) END, '')"
    )


def extractions(field_sql: Callable[[str], str]) -> Dict[str, str]:
    """How a cleansed row supplies each attribute. ``field_sql`` gives the trimmed,
    non-blank text a record holds under a name at its top level or in its extra
    fields. The unit is cut between two words here, and at the limit for the
    sources ``source_extractions`` names."""
    out: Dict[str, str] = {ACTIVE_STATE: f"upper({field_sql(ACTIVE_STATE)})"}
    out[HOSTING_SITE] = cut_at_the_limit_sql(field_sql(HOSTING_SITE))
    out[HOSTING_UNIT] = words_within_sql(field_sql(HOSTING_UNIT))
    for name in DECLARED_ATTRIBUTES:
        out[name] = f"try_cast({field_sql(name)} AS BIGINT)"
    return out


def source_extractions(field_sql: Callable[[str], str]) -> Dict[Tuple[str, str], str]:
    """A declared element bound to a resource is given that resource's placement
    for Ardoq; the model takes placement from the resource alone. The unit of a
    source the ledger reads a zone or a host from keeps the cut its rows were
    written with."""
    keyed = cut_at_the_limit_sql(field_sql(HOSTING_UNIT))
    return {
        **{(ARCHITECTURE_SOURCE_TABLE, name): _NO_VALUE for name in PLACEMENT_ATTRIBUTES},
        **{(SOURCE_TABLE_TOKENS[source], HOSTING_UNIT): keyed for source in KEYED_UNIT_SOURCES},
    }


def survived_region(field_sql: Callable[[str], str]) -> Dict[Tuple[str, str], str]:
    """A ServiceNow record's region in survivorship: its site, written as a region
    is, lower case and without spaces. Data quality compares the region it reports."""
    site = f"replace(lower({field_sql(HOSTING_SITE)}), ' ', '')"
    return {(SERVICENOW_SOURCE_TABLE, "region"): f"nullif({site}, '')"}
