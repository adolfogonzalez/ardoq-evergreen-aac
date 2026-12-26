"""Which Collibra relation types mean what (ADR 0073).

A relation in Collibra's Core API names its type by ID only, so the connector
is told which types to read, each by its public ID or its resource ID, and what
a relation of that type means:

- ``contains``: one end holds the other. It places a table or a data set of
  the tree under its system, through whatever lies between them, such as a
  schema or a database. Read whole, or the source fails for the run.
- ``element``: one end is the table or data set a data element, such as a
  column, belongs to. It only lifts a flow between data elements to the
  assets of the tree, and its read may be cut at the limit.
- ``flows``: one end sends data to the other. Its read may be cut too.

The end a rule names is the holder, the table or data set, or the sender:
``head``, the relation's ``source``, unless the rule says ``tail``.

``COLLIBRA_RELATION_TYPES`` holds the rules as ``<type>=<meaning>[:<end>]``,
separated by commas. Left out, the rules are ``DEFAULT_RELATION_RULES``: the
out-of-the-box types of Collibra's documentation, by the public IDs it gives
them, none of them confirmed against an instance. ``none`` reads no relation.
"""

import re
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

from ardoq_sync.models import DEFAULT_REF_TYPE_FLOWS_TO
from ardoq_sync.utils.exceptions import ConfigurationError

CONTAINS = "contains"
ELEMENT = "element"
FLOWS = "flows"
MEANINGS: Tuple[str, ...] = (CONTAINS, ELEMENT, FLOWS)
HEAD = "head"
TAIL = "tail"
ENDS: Tuple[str, ...] = (HEAD, TAIL)

SETTING = "COLLIBRA_RELATION_TYPES"
# The setting's value that reads no relation at all.
NO_RELATIONS = "none"
MAX_RELATION_RULES = 40
MAX_SETTING_LENGTH = 8000
# A public ID as Collibra documents it: ASCII letters and digits, and the "_C"
# that ends one a customer made.
_PUBLIC_ID = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,99}")
_UUID = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")

# The extra field that keeps the type of each connection of an asset for the
# curated model, [target node ID, type] each; Ardoq is sent the connections.
RELATIONSHIPS_FIELD = "collibra_relationships"
# The curated model's type of a flow, as a declared flow has it, and of a
# connection whose nature is not recorded.
FLOWS_TO = DEFAULT_REF_TYPE_FLOWS_TO
CONNECTS = "CONNECTS"

# What an asset's record says of its place under a system and of its flows.
CONTAINMENT_FIELD = "collibra_containment"
FLOWS_FIELD = "collibra_flows"
FOUND = "Found"
NONE_FOUND = "None found"
NOT_REPORTED_NO_TYPE = "Not reported: Collibra holds relations, none of a configured type"
NOT_REPORTED_OFF_TREE = (
    "Not reported: no relation of a configured type joins two assets that were read"
)
# The asset's own flows were read, and none could be drawn: each is inside one
# asset, or between a table and a system no table of the other end is under.
NOT_REPORTED_UNDRAWN = "Not reported: its flows join no two tables and no two systems"
NOT_READ_OFF = "Not read: no relation type is configured"
NOT_READ_CUT = "Not read: the read was cut at its limit"
NOT_READ_TYPES = "Not read: Collibra's list of relation types was not read whole"
STATES: Tuple[str, ...] = (
    FOUND,
    NONE_FOUND,
    NOT_REPORTED_NO_TYPE,
    NOT_REPORTED_OFF_TREE,
    NOT_REPORTED_UNDRAWN,
    NOT_READ_OFF,
    NOT_READ_CUT,
    NOT_READ_TYPES,
)
# Set on a system whose sensitivity is the most sensitive of the tables it
# holds and not a value stated on the system: the rank of that value, 3 the
# most sensitive. The curated model lets such a value survive only above what
# another source states, never below it.
ROLLED_UP_RANK_FIELD = "collibra_rolled_up_sensitivity_rank"


@dataclass(frozen=True)
class RelationRule:
    """One relation type and what a relation of it means.

    type_ref: the type's public ID, or its resource ID (a UUID, lower case).
    end: the end that holds, that is the table or data set, or that sends.
    """

    type_ref: str
    meaning: str
    end: str = HEAD

    @property
    def by_resource_id(self) -> bool:
        return _UUID.fullmatch(self.type_ref) is not None


# Collibra's out-of-the-box relation types, by the public IDs of its
# documentation ("Out-of-the-box relation types", read on 2026-12-26). A table
# is part of a schema or a database, a schema belongs to a technology asset,
# and a technology asset, such as a system, groups others; a column is part of
# a table and a data set contains data elements; and the lineage Collibra
# records is "Data Element targets / sources Data Element", whose head sends.
DEFAULT_RELATION_RULES: Tuple[RelationRule, ...] = (
    RelationRule("SchemaContainsTable", CONTAINS),
    RelationRule("TableIsPartOfDatabase", CONTAINS, TAIL),
    RelationRule("TechnologyAssetHasSchema", CONTAINS),
    RelationRule("TechnologyAssetGroupsTechnologyAsset", CONTAINS),
    RelationRule("ColumnIsPartOfTable", ELEMENT, TAIL),
    RelationRule("DataSetContainsDataElement", ELEMENT),
    RelationRule("DataElementTargetsDataElement", FLOWS),
)


def _rule(entry: str, key: str) -> RelationRule:
    reference, _, stated = entry.partition("=")
    meaning, with_end, end = stated.partition(":")
    reference, meaning = reference.strip(), meaning.strip().lower()
    end = end.strip().lower() if with_end else HEAD
    is_uuid = _UUID.fullmatch(reference) is not None
    # An entry without "=" has no meaning, and one without a type no reference.
    if (
        not (is_uuid or _PUBLIC_ID.fullmatch(reference))
        or meaning not in MEANINGS
        or end not in ENDS
    ):
        raise ConfigurationError(
            f"{key} must be comma-separated <relation type>=<meaning>[:<end>] rules: the "
            "type a public ID of ASCII letters, digits and underscores or a resource ID "
            f"(UUID), the meaning one of {', '.join(MEANINGS)}, the end head or tail."
        )
    return RelationRule(reference.lower() if is_uuid else reference, meaning, end)


def parse_relation_rules(raw: Optional[str], key: str = SETTING) -> Tuple[RelationRule, ...]:
    """The rules of ``raw``: the documented defaults when it is left out, none
    for ``none``. A rule that is not well formed, a type named twice or more
    than ``MAX_RELATION_RULES`` rules stop the run."""
    if raw is None or not raw.strip():
        return DEFAULT_RELATION_RULES
    if len(raw) > MAX_SETTING_LENGTH:
        raise ConfigurationError(f"{key} must be at most {MAX_SETTING_LENGTH} characters.")
    if raw.strip().lower() == NO_RELATIONS:
        return ()
    entries = [entry for entry in raw.split(",") if entry.strip()]
    if len(entries) > MAX_RELATION_RULES:
        raise ConfigurationError(f"{key} must name at most {MAX_RELATION_RULES} relation types.")
    rules: Dict[str, RelationRule] = {}
    for entry in entries:
        rule = _rule(entry, key)
        if rule.type_ref in rules:
            raise ConfigurationError(f"{key} must name each relation type once.")
        rules[rule.type_ref] = rule
    return tuple(rules.values())


def state_without(
    configured: bool, cut: bool, relations: int, placed: int, others: bool, listed: bool = True
) -> str:
    """What an asset says of a meaning it has nothing of: nothing was found,
    nothing was reported, or it was not read.

    configured: a rule of the meaning is set. cut: its read stopped at the
    limit. relations: how many relations of its types were read. placed: how
    many of them join assets of the tree. others: Collibra holds a relation of
    some type, asked only when none of the configured types was read. listed:
    the relation types were read whole, so the configured ones could be found.
    """
    if not configured:
        return NOT_READ_OFF
    if not listed:
        return NOT_READ_TYPES
    if cut:
        return NOT_READ_CUT
    if placed:
        return NONE_FOUND
    if relations:
        return NOT_REPORTED_OFF_TREE
    return NOT_REPORTED_NO_TYPE if others else NONE_FOUND
