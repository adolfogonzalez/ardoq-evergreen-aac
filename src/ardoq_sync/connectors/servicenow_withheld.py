"""Which resource types a ServiceNow read may lack records of (ADR 0085).

ServiceNow leaves out of its answer each row the account may not read, and says
so in its count of the table alone. A record of a table it held rows back from
may therefore still be there though the read lacks it, so no record of a type
that table gives is taken for gone.

A table of applications, products, assets or value streams gives one type, or a
few that are known. A table of a class also answers with the rows of the classes
that extend it, each under the name of its own class, so the type of a row it
held back is not known. What is known is which types it is not: those of the
tables that gave every row they have. A class table is asked for no row of
another class that is read from a table of its own (``ServiceNowConnector``), and
a row of a class that extends one is held back from both.

Nothing here does I/O.
"""

from typing import AbstractSet, Dict, FrozenSet, Mapping, NamedTuple, Optional, Sequence, Tuple

from ardoq_sync.connectors.contract import UntoldTypes
from ardoq_sync.connectors.servicenow_names import DISCOVERED_SOFTWARE_TYPE, load_discovery_columns
from ardoq_sync.csdm import (
    AI_DIGITAL_ASSET_TYPE,
    AI_PRODUCT_MODEL_TYPE,
    ARCHITECTURE_DECISION_TYPE,
    BUSINESS_APPLICATION_TYPE,
    BUSINESS_CAPABILITY_CLASS,
    BUSINESS_OFFERING_TYPE,
    HARDWARE_ASSET_TYPE,
    HARDWARE_PRODUCT_MODEL_TYPE,
    SAAS_SUBSCRIPTION_TYPE,
    SOFTWARE_ENTITLEMENT_TYPE,
    TECHNICAL_OFFERING_TYPE,
    TECHNOLOGY_PRODUCT_TYPE,
    VALUE_STREAM_STAGE_TYPE,
    VALUE_STREAM_TYPE,
)
from ardoq_sync.setting_parsers import ServiceNowTables

CAUSE = "not every row of {tables} is known to have been given"
# The tables a cause names before it counts the rest: it is written on components.
MAX_TABLES_NAMED = 3
# The class whose records have one of two types, by what the offering is of.
OFFERING_CLASS = "service_offering"


class HeldBackTypes(NamedTuple):
    """What a read may lack: the types named, each with why, and what is known of
    the rows whose type is not."""

    unread: FrozenSet[str] = frozenset()
    causes: Mapping[str, str] = {}
    untold: Optional[UntoldTypes] = None


def _tables_by_type(tables: ServiceNowTables) -> Dict[str, Tuple[str, ...]]:
    """By resource type, the tables a record of it is made from. A subscription is
    named by the product it is to, so it is another record without the product."""
    business = tables.business
    products = (tables.tech_products, *tables.sam.models)
    optional: Dict[str, Optional[str]] = {
        BUSINESS_CAPABILITY_CLASS: business.capabilities,
        VALUE_STREAM_TYPE: business.value_streams,
        VALUE_STREAM_STAGE_TYPE: business.stages,
    }
    return {
        BUSINESS_APPLICATION_TYPE: (tables.business_apps,),
        TECHNOLOGY_PRODUCT_TYPE: products,
        AI_PRODUCT_MODEL_TYPE: tables.ai_product_models,
        AI_DIGITAL_ASSET_TYPE: tables.ai_digital_assets,
        HARDWARE_PRODUCT_MODEL_TYPE: tables.ham.models,
        HARDWARE_ASSET_TYPE: tables.ham.assets,
        SOFTWARE_ENTITLEMENT_TYPE: tables.sam.entitlements,
        SAAS_SUBSCRIPTION_TYPE: (*tables.sam.subscriptions, *products),
        DISCOVERED_SOFTWARE_TYPE: (load_discovery_columns().table,),
        **{kind: (table,) for kind, table in optional.items() if table},
    }


def software_tables(tables: ServiceNowTables, read: AbstractSet[str]) -> FrozenSet[str]:
    """The tables that say what is installed on a record and what is open against
    it: the inputs of threat intelligence. An install names a product, so where
    installs were ``read`` the tables of products are among them: one that is held
    back leaves the install without the name it is looked up by."""
    findings = (*tables.vr.vulnerable_items, *tables.vr.app_vulnerable_items, *tables.vr.tasks)
    installs = tables.sam.installs
    if not installs or installs not in read:
        return frozenset(findings)
    return frozenset({*findings, installs, tables.tech_products, *tables.sam.models})


def _types_of_class(table: str) -> Tuple[str, ...]:
    if table == OFFERING_CLASS:
        return (BUSINESS_OFFERING_TYPE, TECHNICAL_OFFERING_TYPE)
    return (table,)


def withheld_cause(tables: Sequence[str]) -> str:
    """Why the types ``tables`` give were not read whole, as a clause."""
    named = ", ".join(tables[:MAX_TABLES_NAMED])
    more = len(tables) - MAX_TABLES_NAMED
    return CAUSE.format(tables=f"{named} and {more} more" if more > 0 else named)


def held_back_types(
    tables: ServiceNowTables,
    read: AbstractSet[str],
    withheld: AbstractSet[str],
    own_types: Sequence[str] = (),
) -> HeldBackTypes:
    """The types a read may lack records of, of the tables it ``read``, those that
    held rows back among them (``withheld``). ``own_types`` are the types of the
    nodes the connector makes itself, which no row is. The architecture decisions
    have a rule of their own (ADR 0084) and are never of an untold type. The class
    of the business capabilities is a type of its own table's and a class like any
    other, so it is ruled out as a class is."""
    if not withheld:
        return HeldBackTypes()
    by_type = _tables_by_type(tables)
    causes = {
        kind: withheld_cause(held)
        for kind, sources in by_type.items()
        if (held := sorted(withheld & set(sources)))
    }
    classes = {*tables.ai_ci_classes, *tables.ci_classes, *tables.ham.ci_classes}
    held_classes = sorted(classes & withheld)
    if not held_classes:
        return HeldBackTypes(frozenset(causes), causes)
    whole_tables = (classes | {BUSINESS_CAPABILITY_CLASS}) & read - withheld
    whole = {kind for table in whole_tables for kind in _types_of_class(table)}
    made = set(by_type) - {BUSINESS_CAPABILITY_CLASS}
    ruled_out = frozenset({*made, *own_types, *whole, ARCHITECTURE_DECISION_TYPE})
    return HeldBackTypes(
        frozenset(causes), causes, UntoldTypes(ruled_out, withheld_cause(held_classes))
    )
