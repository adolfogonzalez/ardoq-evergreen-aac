"""ServiceNow Hardware Asset Management as the connector reads it (ADR 0032).

Four layers, each named by a setting and read whole by the connector's own
``sys_id`` keyset reader: hardware product models, the life cycle rows that say
when a model's support ends, hardware assets, and contracts with the optional
table that links a contract to the assets it covers.

A model becomes a record. An asset does not when it names a configuration item
the run read: its tag, state, warranty, lease and model dates are set on that
item's record, because identity resolution never merges two records of one
source and a second record of a server would be a second server. Only an asset
that names no item becomes a record of its own; one that names an item the run
did not read is counted and not published. A contract is never a record.

Nothing here does I/O: the connector passes its reader in, as it does to the AI
Control Tower reader.
"""

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from ardoq_sync.connectors.active_placement import site_and_unit
from ardoq_sync.connectors.servicenow_records import (
    CIS,
    CURRENCY_FIELDS,
    MODEL_LIFECYCLE_FIELDS,
    PRODUCT_NAME_COLUMNS,
    TableReader,
    amount_of,
    currency_of,
    date_of,
    derived_cost_row,
    display_of,
    fields_of,
    first_display,
    first_value,
    lifecycle_dates,
    read_layer,
    record_fields,
    record_names,
    take_earlier,
    upper_snake,
    value_of,
)
from ardoq_sync.csdm import DISPOSED, HARDWARE_ASSET_TYPE, HARDWARE_PRODUCT_MODEL_TYPE
from ardoq_sync.setting_parsers import ServiceNowTables
from ardoq_sync.utils.dog_tag import DOG_TAG_APM_FIELD, DOG_TAG_TRMP_FIELD

logger = logging.getLogger(__name__)

Link = Tuple[str, str, str]

HARDWARE_MODELS = "hardware_model"
HARDWARE_ASSETS = "hardware_asset"
INSTANCE_OF = "INSTANCE_OF"
# An asset in one of these substates is gone, whatever its state says.
_DISPOSED_SUBSTATES = frozenset({DISPOSED, "SOLD", "DONATED", "VENDOR_CREDIT"})
SOURCE_PLATFORM = "ServiceNow HAM"
COST_POOL = "Hardware"
MAX_TEXT_LENGTH = 200
# The day the vendor's support of the hardware itself ends: an input of the drift
# check, mapped to no Ardoq field.
HARDWARE_SUPPORT_FIELD = "hardware_end_of_support_date"

_STATE_FIELDS = ("install_status", "state", "u_state")
_SUBSTATE_FIELDS = ("substatus", "u_substatus")
_WARRANTY_FIELDS = ("warranty_expiration", "u_warranty_expiration")
_COST_FIELDS = ("total_cost", "payment_amount", "cost")
_CONTRACT_ASSET_FIELDS = ("asset", "alm_asset")
_CONTRACT_STATE_FIELDS = ("state", "substate")
# A contract in one of these states binds nobody: it gives no lease end.
_VOID_CONTRACT_STATES = frozenset({"DRAFT", "CANCELLED", "CANCELED"})
_LEASE = "LEASE"
_OWNER_FIELDS = ("owned_by.email", "managed_by.email")

MODEL_FIELDS: Tuple[str, ...] = (
    "sys_id",
    "sys_class_name",
    "name",
    "display_name",
    "model_number",
    "manufacturer",
    "u_dog_tag",
    *_OWNER_FIELDS,
)
ASSET_FIELDS: Tuple[str, ...] = (
    "sys_id",
    "sys_class_name",
    "display_name",
    "name",
    "asset_tag",
    "serial_number",
    "ci",
    "model",
    "u_dog_tag",
    *_STATE_FIELDS,
    *_SUBSTATE_FIELDS,
    *_WARRANTY_FIELDS,
    *_OWNER_FIELDS,
)
# Read only with site rotation attestation on as well (ADR 0033).
ASSET_PLACEMENT_FIELDS: Tuple[str, ...] = ("location", "rack", "u_rack")
CONTRACT_FIELDS: Tuple[str, ...] = (
    "sys_id",
    "sys_class_name",
    "number",
    "vendor",
    "starts",
    "ends",
    "contract_model",
    *CURRENCY_FIELDS,
    *_CONTRACT_STATE_FIELDS,
    *_COST_FIELDS,
)
CONTRACT_ASSET_FIELDS: Tuple[str, ...] = ("sys_id", "contract", *_CONTRACT_ASSET_FIELDS)


@dataclass
class HardwareInventory:
    """What one read of Hardware Asset Management adds to the run: the records of
    models and of assets that name no configuration item, their links, the
    contract spend rows, and what was counted and not published."""

    records: List[Dict[str, Any]] = field(default_factory=lambda: [])
    links: List[Link] = field(default_factory=lambda: [])
    cost_rows: List[Dict[str, Optional[str]]] = field(default_factory=lambda: [])
    folded: int = 0
    second_assets: int = 0
    unread_items: int = 0
    rows_without_currency: int = 0


def _text(row: Mapping[str, Any], name: str) -> Optional[str]:
    value = value_of(row, name)
    return value[:MAX_TEXT_LENGTH] if value else None


def asset_state(row: Mapping[str, Any]) -> Optional[str]:
    """An asset's life cycle state: DISPOSED when its substate says it is gone,
    else its state as upper-case words, such as IN_USE or RETIRED."""
    if upper_snake(first_display(row, _SUBSTATE_FIELDS)) in _DISPOSED_SUBSTATES:
        return DISPOSED
    return upper_snake(first_display(row, _STATE_FIELDS)) or None


def _record(
    kind: str, resource_type: str, row: Mapping[str, Any], fields: Dict[str, Any]
) -> Dict[str, Any]:
    sys_id = value_of(row, "sys_id")
    return {
        "id": sys_id,
        **record_names(row, PRODUCT_NAME_COLUMNS, sys_id),
        "kind": kind,
        "type": resource_type,
        "fields": fields,
    }


def model_fields(row: Mapping[str, Any], dates: Mapping[str, str]) -> Dict[str, Any]:
    """A hardware product model's node fields: its model number, manufacturer,
    owner and the dates its support ends."""
    fields = record_fields(row, HARDWARE_PRODUCT_MODEL_TYPE, (), None, DOG_TAG_TRMP_FIELD)
    model_number = _text(row, "model_number")
    if model_number:
        fields["model_number"] = model_number
    vendor = display_of(row, "manufacturer")
    if vendor:
        fields["vendor"] = vendor[:MAX_TEXT_LENGTH]
    fields.update(dates)
    return fields


def asset_fields(
    row: Mapping[str, Any], dates: Mapping[str, str], lease_end: Optional[str]
) -> Dict[str, Any]:
    """What an asset says of the hardware it is: its tag, serial number, state,
    warranty and lease end, and its model's support dates."""
    fields: Dict[str, Any] = {}
    for name in ("asset_tag", "serial_number"):
        value = _text(row, name)
        if value:
            fields[name] = value
    state = asset_state(row)
    if state:
        fields["asset_lifecycle_state"] = state
    warranty = date_of(row, _WARRANTY_FIELDS)
    if warranty:
        fields["warranty_expiration_date"] = warranty
    if lease_end:
        fields["lease_end_date"] = lease_end
    fields.update(dates)
    # An item's support dates are the earliest of its hardware's and its installed
    # products'; the drift check reads the hardware's own.
    hardware_support = dates.get("end_of_support_date")
    if hardware_support:
        fields[HARDWARE_SUPPORT_FIELD] = hardware_support
    return fields


def _covered_assets(read_table: TableReader, tables: ServiceNowTables) -> Dict[str, List[str]]:
    """The assets each contract covers, by contract; empty without the link table."""
    covered: Dict[str, Dict[str, None]] = {}
    if tables.ham.contract_assets:
        for row in read_table(tables.ham.contract_assets, CONTRACT_ASSET_FIELDS, ""):
            contract = value_of(row, "contract")
            asset = first_value(row, _CONTRACT_ASSET_FIELDS)
            if contract and asset:
                covered.setdefault(contract, {})[asset] = None
    return {contract: list(assets) for contract, assets in covered.items()}


def _is_lease(contract: Mapping[str, Any]) -> bool:
    """Whether a contract is a lease in force or run out: its model holds the
    whole word, and it is neither a draft nor cancelled."""
    if _LEASE not in upper_snake(display_of(contract, "contract_model")).split("_"):
        return False
    states = {upper_snake(display_of(contract, name)) for name in _CONTRACT_STATE_FIELDS}
    return not states & _VOID_CONTRACT_STATES


def _lease_ends(
    contracts: Sequence[Mapping[str, Any]], covered: Mapping[str, Sequence[str]]
) -> Dict[str, str]:
    """Per asset, the latest end date of a lease that covers it: a renewal
    replaces the lease it follows."""
    ends: Dict[str, str] = {}
    for contract in contracts:
        end = date_of(contract, ("ends",))
        if end is None or not _is_lease(contract):
            continue
        for asset in covered.get(value_of(contract, "sys_id") or "", ()):
            ends[asset] = max(end, ends.get(asset, end))
    return ends


def _fold(item: Dict[str, Any], found: Mapping[str, Any]) -> None:
    """Sets an asset's facts on its configuration item's record. The item keeps
    its own serial number, and a support date of its own that is earlier."""
    fields = fields_of(item)
    for name, value in found.items():
        if name == "serial_number" and fields.get(name):
            continue
        if name.startswith("end_of_"):
            continue
        fields[name] = value
    take_earlier(fields, found)


def read_hardware_assets(
    read_table: TableReader,
    tables: ServiceNowTables,
    records: Sequence[Dict[str, Any]],
    spend_rows: bool = True,
    placement: bool = False,
) -> HardwareInventory:
    """Reads Hardware Asset Management whole. ``records`` are the run's records so
    far: an asset that names one of its configuration items is folded onto it.
    ``spend_rows`` is false when a TBM cost table is the record of spend, so a
    contract's cost is not counted a second time. With ``placement`` an asset's
    location and rack are read, for an item that names none of its own."""
    ham = tables.ham
    inventory = HardwareInventory()
    dates = lifecycle_dates(read_layer(read_table, ham.lifecycles, MODEL_LIFECYCLE_FIELDS))
    models: Set[str] = set()
    for row in read_layer(read_table, ham.models, MODEL_FIELDS):
        sys_id = value_of(row, "sys_id") or ""
        models.add(sys_id)
        fields = model_fields(row, dates.get(sys_id, {}))
        inventory.records.append(_record(HARDWARE_MODELS, HARDWARE_PRODUCT_MODEL_TYPE, row, fields))
    contracts = read_layer(read_table, ham.contracts, CONTRACT_FIELDS)
    covered = _covered_assets(read_table, tables)
    lease_ends = _lease_ends(contracts, covered)
    items = {
        str(record["id"]): record
        for record in records
        if record.get("kind") == CIS and record.get("id")
    }
    # Where each asset's facts went: its item when folded, itself when published.
    placed: Dict[str, str] = {}
    folded_items: Set[str] = set()
    hardware: Set[str] = set()
    asset_request = (*ASSET_FIELDS, *ASSET_PLACEMENT_FIELDS) if placement else ASSET_FIELDS
    for row in read_layer(read_table, ham.assets, asset_request):
        sys_id = value_of(row, "sys_id") or ""
        model = value_of(row, "model") or ""
        found = asset_fields(row, dates.get(model, {}), lease_ends.get(sys_id))
        item = value_of(row, "ci") or ""
        hardware.add(sys_id)
        if item and item not in items:
            # Its item exists and was not read, so it is no asset without one.
            inventory.unread_items += 1
            continue
        if item:
            if item in folded_items:
                # The first asset by sys_id is the item's; a second is counted.
                inventory.second_assets += 1
                continue
            folded_items.add(item)
            _fold(items[item], found)
            if placement:
                where = site_and_unit(
                    display_of(row, "location"), first_display(row, ("rack", "u_rack"))
                )
                for name, value in where.items():
                    fields_of(items[item]).setdefault(name, value)
            placed[sys_id] = item
            continue
        fields = record_fields(row, HARDWARE_ASSET_TYPE, (), None, DOG_TAG_APM_FIELD)
        fields.update(found)
        inventory.records.append(_record(HARDWARE_ASSETS, HARDWARE_ASSET_TYPE, row, fields))
        placed[sys_id] = sys_id
        if model in models:
            inventory.links.append((sys_id, model, INSTANCE_OF))
    inventory.folded = len(folded_items)
    if spend_rows:
        covering = {
            contract: assets
            for contract, assets in covered.items()
            if hardware.intersection(assets)
        }
        _contract_spend(inventory, contracts, covering, placed, tables.asset_cost_currency)
    logger.info(
        "ServiceNow HAM: %d hardware models, %d assets folded onto their configuration "
        "item, %d assets published with none, %d second assets of one item and %d "
        "assets of an item not read not published, %d contract cost rows, %d left out "
        "for want of a currency.",
        len(models),
        inventory.folded,
        len(placed) - inventory.folded,
        inventory.second_assets,
        inventory.unread_items,
        len(inventory.cost_rows),
        inventory.rows_without_currency,
    )
    return inventory


def _contract_spend(
    inventory: HardwareInventory,
    contracts: Sequence[Mapping[str, Any]],
    covered: Mapping[str, Sequence[str]],
    placed: Mapping[str, str],
    default_currency: Optional[str],
) -> None:
    """One spend row for each contract in ``covered``, those known to cover
    hardware, with a cost and a start date, in the month it starts. It names an
    asset or item only when that is all the contract covers."""
    for contract in contracts:
        sys_id = value_of(contract, "sys_id") or ""
        cost = amount_of(contract, _COST_FIELDS)
        start = date_of(contract, ("starts",))
        assets = covered.get(sys_id)
        if cost is None or start is None or not assets:
            continue
        currency = currency_of(contract, default_currency)
        if currency is None:
            inventory.rows_without_currency += 1
            continue
        inventory.cost_rows.append(
            derived_cost_row(
                f"ham-contract-{sys_id}",
                start[:7],
                currency,
                SOURCE_PLATFORM,
                COST_POOL,
                placed.get(assets[0]) if len(assets) == 1 else None,
                actual_cost=cost,
            )
        )
