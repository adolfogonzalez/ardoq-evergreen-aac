"""The licence position ServiceNow Software Asset Management holds (ADR 0032).

Three layers, each named by a setting and read whole by the connector's own
``sys_id`` keyset reader: entitlements, licence compliance results and
reclamation candidates. An entitlement is a record. A compliance result and the
reclamation candidates of a product set fields on that product's record.

Four kinds of cost row are derived, in the shape of a TBM cost row: what an
entitlement cost, in the month it was bought; a product's true-up exposure, as a
forecast; and a product's reclamation savings. The first is spend, and is not
derived when a TBM cost table is the record of spend. The fourth kind, contract
spend, is derived by the hardware reader.

A licence key is never asked for: an entitlement is known by its tag and number.
"""

import logging
from datetime import date
from decimal import Decimal
from typing import Any, Dict, Mapping, Optional, Tuple

from ardoq_sync.connectors.servicenow_records import (
    CURRENCY_FIELDS,
    TableReader,
    amount_of,
    currency_of,
    date_of,
    derived_cost_row,
    display_of,
    fields_of,
    first_display,
    read_layer,
    record_fields,
    value_of,
    whole_number_of,
)
from ardoq_sync.connectors.servicenow_sam import (
    INSTANCE_OF,
    MAX_TEXT_LENGTH,
    MODEL_REFERENCE_FIELDS,
    PRODUCT_FIELDS,
    Products,
    SoftwareInventory,
)
from ardoq_sync.csdm import COMPLIANCE_STATUSES as COMPLIANCE_STATUSES
from ardoq_sync.csdm import COMPLIANT, NON_COMPLIANT, OVER_LICENSED, SOFTWARE_ENTITLEMENT_TYPE
from ardoq_sync.setting_parsers import ServiceNowTables
from ardoq_sync.utils.dog_tag import DOG_TAG_TRMP_FIELD

logger = logging.getLogger(__name__)

ENTITLEMENTS = "software_entitlement"
SOURCE_PLATFORM = "ServiceNow SAM"
COST_POOL = "Software"

_LICENSE_NUMBER_FIELDS = ("license_number", "agreement_number", "u_license_number")
_METRIC_FIELDS = ("license_metric", "metric_group", "u_license_metric")
_RIGHTS_FIELDS = ("rights", "purchased_rights", "quantity")
_PURCHASE_DATE_FIELDS = ("purchase_date", "start_date")
_UNLICENSED_FIELDS = ("unlicensed_installs", "unlicensed_install", "not_allocated")
_OVER_LICENSED_FIELDS = ("over_licensed_cost", "over_licensed_amount")
_OWNED_FIELDS = ("rights_owned", "owned", "purchased_rights")
_SAVINGS_FIELDS = ("potential_savings", "savings", "cost_savings")

# No field of a licence key: an entitlement is known by its tag and its number.
ENTITLEMENT_FIELDS: Tuple[str, ...] = (
    "sys_id",
    "sys_class_name",
    "display_name",
    "asset_tag",
    "u_dog_tag",
    "cost",
    "owned_by.email",
    *_LICENSE_NUMBER_FIELDS,
    *_METRIC_FIELDS,
    *_RIGHTS_FIELDS,
    *_PURCHASE_DATE_FIELDS,
    *MODEL_REFERENCE_FIELDS,
    *CURRENCY_FIELDS,
)
RESULT_FIELDS: Tuple[str, ...] = tuple(
    dict.fromkeys(
        (
            "sys_id",
            "sys_class_name",
            "true_up_cost",
            *PRODUCT_FIELDS,
            *_UNLICENSED_FIELDS,
            *_OVER_LICENSED_FIELDS,
            *_OWNED_FIELDS,
            *CURRENCY_FIELDS,
        )
    )
)
RECLAMATION_FIELDS: Tuple[str, ...] = (
    "sys_id",
    "software_model",
    *PRODUCT_FIELDS,
    *_SAVINGS_FIELDS,
    *CURRENCY_FIELDS,
)


def compliance_status(unlicensed: int, true_up: Optional[Decimal], over: Optional[Decimal]) -> str:
    if unlicensed > 0 or true_up is not None:
        return NON_COMPLIANT
    return OVER_LICENSED if over is not None else COMPLIANT


class _Costs:
    """Builds the derived cost rows, leaving out and counting one with no currency."""

    def __init__(self, inventory: SoftwareInventory, default: Optional[str], today: date) -> None:
        self._inventory = inventory
        self._default = default
        self.period = today.isoformat()[:7]

    def currency(self, row: Mapping[str, Any]) -> Optional[str]:
        return currency_of(row, self._default)

    def add(
        self, row: Mapping[str, Any], record_id: str, period: str, target: str, **amounts: Decimal
    ) -> None:
        self.add_in(self.currency(row), record_id, period, target, **amounts)

    def add_in(
        self,
        currency: Optional[str],
        record_id: str,
        period: str,
        target: str,
        **amounts: Decimal,
    ) -> None:
        if currency is None:
            self._inventory.rows_without_currency += 1
            return
        self._inventory.cost_rows.append(
            derived_cost_row(
                record_id, period, currency, SOURCE_PLATFORM, COST_POOL, target, **amounts
            )
        )

    def position(self, kind: str, product_id: str, sums: "_Sums", amount_name: str) -> None:
        """One row for each currency a product's amounts are in, named by what it is
        and not by its month, so the same position restated is the same record."""
        for currency in sorted(sums, key=str):
            self.add_in(
                currency,
                f"sam-{kind}-{product_id}-{currency}",
                self.period,
                product_id,
                **{amount_name: sums[currency]},
            )


# A product's amounts by the currency they are in; None where a row names none.
_Sums = Dict[Optional[str], Decimal]


def _sum(sums: _Sums, currency: Optional[str], amount: Optional[Decimal]) -> None:
    if amount is not None:
        sums[currency] = sums.get(currency, Decimal(0)) + amount


def _one_amount(sums: _Sums) -> Optional[float]:
    """The amount when it is in one currency: a number cannot say two."""
    return float(next(iter(sums.values()))) if len(sums) == 1 else None


def _entitlements(
    read_table: TableReader,
    tables: ServiceNowTables,
    products: Products,
    inventory: SoftwareInventory,
    costs: Optional[_Costs],
) -> None:
    for row in read_layer(read_table, tables.sam.entitlements, ENTITLEMENT_FIELDS):
        sys_id = value_of(row, "sys_id") or ""
        fields = record_fields(row, SOFTWARE_ENTITLEMENT_TYPE, (), None, DOG_TAG_TRMP_FIELD)
        fields["entitlement_id"] = (value_of(row, "asset_tag") or sys_id)[:MAX_TEXT_LENGTH]
        for name, sources in (
            ("license_number", _LICENSE_NUMBER_FIELDS),
            ("license_metric", _METRIC_FIELDS),
        ):
            value = first_display(row, sources)
            if value:
                fields[name] = value[:MAX_TEXT_LENGTH]
        rights = whole_number_of(row, _RIGHTS_FIELDS)
        if rights is not None:
            fields["purchased_rights"] = rights
        cost = amount_of(row, ("cost",))
        purchased = date_of(row, _PURCHASE_DATE_FIELDS)
        if cost is not None:
            fields["license_cost"] = float(cost)
        if purchased:
            fields["purchase_date"] = purchased
        inventory.records.append(
            {
                "id": sys_id,
                "name": display_of(row, "display_name") or fields["entitlement_id"],
                "kind": ENTITLEMENTS,
                "type": SOFTWARE_ENTITLEMENT_TYPE,
                "fields": fields,
            }
        )
        product = products.named_by(row, MODEL_REFERENCE_FIELDS)
        if product is not None:
            inventory.links.append((sys_id, str(product["id"]), INSTANCE_OF))
        if costs is not None and cost is not None and purchased:
            costs.add(row, f"sam-entitlement-{sys_id}", purchased[:7], sys_id, actual_cost=cost)


def _results(
    read_table: TableReader,
    tables: ServiceNowTables,
    products: Products,
    inventory: SoftwareInventory,
    costs: _Costs,
) -> None:
    """Each product's licence position, summed over the result rows that name it."""
    totals: Dict[str, Dict[str, Any]] = {}
    for row in read_layer(read_table, tables.sam.results, RESULT_FIELDS):
        product = products.named_by(row, PRODUCT_FIELDS)
        if product is None:
            inventory.results_skipped += 1
            continue
        total = totals.setdefault(
            str(product["id"]), {"product": product, "unlicensed": 0, "true_up": {}}
        )
        total["unlicensed"] += whole_number_of(row, _UNLICENSED_FIELDS) or 0
        _sum(total["true_up"], costs.currency(row), amount_of(row, ("true_up_cost",)))
        total["over"] = total.get("over") or amount_of(row, _OVER_LICENSED_FIELDS)
        owned = whole_number_of(row, _OWNED_FIELDS)
        if owned is not None:
            total["owned"] = total.get("owned", 0) + owned
    for product_id in sorted(totals):
        total = totals[product_id]
        fields = fields_of(total["product"])
        true_up: _Sums = total["true_up"]
        fields["license_compliance_status"] = compliance_status(
            total["unlicensed"], max(true_up.values()) if true_up else None, total.get("over")
        )
        fields["unlicensed_installs"] = total["unlicensed"]
        if "owned" in total:
            fields["purchased_rights"] = total["owned"]
        amount = _one_amount(true_up)
        if amount is not None:
            fields["true_up_cost"] = amount
        costs.position("trueup", product_id, true_up, "forecast_cost")


def _reclamation(
    read_table: TableReader,
    tables: ServiceNowTables,
    inventory: SoftwareInventory,
    costs: _Costs,
) -> None:
    """Each product's reclamation candidates, summed into one savings amount."""
    if not tables.sam.reclamation:
        return
    savings: Dict[str, _Sums] = {}
    for row in read_table(tables.sam.reclamation, RECLAMATION_FIELDS, ""):
        product = inventory.products.named_by(row, ("software_model", *PRODUCT_FIELDS))
        amount = amount_of(row, _SAVINGS_FIELDS)
        if product is None:
            inventory.results_skipped += 1
        if product is None or amount is None:
            continue
        _sum(savings.setdefault(str(product["id"]), {}), costs.currency(row), amount)
    for product_id in sorted(savings):
        amount_saved = _one_amount(savings[product_id])
        if amount_saved is not None:
            fields_of(inventory.products.by_ref[product_id])["reclamation_savings"] = amount_saved
        costs.position(
            "reclamation", product_id, savings[product_id], "rightsizing_savings_opportunity"
        )


def read_licence_position(
    read_table: TableReader,
    tables: ServiceNowTables,
    inventory: SoftwareInventory,
    today: date,
    spend_rows: bool = True,
    stream: Optional[TableReader] = None,
) -> SoftwareInventory:
    """Reads the entitlements, compliance results and reclamation candidates whole
    into ``inventory``, whose products the software read bound. ``spend_rows`` is
    false when a TBM cost table is the record of spend. ``stream`` reads the
    reclamation candidates, a page at a time when the connector gives one."""
    products = inventory.products
    costs = _Costs(inventory, tables.asset_cost_currency, today)
    _entitlements(read_table, tables, products, inventory, costs if spend_rows else None)
    _results(read_table, tables, products, inventory, costs)
    _reclamation(stream or read_table, tables, inventory, costs)
    logger.info(
        "ServiceNow SAM licence position: %d compliance results and reclamation "
        "candidates skipped because they name no one product read, %d cost rows, "
        "%d left out for want of a currency.",
        inventory.results_skipped,
        len(inventory.cost_rows),
        inventory.rows_without_currency,
    )
    return inventory
