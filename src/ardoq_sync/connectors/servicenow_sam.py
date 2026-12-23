"""ServiceNow Software Asset Management as the connector reads it (ADR 0032):
what software there is and where it runs. The licence position is read by
``servicenow_licensing``.

Four layers, each named by a setting and read whole by the connector's own
``sys_id`` keyset reader: software product models, their life cycle, installs
and subscriptions.

A software model is a Technology Product: the one already read when it is that
record, a new one otherwise. An install is not a record. It adds its product to
the configuration item it is on as a technology, only when the product carries
a well-formed CPE, so threat intelligence matches it exactly. The subscriptions
to a product are one record, and the user of a subscription is never asked for.

Nothing here does I/O: the connector passes its reader in.
"""

import logging
import re
from dataclasses import dataclass, field
from datetime import date
from typing import AbstractSet, Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from ardoq_sync.connectors.servicenow_records import (
    CIS,
    LIFECYCLE_DATE_FIELDS,
    LIFECYCLE_MODEL_FIELDS,
    MODEL_LIFECYCLE_FIELDS,
    PRODUCT_NAME_COLUMNS,
    PRODUCTS,
    TECH_PRODUCT_FIELDS,
    TableReader,
    bounded_names,
    date_of,
    fields_of,
    first_value,
    iso_date,
    lifecycle_dates,
    product_technologies,
    read_layer,
    record_fields,
    record_names,
    shown_names,
    stream_layer,
    take_earlier,
    tech_product_fields,
    value_of,
    whole_words_of,
)
from ardoq_sync.csdm import SAAS_SUBSCRIPTION_TYPE, TECHNOLOGY_PRODUCT_TYPE
from ardoq_sync.setting_parsers import ServiceNowTables
from ardoq_sync.utils.dog_tag import DOG_TAG_TRMP_FIELD
from ardoq_sync.utils.text import words_within

logger = logging.getLogger(__name__)

Link = Tuple[str, str, str]

SUBSCRIPTIONS = "saas_subscription"
SUBSCRIPTION_ID_PREFIX = "saas-"
INSTANCE_OF = "INSTANCE_OF"
MAX_TECHNOLOGIES = 50
MAX_EOL_SOFTWARE = 50
MAX_TEXT_LENGTH = 200
MAX_VERSION_LENGTH = 50
# Only normalised installs on a known item are of use, so only they are downloaded.
INSTALL_QUERY = "installed_onISNOTEMPTY^discovery_model.norm_productISNOTEMPTY"
_NAME_SEPARATOR = "; "

PRODUCT_FIELDS = ("product", "norm_product", "software_product")
MODEL_REFERENCE_FIELDS = ("software_model", "model")
_INSTALL_MODEL_FIELDS = ("software_model", "discovery_model.software_model")
_INSTALL_PRODUCT_FIELDS = ("norm_product", "discovery_model.norm_product")
_VERSION_FIELDS = ("norm_version", "discovery_model.norm_version", "version")

_LIFECYCLE_VERSION_FIELDS = ("norm_version", "version")
SOFTWARE_LIFECYCLE_FIELDS: Tuple[str, ...] = (*MODEL_LIFECYCLE_FIELDS, *_LIFECYCLE_VERSION_FIELDS)
MODEL_FIELDS: Tuple[str, ...] = tuple(dict.fromkeys((*TECH_PRODUCT_FIELDS, *PRODUCT_FIELDS)))
INSTALL_FIELDS: Tuple[str, ...] = (
    "sys_id",
    "installed_on",
    *_INSTALL_MODEL_FIELDS,
    *_INSTALL_PRODUCT_FIELDS,
    *_VERSION_FIELDS,
)
# No field of the subscribed user: subscriptions are counted, not listed.
SUBSCRIPTION_FIELDS: Tuple[str, ...] = (
    "sys_id",
    "sys_class_name",
    "software_model",
    *PRODUCT_FIELDS,
)


def _refs(row: Mapping[str, Any], names: Sequence[str]) -> List[str]:
    return [value for name in names if (value := value_of(row, name))]


class Products:
    """The run's Technology Products, by every key a SAM row may name one by: the
    product's own ``sys_id``, a software model's, and the normalised product's.

    A normalised product may have a model for each version. A row that names such
    a product is the model of the row's version, and no model when it gives none
    or one no model has: a wrong version's support dates are worse than none."""

    def __init__(self, records: Sequence[Dict[str, Any]]) -> None:
        self.by_ref: Dict[str, Dict[str, Any]] = {}
        self._by_key: Dict[str, Dict[str, Any]] = {}
        self._by_product: Dict[str, List[Dict[str, Any]]] = {}
        for record in records:
            if record.get("kind") == PRODUCTS and record.get("id"):
                self.by_ref[str(record["id"])] = record
                key = fields_of(record).get(DOG_TAG_TRMP_FIELD)
                if isinstance(key, str) and key:
                    self._by_key.setdefault(key.upper(), record)

    def add_model(self, row: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
        """Binds a software model row to its product; returns the record to add, if new."""
        sys_id = value_of(row, "sys_id") or ""
        fields = tech_product_fields(row)
        stored = {n: d for n in LIFECYCLE_DATE_FIELDS[:2] if (d := date_of(row, (n,)))}
        fields.update(stored)
        known = self.by_ref.get(sys_id) or self._by_key.get(
            str(fields.get(DOG_TAG_TRMP_FIELD) or "").upper()
        )
        if known:  # Read before, it holds a date as displayed, in the user's format.
            held = fields_of(known)
            held.update({n: d for n, d in stored.items() if iso_date(held.get(n)) is None})
        record = known or {
            "id": sys_id,
            **record_names(row, PRODUCT_NAME_COLUMNS, sys_id),
            "kind": PRODUCTS,
            "type": TECHNOLOGY_PRODUCT_TYPE,
            "fields": fields,
        }
        self.by_ref.setdefault(sys_id, record)
        for ref in _refs(row, PRODUCT_FIELDS):
            models = self._by_product.setdefault(ref, [])
            if not any(model is record for model in models):
                models.append(record)
        return None if known else record

    def _of_product(self, ref: str, version: Optional[str]) -> Optional[Dict[str, Any]]:
        models = self._by_product.get(ref)
        if not models:
            return self.by_ref.get(ref)
        if len(models) == 1:
            return models[0]
        wanted = (version or "").strip().lower()
        if not wanted:
            return None
        versions = [str(fields_of(model).get("version") or "").strip().lower() for model in models]
        return models[versions.index(wanted)] if versions.count(wanted) == 1 else None

    def named_by(
        self, row: Mapping[str, Any], names: Sequence[str], version: Optional[str] = None
    ) -> Optional[Dict[str, Any]]:
        """The product ``row`` names by the first of ``names`` that names one: a
        model or product by its ``sys_id``, else the one model of a normalised
        product, else that product's model of ``version``."""
        for ref in _refs(row, names):
            found = self.by_ref.get(ref) or self._of_product(ref, version)
            if found is not None:
                return found
        return None


@dataclass
class SoftwareInventory:
    """What one read of Software Asset Management adds to the run: the records of
    new products, entitlements and subscriptions, their links, the derived cost
    rows, what was counted and not used, and the products by every key."""

    products: Products
    records: List[Dict[str, Any]] = field(default_factory=lambda: [])
    links: List[Link] = field(default_factory=lambda: [])
    cost_rows: List[Dict[str, Optional[str]]] = field(default_factory=lambda: [])
    installs_skipped: int = 0
    results_skipped: int = 0
    rows_unplaced: int = 0
    rows_without_currency: int = 0


def _lifecycles(read_table: TableReader, tables: ServiceNowTables, products: Products) -> int:
    """Gives each product the earliest date of each phase its life cycle rows hold,
    whichever key named it; a product keeps a date of its own. Returns the rows
    that named no one product."""
    skipped = 0
    earliest: Dict[str, Tuple[Dict[str, Any], Dict[str, str]]] = {}
    for row in read_layer(read_table, tables.sam.lifecycles, SOFTWARE_LIFECYCLE_FIELDS):
        product = products.named_by(
            row, LIFECYCLE_MODEL_FIELDS, first_value(row, _LIFECYCLE_VERSION_FIELDS)
        )
        if product is None:
            skipped += 1
            continue
        for found in lifecycle_dates([row]).values():
            held = earliest.setdefault(str(product["id"]), (product, {}))[1]
            for name, start in found.items():
                held[name] = min(start, held.get(name, start))
    for product, dates in earliest.values():
        fields = fields_of(product)
        for name, start in dates.items():
            if iso_date(fields.get(name)) is None:
                fields[name] = start
    return skipped


def _technology(product: Mapping[str, Any], version: Optional[str]) -> Optional[Dict[str, str]]:
    """The product as threat intelligence matches it, at the installed version."""
    found = product_technologies(fields_of(product))
    if not found:
        return None
    technology = dict(found[0])
    if version and len(version) <= MAX_VERSION_LENGTH:
        technology["version"] = version
    return technology


@dataclass
class _Installed:
    """What the installs on one item add up to: no more than is published."""

    count: int = 0
    technologies: Dict[Tuple[str, str], Dict[str, str]] = field(default_factory=lambda: {})
    unsupported: Dict[str, None] = field(default_factory=lambda: {})


def _keep_first(held: Dict[Any, Any], limit: int) -> None:
    """Drops all but the first ``limit`` keys in order once twice as many are
    held: the ones published, so an item with many installs holds few."""
    if len(held) > 2 * limit:
        for key in sorted(held)[limit:]:
            del held[key]


def _is_past(fields: Mapping[str, Any], today: date) -> bool:
    return any(
        (found := iso_date(fields.get(name))) is not None and found < today.isoformat()
        for name in ("end_of_life_date", "end_of_support_date")
    )


def _installs(
    read_table: TableReader,
    tables: ServiceNowTables,
    products: Products,
    items: Mapping[str, Dict[str, Any]],
    today: date,
) -> int:
    """Rolls each install up onto the item it is on as it is read, holding no
    install; returns how many named an item or a product the run did not read."""
    if not tables.sam.installs:
        return 0
    skipped = 0
    by_item: Dict[str, _Installed] = {}
    for row in read_table(tables.sam.installs, INSTALL_FIELDS, INSTALL_QUERY):
        item = value_of(row, "installed_on") or ""
        version = first_value(row, _VERSION_FIELDS)
        product = products.named_by(
            row, (*_INSTALL_MODEL_FIELDS, *_INSTALL_PRODUCT_FIELDS), version
        )
        if item not in items or product is None:
            skipped += 1
            continue
        installed = by_item.setdefault(item, _Installed())
        installed.count += 1
        held = fields_of(product)
        take_earlier(
            fields_of(items[item]), {name: held.get(name) for name in LIFECYCLE_DATE_FIELDS[:2]}
        )
        technology = _technology(product, version)
        if technology is not None:
            key = (technology["name"], technology.get("version", ""))
            installed.technologies[key] = technology
            _keep_first(installed.technologies, MAX_TECHNOLOGIES)
        # Whole words of the product's name; one too long a word is left out.
        name = words_within(str(product.get("name") or "").replace(";", ","), MAX_TEXT_LENGTH)
        if name and _is_past(held, today):
            installed.unsupported[name] = None
            _keep_first(installed.unsupported, MAX_EOL_SOFTWARE)
    for item, installed in by_item.items():
        record = items[item]
        fields_of(record)["installed_software_count"] = installed.count
        if installed.technologies:
            names = sorted(installed.technologies)[:MAX_TECHNOLOGIES]
            record["technologies"] = [installed.technologies[key] for key in names]
        if installed.unsupported:
            ended = sorted(installed.unsupported)[:MAX_EOL_SOFTWARE]
            fields_of(record)["eol_software"] = _NAME_SEPARATOR.join(ended)
    return skipped


def ai_identities(records: Sequence[Mapping[str, Any]], links: Sequence[Link]) -> AbstractSet[str]:
    """What the AI Control Tower records of a run are known by: their lower-cased
    names, their IDs and the models their links name."""
    known: Set[str] = {target for _, target, _ in links}
    for record in records:
        known.add(str(record.get("id") or ""))
        known.add(str(record.get("name") or "").lower())
    known.discard("")
    return frozenset(known)


def _is_shadow_ai(
    name: str, ref: str, keywords: Sequence[str], known: Optional[AbstractSet[str]], more: str = ""
) -> bool:
    """Whether a subscribed product is an AI product by an operator's keyword, a whole
    word of its name or of ``more`` displayed for it, that no AI Control Tower record names."""
    if known is None or not keywords:
        return False
    lowered = name.lower()
    if lowered in known or ref in known:
        return False
    text = f"{lowered}\n{more.lower()}"
    return any(re.search(rf"(?<![a-z0-9]){re.escape(word)}(?![a-z0-9])", text) for word in keywords)


def _subscriptions(
    read_table: TableReader,
    tables: ServiceNowTables,
    products: Products,
    inventory: SoftwareInventory,
    ai_identities: Optional[AbstractSet[str]],
) -> None:
    """One record for the subscriptions to each product, with their count."""
    counted: Dict[str, Dict[str, Any]] = {}
    for row in stream_layer(read_table, tables.sam.subscriptions, SUBSCRIPTION_FIELDS):
        names = ("software_model", *PRODUCT_FIELDS)
        product = products.named_by(row, names)
        ref = str(product["id"]) if product is not None else first_value(row, names)
        if not ref:
            continue
        if ref not in counted:
            counted[ref] = {"count": 0, "product": product, **shown_names(product, row, names)}
        counted[ref]["count"] += 1
    for ref in sorted(counted):
        entry = counted[ref]
        shown, former = str(entry["name"] or ""), str(entry["former"] or "")
        named = bounded_names(shown, former, ref, MAX_TEXT_LENGTH)
        sys_id = f"{SUBSCRIPTION_ID_PREFIX}{ref}"
        fields = record_fields(
            {"sys_id": sys_id}, SAAS_SUBSCRIPTION_TYPE, (), None, DOG_TAG_TRMP_FIELD
        )
        fields["subscription_count"] = entry["count"]
        keywords, displayed = tables.sam.ai_keywords, whole_words_of(former)
        if _is_shadow_ai(shown, ref, keywords, ai_identities, displayed):
            fields["shadow_ai_candidate"] = True
        inventory.records.append(
            {
                "id": sys_id,
                **named,
                "kind": SUBSCRIPTIONS,
                "type": SAAS_SUBSCRIPTION_TYPE,
                "fields": fields,
            }
        )
        if entry["product"] is not None:
            inventory.links.append((sys_id, ref, INSTANCE_OF))


def read_software_assets(
    read_table: TableReader,
    tables: ServiceNowTables,
    records: Sequence[Dict[str, Any]],
    today: date,
    ai_identities: Optional[AbstractSet[str]] = None,
    stream: Optional[TableReader] = None,
) -> SoftwareInventory:
    """Reads the software models, their life cycle, the installs and the
    subscriptions whole. ``records`` are the run's records so far. ``ai_identities``
    holds the lower-cased names and the IDs of the AI Control Tower records read
    this run, or None when it was not read. ``stream`` reads the installs and the
    subscriptions, a page at a time when the connector gives one."""
    products = Products(records)
    inventory = SoftwareInventory(products=products)
    for row in read_layer(read_table, tables.sam.models, MODEL_FIELDS):
        added = products.add_model(row)
        if added is not None:
            inventory.records.append(added)
    inventory.rows_unplaced = _lifecycles(read_table, tables, products)
    items = {
        str(record["id"]): record
        for record in records
        if record.get("kind") == CIS and record.get("id")
    }
    stream = stream or read_table
    inventory.installs_skipped = _installs(stream, tables, products, items, today)
    _subscriptions(stream, tables, products, inventory, ai_identities)
    logger.info(
        "ServiceNow SAM: %d products and subscription records added, %d installs and "
        "%d life cycle rows skipped because they name no one item or product read.",
        len(inventory.records),
        inventory.installs_skipped,
        inventory.rows_unplaced,
    )
    return inventory
