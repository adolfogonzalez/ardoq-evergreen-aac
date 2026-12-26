"""ServiceNow AI Control Tower through the Table API (ADR 0030): AI product models,
AI digital assets with the configuration items and product models they are linked
to, and the governance fields of runtime AI configuration items.

Every table is read by the connector's own keyset reader, so a page that is not
whole fails the ServiceNow source as it does for the CMDB (ADR 0016). The default
table names, and an asset's ``model`` and ``ci`` references, were read on a live
instance; each layer stays a setting. That instance's tables hold no risk tier
or approval status, so a governance field is read from the first of several
candidate names that holds a value, a customer's own ``u_`` column among them.
ServiceNow ignores a requested field a table lacks.
"""

import logging
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple, cast

from ardoq_sync.connectors.servicenow_records import (
    CIS,
    LIFECYCLE_FIELDS,
    OWNER_FIELDS,
    PRODUCT_NAME_COLUMNS,
    TRMP_KEY_FIELDS,
    first_display,
    first_prose,
    first_value,
    own_key,
    record_fields,
    record_names,
    value_of,
)
from ardoq_sync.csdm import (
    AI_APPLICATION_CLASS,
    AI_DIGITAL_ASSET_TYPE,
    AI_FUNCTION_CLASS,
    AI_PRODUCT_MODEL_TYPE,
    csdm_domain,
    servicenow_csdm_class,
)
from ardoq_sync.setting_parsers import ServiceNowTables
from ardoq_sync.utils.dog_tag import DOG_TAG_APM_FIELD, DOG_TAG_TRMP_FIELD, TRMP_PATTERN
from ardoq_sync.utils.text import words_within

logger = logging.getLogger(__name__)

TableReader = Callable[[str, Sequence[str], str], List[Dict[str, Any]]]
Link = Tuple[str, str, str]

AI_PRODUCT_MODELS, AI_DIGITAL_ASSETS = "ai_product_model", "ai_digital_asset"
DEPLOYED_AS = "DEPLOYED_AS"
INSTANCE_OF = "INSTANCE_OF"

RISK_TIER_FIELD = "ai_risk_tier"
APPROVAL_STATUS_FIELD = "ai_approval_status"
MODEL_FAMILY_FIELD = "ai_model_family"
HOSTING_TYPE_FIELD = "ai_hosting_type"
ASSET_KIND_FIELD = "ai_asset_kind"

# Most severe first.
RISK_TIERS: Tuple[str, ...] = ("UNACCEPTABLE", "HIGH", "MEDIUM", "LOW")
_TIER_ALIASES = dict(PROHIBITED="UNACCEPTABLE", LIMITED="MEDIUM", MINIMAL="LOW")
APPROVED = "APPROVED"
REJECTED, UNAPPROVED, PENDING = "REJECTED", "UNAPPROVED", "PENDING"
# Least favourable first. A status that is none of these is one nobody can vouch
# for: it ranks behind UNAPPROVED and ahead of PENDING.
_STATUS_RANKS: Mapping[str, int] = {REJECTED: 0, UNAPPROVED: 1, PENDING: 3, APPROVED: 4}
_UNKNOWN_STATUS_RANK = 2
_REJECTIONS = ("DENIED", "DECLINED", "REVOKED")
_NOT_ASKED = ("NOT_APPROVED", "NOT_YET_REQUESTED", "NOT_REQUESTED")
_STATUS_ALIASES: Mapping[str, str] = {
    **dict.fromkeys(_REJECTIONS, REJECTED),
    **dict.fromkeys((*_NOT_ASKED, "CANCELLED", "CANCELED", "WITHDRAWN"), UNAPPROVED),
    "REQUESTED": PENDING,
}
MAX_STATUS_LENGTH = 40
EXTERNAL = "EXTERNAL"
SELF_HOSTED = "SELF_HOSTED"
HOSTING_BY_CLASS: Mapping[str, str] = {
    AI_FUNCTION_CLASS: EXTERNAL,
    AI_APPLICATION_CLASS: SELF_HOSTED,
}

_TIER_FIELDS = (
    "risk_tier",
    "ai_risk_tier",
    "risk_classification",
    "risk_level",
    "u_ai_risk_tier",
    "u_risk_tier",
)
_STATUS_FIELDS = (
    "approval_status",
    "approval",
    "ai_approval_status",
    "u_ai_approval_status",
    "u_approval_status",
)
_FAMILY_FIELDS = (
    "model_family",
    "ai_model_family",
    "family",
    "u_ai_model_family",
    "u_model_family",
)
_CONTEXT_FIELDS = ("context_window", "u_context_window")
_PARAMETER_FIELDS = ("parameter_count", "parameters", "u_parameter_count")
_STEWARD_FIELDS = ("data_steward.email", "steward.email", "u_steward.email")
_FRAMEWORK_FIELDS = ("regulatory_frameworks", "regulations", "u_regulatory_frameworks")
_GOVERNANCE_FIELDS = (*_TIER_FIELDS, *_STATUS_FIELDS)
_BASE_FIELDS = ("sys_id", "sys_class_name", "name", "display_name", "u_dog_tag")

AI_PRODUCT_MODEL_FIELDS: Tuple[str, ...] = (
    *_BASE_FIELDS,
    *TRMP_KEY_FIELDS,
    "vendor",
    "manufacturer",
    "version",
    "cpe",
    "u_cpe",
    *LIFECYCLE_FIELDS,
    "owned_by.email",
    *_FAMILY_FIELDS,
    *_CONTEXT_FIELDS,
    *_PARAMETER_FIELDS,
)
AI_DIGITAL_ASSET_FIELDS: Tuple[str, ...] = (
    *_BASE_FIELDS,
    "asset_tag",
    "model",
    "ci",
    *LIFECYCLE_FIELDS,
    *OWNER_FIELDS,
    *_STEWARD_FIELDS,
    *_GOVERNANCE_FIELDS,
    *_FAMILY_FIELDS,
    *_FRAMEWORK_FIELDS,
)
# Requested of an AI CI class beside the fields of every CI.
AI_CI_FIELDS: Tuple[str, ...] = _GOVERNANCE_FIELDS
ASSET_CI_FIELDS: Tuple[str, ...] = ("sys_id", "asset", "alm_asset", "ci", "cmdb_ci")

_ASSET_KIND = re.compile(r"^alm_ai_(system|model|dataset|prompt)_digital_asset$")
_WORD = re.compile(r"[A-Z0-9]+")
MAX_FAMILY_LENGTH, MAX_COUNT_LENGTH, MAX_FRAMEWORKS_LENGTH = 200, 40, 500


def _words(text: str) -> str:
    return "_".join(_WORD.findall(text.upper()))


def risk_tier(text: Optional[str]) -> Optional[str]:
    """``text`` as one of the four tiers, or None for any other value."""
    if not text:
        return None
    tier = _words(text).removesuffix("_RISK")
    tier = _TIER_ALIASES.get(tier, tier)
    return tier if tier in RISK_TIERS else None


def approval_status(text: Optional[str]) -> Optional[str]:
    """``text`` as upper-case words joined by underscores, or None when it holds none."""
    if not text:
        return None
    status = _words(text)[:MAX_STATUS_LENGTH].strip("_")
    return _STATUS_ALIASES.get(status, status) or None


def _status_rank(status: str) -> int:
    return _STATUS_RANKS.get(status, _UNKNOWN_STATUS_RANK)


@dataclass
class AiInventory:
    """One run's AI Control Tower read. Only the CIs of ``ai_ci_ids``, those read
    from an AI CI class, take an asset's tier and status."""

    records: List[Dict[str, Any]] = field(default_factory=lambda: [])
    links: List[Link] = field(default_factory=lambda: [])
    ai_ci_ids: Set[str] = field(default_factory=lambda: set())
    unknown_tiers: int = 0


def governance_fields(row: Mapping[str, Any], inventory: AiInventory) -> Dict[str, str]:
    """A record's risk tier and approval status. A tier outside the four is not
    stamped, and is counted on ``inventory``."""
    fields: Dict[str, str] = {}
    raw_tier = first_display(row, _TIER_FIELDS)
    tier = risk_tier(raw_tier)
    if tier:
        fields[RISK_TIER_FIELD] = tier
    elif raw_tier:
        inventory.unknown_tiers += 1
    status = approval_status(first_display(row, _STATUS_FIELDS))
    if status:
        fields[APPROVAL_STATUS_FIELD] = status
    return fields


def ai_ci_class(row: Mapping[str, Any], table: str) -> Optional[str]:
    """The AI class of a CI read from ``table``: its own class, or for a row of a
    subclass the table it was read from. None for a class that is neither."""
    for name in (value_of(row, "sys_class_name"), table):
        if name in HOSTING_BY_CLASS:
            return name
    return None


def ai_ci_fields(row: Mapping[str, Any], table: str, inventory: AiInventory) -> Dict[str, str]:
    """What a runtime AI CI carries beside a CI's fields: its governance fields, and
    for a CI of one of the two AI classes its CSDM class and whether it is external
    or self-hosted."""
    fields = governance_fields(row, inventory)
    sys_id = value_of(row, "sys_id")
    if sys_id:
        inventory.ai_ci_ids.add(sys_id)
    ai_class = ai_ci_class(row, table)
    csdm_class = servicenow_csdm_class(ai_class) if ai_class else None
    domain = csdm_domain(csdm_class)
    if ai_class and csdm_class and domain:
        fields[HOSTING_TYPE_FIELD] = HOSTING_BY_CLASS[ai_class]
        fields["csdm_class"], fields["csdm_domain"] = csdm_class, domain
    return fields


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


# The fields people write text in: a family and a list of frameworks. They are
# cut between two words. So is a vendor's name (ADR 0068), which is shown and
# feeds no key: a model is no record names are normalised for. One word longer
# than the bound is cut at it, so a vendor is never without a name for its
# length. The others hold one identifier.
_WORD_FIELDS = frozenset({MODEL_FAMILY_FIELD, "ai_regulatory_frameworks"})
_NAME_FIELDS = frozenset({"vendor"})


def _bounded(row: Mapping[str, Any], field: str, names: Sequence[str], limit: int) -> Optional[str]:
    if field in _WORD_FIELDS:
        return first_prose(row, names, limit)
    value = first_display(row, names)
    if value and field in _NAME_FIELDS:
        return words_within(value, limit) or value[:limit]
    return value[:limit] if value else None


def product_model_fields(row: Mapping[str, Any], tags: Sequence[str] = ()) -> Dict[str, Any]:
    """An AI product model's node fields: its TRMPnnnnn key or model number, vendor,
    version, CPE, life cycle, owner and what the row says of the model itself."""
    own = own_key(row, TRMP_KEY_FIELDS, TRMP_PATTERN)
    fields = record_fields(row, AI_PRODUCT_MODEL_TYPE, tags, own, DOG_TAG_TRMP_FIELD)
    for name, sources, limit in (
        ("model_number", ("model_number",), MAX_FAMILY_LENGTH),
        ("vendor", ("vendor", "manufacturer"), MAX_FAMILY_LENGTH),
        ("version", ("version",), MAX_FAMILY_LENGTH),
        ("cpe", ("cpe", "u_cpe"), MAX_FRAMEWORKS_LENGTH),
        (MODEL_FAMILY_FIELD, _FAMILY_FIELDS, MAX_FAMILY_LENGTH),
        ("ai_context_window", _CONTEXT_FIELDS, MAX_COUNT_LENGTH),
        ("ai_parameter_count", _PARAMETER_FIELDS, MAX_COUNT_LENGTH),
    ):
        value = _bounded(row, name, sources, limit)
        if value:
            fields[name] = value
    return fields


def asset_kind(row: Mapping[str, Any], table: str) -> Optional[str]:
    """SYSTEM, MODEL, DATASET or PROMPT, from the asset's class or else its table."""
    for name in (value_of(row, "sys_class_name"), table):
        found = _ASSET_KIND.match(name or "")
        if found:
            return found.group(1).upper()
    return None


def digital_asset_fields(
    row: Mapping[str, Any], table: str, inventory: AiInventory, tags: Sequence[str] = ()
) -> Dict[str, Any]:
    """An AI digital asset's node fields: its kind, owner, steward, life cycle,
    dog-tags, regulatory frameworks, risk tier and approval status."""
    fields = record_fields(row, AI_DIGITAL_ASSET_TYPE, tags, None, DOG_TAG_APM_FIELD)
    fields.update(governance_fields(row, inventory))
    kind = asset_kind(row, table)
    if kind:
        fields[ASSET_KIND_FIELD] = kind
    steward = first_value(row, _STEWARD_FIELDS)
    if steward and "@" in steward:
        fields["ai_steward_email"] = steward.lower()
    for name, sources, limit in (
        ("asset_tag", ("asset_tag",), MAX_FAMILY_LENGTH),
        (MODEL_FAMILY_FIELD, _FAMILY_FIELDS, MAX_FAMILY_LENGTH),
        ("ai_regulatory_frameworks", _FRAMEWORK_FIELDS, MAX_FRAMEWORKS_LENGTH),
    ):
        value = _bounded(row, name, sources, limit)
        if value:
            fields[name] = value
    return fields


def _not_in(tables: Sequence[str], table: str) -> str:
    others = [other for other in tables if other != table]
    return f"sys_class_nameNOT IN{','.join(others)}" if others else ""


def read_ai_control_tower(
    read_table: TableReader,
    tables: ServiceNowTables,
    tags: Mapping[str, List[str]],
    inventory: AiInventory,
) -> AiInventory:
    """Reads the product model, digital asset and asset-to-CI tables whole into
    ``inventory``. A table of a layer is not asked for the rows of the layer's other
    tables, and a record two tables still return is kept once, from the first."""
    seen: Dict[str, Dict[str, Any]] = {}

    def keep(row: Mapping[str, Any], record: Dict[str, Any]) -> bool:
        sys_id = value_of(row, "sys_id")
        if not sys_id or sys_id in seen:
            return False
        seen[sys_id] = record
        return True

    for table in tables.ai_product_models:
        for row in read_table(
            table, AI_PRODUCT_MODEL_FIELDS, _not_in(tables.ai_product_models, table)
        ):
            fields = product_model_fields(row, tags.get(value_of(row, "sys_id") or "", []))
            keep(row, _record(AI_PRODUCT_MODELS, AI_PRODUCT_MODEL_TYPE, row, fields))
    for table in tables.ai_digital_assets:
        query = _not_in(tables.ai_digital_assets, table)
        for row in read_table(table, AI_DIGITAL_ASSET_FIELDS, query):
            sys_id = value_of(row, "sys_id") or ""
            fields = digital_asset_fields(row, table, inventory, tags.get(sys_id, []))
            if not keep(row, _record(AI_DIGITAL_ASSETS, AI_DIGITAL_ASSET_TYPE, row, fields)):
                continue
            for target, kind in (
                (value_of(row, "model"), INSTANCE_OF),
                (value_of(row, "ci"), DEPLOYED_AS),
            ):
                if target:
                    inventory.links.append((sys_id, target, kind))
    if tables.ai_asset_ci:
        for row in read_table(tables.ai_asset_ci, ASSET_CI_FIELDS, ""):
            asset = first_value(row, ("asset", "alm_asset"))
            ci = first_value(row, ("ci", "cmdb_ci"))
            if asset and ci:
                inventory.links.append((asset, ci, DEPLOYED_AS))
    inventory.records = [seen[sys_id] for sys_id in sorted(seen)]
    return inventory


def _worst(values: Sequence[str], rank: Callable[[str], int]) -> Optional[str]:
    return min(values, key=lambda value: (rank(value), value)) if values else None


def link_ai_records(inventory: AiInventory, records: Sequence[Mapping[str, Any]]) -> List[Link]:
    """The inventory's links from an AI digital asset that was read, each once: to
    an AI product model it is an instance of, or to a CI it is deployed as. A linked
    CI of an AI class with no risk tier or approval status of its own takes the most
    severe tier and the least favourable status of its assets."""
    by_id = {str(record["id"]): record for record in records if record.get("id")}
    kept: List[Link] = []
    skipped = 0
    for link in dict.fromkeys(inventory.links):
        asset, target, kind = link
        end_kind = by_id.get(target, {}).get("kind")
        is_model = end_kind == AI_PRODUCT_MODELS
        fits = is_model if kind == INSTANCE_OF else end_kind == CIS
        if fits and by_id.get(asset, {}).get("kind") == AI_DIGITAL_ASSETS:
            kept.append(link)
        else:
            skipped += 1
    inherited: Dict[str, Dict[str, List[str]]] = {}
    for asset, target, kind in kept:
        if kind != DEPLOYED_AS or target not in inventory.ai_ci_ids:
            continue
        source: Mapping[str, Any] = by_id[asset].get("fields") or {}
        for name in (RISK_TIER_FIELD, APPROVAL_STATUS_FIELD):
            value = source.get(name)
            if isinstance(value, str) and value:
                inherited.setdefault(target, {}).setdefault(name, []).append(value)
    for target, found in inherited.items():
        held = by_id[target].get("fields")
        if not isinstance(held, dict):
            continue
        fields = cast(Dict[str, Any], held)
        for name, rank in (
            (RISK_TIER_FIELD, RISK_TIERS.index),
            (APPROVAL_STATUS_FIELD, _status_rank),
        ):
            worst = _worst(found.get(name, []), rank)
            if worst and not fields.get(name):
                fields[name] = worst
    logger.info(
        "ServiceNow AI Control Tower: %d records, %d links, %d links skipped: an end "
        "was not read or is not of the kind the link needs.",
        len(inventory.records),
        len(kept),
        skipped,
    )
    if inventory.unknown_tiers:
        logger.warning(
            "ServiceNow AI Control Tower: %d risk tiers outside the four were not "
            "stamped; those records carry no risk tier.",
            inventory.unknown_tiers,
        )
    return kept
