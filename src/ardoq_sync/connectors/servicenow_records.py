"""What the ServiceNow connector makes of each table's rows (ADR 0022).

Nothing here does I/O or reads configuration: the connector reads the tables and
these functions turn the rows into node fields.

The Table API returns every field as ``{"value": ..., "display_value": ...}`` with
``sysparm_display_value=all``, so a record's stored value (a key, a ``sys_id``)
and its display value (a name, a choice label) are both at hand. A field a table
does not have is simply absent: ServiceNow ignores a requested field it lacks, so
each read asks for the fields of every CSDM release it supports.
"""

import re
from datetime import date
from decimal import Decimal
from typing import (
    Any,
    Callable,
    Dict,
    Iterable,
    Iterator,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
    cast,
)

from ardoq_sync.architecture.technology import is_cpe, is_safe_technology_name
from ardoq_sync.connectors import active_placement
from ardoq_sync.csdm import (
    AI_CI_CLASSES,
    BUSINESS_APPLICATION_TYPE,
    BUSINESS_OFFERING_TYPE,
    INFRASTRUCTURE_CLASSES,
    TECHNICAL_OFFERING_TYPE,
    TECHNOLOGY_PRODUCT_TYPE,
    csdm_domain,
    servicenow_csdm_class,
)
from ardoq_sync.servicenow_vocabulary import (
    DERIVED_COST_PREFIXES,
    FISCAL_PERIOD,
    RELATIONSHIP_TYPES,
    runtime_binding,
)
from ardoq_sync.utils.dog_tag import (
    APM_PATTERN,
    DOG_TAG_APM_FIELD,
    DOG_TAG_SOURCE_KEYS,
    DOG_TAG_TRMP_FIELD,
    TRMP_PATTERN,
    parse_dog_tag,
    stamp_tag,
)
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.json_types import is_mapping
from ardoq_sync.utils.numbers import ascii_int, is_ascii_number
from ardoq_sync.utils.text import words_within

MAX_FIELD_LENGTH = 512
# The kinds of record the connector reads beside the AI Control Tower layers.
APPS, PRODUCTS, CIS = "business_app", "tech_product", "ci"

LIFECYCLE_FIELDS = ("life_cycle_stage", "life_cycle_stage_status", "install_status")
OWNER_FIELDS = ("it_application_owner.email", "owned_by.email", "managed_by.email")
_TBM = (
    "tbm_cost_pool",
    "tbm_tower",
    "tbm_sub_tower",
    "tbm_service_category",
    "u_tbm_cost_pool",
    "u_tbm_tower",
    "u_tbm_sub_tower",
    "u_tbm_service_category",
)
BUSINESS_APP_FIELDS: Tuple[str, ...] = (
    "sys_id",
    "sys_class_name",
    "number",
    "apm_number",
    "u_apm_number",
    "name",
    "short_description",
    "correlation_id",
    "u_dog_tag",
    *OWNER_FIELDS,
    "business_criticality",
    "data_classification",
    *LIFECYCLE_FIELDS,
    "architecture_type",
    "business_unit",
    "department",
    "cost_center",
    *_TBM,
)
TECH_PRODUCT_FIELDS: Tuple[str, ...] = (
    "sys_id",
    "sys_class_name",
    "number",
    "trmp_number",
    "u_trmp_number",
    "model_number",
    "name",
    "display_name",
    "correlation_id",
    "u_dog_tag",
    "vendor",
    "manufacturer",
    "version",
    "edition",
    "cpe",
    "u_cpe",
    *LIFECYCLE_FIELDS,
    "end_of_life_date",
    "end_of_support_date",
    "owned_by.email",
    *_TBM,
)
CI_FIELDS: Tuple[str, ...] = (
    "sys_id",
    "sys_class_name",
    "name",
    "fqdn",
    "ip_address",
    "serial_number",
    "object_id",
    "vm_inst_id",
    "correlation_id",
    "location",
    "environment",
    "last_discovered",
    "discovery_source",
    "service_classification",
    "operational_status",
    "u_dog_tag",
    *OWNER_FIELDS,
    *LIFECYCLE_FIELDS,
)
# Read only with site rotation attestation on (ADR 0033): where an item is active.
PLACEMENT_CI_FIELDS: Tuple[str, ...] = (
    "state",
    "ha_role",
    "u_ha_role",
    "rack",
    "u_rack",
    "chassis",
)
PLACEMENT_APP_FIELDS: Tuple[str, ...] = ("operational_status", "location")
# Read only with the CMDB first (ADR 0045): who pays for an item and who supports it.
CMDB_FIRST_CI_FIELDS: Tuple[str, ...] = ("cost_center", "support_group")
PLACEMENT_FQDN_CLASSES = frozenset({"cmdb_ci_esx_server", "cmdb_ci_chassis_server"})
PLACEMENT_RELATIONSHIP_TYPES: Mapping[str, str] = {
    "Virtualized by::Virtualizes": "RUNS_ON",
    "Registered on::Has registered": "REALIZES",
    "Instantiates::Instantiated by": "REALIZES",
    "Members::Member of": "CONTAINS",
    "In Rack::Rack contains": "CONTAINS",
    "Rack::Racked in": "CONTAINS",
}
# The types whose parent is the end the canonical type leads to: an item is
# "In Rack" its child, so it is the rack that contains.
CHILD_FIRST_RELATIONSHIP_TYPES = frozenset({"In Rack::Rack contains"})
KEY_VALUE_FIELDS: Tuple[str, ...] = ("sys_id", "configuration_item", "key", "value")
RELATIONSHIP_FIELDS: Tuple[str, ...] = ("sys_id", "parent", "child", "type")
# The TBM cost table's columns. A custom table names its own columns u_<name>, so
# both spellings are read; the cost table is the customer's, not ServiceNow's.
FINOPS_COLUMNS: Tuple[str, ...] = (
    "fiscal_period",
    "source_platform",
    "tbm_cost_pool",
    "tbm_cost_sub_pool",
    "tbm_tower",
    "tbm_sub_tower",
    "tbm_service_category",
    "cost_center",
    "business_unit",
    "currency_code",
    "actual_cost",
    "budget_cost",
    "forecast_cost",
    "rightsizing_savings_opportunity",
    "commitment_coverage_pct",
    "dog_tag_apm",
    "dog_tag_trmp",
    "ci_sys_id",
    "cloud_resource_id",
)
FINOPS_FIELDS: Tuple[str, ...] = (
    "sys_id",
    *FINOPS_COLUMNS,
    *(f"u_{name}" for name in FINOPS_COLUMNS),
)

_APM_KEY_FIELDS = ("number", "apm_number", "u_apm_number", "correlation_id")
TRMP_KEY_FIELDS = ("number", "trmp_number", "u_trmp_number", "model_number", "correlation_id")
_RUNTIME_ID_FIELDS = ("object_id", "vm_inst_id", "correlation_id")
# ServiceNow's own highest data classification, in the word the model ranks
# highest: a base instance offers Highly Sensitive, Confidential, Internal and Public.
_SENSITIVITY_WORDS = {"highly sensitive": "Restricted"}
_TBD = "TBD"


def _whole_value(record: Mapping[str, Any], name: str) -> Optional[str]:
    field = record.get(name)
    if is_mapping(field):
        field = field.get("value")
    if field is None or isinstance(field, bool):
        return None
    return str(field).strip() or None


def _whole_display(record: Mapping[str, Any], name: str) -> Optional[str]:
    field = record.get(name)
    if is_mapping(field):
        shown = field.get("display_value")
        if shown is not None and str(shown).strip():
            return str(shown).strip()
    return _whole_value(record, name)


def value_of(record: Mapping[str, Any], name: str) -> Optional[str]:
    """A field's stored value as trimmed text, or None when it is absent or blank."""
    text = _whole_value(record, name)
    return text[:MAX_FIELD_LENGTH] if text else None


def display_of(record: Mapping[str, Any], name: str) -> Optional[str]:
    """A field's display value (a choice label, a referenced record's name), else its
    stored value."""
    text = _whole_display(record, name)
    return text[:MAX_FIELD_LENGTH] if text else None


def prose_of(record: Mapping[str, Any], name: str, limit: int = MAX_FIELD_LENGTH) -> Optional[str]:
    """``display_of`` for a field people write text in, such as a description:
    a text longer than ``limit`` is cut between two words, never inside one,
    and is None when its first word is longer (ADR 0067)."""
    text = _whole_display(record, name)
    return (words_within(text, limit) or None) if text else None


def first_value(record: Mapping[str, Any], names: Iterable[str]) -> Optional[str]:
    return next((value for name in names if (value := value_of(record, name))), None)


def first_display(record: Mapping[str, Any], names: Iterable[str]) -> Optional[str]:
    return next((value for name in names if (value := display_of(record, name))), None)


def first_prose(record: Mapping[str, Any], names: Iterable[str], limit: int) -> Optional[str]:
    """The first of ``names`` that ``prose_of`` reads a text from."""
    return next((value for name in names if (value := prose_of(record, name, limit))), None)


# The columns a product, a model and an asset are named by, in this order.
PRODUCT_NAME_COLUMNS = ("display_name", "name")
# On a record until its read ends: the name a release that cut inside a word
# gave it, where it differs from its name now. The connector takes it off and
# states it, so the component is renamed in place (ADR 0068).
FORMER_NAME_KEY = "name_before_word_cuts"


def name_cut_inside_a_word(
    record: Mapping[str, Any], columns: Iterable[str], limit: int = MAX_FIELD_LENGTH
) -> Optional[str]:
    """The name releases before ADR 0068 read from ``columns``: the first that
    holds a text, cut at ``limit`` characters whatever stood there. Only to
    find the component such a release pushed and rename it in place; nothing
    is written with it."""
    text = first_display(record, columns)
    return text[:limit] if text else None


def record_names(
    record: Mapping[str, Any],
    columns: Sequence[str],
    fallback: Optional[str],
    limit: int = MAX_FIELD_LENGTH,
) -> Dict[str, Optional[str]]:
    """What a record is called, as the ``name`` of its record: the first of
    ``columns`` that holds a name, cut between two words to ``limit``
    characters (ADR 0068). A column whose one word is longer names nothing,
    as an empty one, so the next is read and then ``fallback``, the
    identifier a record without a name always took. With it, under
    ``FORMER_NAME_KEY``, the name an earlier release gave where that differs."""
    name = first_prose(record, columns, limit) or fallback
    former = name_cut_inside_a_word(record, columns, limit) or fallback
    return {"name": name} if former == name else {"name": name, FORMER_NAME_KEY: former}


def shown_names(
    product: Optional[Mapping[str, Any]], row: Mapping[str, Any], columns: Sequence[str]
) -> Dict[str, Optional[str]]:
    """What a row's product is shown as, under ``name``: the name of its
    record, else what the row displays for it, cut between two words; and
    under ``former`` the same as releases before ADR 0068 cut it."""
    if product is None:
        return {
            "name": first_prose(row, columns, MAX_FIELD_LENGTH),
            "former": first_display(row, columns),
        }
    name = str(product["name"])
    return {"name": name, "former": str(product.get(FORMER_NAME_KEY) or name)}


def bounded_names(shown: str, former: str, fallback: str, limit: int) -> Dict[str, str]:
    """The ``name`` of a record named by ``shown``: its whole words within
    ``limit`` characters, else ``fallback``, an identifier, cut to them
    (ADR 0068). With it, under ``FORMER_NAME_KEY``, what an earlier release
    made of ``former`` where that differs."""
    name = words_within(shown, limit) or fallback[:limit]
    before = (former or fallback)[:limit]
    return {"name": name} if before == name else {"name": name, FORMER_NAME_KEY: before}


def whole_words_of(former: str) -> str:
    """A text as displayed, without the word a cut at the bound of a field
    may have ended in: a text as long as that bound may have been longer, and
    the start of a longer word is not that word. An operator's keyword is
    looked for here as well as in the name, so that one inside a word the name
    leaves out is found as it was."""
    if len(former) < MAX_FIELD_LENGTH:
        return former
    return re.sub(r"[A-Za-z0-9]+\Z", "", former)


def take_former_names(records: Iterable[Dict[str, Any]]) -> Dict[str, str]:
    """By record ID, the former name each of ``records`` carries, taken off
    it: a record is handed on without one."""
    taken: Dict[str, str] = {}
    for record in records:
        former, record_id = record.pop(FORMER_NAME_KEY, None), record.get("id")
        if isinstance(former, str) and former and isinstance(record_id, str) and record_id:
            taken[record_id] = former
    return taken


def own_key(
    record: Mapping[str, Any], fields: Sequence[str], pattern: "re.Pattern[str]"
) -> Optional[str]:
    """The first of ``fields`` that holds a well-formed key of ``pattern``."""
    for name in fields:
        value = value_of(record, name)
        if value and pattern.match(value.upper()):
            return value.upper()
    return None


def lifecycle_fields(record: Mapping[str, Any]) -> Dict[str, str]:
    """The record's CSDM life cycle stage and status. Without either, the legacy
    install status is kept, marked as the legacy source. A stage without a status, a
    status without a stage, or the TBD ServiceNow sets for an unmapped legacy value,
    is an invalid pair, which data quality reports."""
    stage = display_of(record, "life_cycle_stage")
    status = display_of(record, "life_cycle_stage_status")
    fields: Dict[str, str] = {}
    if stage is None and status is None:
        legacy = display_of(record, "install_status")
        if legacy:
            fields["csdm_lifecycle_legacy_status"] = legacy
        return fields
    if stage:
        fields["csdm_lifecycle_stage"] = stage
    if status:
        fields["csdm_lifecycle_status"] = status
    if stage is None or status is None:
        fields["csdm_lifecycle_invalid"] = "INCOMPLETE_PAIR"
    elif _TBD in (stage.upper(), status.upper()):
        fields["csdm_lifecycle_invalid"] = "UNMAPPED_VALUE"
    return fields


def runtime_bindings(record: Mapping[str, Any], placement: bool = False) -> List[str]:
    """``provider|id`` for each runtime resource a CI names, lower-cased and once each.
    A server's FQDN names the Ansible host that configures it; with ``placement`` so
    does a hypervisor's or a chassis's."""
    bindings: Dict[str, None] = {}
    for name in _RUNTIME_ID_FIELDS:
        binding = runtime_binding(value_of(record, name), placement)
        if binding is not None:
            bindings[f"{binding[0]}|{binding[1].lower()}"] = None
    fqdn = value_of(record, "fqdn")
    class_name = value_of(record, "sys_class_name")
    if fqdn and (
        class_name in INFRASTRUCTURE_CLASSES or (placement and class_name in PLACEMENT_FQDN_CLASSES)
    ):
        bindings[f"ansible|{fqdn.lower()}"] = None
    return list(bindings)


def key_value_tags(rows: Iterable[Mapping[str, Any]]) -> Dict[str, List[str]]:
    """The dog-tag values cmdb_key_value holds, by the sys_id of the CI they tag."""
    tags: Dict[str, List[str]] = {}
    for row in rows:
        key = value_of(row, "key")
        ci = value_of(row, "configuration_item")
        value = value_of(row, "value")
        if key and ci and value and key.lower() in DOG_TAG_SOURCE_KEYS:
            tags.setdefault(ci, []).append(value)
    return tags


def _common(record: Mapping[str, Any], resource_type: str) -> Dict[str, Any]:
    csdm_class = servicenow_csdm_class(resource_type)
    fields: Dict[str, Any] = {
        "sys_id": value_of(record, "sys_id"),
        "sys_class_name": value_of(record, "sys_class_name"),
        **lifecycle_fields(record),
    }
    owner = first_value(record, OWNER_FIELDS)
    if owner:
        fields["owner_email"] = owner.lower()
    if csdm_class:
        fields["csdm_class"] = csdm_class
        fields["csdm_domain"] = csdm_domain(csdm_class)
    return {name: value for name, value in fields.items() if value is not None}


def _tbm(record: Mapping[str, Any]) -> Dict[str, str]:
    fields: Dict[str, str] = {}
    for name in ("tbm_cost_pool", "tbm_tower", "tbm_sub_tower", "tbm_service_category"):
        value = first_display(record, (name, f"u_{name}"))
        if value:
            fields[name] = value
    return fields


def _stamp(
    fields: Dict[str, Any],
    record: Mapping[str, Any],
    tags: Sequence[str],
    own: Optional[str],
    own_field: str,
) -> None:
    """The record's dog-tag from its own key, its u_dog_tag field and its key-value
    tags; its own key stays the primary one."""
    tag = parse_dog_tag([own, value_of(record, "u_dog_tag"), *tags])
    stamp_tag(fields, tag)
    if own:
        fields[own_field] = own


def record_fields(
    record: Mapping[str, Any],
    resource_type: str,
    tags: Sequence[str],
    own: Optional[str],
    own_field: str,
) -> Dict[str, Any]:
    """What every record of ``resource_type`` carries: its identifiers, life cycle,
    owner, CSDM class and dog-tag."""
    fields = _common(record, resource_type)
    _stamp(fields, record, tags, own, own_field)
    return fields


def placement_fields(record: Mapping[str, Any]) -> Dict[str, str]:
    """Whether a record is active, and its site and rack (or chassis, without one):
    from its operational status, as stored and as shown, and its role in a pair."""
    return active_placement.servicenow(
        value_of(record, "operational_status"),
        display_of(record, "operational_status"),
        (value_of(record, "ha_role"), value_of(record, "u_ha_role")),
        display_of(record, "location"),
        first_display(record, ("rack", "u_rack", "chassis")),
    )


def cmdb_first_fields(record: Mapping[str, Any]) -> Dict[str, str]:
    """An item's cost centre and support group, as the instance shows them."""
    fields: Dict[str, str] = {}
    for name in CMDB_FIRST_CI_FIELDS:
        value = display_of(record, name)
        if value:
            fields[name] = value
    return fields


def business_app_fields(
    record: Mapping[str, Any], tags: Sequence[str] = (), placement: bool = False
) -> Dict[str, Any]:
    """A Business Application's node fields: its APMnnnnn key, owner, criticality,
    classification, CSDM life cycle, organisation and TBM placement. With
    ``placement``, whether and where it is active."""
    fields = _common(record, BUSINESS_APPLICATION_TYPE)
    if placement:
        fields.update(placement_fields(record))
    for name, source in (
        ("number", "number"),
        ("short_description", "short_description"),
        ("application_criticality", "business_criticality"),
        ("data_sensitivity", "data_classification"),
        ("architecture_type", "architecture_type"),
        ("business_unit", "business_unit"),
        ("department", "department"),
        ("cost_center", "cost_center"),
    ):
        read = prose_of if source == "short_description" else display_of
        value = read(record, source)
        if value:
            fields[name] = value
    sensitivity = fields.get("data_sensitivity")
    if isinstance(sensitivity, str):
        fields["data_sensitivity"] = _SENSITIVITY_WORDS.get(
            sensitivity.lower().replace("_", " "), sensitivity
        )
    fields.update(_tbm(record))
    _stamp(fields, record, tags, own_key(record, _APM_KEY_FIELDS, APM_PATTERN), DOG_TAG_APM_FIELD)
    return fields


def tech_product_fields(record: Mapping[str, Any], tags: Sequence[str] = ()) -> Dict[str, Any]:
    """A Technology Product's node fields: its TRMPnnnnn key, vendor, version, edition,
    CPE, CSDM life cycle, end of life and support, and TBM placement."""
    fields = _common(record, TECHNOLOGY_PRODUCT_TYPE)
    for name, sources in (
        ("vendor", ("vendor", "manufacturer")),
        ("version", ("version",)),
        ("edition", ("edition",)),
        ("cpe", ("cpe", "u_cpe")),
        ("end_of_life_date", ("end_of_life_date",)),
        ("end_of_support_date", ("end_of_support_date",)),
    ):
        value = first_display(record, sources)
        if value:
            fields[name] = value
    fields.update(_tbm(record))
    own = own_key(record, TRMP_KEY_FIELDS, TRMP_PATTERN)
    _stamp(fields, record, tags, own, DOG_TAG_TRMP_FIELD)
    # The product's own fields: technology classification leaves a field it has.
    # The name the product's record takes, cut as it is (ADR 0068).
    fields["technology_product"] = first_prose(record, PRODUCT_NAME_COLUMNS, MAX_FIELD_LENGTH) or ""
    fields["technology_product_id"] = own or str(fields.get("sys_id") or "")
    fields["technology_vendor"] = fields.get("vendor", "")
    fields["technology_category"] = fields.get("tbm_tower", "")
    return fields


def ci_resource_type(record: Mapping[str, Any], table: str) -> str:
    """A CI's resource type: its class, or for a service offering whether it offers a
    business or a technical service."""
    class_name = value_of(record, "sys_class_name") or table
    if class_name == "service_offering":
        classification = (display_of(record, "service_classification") or "").lower()
        return BUSINESS_OFFERING_TYPE if "business" in classification else TECHNICAL_OFFERING_TYPE
    return class_name


def ci_fields(
    record: Mapping[str, Any], table: str, tags: Sequence[str] = (), placement: bool = False
) -> Dict[str, Any]:
    """A CSDM service's or discovered CI's node fields: its identifiers, addresses,
    location, environment, discovery, life cycle, dog-tag and the runtime resources
    it names. With ``placement``, whether and where it is active."""
    resource_type = ci_resource_type(record, table)
    fields = _common(record, resource_type)
    if resource_type in AI_CI_CLASSES:
        # The AI Control Tower read classes an AI CI; without it a CI of an AI class
        # is the record it always was.
        fields.pop("csdm_class", None)
        fields.pop("csdm_domain", None)
    for name in (
        "fqdn",
        "ip_address",
        "serial_number",
        "object_id",
        "vm_inst_id",
        "correlation_id",
        "last_discovered",
        "discovery_source",
        "operational_status",
    ):
        value = value_of(record, name)
        if value:
            fields[name] = value
    for name in ("location", "environment"):
        value = display_of(record, name)
        if value:
            fields[name] = value
    if placement:
        fields.update(placement_fields(record))
    bindings = runtime_bindings(record, placement)
    if bindings:
        fields["runtime_bindings"] = bindings
        provider, resource_id = bindings[0].split("|", 1)
        fields["runtime_provider"] = provider
        fields["runtime_resource_id"] = resource_id
    _stamp(fields, record, tags, None, DOG_TAG_APM_FIELD)
    return fields


def relationship(
    row: Mapping[str, Any], types: Mapping[str, str] = RELATIONSHIP_TYPES
) -> Optional[Tuple[str, str, str]]:
    """(source sys_id, target sys_id, canonical type) of a CMDB relationship of a type
    the model reads, or None. The source is the parent, but for a type that
    states the relationship from its other end."""
    name = display_of(row, "type") or ""
    kind = types.get(name)
    parent, child = value_of(row, "parent"), value_of(row, "child")
    if kind is None or not parent or not child:
        return None
    if name in CHILD_FIRST_RELATIONSHIP_TYPES:
        return child, parent, kind
    return parent, child, kind


# Columns whose stored value is what they mean: amounts, a percentage, keys and a
# CI's sys_id. A currency field displays formatted ("$1,234.56") and a reference
# field displays the referenced record's name; the others are read as displayed.
FINOPS_VALUE_COLUMNS = frozenset(
    {
        "currency_code",
        "actual_cost",
        "budget_cost",
        "forecast_cost",
        "rightsizing_savings_opportunity",
        "commitment_coverage_pct",
        "dog_tag_apm",
        "dog_tag_trmp",
        "ci_sys_id",
        "cloud_resource_id",
    }
)


def finops_row(record: Mapping[str, Any]) -> Dict[str, Optional[str]]:
    """A TBM cost row as text, each column from its name or its custom u_ name; the
    canonical model validates and quarantines it (ADR 0023)."""
    row: Dict[str, Optional[str]] = {"record_id": value_of(record, "sys_id")}
    for name in FINOPS_COLUMNS:
        read = first_value if name in FINOPS_VALUE_COLUMNS else first_display
        row[name] = read(record, (name, f"u_{name}"))
    return row


_CURRENCY = re.compile(r"^[A-Z]{3}$")


def fiscal_period_order(period: Optional[str]) -> Optional[Tuple[int, int, str]]:
    """A key that sorts YYYY-MM, YYYY-Qn and FYYYYY-Pnn periods by time, or None for
    any other text. A quarter sorts as its last month; a fiscal period by its number
    within the year; the period itself breaks a tie between forms."""
    if period is None or not FISCAL_PERIOD.match(period):
        return None
    if period.startswith("FY"):
        return int(period[2:6]), int(period[8:]), period
    year, part = period.split("-")
    return int(year), int(part[1:]) * 3 if part.startswith("Q") else int(part), period


def finops_rollup(rows: Iterable[Mapping[str, Optional[str]]]) -> Dict[str, Dict[str, Any]]:
    """Per target (a CI's sys_id, an APMnnnnn or a TRMPnnnnn), the latest fiscal
    period's actual and budget cost, summed when every row of it names the same
    currency. A row whose period is not one adds nothing; nor do amounts that are not
    numbers. A cost is written only when every row of the period gives a usable
    amount for it: an amount nobody recorded is not a cost of zero, and a sum of
    the rows that did record one would understate the period."""
    latest: Dict[str, Tuple[Tuple[int, int, str], List[Mapping[str, Optional[str]]]]] = {}
    for row in rows:
        order = fiscal_period_order(row.get("fiscal_period"))
        if order is None:
            continue
        for target in (row.get("ci_sys_id"), row.get("dog_tag_apm"), row.get("dog_tag_trmp")):
            if not target:
                continue
            key = target.upper() if target[:3].upper() in ("APM", "TRM") else target
            current = latest.get(key)
            if current is None or order > current[0]:
                latest[key] = (order, [row])
            elif order == current[0]:
                current[1].append(row)
    summary: Dict[str, Dict[str, Any]] = {}
    for target, (order, period_rows) in latest.items():
        currencies = {(row.get("currency_code") or "").strip().upper() for row in period_rows}
        fields: Dict[str, Any] = {"tbm_fiscal_period": order[2]}
        currency = next(iter(currencies)) if len(currencies) == 1 else ""
        if _CURRENCY.match(currency):
            fields["tbm_currency"] = currency
            for name, column in (
                ("tbm_actual_cost", "actual_cost"),
                ("tbm_budget_cost", "budget_cost"),
            ):
                amounts = [_amount(row.get(column)) for row in period_rows]
                usable = [amount for amount in amounts if amount is not None]
                if usable and len(usable) == len(amounts):
                    fields[name] = float(sum(usable, Decimal(0)).quantize(_AMOUNT_QUANTUM))
        summary[target] = fields
    return summary


# The canonical model keeps a cost as DECIMAL(19,4); a sum of binary floats drifts
# from the sum of the same amounts there.
_AMOUNT_QUANTUM = Decimal("0.0001")
_AMOUNT_LIMIT = Decimal(10) ** 15


def _amount(value: Optional[str]) -> Optional[Decimal]:
    """The amount ``value`` gives, or None when it gives none that can be used."""
    text = value.strip() if value else ""
    # Decimal reads the digits of every script, an underscore between digits,
    # ``NaN`` and ``Infinity``: none of them is an amount.
    if not is_ascii_number(text):
        return None
    amount = Decimal(text)
    # An amount DECIMAL(19,4) cannot hold is as unusable as one that is not a number.
    # copy_abs, not abs(): abs() rounds in the context and overflows on 1e999999999.
    return amount if amount.is_finite() and amount.copy_abs() < _AMOUNT_LIMIT else None


def product_technologies(fields: Mapping[str, Any]) -> List[Dict[str, str]]:
    """A Technology Product as the technology threat intelligence matches CVEs
    against: only with a well-formed CPE, so a product is matched exactly rather than
    searched for by name."""
    name, cpe, version = fields.get("technology_product"), fields.get("cpe"), fields.get("version")
    if not is_safe_technology_name(name) or not is_cpe(cpe):
        return []
    technology = {"name": str(name), "cpe": str(cpe)}
    if isinstance(version, str) and 0 < len(version) <= 50:
        technology["version"] = version
    return [technology]


# --- Asset, software and vulnerability records (ADR 0032) ------------------

LIFECYCLE_DATE_FIELDS: Tuple[str, ...] = (
    "end_of_life_date",
    "end_of_support_date",
    "end_of_extended_support_date",
)
LIFECYCLE_MODEL_FIELDS = ("model", "hardware_model", "software_model", "product", "norm_product")
_LIFECYCLE_PHASE_FIELDS = ("lifecycle_phase", "phase", "life_cycle_phase")
_LIFECYCLE_START_FIELDS = ("start_date", "phase_start_date", "lifecycle_date")
MODEL_LIFECYCLE_FIELDS: Tuple[str, ...] = (
    "sys_id",
    "sys_class_name",
    *LIFECYCLE_MODEL_FIELDS,
    *_LIFECYCLE_PHASE_FIELDS,
    *_LIFECYCLE_START_FIELDS,
)
CURRENCY_FIELDS = ("currency", "cost_currency", "u_currency_code")
MAX_STATE_LENGTH = 40
_WORD_BREAK = re.compile(r"[^A-Z0-9]+")


def upper_snake(text: Optional[str]) -> str:
    """``text`` as upper-case words joined by underscores, such as IN_USE."""
    return _WORD_BREAK.sub("_", (text or "").upper()).strip("_")[:MAX_STATE_LENGTH]


def date_of(record: Mapping[str, Any], names: Iterable[str]) -> Optional[str]:
    """The first of ``names`` that holds a calendar date, as YYYY-MM-DD. ServiceNow
    stores a date as that, or as that and a time; anything else is no date."""
    return next((found for name in names if (found := iso_date(value_of(record, name)))), None)


def whole_number_of(record: Mapping[str, Any], names: Iterable[str]) -> Optional[int]:
    """The first of ``names`` that holds a whole number from 0 up, or None."""
    for name in names:
        number = ascii_int(value_of(record, name) or "", 15)
        if number is not None:
            return number
    return None


def amount_of(record: Mapping[str, Any], names: Iterable[str]) -> Optional[Decimal]:
    """The first of ``names`` that holds an amount above zero the canonical model
    can keep, to four places; anything else is no amount."""
    for name in names:
        amount = _amount(value_of(record, name))
        if amount is not None and amount > 0:
            return amount.quantize(_AMOUNT_QUANTUM)
    return None


def currency_of(record: Mapping[str, Any], default: Optional[str]) -> Optional[str]:
    """The record's three-letter currency code, else ``default``."""
    code = (first_value(record, CURRENCY_FIELDS) or "").upper()
    return code if _CURRENCY.match(code) else default


def lifecycle_field(record: Mapping[str, Any]) -> Optional[str]:
    """Which support date a life cycle row gives, or None for another phase."""
    phase = upper_snake(first_display(record, _LIFECYCLE_PHASE_FIELDS))
    if "EXTENDED" in phase and "SUPPORT" in phase:
        return "end_of_extended_support_date"
    if "END_OF_LIFE" in phase or phase == "EOL":
        return "end_of_life_date"
    if "END_OF_SUPPORT" in phase or phase == "EOS":
        return "end_of_support_date"
    return None


def lifecycle_dates(rows: Iterable[Mapping[str, Any]]) -> Dict[str, Dict[str, str]]:
    """Per model or product a life cycle row names, the earliest date of each of
    the three phases. A row of another phase, or without a date, adds nothing."""
    dates: Dict[str, Dict[str, str]] = {}
    for row in rows:
        name = lifecycle_field(row)
        start = date_of(row, _LIFECYCLE_START_FIELDS)
        if name is None or start is None:
            continue
        for model in {value for key in LIFECYCLE_MODEL_FIELDS if (value := value_of(row, key))}:
            held = dates.setdefault(model, {})
            held[name] = min(start, held.get(name, start))
    return dates


def iso_date(value: object) -> Optional[str]:
    """``value`` as YYYY-MM-DD when its first ten characters are a calendar date."""
    if not isinstance(value, str):
        return None
    try:
        return date.fromisoformat(value.strip()[:10]).isoformat()
    except ValueError:
        return None


def take_earlier(fields: Dict[str, Any], dates: Mapping[str, Any]) -> None:
    """Sets each support date of ``dates`` on ``fields`` where it is earlier than
    the one held, or the one held is no date."""
    for name in LIFECYCLE_DATE_FIELDS:
        found = iso_date(dates.get(name))
        held = iso_date(fields.get(name))
        if found and (held is None or found < held):
            fields[name] = found


def fields_of(record: Mapping[str, Any]) -> Dict[str, Any]:
    """A connector record's node fields, to set in place."""
    held = record.get("fields")
    return cast(Dict[str, Any], held) if isinstance(held, dict) else {}


TableReader = Callable[[str, Sequence[str], str], Iterable[Dict[str, Any]]]


class MissingTableError(APIError):
    """The instance has no table of the name asked for. A read that an instance
    may do without, such as its value streams, reports this and goes on; any
    other read fails its source as every APIError does (ADR 0016)."""


# How the Table API answers a table name the instance does not have.
MISSING_TABLE_STATUSES = frozenset({400, 404})
MISSING_TABLE_WORDS = "invalid table"
MAX_ERROR_BODY = 2048


def names_missing_table(status: int, body: str) -> bool:
    """Whether a Table API answer says the table does not exist: a 400 or 404
    whose error message says so. Any other failure is not a missing table."""
    return status in MISSING_TABLE_STATUSES and MISSING_TABLE_WORDS in body[:MAX_ERROR_BODY].lower()


def read_layer(
    read_table: TableReader, tables: Sequence[str], fields: Sequence[str], query: str = ""
) -> List[Dict[str, Any]]:
    """Every row of a layer's tables, each row once, in ``sys_id`` order. A table
    is not asked for the rows of the layer's other tables."""
    seen: Dict[str, Dict[str, Any]] = {}
    for table in tables:
        clauses = [clause for clause in (query, not_in(tables, table)) if clause]
        for row in read_table(table, fields, "^".join(clauses)):
            sys_id = value_of(row, "sys_id")
            if sys_id:
                seen.setdefault(sys_id, row)
    return [seen[sys_id] for sys_id in sorted(seen)]


def stream_layer(
    read_table: TableReader, tables: Sequence[str], fields: Sequence[str], query: str = ""
) -> Iterator[Dict[str, Any]]:
    """Every row of a layer's tables as it is read, each once and none held: for a
    table with a row for each install, subscriber or finding, which is counted
    and not kept. A layer of one table, which every default is, remembers
    nothing. A layer of several remembers the ``sys_id`` read, a string a row:
    each table's query leaves out the rows of the layer's other tables, but a
    row of a class that extends two of them is still returned by both, and
    counting it twice would overstate what it counts."""
    seen: Set[str] = set()
    for table in tables:
        clauses = [clause for clause in (query, not_in(tables, table)) if clause]
        for row in read_table(table, fields, "^".join(clauses)):
            sys_id = value_of(row, "sys_id")
            if not sys_id or sys_id in seen:
                continue
            if len(tables) > 1:
                seen.add(sys_id)
            yield row


def not_in(tables: Sequence[str], table: str) -> str:
    """The query that keeps one table of a layer from returning another's rows."""
    others = [other for other in tables if other != table]
    return f"sys_class_nameNOT IN{','.join(others)}" if others else ""


def derived_cost_row(
    record_id: str,
    fiscal_period: str,
    currency: str,
    platform: str,
    pool: str,
    target: Optional[str] = None,
    **amounts: Decimal,
) -> Dict[str, Optional[str]]:
    """A cost row the connector derives, in the shape of a TBM cost row. An amount
    not given is absent, except the actual cost, which is then zero."""
    row: Dict[str, Optional[str]] = dict.fromkeys(FINOPS_COLUMNS)
    row.update(
        record_id=record_id,
        fiscal_period=fiscal_period,
        currency_code=currency,
        source_platform=platform,
        tbm_cost_pool=pool,
        ci_sys_id=target,
        actual_cost="0",
    )
    for name, amount in amounts.items():
        row[name] = str(amount.quantize(_AMOUNT_QUANTUM))
    return row


def is_derived_cost(row: Mapping[str, Optional[str]]) -> bool:
    return (row.get("record_id") or "").startswith(DERIVED_COST_PREFIXES)
