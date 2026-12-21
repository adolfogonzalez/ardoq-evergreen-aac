"""What Entrio publishes of a vendor, as the fields a vendor is given (ADR 0059).

Only what is public about a company is kept: where it is based, its website,
what it sells, how each solution is hosted and classed, and how the
organisation engages with it. A description, a person's name, the business
unit that uses a solution and an alert's text are never kept.
"""

from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from ardoq_sync.entrio.lifecycle import iso_day
from ardoq_sync.entrio.names import clean, fold
from ardoq_sync.utils.json_types import is_json_array, is_json_object

MAX_LIST_ENTRIES = 50
MAX_COMPANY_READS = 500
# The most solutions of one vendor that are kept, each a row of its own.
MAX_SOLUTIONS = 200
LIST_SEPARATOR = "; "

VENDOR_NAME = "vendor_name"
HQ_LOCATION = "vendor_hq_location"
WEBSITE = "vendor_website"
ASSET_TYPES = "vendor_asset_types"
ENGAGEMENT = "vendor_engagement"
CATEGORIES = "vendor_categories"
LATEST_EVENT_TYPE = "vendor_latest_event_type"
LATEST_EVENT_DATE = "vendor_latest_event_date"
# How the vendor's solutions are hosted, on whose cloud, and where Entrio's
# taxonomy places them: each the distinct values over the vendor's solutions.
HOSTING_MODELS = "vendor_hosting_models"
CLOUD_PROVIDERS = "vendor_cloud_providers"
TAXONOMY = "vendor_taxonomy"
PROFILE_FIELDS = (
    HQ_LOCATION,
    WEBSITE,
    ASSET_TYPES,
    ENGAGEMENT,
    CATEGORIES,
    HOSTING_MODELS,
    CLOUD_PROVIDERS,
    TAXONOMY,
)
EVENT_FIELDS = (LATEST_EVENT_TYPE, LATEST_EVENT_DATE)
# What a record a vendor supplies is told of that vendor.
SUPPLIED_FIELDS = (
    HQ_LOCATION,
    CATEGORIES,
    HOSTING_MODELS,
    CLOUD_PROVIDERS,
    TAXONOMY,
    *EVENT_FIELDS,
)

# The same of one solution, given to the record whose normalised name is the
# solution's.
SOLUTION_NAME = "solution_name"
PRODUCT_HOSTING = "product_hosting_model"
PRODUCT_CLOUD_PROVIDERS = "product_cloud_providers"
PRODUCT_CATEGORIES = "product_categories"
PRODUCT_TAXONOMY = "product_taxonomy"
SOLUTION_FIELDS = (PRODUCT_HOSTING, PRODUCT_CLOUD_PROVIDERS, PRODUCT_CATEGORIES, PRODUCT_TAXONOMY)
VENDOR_HOSTED = "Vendor hosted"
NOT_VENDOR_HOSTED = "Not vendor hosted"
TAXONOMY_SEPARATOR = " > "
# The levels of Entrio's taxonomy that say what a solution is. The business
# unit, which says who in the organisation uses it, is not one.
_TAXONOMY_LEVELS = ("category", "bankProduct", "productFeature")

Solutions = Mapping[Tuple[str, str], Mapping[str, str]]


def _listed(values: Iterable[object]) -> str:
    seen = list(dict.fromkeys(text for value in values if (text := clean(value))))
    return LIST_SEPARATOR.join(sorted(seen)[:MAX_LIST_ENTRIES])


def _items(value: object) -> List[Mapping[str, Any]]:
    return [item for item in value if is_json_object(item)] if is_json_array(value) else []


def _website(url: object) -> str:
    """A web address that is one: https or http, with a host and no credentials."""
    text = clean(url)
    try:
        parts = urlsplit(text)
    except ValueError:
        return ""
    if parts.scheme not in ("https", "http") or not parts.hostname or parts.username:
        return ""
    return text


def _hosting(value: object) -> str:
    """How a solution is hosted. Entrio's documentation shows the indicator as
    a text; an answer that holds a yes or no instead is put into words."""
    if isinstance(value, bool):
        return VENDOR_HOSTED if value else NOT_VENDOR_HOSTED
    return clean(value)


def _named(value: object) -> str:
    return clean(value.get("name")) if is_json_object(value) else ""


def _taxonomy(solution: Mapping[str, Any]) -> List[str]:
    """Each place of the solution in Entrio's taxonomy, as one text."""
    paths: List[str] = []
    for entry in _items(solution.get("taxonomy")):
        levels = [text for level in _TAXONOMY_LEVELS if (text := _named(entry.get(level)))]
        if levels:
            paths.append(TAXONOMY_SEPARATOR.join(levels))
    return paths


def _providers(solution: Mapping[str, Any]) -> List[object]:
    held: object = solution.get("publicCloudProvider")
    return list(held) if is_json_array(held) else []


def solutions_of(entrio_id: str, company: Mapping[str, Any]) -> List[Dict[str, str]]:
    """The company's solutions as stored rows: one for each name, the first in
    the order of the names, at most ``MAX_SOLUTIONS``."""
    rows: Dict[str, Dict[str, str]] = {}
    for solution in _items(company.get("solutions")):
        name = clean(solution.get("name"))
        if not name:
            continue
        row = {
            "entrio_id": entrio_id,
            SOLUTION_NAME: name,
            PRODUCT_HOSTING: _hosting(solution.get("vendorHostedIndicator")),
            PRODUCT_CLOUD_PROVIDERS: _listed(_providers(solution)),
            PRODUCT_CATEGORIES: _listed(
                category.get("name") for category in _items(solution.get("categories"))
            ),
            PRODUCT_TAXONOMY: _listed(_taxonomy(solution)),
        }
        rows.setdefault(fold(name), {key: value for key, value in row.items() if value})
    return [rows[key] for key in sorted(rows)[:MAX_SOLUTIONS]]


def solution_index(rows: Iterable[Mapping[str, Any]]) -> Dict[Tuple[str, str], Dict[str, str]]:
    """Stored solution rows by the vendor's Entrio ID and the folded name."""
    found: Dict[Tuple[str, str], Dict[str, str]] = {}
    for row in rows:
        entrio_id, name = clean(row.get("entrio_id")), clean(row.get(SOLUTION_NAME))
        if entrio_id and name:
            fields = {key: text for key in SOLUTION_FIELDS if (text := clean(row.get(key)))}
            found.setdefault((entrio_id, fold(name)), fields)
    return found


def solution_fields(
    solutions: Solutions, entrio_id: str, names: Sequence[str]
) -> Mapping[str, str]:
    """What the vendor's solution known by any of ``names`` says of a product;
    nothing when the vendor has no solution of that name."""
    for name in names:
        found: Optional[Mapping[str, str]] = (
            solutions.get((entrio_id, fold(name))) if entrio_id and name else None
        )
        if found is not None:
            return found
    return {}


def profile_of(entrio_id: str, company: Mapping[str, Any]) -> Dict[str, str]:
    """A company record as a stored profile row."""
    solutions = _items(company.get("solutions"))
    categories = (
        category.get("name")
        for solution in solutions
        for category in _items(solution.get("categories"))
    )
    engagement = (
        " in ".join(filter(None, (clean(item.get("status")), clean(item.get("country")))))
        for item in _items(company.get("engagementFields"))
    )
    assets: object = company.get("assetTypes")
    profile = {
        "entrio_id": entrio_id,
        VENDOR_NAME: clean(company.get("name")),
        HQ_LOCATION: clean(company.get("hqLocation")),
        WEBSITE: _website(company.get("url")),
        ASSET_TYPES: _listed(assets if is_json_array(assets) else ()),
        ENGAGEMENT: _listed(engagement),
        CATEGORIES: _listed(categories),
        HOSTING_MODELS: _listed(
            _hosting(solution.get("vendorHostedIndicator")) for solution in solutions
        ),
        CLOUD_PROVIDERS: _listed(
            provider for solution in solutions for provider in _providers(solution)
        ),
        TAXONOMY: _listed(path for solution in solutions for path in _taxonomy(solution)),
    }
    return {name: value for name, value in profile.items() if value}


def latest_events(alerts: Iterable[Mapping[str, Any]]) -> Dict[str, Dict[str, str]]:
    """The newest alert of each company: its type and its day, never its text. An
    alert whose date is not a day is left out."""
    latest: Dict[str, Dict[str, str]] = {}
    for alert in alerts:
        entrio_id = clean(alert.get("entrioId"))
        day, kind = iso_day(alert.get("alertDate")), clean(alert.get("alertType"))
        if not (entrio_id and day and kind):
            continue
        held = latest.get(entrio_id)
        if held is None or (day, kind) > (held[LATEST_EVENT_DATE], held[LATEST_EVENT_TYPE]):
            latest[entrio_id] = {LATEST_EVENT_TYPE: kind, LATEST_EVENT_DATE: day}
    return latest
