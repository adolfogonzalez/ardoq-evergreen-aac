"""The names ServiceNow holds and the names Entrio gives for them, as Gold views
(ADR 0059).

Four views over the cleansed ServiceNow table: each application, product and
discovered software title with its own names and its normalised ones, the
portfolio of distinct names that is handed to Entrio, the records whose names
or dates are due a correction, and how much each vendor supplies. The sync stamps the fields on
each record before it is staged, so the views read the cleansed rows themselves
and name a record by its source record ID.

A cleansed row outlives its record until retention removes it, so every view
reads the newest ServiceNow batch only. The views are refreshed with the other
Gold views whatever the sync's feature flags say; while the name normalisation
is off the sync stamps nothing, and all four are empty. Statement text is built
only from constants and validated names.
"""

from typing import Mapping, Tuple

from ardoq_sync.canonical.cleanse_tables import (
    KIND_RECORDS,
    TOKEN_SOURCES,
    batch_log_table,
    clean_table,
    latest_source_batch_sql,
)
from ardoq_sync.canonical.layout import CanonicalSchemas
from ardoq_sync.canonical.statements import validated_names
from ardoq_sync.entrio import answers, lifecycle, names
from ardoq_sync.entrio import vendor_profile as vendors
from ardoq_sync.entrio_attributes import (
    NAME_CORRECTION,
    NAME_CORRECTION_REASON,
    NAME_CORRECTION_RUNS,
    WAITING_CORRECTIONS,
)
from ardoq_sync.store.uc_semantics import Relation, Semantics, semantics_for

VIEW_NAMES = "vw_name_normalisation"
VIEW_PORTFOLIO = "vw_entrio_portfolio"
VIEW_CORRECTIONS = "vw_name_corrections"
VIEW_VENDORS = "vw_vendor_concentration"
NAME_NORMALISATION_VIEWS: Tuple[str, ...] = (
    VIEW_NAMES,
    VIEW_PORTFOLIO,
    VIEW_CORRECTIONS,
    VIEW_VENDORS,
)

SERVICENOW_TOKEN = "servicenow"  # noqa: S105 - a table token, not a credential
_DUE = (*WAITING_CORRECTIONS, "Written")

# The fields the sync stamps on a record, in the order the first view gives them.
_SOURCE_FIELDS: Tuple[str, ...] = (
    names.NAME_KIND,
    names.SOURCE_VENDOR,
    names.SOURCE_PRODUCT,
    names.SOURCE_VERSION,
    names.APPLICATION_SOURCING,
    *names.DISCOVERY_FIELDS,
)
# The stamped fields that are counts: given as whole numbers, not as text.
_NUMBERS = frozenset(
    (names.DISCOVERY_MODELS, names.DISCOVERY_VERSIONS, answers.CANDIDATES, NAME_CORRECTION_RUNS)
)
_ANSWER_FIELDS: Tuple[str, ...] = (
    answers.NORMALISED_VENDOR,
    answers.NORMALISED_PRODUCT,
    answers.MATCH_STATUS,
    answers.MATCH_REASON,
    answers.MATCH_SOURCE,
    answers.ENTRIO_ID,
    *answers.HISTORY_FIELDS,
    answers.CANDIDATES,
    answers.VENDOR_COMPARISON,
    NAME_CORRECTION,
    NAME_CORRECTION_RUNS,
    NAME_CORRECTION_REASON,
)
# The two dates ServiceNow owns, as the record shows them, then Entrio's own.
_LIFECYCLE_FIELDS: Tuple[str, ...] = (
    lifecycle.END_OF_LIFE,
    lifecycle.END_OF_SUPPORT,
    *lifecycle.LIFECYCLE_FIELDS,
)
_STAMPED: Tuple[str, ...] = (
    *_SOURCE_FIELDS,
    *_ANSWER_FIELDS,
    *_LIFECYCLE_FIELDS,
    *vendors.SUPPLIED_FIELDS,
    *vendors.SOLUTION_FIELDS,
)
_RECORD: Tuple[str, ...] = ("source_record_id", "record_name", "entity_type")
VIEW_NAMES_COLUMNS: Tuple[str, ...] = (
    *_RECORD,
    *_STAMPED,
    "batch_id",
)
VIEW_PORTFOLIO_COLUMNS: Tuple[str, ...] = (
    "name_kind",
    "vendor_name",
    "product_name",
    "version",
    "sourcing",
    "record_count",
    "record_kinds",
)
VIEW_CORRECTIONS_COLUMNS: Tuple[str, ...] = (
    *_RECORD,
    names.NAME_KIND,
    names.SOURCE_VENDOR,
    names.SOURCE_PRODUCT,
    answers.NORMALISED_VENDOR,
    answers.NORMALISED_PRODUCT,
    answers.MATCH_REASON,
    answers.MATCH_SOURCE,
    lifecycle.END_OF_LIFE,
    lifecycle.END_OF_SUPPORT,
    lifecycle.ENTRIO_END_OF_LIFE,
    lifecycle.ENTRIO_END_OF_SUPPORT,
    lifecycle.DATE_COMPARISON,
    NAME_CORRECTION,
    NAME_CORRECTION_RUNS,
    NAME_CORRECTION_REASON,
    "batch_id",
)
VIEW_VENDORS_COLUMNS: Tuple[str, ...] = (
    "vendor_name",
    answers.ENTRIO_ID,
    vendors.HQ_LOCATION,
    "application_count",
    "in_house_application_count",
    "product_count",
    "discovered_software_count",
    "spelling_count",
    "application_share",
    vendors.CATEGORIES,
    vendors.HOSTING_MODELS,
    vendors.CLOUD_PROVIDERS,
    vendors.TAXONOMY,
)

# What a vendor's row says of the vendor itself, taken from any record it supplies.
_VENDOR_FACTS: Tuple[str, ...] = (
    vendors.CATEGORIES,
    vendors.HOSTING_MODELS,
    vendors.CLOUD_PROVIDERS,
    vendors.TAXONOMY,
)

_COMMENTS: Mapping[str, str] = {
    "source_record_id": "The record ID of the ServiceNow record in its cleansed table.",
    "record_name": "The name of the record as ServiceNow gives it.",
    "entity_type": "The type of the record, case-folded as the cleansed table holds it.",
    names.NAME_KIND: (
        "application for a business application, product for a technology product, "
        "discovery for a software title discovery found."
    ),
    names.SOURCE_VENDOR: "The vendor or manufacturer name as ServiceNow holds it.",
    names.SOURCE_PRODUCT: "The application or product name as ServiceNow holds it.",
    names.SOURCE_VERSION: "The version of the product as ServiceNow holds it.",
    names.APPLICATION_SOURCING: (
        "How the application was sourced: In-House for one the organisation built, else "
        "the label ServiceNow gives, else Not reported."
    ),
    names.DISCOVERY_MODELS: "Discovery models the discovered title stands for.",
    names.DISCOVERY_VERSIONS: "Different versions among those discovery models.",
    names.SAM_NORMALISATION: (
        "Normalised when Software Asset Management has normalised every discovery model "
        "of the title, Partly normalised when some, Not normalised when none."
    ),
    names.SAM_PUBLISHER: "The publisher names the normalisation of SAM gave the title.",
    names.SAM_PRODUCT: "The product names the normalisation of SAM gave the title.",
    answers.NORMALISED_VENDOR: "The vendor name Entrio or an override gives; null when none.",
    answers.NORMALISED_PRODUCT: "The product name Entrio or an override gives; null when none.",
    answers.MATCH_STATUS: (
        "Matched when a normalised name is known; No match when the name was handed to "
        "Entrio and its answer holds none; Sent when it was handed over and no answer has "
        "been read; Not sent when it has not left; Stale when Entrio has not confirmed "
        "the answer within 90 days; Not reported when nothing is known. "
        "Only No match says Entrio has no name."
    ),
    answers.MATCH_REASON: "Why the name was changed, as Entrio or the override says.",
    answers.MATCH_SOURCE: "Entrio or Override: where the normalised name came from.",
    answers.ENTRIO_ID: "The ID Entrio gives the vendor, where it gave one.",
    answers.ANSWERED_ON: "The day Entrio first gave the answer the record shows.",
    answers.PREVIOUS_VENDOR: "The vendor name Entrio gave before its present answer.",
    answers.PREVIOUS_PRODUCT: "The product name Entrio gave before its present answer.",
    answers.CANDIDATES: (
        "How many different answers Entrio holds for the name, when more than one; "
        "the first in the order of their text is the one shown."
    ),
    answers.VENDOR_COMPARISON: (
        "Agree or Differ: whether the vendor name Entrio gives is the one an override "
        "or the normalisation of SAM gives; null when only one source names the vendor."
    ),
    NAME_CORRECTION_RUNS: (
        "How many runs in a row the correction has waited for ServiceNow to hold it."
    ),
    NAME_CORRECTION_REASON: (
        "Why a correction is Refused or Not held: the status ServiceNow gave the import "
        "set row, or that the fields of the record do not hold what it took."
    ),
    lifecycle.END_OF_LIFE: (
        "The end of life date the record shows: the date ServiceNow states, else the "
        "date Entrio holds."
    ),
    lifecycle.END_OF_SUPPORT: (
        "The end of support date the record shows: the date ServiceNow states, else the "
        "date Entrio holds."
    ),
    lifecycle.ENTRIO_RELEASE: "The release date Entrio holds for the version.",
    lifecycle.ENTRIO_END_OF_SUPPORT: "The end of support date Entrio holds for the version.",
    lifecycle.ENTRIO_END_OF_LIFE: "The end of life date Entrio holds for the version.",
    lifecycle.ENTRIO_DOMAIN: "The domain Entrio places the product in.",
    lifecycle.ENTRIO_NOTE: "What Entrio notes of the version, such as End of life expired.",
    lifecycle.END_OF_LIFE_SOURCE: "ServiceNow or Entrio: whose end of life date is shown.",
    lifecycle.END_OF_SUPPORT_SOURCE: "ServiceNow or Entrio: whose end of support date is shown.",
    lifecycle.DATE_COMPARISON: (
        "Agree or Differ: whether the dates ServiceNow states are the dates Entrio "
        "holds; null when either states none."
    ),
    NAME_CORRECTION: (
        "None when the names of the record are the normalised ones or none is known; Pending "
        "when they differ and the dedicated fields of ServiceNow do not hold them; Written when "
        "those fields hold them; Refused when ServiceNow did not apply the row it was sent; "
        "Not held when it applied the row and the fields still do not hold the values. A "
        "refused or not held correction is not sent again until its values change."
    ),
    vendors.HQ_LOCATION: "Where the vendor is based, as Entrio publishes it.",
    vendors.CATEGORIES: "The categories of the solutions of the vendor, as Entrio publishes them.",
    vendors.HOSTING_MODELS: "How the solutions of the vendor are hosted, as Entrio publishes it.",
    vendors.CLOUD_PROVIDERS: "The public clouds the solutions of the vendor run on.",
    vendors.TAXONOMY: "Where the taxonomy of Entrio places the solutions of the vendor.",
    vendors.PRODUCT_HOSTING: "How the solution the record is, is hosted.",
    vendors.PRODUCT_CLOUD_PROVIDERS: "The public clouds the solution the record is runs on.",
    vendors.PRODUCT_CATEGORIES: "The categories of the solution the record is.",
    vendors.PRODUCT_TAXONOMY: "Where the taxonomy of Entrio places the solution the record is.",
    vendors.LATEST_EVENT_TYPE: "The type of the newest Entrio alert about the vendor.",
    vendors.LATEST_EVENT_DATE: "The day of the newest Entrio alert about the vendor.",
    "batch_id": "The run the row was read in: the newest ServiceNow batch.",
    "name_kind": "application, product or vendor: what the row names.",
    "vendor_name": "The vendor name; in the portfolio, as ServiceNow holds it.",
    "product_name": "The application or product name as ServiceNow holds it; empty for a vendor.",
    "version": "A version ServiceNow holds for the name, where it holds one.",
    "sourcing": "How the application was sourced; empty for a product or a vendor.",
    "record_count": "How many ServiceNow records hold the name. Not handed to Entrio.",
    "record_kinds": (
        "For a vendor, the kinds of record that name it, each followed by a semicolon: a "
        "vendor is handed to Entrio only while one of them may be. Empty for any other row."
    ),
    "application_count": "Business applications the vendor supplies.",
    "in_house_application_count": "Of those, the applications sourced In-House.",
    "product_count": "Technology products the vendor supplies.",
    "discovered_software_count": "Discovered software titles the vendor publishes.",
    "spelling_count": (
        "How many different spellings of the name of the vendor ServiceNow holds; more than "
        "one is a name to correct."
    ),
    "application_share": "The share the vendor has of all applications that name a vendor, 0 to 1.",
}

VIEW_SEMANTICS: Mapping[str, Semantics] = {
    VIEW_NAMES: semantics_for(
        "Each ServiceNow business application, technology product and discovered software "
        "title of the newest batch, once, with the names ServiceNow holds, the normalised "
        "names Entrio or an override gives, how the match stands, the dates Entrio holds "
        "for its version and what is public about its vendor. Empty while the "
        "name normalisation is off. Count records as rows. Metadata only.",
        VIEW_NAMES_COLUMNS,
        _COMMENTS,
    ),
    VIEW_PORTFOLIO: semantics_for(
        "The distinct names ServiceNow holds, as they are handed to Entrio: one row for "
        "each application, each product, each discovered title and each vendor name. "
        "It is the only source of what leaves; a name that is not here is never sent.",
        VIEW_PORTFOLIO_COLUMNS,
        _COMMENTS,
    ),
    VIEW_CORRECTIONS: semantics_for(
        "Each ServiceNow record whose names differ from the normalised ones, or whose dates "
        "differ from or are filled by those of Entrio, with whether "
        "the correction is still pending or is written to the dedicated fields of the record.",
        VIEW_CORRECTIONS_COLUMNS,
        _COMMENTS,
    ),
    VIEW_VENDORS: semantics_for(
        "Each vendor, by its normalised name where one is known, with how many "
        "applications, products and discovered titles it supplies, how many spellings of "
        "its name ServiceNow holds, and how its solutions are hosted and classed. "
        "An application without a vendor is in no row.",
        VIEW_VENDORS_COLUMNS,
        _COMMENTS,
    ),
}


def _field(name: str) -> str:
    """A stamped field of a cleansed row, as trimmed text or null; a count as a
    whole number."""
    text = f"nullif(trim(get_json_object(attributes_json, '$.extra_fields.{name}')), '')"
    return f"CAST({text} AS INT)" if name in _NUMBERS else text


def _records(table: str, latest: str) -> str:
    """The newest batch's records that carry a kind of name."""
    fields = ", ".join(f"{_field(name)} AS {name}" for name in _STAMPED)
    kinds = ", ".join(f"'{kind}'" for kind in names.RECORD_KINDS)
    return (
        "SELECT source_record_id, natural_name AS record_name, entity_type, "  # noqa: S608
        f"{fields}, _ingest_batch_id AS batch_id FROM {table} "
        f"WHERE _ingest_batch_id = {latest} AND {_field(names.NAME_KIND)} IN ({kinds})"
    )


def _portfolio(records: str) -> str:
    vendor, product = names.SOURCE_VENDOR, names.SOURCE_PRODUCT
    # The kinds of record that name a vendor, each followed by a semicolon, so
    # that a vendor of nothing but a kind held back is held back with it.
    kinds = (
        "concat("
        + ", ".join(
            f"CASE WHEN count(CASE WHEN {names.NAME_KIND} = '{kind}' THEN 1 END) > 0 "
            f"THEN '{kind};' ELSE '' END"
            for kind in names.RECORD_KINDS
        )
        + ")"
    )
    return (
        f"SELECT {names.NAME_KIND} AS name_kind, coalesce({vendor}, '') AS vendor_name, "  # noqa: S608
        f"coalesce({product}, '') AS product_name, "
        f"coalesce(max({names.SOURCE_VERSION}), '') AS version, "
        f"coalesce(max({names.APPLICATION_SOURCING}), '') AS sourcing, "
        f"count(*) AS record_count, '' AS record_kinds FROM ({records}) r "
        f"WHERE {vendor} IS NOT NULL OR {product} IS NOT NULL "
        f"GROUP BY {names.NAME_KIND}, coalesce({vendor}, ''), coalesce({product}, '') "
        f"UNION ALL SELECT '{names.KIND_VENDOR}' AS name_kind, {vendor} AS vendor_name, "
        "'' AS product_name, '' AS version, '' AS sourcing, count(*) AS record_count, "
        f"{kinds} AS record_kinds "
        f"FROM ({records}) v WHERE {vendor} IS NOT NULL GROUP BY {vendor}"
    )


def _corrections(records: str) -> str:
    due = ", ".join(f"'{state}'" for state in _DUE)
    return (
        f"SELECT {', '.join(VIEW_CORRECTIONS_COLUMNS)} FROM ({records}) r "  # noqa: S608
        f"WHERE {NAME_CORRECTION} IN ({due})"
    )


def _vendors(records: str) -> str:
    name = f"coalesce({answers.NORMALISED_VENDOR}, {names.SOURCE_VENDOR})"
    is_app = f"{names.NAME_KIND} = '{names.KIND_APPLICATION}'"
    in_house = f"{is_app} AND {names.APPLICATION_SOURCING} = '{names.IN_HOUSE}'"
    # A vendor's Entrio ID as Ardoq's vendor shows it: the one most of its
    # records carry, and of two as common the first in the order of their text.
    picked = (
        f"SELECT vendor_key, {answers.ENTRIO_ID} FROM ("  # noqa: S608
        f"SELECT {name} AS vendor_key, {answers.ENTRIO_ID}, row_number() OVER ("
        f"PARTITION BY {name} ORDER BY count(*) DESC, {answers.ENTRIO_ID} ASC) AS place "
        f"FROM ({records}) i WHERE {name} IS NOT NULL AND {answers.ENTRIO_ID} IS NOT NULL "
        f"GROUP BY {name}, {answers.ENTRIO_ID}) ranked WHERE place = 1"
    )
    grouped = (
        f"SELECT {name} AS vendor_name, "  # noqa: S608
        f"max({vendors.HQ_LOCATION}) AS {vendors.HQ_LOCATION}, "
        f"count(CASE WHEN {is_app} THEN 1 END) AS application_count, "
        f"count(CASE WHEN {in_house} THEN 1 END) AS in_house_application_count, "
        f"count(CASE WHEN {names.NAME_KIND} = '{names.KIND_PRODUCT}' THEN 1 END) "
        "AS product_count, "
        f"count(CASE WHEN {names.NAME_KIND} = '{names.KIND_DISCOVERY}' THEN 1 END) "
        "AS discovered_software_count, "
        f"count(DISTINCT {names.SOURCE_VENDOR}) AS spelling_count, "
        + ", ".join(f"max({name}) AS {name}" for name in _VENDOR_FACTS)
        + " "
        f"FROM ({records}) r WHERE {name} IS NOT NULL GROUP BY {name}"
    )
    total = "sum(application_count) OVER ()"
    share = f"CASE WHEN {total} > 0 THEN CAST(application_count AS DOUBLE) / {total} END"
    columns = ", ".join(
        f"{share} AS {name}" if name == "application_share" else name
        for name in VIEW_VENDORS_COLUMNS
    )
    return (
        f"SELECT {columns} FROM ({grouped}) g "  # noqa: S608
        f"LEFT JOIN ({picked}) p ON p.vendor_key = g.vendor_name"
    )


def name_records_sql(catalog: str, schemas: CanonicalSchemas) -> str:
    """The newest ServiceNow batch's records that carry a kind of name, with the
    fields the sync stamped: what the first view gives, and what the data
    quality findings on names read."""
    catalog, schemas = validated_names(catalog, schemas)
    table = clean_table(catalog, schemas, SERVICENOW_TOKEN)
    latest = latest_source_batch_sql(
        KIND_RECORDS, table, batch_log_table(catalog, schemas), TOKEN_SOURCES[SERVICENOW_TOKEN]
    )
    return _records(table, latest)


def view_bodies(catalog: str, schemas: CanonicalSchemas) -> Mapping[str, str]:
    """The four views' bodies, each over the newest ServiceNow batch."""
    records = name_records_sql(catalog, schemas)
    return {
        VIEW_NAMES: records,
        VIEW_PORTFOLIO: _portfolio(records),
        VIEW_CORRECTIONS: _corrections(records),
        VIEW_VENDORS: _vendors(records),
    }


class NameNormalisationViews:
    """The four views as a set of derived views Task 5 refreshes. They own no
    table and record nothing of a batch."""

    def __init__(self, catalog: str, schemas: CanonicalSchemas) -> None:
        self._catalog, self._schemas = validated_names(catalog, schemas)

    def tables(self) -> Tuple[Tuple[Relation, str, Semantics], ...]:
        return ()

    def views(self) -> Tuple[Tuple[Relation, str, Semantics], ...]:
        bodies = view_bodies(self._catalog, self._schemas)
        return tuple(
            (Relation(self._catalog, self._schemas.gold, name), bodies[name], VIEW_SEMANTICS[name])
            for name in NAME_NORMALISATION_VIEWS
        )

    def materialise(self) -> None:
        """Nothing: the views read the cleansed table as it is."""

    def evaluate(self, run_id: str) -> None:
        """Nothing: the views say nothing of a batch that is audited."""
