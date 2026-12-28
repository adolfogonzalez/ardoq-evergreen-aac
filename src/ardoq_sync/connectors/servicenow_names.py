"""The names ServiceNow holds for an application and a product, as they are sent
to Entrio, and the fields a corrected name is written back to (ADR 0059).

Read only with the name normalisation on: how an application was sourced
(``application_type``, whose value ``homegrown`` is an in-house application),
who makes it, and, with the write-back on, the dedicated fields that hold a
corrected name. The dedicated fields and the staging columns are named in
``servicenow_name_fields.json`` beside this module.
"""

import json
import logging
import re
from importlib import resources
from typing import Any, Dict, FrozenSet, List, Mapping, NamedTuple, Optional, Sequence, Set, Tuple

from ardoq_sync.connectors.servicenow_records import (
    FORMER_NAME_KEY,
    PRODUCTS,
    MissingTableError,
    TableReader,
    display_of,
    fields_of,
    stream_layer,
    value_of,
)
from ardoq_sync.entrio.names import (
    APPLICATION_SOURCING,
    DISCOVERY_MODELS,
    DISCOVERY_VERSIONS,
    IN_HOUSE,
    KIND_APPLICATION,
    KIND_DISCOVERY,
    KIND_PRODUCT,
    NAME_KIND,
    NOT_REPORTED,
    SAM_NORMALISATION,
    SAM_NORMALISED,
    SAM_NOT_NORMALISED,
    SAM_PARTLY,
    SAM_PRODUCT,
    SAM_PUBLISHER,
    SOURCE_PRODUCT,
    SOURCE_VENDOR,
    SOURCE_VERSION,
    as_held,
    clean,
    fold,
    name_key,
    sent_name,
)
from ardoq_sync.utils.exceptions import APIError, ConfigurationError
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.security import sanitize_for_log

logger = logging.getLogger(__name__)

FIELDS_FILE = "servicenow_name_fields.json"
# The field that says how an application was sourced, and its value for one the
# organisation built itself. Checked on a developer instance.
SOURCING_FIELD = "application_type"
IN_HOUSE_VALUE = "homegrown"
NAME_APP_FIELDS: Tuple[str, ...] = (SOURCING_FIELD, "manufacturer")

# What a record already holds in its dedicated fields, under these node keys,
# and the table it was read from. Both are taken off the record when it is
# stamped: only a record that carries them can be sent a correction.
WRITTEN_PREFIX = "written_"
WRITTEN_TABLE = f"{WRITTEN_PREFIX}table"
# The status of an import set row ServiceNow applied to the record it names,
# and the one of a row its transform made a new record from.
TAKEN_STATUS = "updated"
CREATED_STATUS = "inserted"
# The HTTP statuses that say nothing of the row: sign-in, time-out, throttling.
# Any other 4xx is ServiceNow's answer for this one row.
SIGN_IN_REFUSED = 401
UNANSWERED_STATUSES = frozenset({SIGN_IN_REFUSED, 408, 429})
_STATUS = re.compile(r"[a-z][a-z_ ]{0,39}")

# A discovered software title: the record that stands for the discovery models
# of one publisher and product. Most models read and most titles kept in a run.
DISCOVERED_SOFTWARE = "discovered_software"
DISCOVERED_SOFTWARE_TYPE = "DiscoveredSoftware"
DISCOVERED_ID_PREFIX = "discovered-"
MAX_DISCOVERY_MODELS = 100_000
MAX_DISCOVERED_TITLES = 2_000
MAX_SAM_NAMES = 5
_NAME_SEPARATOR = "; "

_COLUMN = re.compile(r"[a-z][a-z0-9_]{0,79}")


class CorrectionRefused(APIError):
    """ServiceNow answered an import set row and did not apply it. When it
    answered with an HTTP error and no import status, ``http_status`` holds it:
    such an answer may be for the row or for the account that sent it."""

    def __init__(self, message: str, http_status: Optional[int] = None) -> None:
        super().__init__(message)
        self.http_status = http_status


class SignInRefused(APIError):
    """ServiceNow answered a request with HTTP 401: it says nothing of the row."""


def refusal(status: object) -> CorrectionRefused:
    """Why a row was not applied, from the status ServiceNow gave it. Only a
    status that reads as one is repeated; nothing else of the answer is."""
    text = _word(status)
    if text == CREATED_STATUS:
        return CorrectionRefused(
            "ServiceNow's transform made a new record from the import set row (status "
            "'inserted'); it must only update the record named. Check the transform map."
        )
    said = f"its status is '{text}'" if _STATUS.fullmatch(text) else "it has no status"
    return CorrectionRefused(f"ServiceNow did not apply the import set row: {said}.")


def refused_request(status_code: int) -> CorrectionRefused:
    """ServiceNow answered the request for one row with an HTTP error of its own."""
    return CorrectionRefused(
        f"ServiceNow did not take the import set row: HTTP {status_code}.", status_code
    )


def _word(status: object) -> str:
    return status.strip().lower() if isinstance(status, str) else ""


def check_taken(answer: object) -> None:
    """Raises ``CorrectionRefused`` unless every row of an import set answer was
    applied to the record it names. Every row is read: a transform may answer
    with more than one. A row the transform made a new record from is reported
    before any other."""
    rows: object = answer.get("result") if is_json_object(answer) else None
    statuses: List[object] = (
        [row.get("status") if is_json_object(row) else None for row in rows]
        if is_json_array(rows)
        else []
    )
    created = [status for status in statuses if _word(status) == CREATED_STATUS]
    untaken = [status for status in statuses if _word(status) != TAKEN_STATUS]
    if untaken or not statuses:
        raise refusal((created or untaken or [None])[0])


class NameFields(NamedTuple):
    """The dedicated fields by the value each holds, and the staging columns that
    name the record a row is for."""

    dedicated: Mapping[str, str]
    table_column: str
    record_column: str


class DiscoveryColumns(NamedTuple):
    """The discovery model table and the columns read from it."""

    table: str
    publisher: str
    product: str
    version: str
    status: str
    normalised_publisher: str
    normalised_product: str
    normalised_statuses: FrozenSet[str]

    @property
    def fields(self) -> Tuple[str, ...]:
        return (
            "sys_id",
            self.publisher,
            self.product,
            self.version,
            self.status,
            self.normalised_publisher,
            self.normalised_product,
        )


def _column(value: object, what: str) -> str:
    if not isinstance(value, str) or not _COLUMN.fullmatch(value):
        raise ConfigurationError(f"{FIELDS_FILE}: {what} is not a ServiceNow column name.")
    return value


def load_name_fields() -> NameFields:
    """The fields named in the file shipped beside this module."""
    held = resources.files(__package__ or "ardoq_sync.connectors").joinpath(FIELDS_FILE)
    document: object = json.loads(held.read_text(encoding="utf-8"))
    dedicated: object = document.get("dedicatedFields") if is_json_object(document) else None
    staging: object = document.get("stagingColumns") if is_json_object(document) else None
    if not is_json_object(dedicated) or not is_json_object(staging) or not dedicated:
        raise ConfigurationError(f"{FIELDS_FILE} must hold dedicatedFields and stagingColumns.")
    return NameFields(
        {str(key): _column(value, str(key)) for key, value in dedicated.items()},
        _column(staging.get("table"), "table"),
        _column(staging.get("record"), "record"),
    )


def load_discovery_columns() -> DiscoveryColumns:
    """The discovery model table and columns named in the file beside this module."""
    held = resources.files(__package__ or "ardoq_sync.connectors").joinpath(FIELDS_FILE)
    document: object = json.loads(held.read_text(encoding="utf-8"))
    models: object = document.get("discoveryModels") if is_json_object(document) else None
    if not is_json_object(models):
        raise ConfigurationError(f"{FIELDS_FILE} must hold discoveryModels.")
    statuses: object = models.get("normalisedStatuses")
    if not is_json_array(statuses) or not all(isinstance(item, str) for item in statuses):
        raise ConfigurationError(f"{FIELDS_FILE}: normalisedStatuses must be a list of texts.")
    return DiscoveryColumns(
        _column(models.get("table"), "discoveryModels.table"),
        _column(models.get("publisher"), "discoveryModels.publisher"),
        _column(models.get("product"), "discoveryModels.product"),
        _column(models.get("version"), "discoveryModels.version"),
        _column(models.get("status"), "discoveryModels.status"),
        _column(models.get("normalisedPublisher"), "discoveryModels.normalisedPublisher"),
        _column(models.get("normalisedProduct"), "discoveryModels.normalisedProduct"),
        frozenset(str(item).strip().lower() for item in statuses),
    )


def written_fields(record: Mapping[str, Any], names: NameFields, table: str) -> Dict[str, str]:
    """What the record's dedicated fields hold now, and ``table``, which it was
    read from: where a correction of it is sent."""
    held: Dict[str, str] = {WRITTEN_TABLE: table}
    for key, column in names.dedicated.items():
        value = value_of(record, column)
        if value:
            held[f"{WRITTEN_PREFIX}{key}"] = value
    return held


def sourcing_of(record: Mapping[str, Any]) -> str:
    """How the application was sourced: ``In-House`` for one the organisation
    built, else the label the instance gives, else ``Not reported``."""
    if (value_of(record, SOURCING_FIELD) or "").lower() == IN_HOUSE_VALUE:
        return IN_HOUSE
    return display_of(record, SOURCING_FIELD) or NOT_REPORTED


def app_name_fields(record: Mapping[str, Any]) -> Dict[str, str]:
    """An application's names and sourcing."""
    fields = {
        NAME_KIND: KIND_APPLICATION,
        SOURCE_VENDOR: display_of(record, "manufacturer") or "",
        SOURCE_PRODUCT: value_of(record, "name") or "",
        APPLICATION_SOURCING: sourcing_of(record),
    }
    return {name: value for name, value in fields.items() if value}


def product_name_fields(
    fields: Mapping[str, Any], former_name: Optional[str] = None
) -> Dict[str, str]:
    """A technology product's names, from the node fields it already has.
    ``former_name`` is the product's name as it was cut before ADR 0068,
    where that differs: the names sent to be cleansed are found again by
    their text, so the product's is the text it always was."""
    named = {
        NAME_KIND: KIND_PRODUCT,
        SOURCE_VENDOR: str(fields.get("vendor") or ""),
        SOURCE_PRODUCT: str(former_name or fields.get("technology_product") or ""),
        SOURCE_VERSION: str(fields.get("version") or ""),
    }
    return {name: value for name, value in named.items() if value}


def name_products(records: Sequence[Dict[str, Any]]) -> None:
    """Gives every product record its names: those Software Asset Management
    added as well as those read from the product table."""
    for record in records:
        if record.get("kind") == PRODUCTS:
            fields = fields_of(record)
            if NAME_KIND not in fields:
                former: object = record.get(FORMER_NAME_KEY)
                fields.update(
                    product_name_fields(fields, former if isinstance(former, str) else None)
                )


def title_key(publisher: object, product: object) -> Tuple[str, str]:
    """What makes two discovery models one title: their publisher and their
    product as each is sent to be cleansed, whatever their case."""
    return (fold(sent_name(publisher)), fold(sent_name(product)))


def title_cut_inside_a_word(publisher: object, product: object) -> str:
    """What releases before ADR 0068 named the title of the same publisher
    and product: each cut at the bound, whatever stood there. Only to find the
    component such a release pushed and rename it in place; nothing is
    written with it."""
    return clean(product) or clean(publisher)


class _Title:
    """The discovery models of one publisher and product, as they are counted.
    The two names are kept as ServiceNow holds them, on one line: what is sent
    and shown of each is cut from that (``sent_name``)."""

    def __init__(self, publisher: str, product: str) -> None:
        self.publisher = publisher
        self.product = product
        self.models = 0
        self.normalised = 0
        self.versions: Set[str] = set()
        self.sam_publishers: Set[str] = set()
        self.sam_products: Set[str] = set()
        # What a release before ADR 0068 named each of the models, where that
        # is not the title's name now, and whether one was named as it is now.
        self.former_names: Set[str] = set()
        self.named_before = False

    def spelt(self, publisher: str, product: str) -> None:
        """Takes note of one model's own two names, as ServiceNow holds them."""
        before = title_cut_inside_a_word(publisher, product)
        if before == (sent_name(product) or sent_name(publisher)):
            self.named_before = True
        else:
            self.former_names.add(before)

    def add(self, row: Mapping[str, Any], columns: DiscoveryColumns) -> None:
        self.models += 1
        if (value_of(row, columns.status) or "").strip().lower() in columns.normalised_statuses:
            self.normalised += 1
        version = clean(value_of(row, columns.version))
        if version:
            self.versions.add(fold(version))
        for held, column in (
            (self.sam_publishers, columns.normalised_publisher),
            (self.sam_products, columns.normalised_product),
        ):
            name = clean(display_of(row, column))
            if name:
                held.add(name)

    def record(self) -> Dict[str, Any]:
        if self.normalised == self.models:
            normalisation = SAM_NORMALISED
        else:
            normalisation = SAM_PARTLY if self.normalised else SAM_NOT_NORMALISED
        fields: Dict[str, Any] = {
            NAME_KIND: KIND_DISCOVERY,
            SOURCE_VENDOR: self.publisher,
            SOURCE_PRODUCT: self.product,
            # As a product's vendor is shown.
            "vendor": sent_name(self.publisher),
            DISCOVERY_MODELS: self.models,
            DISCOVERY_VERSIONS: len(self.versions),
            SAM_NORMALISATION: normalisation,
            SAM_PUBLISHER: _NAME_SEPARATOR.join(sorted(self.sam_publishers)[:MAX_SAM_NAMES]),
            SAM_PRODUCT: _NAME_SEPARATOR.join(sorted(self.sam_products)[:MAX_SAM_NAMES]),
        }
        # The key, and with it the record's ID, follows the names as they are
        # sent (ADR 0068): the title's component is found by its former name.
        publisher, product = sent_name(self.publisher), sent_name(self.product)
        key = name_key(KIND_DISCOVERY, publisher, product)
        shown = product or publisher
        # No former name where a model was named as the title is now: its
        # component is the title's already, and one of another model, named
        # as that was cut, is removed as any component nothing reads is.
        # Of several former names the first in the order of their text.
        former = "" if self.named_before or not self.former_names else min(self.former_names)
        return {
            "id": f"{DISCOVERED_ID_PREFIX}{key}",
            "name": shown,
            "kind": DISCOVERED_SOFTWARE,
            "type": DISCOVERED_SOFTWARE_TYPE,
            "fields": {name: value for name, value in fields.items() if value != ""},
            **({FORMER_NAME_KEY: former} if former else {}),
        }


class DiscoveredSoftware(NamedTuple):
    """The titles one read found, and the type of them where it was not whole."""

    records: List[Dict[str, Any]]
    unread: FrozenSet[str] = frozenset()


def read_discovered_software(read_table: TableReader) -> DiscoveredSoftware:
    """Each software title discovery found, once: the discovery models of one
    publisher and product as one record, with how far Software Asset
    Management got with their names. Nothing is written and no install, device
    or user is read.

    At most ``MAX_DISCOVERY_MODELS`` models are read, in ``sys_id`` order, and
    at most ``MAX_DISCOVERED_TITLES`` titles kept: those SAM has not normalised
    first, since they are the names that need an answer. An instance without
    the table gives no title and a log line, and so does an account that may not
    read it, whose titles are then not read, as they are past the bound; the
    rest of the read goes on."""
    columns = load_discovery_columns()
    titles: Dict[Tuple[str, str], _Title] = {}
    read = 0
    unread: FrozenSet[str] = frozenset()
    try:
        for row in stream_layer(read_table, (columns.table,), columns.fields):
            if read >= MAX_DISCOVERY_MODELS:
                logger.warning(
                    "ServiceNow holds more than %d discovery models; the rest are not read.",
                    MAX_DISCOVERY_MODELS,
                )
                unread = frozenset({DISCOVERED_SOFTWARE_TYPE})
                break
            read += 1
            publisher = as_held(value_of(row, columns.publisher))
            product = as_held(value_of(row, columns.product))
            if not (publisher or product):
                continue
            title = titles.setdefault(title_key(publisher, product), _Title(publisher, product))
            title.spelt(publisher, product)
            title.add(row, columns)
    except APIError as error:
        logger.warning(
            "The discovery models could not be read; discovered software is not "
            "reported in this run: %s",
            sanitize_for_log(error),
        )
        absent = isinstance(error, MissingTableError)
        return DiscoveredSoftware([], frozenset(() if absent else {DISCOVERED_SOFTWARE_TYPE}))
    ordered = sorted(
        titles.items(), key=lambda item: (item[1].normalised == item[1].models, item[0])
    )
    if len(ordered) > MAX_DISCOVERED_TITLES:
        logger.warning(
            "ServiceNow holds %d discovered software titles; %d are kept.",
            len(ordered),
            MAX_DISCOVERED_TITLES,
        )
        unread = frozenset({DISCOVERED_SOFTWARE_TYPE})
    return DiscoveredSoftware(
        [title.record() for _, title in ordered[:MAX_DISCOVERED_TITLES]], unread
    )
