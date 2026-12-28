"""ServiceNow CMDB through the Table API: Business Applications, Technology Products,
the CSDM services and discovered infrastructure, their relationships and dog-tags,
and optionally the Apptio or Cloudability TBM cost rows (ADR 0022, ADR 0023). With
its feature flag on, the AI Control Tower tables are read too (ADR 0030), and with
its own flag the business architecture: capabilities with their hierarchy, value
streams and their stages (ADR 0046).

Every table is read whole or the source fails (ADR 0016): a page that is not 200,
is not a ``result`` array or redirects fails the run's ServiceNow source, and so
does a table longer than ``MAX_PAGES`` pages, or ``LARGE_TABLE_MAX_PAGES`` for a
table read a page at a time. ServiceNow applies a page's limit
before its access rules, so a page may hold fewer rows than asked for while more
follow; only an empty page ends a table.

The tree is the instance, then one group per kind of record, then the records:
``BusinessApplication`` and ``TechnologyProduct`` nodes, and one node per service
or CI with its class as its type. ``fetch_data`` reads every table once and the
tree is built from that read.
"""

import logging
import re
import time
from datetime import date, datetime, timezone
from typing import (
    AbstractSet,
    Any,
    Collection,
    Dict,
    FrozenSet,
    Iterator,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
)
from urllib.parse import quote, urlsplit

import requests
from requests.auth import HTTPBasicAuth

from ardoq_sync.architecture_decisions import (
    GOVERNS,
    GOVERNS_REFERENCE_NAME,
    NOT_READ,
    READ,
    READ_FIELD,
    READ_REASON_FIELD,
)
from ardoq_sync.config import Config
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.estate_reads import PlacementReads
from ardoq_sync.connectors.servicenow_ai import (
    AI_CI_FIELDS,
    AiInventory,
    ai_ci_class,
    ai_ci_fields,
    link_ai_records,
    read_ai_control_tower,
)
from ardoq_sync.connectors.servicenow_business import read_business_architecture
from ardoq_sync.connectors.servicenow_decisions import (
    ArchitectureDecisions,
    read_architecture_decisions,
)
from ardoq_sync.connectors.servicenow_ham import read_hardware_assets
from ardoq_sync.connectors.servicenow_licensing import read_licence_position
from ardoq_sync.connectors.servicenow_names import (
    NAME_APP_FIELDS,
    SIGN_IN_REFUSED,
    UNANSWERED_STATUSES,
    NameFields,
    SignInRefused,
    app_name_fields,
    check_taken,
    load_name_fields,
    name_products,
    product_name_fields,
    read_discovered_software,
    refused_request,
    written_fields,
)
from ardoq_sync.connectors.servicenow_records import (
    APPS,
    BUSINESS_APP_FIELDS,
    CI_FIELDS,
    CIS,
    CMDB_FIRST_CI_FIELDS,
    FINOPS_FIELDS,
    FORMER_NAME_KEY,
    KEY_VALUE_FIELDS,
    PLACEMENT_APP_FIELDS,
    PLACEMENT_CI_FIELDS,
    PLACEMENT_RELATIONSHIP_TYPES,
    PRODUCT_NAME_COLUMNS,
    PRODUCTS,
    RELATIONSHIP_FIELDS,
    TECH_PRODUCT_FIELDS,
    MissingTableError,
    business_app_fields,
    ci_fields,
    ci_resource_type,
    cmdb_first_fields,
    fields_of,
    finops_rollup,
    finops_row,
    is_derived_cost,
    key_value_tags,
    names_missing_table,
    product_technologies,
    record_names,
    relationship,
    take_former_names,
    tech_product_fields,
    value_of,
)
from ardoq_sync.connectors.servicenow_sam import ai_identities, read_software_assets
from ardoq_sync.connectors.servicenow_vr import read_vulnerability_response
from ardoq_sync.connectors.servicenow_withheld import held_back_types, software_tables
from ardoq_sync.csdm import (
    ARCHITECTURE_DECISION_TYPE,
    BUSINESS_APPLICATION_TYPE,
    BUSINESS_CAPABILITY_CLASS,
    INFRASTRUCTURE_CI,
    INFRASTRUCTURE_CLASSES,
    TECHNOLOGY_PRODUCT_TYPE,
    csdm_domain,
)
from ardoq_sync.data_flows.rules import (
    CMDB_ADDRESS_FIELD,
    CMDB_CANONICAL_ADDRESS_FIELD,
    CMDB_FLOWS_FIELD,
    STATE_FOUND,
    STATE_NONE_FOUND,
)
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.servicenow_vocabulary import (
    FLOW_RELATIONSHIP_KINDS,
    FLOW_RELATIONSHIP_TYPES,
    RELATIONSHIP_TYPES,
    record_node_id,
)
from ardoq_sync.setting_parsers import ReferenceType, ServiceNowTables
from ardoq_sync.utils.dog_tag import DOG_TAG_APM_FIELD, DOG_TAG_SOURCE_KEYS, DOG_TAG_TRMP_FIELD
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.flag_keys import (
    FF_CONNECTOR_SERVICENOW,
    FF_FEATURE_CMDB_FIRST,
    FF_FEATURE_ENTRIO_NAME_NORMALISATION,
    FF_FEATURE_SERVICENOW_AI_CONTROL_TOWER,
    FF_FEATURE_SERVICENOW_ARCHITECTURE_DECISIONS,
    FF_FEATURE_SERVICENOW_BUSINESS_ARCHITECTURE,
    FF_FEATURE_SERVICENOW_FLOW_RELATIONSHIPS,
    FF_FEATURE_SERVICENOW_HAM,
    FF_FEATURE_SERVICENOW_NAME_WRITE_BACK,
    FF_FEATURE_SERVICENOW_SAM,
    FF_FEATURE_SERVICENOW_VR,
)
from ardoq_sync.utils.ip_addresses import canonical_ip
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.numbers import ascii_int
from ardoq_sync.utils.security import (
    PostRetry,
    create_session_with_retries,
    sanitize_for_log,
    validate_id,
)

SOURCE_NAME = "ServiceNow"
TABLE_PATH = "/api/now/table/"
# How many rows match a query, those the account may not read among them.
TOTAL_COUNT_HEADER = "X-Total-Count"
OAUTH_ENDPOINT = "/oauth_token.do"
# The Import Set API: one row into a staging table, which a transform map reads.
IMPORT_SET_ENDPOINT = "/api/now/import"
# Seconds before a bearer token lapses that it is renewed.
TOKEN_RENEWAL_MARGIN_SECONDS = 60
HTTP_TIMEOUT_LONG = 30
DEPTH_INSTANCE = 0
DEPTH_GROUP = 1
DEPTH_RECORD = 2
ROOT_ID = "servicenow-instance"
GROUP_PREFIX = "servicenow-group-"
INSTANCE_TYPE = "ServiceNowInstance"
GROUP_TYPE = "ServiceNowGroup"

# What a decision gets a reference to in Ardoq; whatever else it governs is in
# the canonical model alone (ADR 0084).
GOVERNED_IN_ARDOQ = frozenset(
    {BUSINESS_APPLICATION_TYPE, BUSINESS_CAPABILITY_CLASS, TECHNOLOGY_PRODUCT_TYPE}
)

_SAFE_SYS_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class ServiceNowConnector(PlacementReads):
    """Connector for the ServiceNow CMDB and its TBM cost rows."""

    PAGE_SIZE = 1000
    # Bounds each table at a million rows; more fails the source.
    MAX_PAGES = 1000
    # A table with a row for each install or finding is read a page at a time and
    # never held whole, so its bound is twenty million rows.
    LARGE_TABLE_MAX_PAGES = 20000

    def __init__(
        self,
        session: requests.Session,
        instance_url: str,
        tables: ServiceNowTables,
        flags: Any = None,
        client_credentials: Optional[Tuple[str, str]] = None,
        settings: Optional[EngineSettings] = None,
        write_session: Optional[requests.Session] = None,
    ) -> None:
        super().__init__(source_name=SOURCE_NAME, flags=flags, session=session, settings=settings)
        # The one request that writes goes out on a session of its own, which
        # never sends a POST again; made when first needed.
        self._write_session = write_session
        self.base_url = instance_url.rstrip("/")
        self.tables = tables
        self._client_credentials = client_credentials
        # Monotonic time after which the bearer token is renewed before a request.
        self._token_renew_at: Optional[float] = None
        # The tables this run read to their end, and those of them that held rows
        # back in any read of it.
        self._read: Set[str] = set()
        self._withheld: Set[str] = set()
        # Kept from the run's one read, for the tree and the canonical model.
        self.last_relationships: List[Tuple[str, str, str]] = []
        # The cost rows, for the tree and then for staging; the sync moves them to
        # a file as soon as they are read.
        self.last_finops_records: Collection[Dict[str, Optional[str]]] = []
        self.finops_read: bool = False

    def release_run_data(self) -> None:
        self.last_relationships = []
        self.last_finops_records = []
        self.finops_read = False

    def close(self) -> None:
        if self._write_session is not None:
            self._write_session.close()
            self._write_session = None
        super().close()

    @classmethod
    def create(
        cls, flags: Any, session: Optional[Any] = None, settings: Optional[EngineSettings] = None
    ) -> Optional["SourceConnector"]:
        active = settings or Config.current()
        if not flags.is_enabled(FF_CONNECTOR_SERVICENOW, default=False):
            return None
        if not active.servicenow_instance_url or not active.servicenow_ardoq_workspace_id:
            return None
        log = logging.getLogger(f"{__name__}.ServiceNowConnector")
        credentials: Optional[Tuple[str, str]] = None
        if active.servicenow_client_id and active.servicenow_client_secret:
            credentials = (active.servicenow_client_id, active.servicenow_client_secret)
        elif not active.servicenow_api_token and not (
            active.servicenow_api_user and active.servicenow_api_password
        ):
            log.error(
                "ServiceNow needs SERVICENOW_CLIENT_ID and SERVICENOW_CLIENT_SECRET, "
                "SERVICENOW_API_TOKEN, or SERVICENOW_API_USER and SERVICENOW_API_PASSWORD "
                "- the ServiceNow connector is off."
            )
            return None
        try:
            # The only POST on this session is the token request, which is safe to
            # send again: a second token is issued and the first is never used.
            # A corrected name is posted on another session, which never retries.
            http_session = session or create_session_with_retries(post_retry=PostRetry.IDEMPOTENT)
            http_session.headers.update({"Accept": "application/json"})
            if credentials is None and active.servicenow_api_token:
                http_session.headers["Authorization"] = f"Bearer {active.servicenow_api_token}"
            elif credentials is None:
                http_session.auth = HTTPBasicAuth(
                    str(active.servicenow_api_user), str(active.servicenow_api_password)
                )
            return cls(
                http_session,
                active.servicenow_instance_url,
                active.servicenow_tables,
                flags=flags,
                client_credentials=credentials,
                settings=settings,
            )
        except Exception as e:
            log.error("Failed to init ServiceNow connector: %s", sanitize_for_log(e))
            return None

    def get_ardoq_workspace_id(self) -> str:
        # Never empty: create() builds no connector without it.
        return self.settings.servicenow_ardoq_workspace_id or ""

    # --- Reading -----------------------------------------------------------

    def _authenticate(self) -> None:
        """Exchanges the client credentials for a bearer token, when configured."""
        if self._client_credentials is None:
            return
        client_id, client_secret = self._client_credentials
        try:
            response = self.session.post(
                f"{self.base_url}{OAUTH_ENDPOINT}",
                data={
                    "grant_type": "client_credentials",
                    "client_id": client_id,
                    "client_secret": client_secret,
                },
                timeout=HTTP_TIMEOUT_LONG,
                allow_redirects=False,
            )
            response.raise_for_status()
            issued: object = response.json()
            token: object = issued.get("access_token") if is_json_object(issued) else None
            lifetime: object = issued.get("expires_in") if is_json_object(issued) else None
        except (requests.RequestException, ValueError) as e:
            self._log.error("ServiceNow token request failed: %s", sanitize_for_log(e))
            raise APIError(f"ServiceNow Fetch Failed: {sanitize_for_log(e)}") from e
        if not isinstance(token, str) or not token:
            raise APIError("ServiceNow Fetch Failed: the token response held no access token.")
        self.session.headers["Authorization"] = f"Bearer {token}"
        if isinstance(lifetime, str):
            # Some instances answer the lifetime as text.
            lifetime = ascii_int(lifetime)
        self._token_renew_at = (
            time.monotonic() + max(0, lifetime - TOKEN_RENEWAL_MARGIN_SECONDS)
            if isinstance(lifetime, int) and not isinstance(lifetime, bool)
            else None
        )

    def _get(self, url: str, params: Mapping[str, str]) -> requests.Response:
        """One GET, with the bearer token renewed when it is about to lapse and once
        more if ServiceNow answers 401: a full read can outlast a token."""
        if self._token_renew_at is not None and time.monotonic() >= self._token_renew_at:
            self._authenticate()
        response: requests.Response = self.session.get(
            url, params=params, timeout=HTTP_TIMEOUT_LONG, allow_redirects=False
        )
        if response.status_code == 401 and self._client_credentials is not None:
            self._log.info("ServiceNow refused the bearer token; requesting a new one.")
            self._authenticate()
            response = self.session.get(
                url, params=params, timeout=HTTP_TIMEOUT_LONG, allow_redirects=False
            )
        return response

    def send_name_correction(
        self, staging_table: str, target_table: str, sys_id: str, values: Mapping[str, str]
    ) -> None:
        """Loads one corrected name into ``staging_table`` through the Import Set
        API (ADR 0059). The instance's transform map decides what becomes of it;
        the engine writes no CMDB table itself. The request is made once and
        never sent again: a second copy would be a second row. ServiceNow's own
        answer for the row raises CorrectionRefused when it is not taken: any row
        of the result with a status other than updated, an empty result, or an
        HTTP 4xx other than 401, 408 and 429, which the refusal carries as its
        ``http_status``. Those three, a 5xx, a body that is not JSON and no
        response at all raise APIError, a 401 as SignInRefused: they say nothing
        of the row."""
        names: NameFields = load_name_fields()
        body = {
            names.table_column: target_table,
            names.record_column: validate_id(sys_id, "ServiceNow record ID"),
            **{names.dedicated[key]: value for key, value in values.items()},
        }
        url = f"{self.base_url}{IMPORT_SET_ENDPOINT}/{validate_id(staging_table, 'Staging table')}"
        if self._token_renew_at is not None and time.monotonic() >= self._token_renew_at:
            self._authenticate()
        if self._write_session is None:
            self._write_session = create_session_with_retries(post_retry=PostRetry.NEVER)
        headers = {"Accept": "application/json"}
        if authorization := self.session.headers.get("Authorization"):
            headers["Authorization"] = str(authorization)
        try:
            response = self._write_session.post(
                url,
                json=body,
                headers=headers,
                auth=self.session.auth,
                timeout=HTTP_TIMEOUT_LONG,
                allow_redirects=False,
            )
            code = response.status_code
            if 400 <= code < 500 and code not in UNANSWERED_STATUSES:
                raise refused_request(code)
            if code == SIGN_IN_REFUSED:
                raise SignInRefused("ServiceNow import failed: HTTP 401.")
            response.raise_for_status()
            answer: object = response.json()
        except (requests.RequestException, ValueError) as e:
            raise APIError(f"ServiceNow import failed: {sanitize_for_log(e)}") from e
        check_taken(answer)

    def read_table(
        self, table: str, fields: Sequence[str], query: str = ""
    ) -> List[Dict[str, Any]]:
        """Every row of ``table`` matching ``query``, page after page by sys_id. Each
        page starts after the last sys_id read, not at an offset, which ServiceNow
        reads past again on every page. An offset is used only to go past a page of
        which every row was held back. Raises APIError when the table cannot be read
        whole."""
        return list(self._pages(table, fields, query, self.MAX_PAGES, False))

    def is_withheld(self, table: str) -> bool:
        """Whether a read of ``table`` in this run was given a page with fewer rows
        than ServiceNow counts for it, or a short one without a count. The count
        takes in the rows an access rule then leaves out of the answer, one by one
        and without a word."""
        return table in self._withheld

    def stream_table(
        self, table: str, fields: Sequence[str], query: str = ""
    ) -> Iterator[Dict[str, Any]]:
        """The rows of ``table`` as ``read_table`` reads them, a page at a time: the
        caller holds one page, so the table may be far longer. ServiceNow is asked
        to count the table's rows for the first page, and after it only for a page
        that is not full: whether that one ends the table or lacks rows that were
        held back, its count alone says. A table that cannot be read whole raises
        APIError part way, and the caller's run fails with it."""
        return self._pages(table, fields, query, self.LARGE_TABLE_MAX_PAGES, True)

    def _pages(
        self, table: str, fields: Sequence[str], query: str, max_pages: int, count_once: bool
    ) -> Iterator[Dict[str, Any]]:
        # The keyset needs every row's sys_id.
        requested = list(fields) if "sys_id" in fields else ["sys_id", *fields]
        count = 0
        first: Optional[int] = None
        last: Optional[str] = None
        offset = 0
        left_out = 0
        uncounted = False
        for number in range(max_pages):
            clauses = [c for c in (query, f"sys_id>{last}" if last else "") if c]
            ask = not count_once or number == 0 or offset > 0
            result, matching = self._page(table, clauses, requested, offset, counted=ask)
            if number == 0:
                first = matching
            short = len(result) < self.PAGE_SIZE
            if not ask and first is not None and short and not (left_out and result):
                # Of a table known to lack rows, only the end is still asked for.
                ask = True
                result, matching = self._page(table, clauses, requested, offset, counted=True)
            if len(result) < self.PAGE_SIZE:
                # The limit is applied before the access rules, so a page lacks
                # rows for no other reason than that the table ends or that
                # rows were held back. A row added before the place the read
                # has come to is in no page and in no count.
                if matching is None:
                    uncounted = uncounted or ask or first is None
                else:
                    # With those of the empty pages before it. Not added up over
                    # the pages: a row held back at the end of one is counted in
                    # the next again.
                    left_out = max(left_out, min(offset + self.PAGE_SIZE, matching) - len(result))
            ended = matching is not None and offset + self.PAGE_SIZE >= matching
            if not result:
                # A page of rows held back is empty with others still to come.
                if matching is None or ended:
                    break
                offset += self.PAGE_SIZE
                continue
            offset = 0
            sys_ids = [value_of(row, "sys_id") for row in result]
            if not all(isinstance(sid, str) and _SAFE_SYS_ID.fullmatch(sid) for sid in sys_ids):
                raise APIError(
                    f"ServiceNow returned a {sanitize_for_log(table, 80)} row without sys_id."
                )
            count += len(result)
            yield from result
            newest = max(str(sid) for sid in sys_ids if sid)
            if last is not None and newest <= last:
                raise APIError(
                    f"ServiceNow returned a non-advancing {sanitize_for_log(table, 80)} page."
                )
            last = newest
            if count_once and ended:
                break
        else:
            raise APIError(
                f"ServiceNow Fetch Failed: more than {max_pages} pages of "
                f"{sanitize_for_log(table, 80)}."
            )
        self._log.info("Read %d rows of ServiceNow %s.", count, sanitize_for_log(table, 80))
        self._read.add(table)
        if left_out or uncounted:
            self._note_short(table, count, None if uncounted else first, left_out)

    def _page(
        self,
        table: str,
        clauses: Sequence[str],
        fields: Sequence[str],
        offset: int,
        counted: bool,
    ) -> Tuple[List[Dict[str, Any]], Optional[int]]:
        """One page of ``table``, and how many rows ServiceNow counts for its
        query from the start; None when it was not asked to count them, or its
        answer gives no number."""
        params = {
            "sysparm_limit": str(self.PAGE_SIZE),
            "sysparm_offset": str(offset),
            "sysparm_display_value": "all",
            "sysparm_exclude_reference_link": "true",
            "sysparm_query": "^".join([*clauses, "ORDERBYsys_id"]),
            "sysparm_fields": ",".join(fields),
        }
        if not counted:
            params["sysparm_no_count"] = "true"
        try:
            response = self._get(f"{self.base_url}{TABLE_PATH}{quote(table, safe='')}", params)
            if response.status_code != 200:
                missing = names_missing_table(response.status_code, response.text)
                raise (MissingTableError if missing else APIError)(
                    f"ServiceNow Fetch Failed: {sanitize_for_log(table, 80)} answered "
                    f"status {response.status_code}."
                )
            data: object = response.json()
        except requests.RequestException as e:
            self._log.error(
                "ServiceNow %s read failed: %s", sanitize_for_log(table, 80), sanitize_for_log(e)
            )
            raise APIError(f"ServiceNow Fetch Failed: {sanitize_for_log(e)}") from e
        except ValueError as e:
            raise APIError(
                f"ServiceNow returned a malformed {sanitize_for_log(table, 80)} page."
            ) from e
        result = data.get("result") if is_json_object(data) else None
        if not is_json_array(result) or not all(is_json_object(row) for row in result):
            raise APIError(f"ServiceNow returned a malformed {sanitize_for_log(table, 80)} page.")
        header = response.headers.get(TOTAL_COUNT_HEADER, "") if counted else ""
        return result, ascii_int(header, 12)

    def _note_short(self, table: str, given: int, counted: Optional[int], left_out: int) -> None:
        """Holds ``table`` for short: a page of it lacked rows ServiceNow counts, or
        was not full and came without a count (``counted`` is None). A gateway that
        drops the count would otherwise have rows held back taken for deleted ones.
        ``left_out`` is the most rows one stretch of the table lacked, so the least
        that are missing: the other two figures alone would also differ by the rows
        added or deleted while the table was read."""
        self._withheld.add(table)
        if counted is None:
            self._log.warning(
                "ServiceNow gave no count of the rows of %s, so whether it gave them all "
                "is not known (header %s).",
                sanitize_for_log(table, 80),
                TOTAL_COUNT_HEADER,
            )
            return
        self._log.warning(
            "ServiceNow counted %d rows of %s as the read began and gave %d; at least %d were "
            "left out: the account may not read them.",
            counted,
            sanitize_for_log(table, 80),
            given,
            left_out,
        )

    def fetch_data(self) -> List[Dict[str, Any]]:
        """The run's one read: every table, as one record per application, product,
        service or CI, each with its node fields. Relationships and cost rows are
        kept on the connector, not returned: they are not catalogue items."""
        self._authenticate()
        self._read, self._withheld = set(), set()
        # Each read says its own former names; one that fails says none.
        self._state(former_names={})
        keys = ",".join(sorted(DOG_TAG_SOURCE_KEYS))
        tags = key_value_tags(
            self.read_table(self.tables.key_values, KEY_VALUE_FIELDS, f"keyIN{keys}")
        )
        records: List[Dict[str, Any]] = []
        # Off, no request and no record differs (ADR 0033).
        placement = self.placement_on()
        # Off, no request and no record differs (ADR 0059). The dedicated fields
        # of a corrected name are read only when the write-back is on as well.
        names = self._is_on(FF_FEATURE_ENTRIO_NAME_NORMALISATION)
        written = (
            load_name_fields()
            if names and self._is_on(FF_FEATURE_SERVICENOW_NAME_WRITE_BACK)
            else None
        )
        dedicated = tuple(written.dedicated.values()) if written is not None else ()
        app_fields = (
            *BUSINESS_APP_FIELDS,
            *(PLACEMENT_APP_FIELDS if placement else ()),
            *((*NAME_APP_FIELDS, *dedicated) if names else ()),
        )
        for row in self.read_table(self.tables.business_apps, app_fields):
            fields = business_app_fields(row, self._tags(row, tags), placement)
            if names:
                fields.update(app_name_fields(row))
            if written is not None:
                fields.update(written_fields(row, written, self.tables.business_apps))
            records.append(self._record(APPS, row, fields))
        for row in self.read_table(self.tables.tech_products, (*TECH_PRODUCT_FIELDS, *dedicated)):
            fields = tech_product_fields(row, self._tags(row, tags))
            record = self._record(PRODUCTS, row, fields)
            if names:
                fields.update(product_name_fields(fields, record.get(FORMER_NAME_KEY)))
            if written is not None:
                fields.update(written_fields(row, written, self.tables.tech_products))
            records.append(record)
        # None unless AI Control Tower is read: off, no request differs.
        inventory = AiInventory() if self._reads_ai_control_tower() else None
        if inventory is not None:
            # Before the CI classes, so a table the instance lacks fails the source
            # before the CMDB is downloaded.
            read_ai_control_tower(self.read_table, self.tables, tags, inventory)
        records.extend(self._ci_records(tags, inventory))
        if inventory is not None:
            # A parent table returns an AI record too: the AI read of it is the one kept.
            ai_ids = {record["id"] for record in inventory.records}
            records = [record for record in records if record["id"] not in ai_ids]
            records.extend(inventory.records)
        read_types: Dict[str, str] = dict(RELATIONSHIP_TYPES)
        if placement:
            read_types.update(PLACEMENT_RELATIONSHIP_TYPES)
        if self._is_on(FF_FEATURE_SERVICENOW_FLOW_RELATIONSHIPS):
            # Off, the one relationship read asks for what it always did (ADR 0074).
            read_types.update(FLOW_RELATIONSHIP_TYPES)
        types = ",".join(read_types)
        self.last_relationships = [
            found
            for row in self.read_table(
                self.tables.relationships, RELATIONSHIP_FIELDS, f"type.nameIN{types}"
            )
            if (found := relationship(row, read_types)) is not None
        ]
        if inventory is not None:
            self.last_relationships.extend(link_ai_records(inventory, records))
        if self._is_on(FF_FEATURE_SERVICENOW_BUSINESS_ARCHITECTURE):
            # Off, no request and no record differs (ADR 0046).
            business = read_business_architecture(
                self.read_table,
                self.tables.business,
                self.tables.relationships,
                records,
                self.last_relationships,
            )
            records.extend(business.records)
            self.last_relationships.extend(business.links)
        derived = self._read_products(records, inventory)
        unread: Set[str] = set()
        if self._is_on(FF_FEATURE_SERVICENOW_ARCHITECTURE_DECISIONS):
            # Off, no request and no record differs (ADR 0084). After everything
            # a decision can be about.
            decisions = read_architecture_decisions(
                self.read_table, self.is_withheld, self.tables.decisions, self.base_url, records
            )
            unread |= self._keep_decisions(decisions, records)
        if names:
            # The products Software Asset Management added have names too, and
            # with it on so do the titles discovery found (ADR 0059).
            name_products(records)
            if self._is_on(FF_FEATURE_SERVICENOW_SAM):
                discovered = read_discovered_software(self.stream_table)
                records.extend(discovered.records)
                unread |= discovered.unread
        self.finops_read = bool(self.tables.tbm_costs) or derived is not None
        self.last_finops_records = [
            *(
                [finops_row(row) for row in self.read_table(self.tables.tbm_costs, FINOPS_FIELDS)]
                if self.tables.tbm_costs
                else []
            ),
            *(derived or []),
        ]
        # The names an earlier release cut inside a word, by node: the run
        # renames such a component in place (``sync/cut_name_rename.py``).
        former = take_former_names(records)
        self._state(former_names={record_node_id(key): name for key, name in former.items()})
        self._state_unread(unread)
        self._log.info("Fetched %d ServiceNow records.", len(records))
        return records

    def _state_unread(self, unread: AbstractSet[str]) -> None:
        """States the types this read may lack records of, though ServiceNow still
        holds them: ``unread``, and those of the tables it held rows back from
        (ADR 0085)."""
        held = held_back_types(self.tables, self._read, self._withheld, (INSTANCE_TYPE, GROUP_TYPE))
        self._state(
            unread_resource_types=held.unread | unread,
            unread_causes=held.causes,
            untold_types=held.untold,
            held_back=bool(self._withheld),
            software_held_back=bool(self._withheld & software_tables(self.tables, self._read)),
        )

    def _decision_type(self) -> ReferenceType:
        """The type of the reference from a decision to what it governs."""
        held = self.settings.servicenow_decision_reference_type
        return GOVERNS_REFERENCE_NAME if held is None else held

    def _keep_decisions(
        self, decisions: ArchitectureDecisions, records: List[Dict[str, Any]]
    ) -> FrozenSet[str]:
        """Adds the decisions to the run's ``records`` and says on each
        application whether they were read, so that an application with none is
        told from one nobody asked about. Those the account was given are
        kept where it was not given them all. Decisions that were not read, or
        not all, keep their components, so their type is returned as unread, and
        a reference to what one governs is the source's own only after a read
        of them all."""
        read = decisions.reason is None
        said = {READ_FIELD: READ if read else NOT_READ, READ_REASON_FIELD: decisions.reason}
        for record in records:
            if record["kind"] == APPS:
                fields_of(record).update(
                    {name: value for name, value in said.items() if value is not None}
                )
        records.extend(decisions.records)
        self.last_relationships.extend(decisions.links)
        self._state(owned_reference_types=(self._decision_type(),) if read else ())
        return frozenset(() if read else {ARCHITECTURE_DECISION_TYPE})

    @staticmethod
    def _tags(row: Mapping[str, Any], tags: Mapping[str, List[str]]) -> List[str]:
        sys_id = value_of(row, "sys_id")
        return tags.get(sys_id, []) if sys_id else []

    def _reads_ai_control_tower(self) -> bool:
        return self._is_on(FF_FEATURE_SERVICENOW_AI_CONTROL_TOWER)

    def _is_on(self, flag: str) -> bool:
        return self._flags is not None and bool(self._flags.is_enabled(flag, default=False))

    @staticmethod
    def _today() -> date:
        """The run's date, which support dates and remediation targets are judged by."""
        return datetime.now(timezone.utc).date()

    def _read_products(
        self, records: List[Dict[str, Any]], inventory: Optional[AiInventory]
    ) -> Optional[List[Dict[str, Optional[str]]]]:
        """Reads Hardware Asset Management, Software Asset Management and
        Vulnerability Response, each only with its flag on (ADR 0032), into
        ``records``. Hardware first, so an item has its asset's dates before its
        software's; vulnerability response last, so it counts on every record.
        Returns the cost rows derived, or None when neither asset product is read:
        off, no request differs."""
        today = self._today()
        # A TBM cost table is the record of spend: none is derived beside it.
        spend_rows = not self.tables.tbm_costs
        derived: Optional[List[Dict[str, Optional[str]]]] = None
        if self._is_on(FF_FEATURE_SERVICENOW_HAM):
            hardware = read_hardware_assets(
                self.read_table, self.tables, records, spend_rows, self.placement_on()
            )
            records.extend(hardware.records)
            self.last_relationships.extend(hardware.links)
            derived = list(hardware.cost_rows)
        if self._is_on(FF_FEATURE_SERVICENOW_SAM):
            identities = (
                ai_identities(inventory.records, inventory.links) if inventory is not None else None
            )
            software = read_software_assets(
                self.read_table, self.tables, records, today, identities, self.stream_table
            )
            read_licence_position(
                self.read_table, self.tables, software, today, spend_rows, self.stream_table
            )
            records.extend(software.records)
            self.last_relationships.extend(software.links)
            derived = [*(derived or []), *software.cost_rows]
        if self._is_on(FF_FEATURE_SERVICENOW_VR):
            read_vulnerability_response(
                self.read_table, self.tables, records, today, self.stream_table
            )
        return derived

    def _ci_records(
        self, tags: Mapping[str, List[str]], inventory: Optional[AiInventory] = None
    ) -> List[Dict[str, Any]]:
        """Every CI of the configured classes, once: a class table also returns its
        subclasses' records, so a record read from its own class table wins. With an
        ``inventory`` the AI CI classes are read with them, each with its governance
        fields, and read first: a parent class's table returns a row of an AI
        class's subclass too, and the AI read of it is the one kept."""
        ai_classes = self.tables.ai_ci_classes if inventory is not None else ()
        # The hardware classes are read only with Hardware Asset Management (ADR 0032).
        hardware = self.tables.ham.ci_classes if self._is_on(FF_FEATURE_SERVICENOW_HAM) else ()
        classes = tuple(dict.fromkeys((*ai_classes, *self.tables.ci_classes, *hardware)))
        placement = self.placement_on()
        cmdb_first = self._is_on(FF_FEATURE_CMDB_FIRST)
        by_id: Dict[str, Dict[str, Any]] = {}
        for table in classes:
            # Records of another configured class are read from that class's table, so
            # a parent table does not download them a second time.
            others = [other for other in classes if other != table]
            query = f"sys_class_nameNOT IN{','.join(others)}" if others else ""
            requested = (*CI_FIELDS, *AI_CI_FIELDS) if table in ai_classes else CI_FIELDS
            if placement:
                requested = (*requested, *PLACEMENT_CI_FIELDS)
            if cmdb_first:
                requested = (*requested, *CMDB_FIRST_CI_FIELDS)
            for row in self.read_table(table, requested, query):
                sys_id = value_of(row, "sys_id")
                if not sys_id:
                    continue
                own_table = value_of(row, "sys_class_name") == table
                if sys_id in by_id and not own_table:
                    continue
                fields = ci_fields(row, table, self._tags(row, tags), placement)
                if cmdb_first:
                    fields.update(cmdb_first_fields(row))
                if inventory is not None and table in ai_classes:
                    fields.update(ai_ci_fields(row, table, inventory))
                if table in hardware:
                    # A hardware class the CSDM vocabulary does not name is infrastructure.
                    fields.setdefault("csdm_class", INFRASTRUCTURE_CI)
                    fields.setdefault("csdm_domain", csdm_domain(INFRASTRUCTURE_CI))
                record = self._record(CIS, row, fields)
                ai_class = ai_ci_class(row, table) if table in ai_classes else None
                record["type"] = ai_class or ci_resource_type(row, table)
                by_id[sys_id] = record
        return [by_id[sys_id] for sys_id in sorted(by_id)]

    @staticmethod
    def _record(kind: str, row: Mapping[str, Any], fields: Dict[str, Any]) -> Dict[str, Any]:
        sys_id = value_of(row, "sys_id")
        columns = PRODUCT_NAME_COLUMNS if kind == PRODUCTS else ("name",)
        resource_type = {APPS: BUSINESS_APPLICATION_TYPE, PRODUCTS: TECHNOLOGY_PRODUCT_TYPE}.get(
            kind, ""
        )
        return {
            "id": sys_id,
            **record_names(row, columns, sys_id),
            "kind": kind,
            "type": resource_type,
            "fields": fields,
        }

    # --- Tree --------------------------------------------------------------

    def fetch_resource_tree(self) -> List[ResourceNode]:
        return self.resource_tree_from(self.fetch_data())

    def resource_tree_from(self, data: List[Dict[str, Any]]) -> List[ResourceNode]:
        """The instance, a group per kind of record, then the records; CMDB
        relationships become references, and each record's latest TBM costs its
        fields."""
        records = [r for r in data if isinstance(r.get("id"), str) and r.get("id")]
        if not records:
            return []
        host = urlsplit(self.base_url).hostname or "instance"
        nodes: List[ResourceNode] = [
            ResourceNode(
                id=ROOT_ID,
                name=f"ServiceNow ({host})",
                depth=DEPTH_INSTANCE,
                source=self.source_name,
                description="ServiceNow CMDB (root)",
                resource_type=INSTANCE_TYPE,
            )
        ]
        groups: Dict[str, str] = {}
        # A record's cost fields are its TBM costs; a derived row is not one.
        rollup = finops_rollup(row for row in self.last_finops_records if not is_derived_cost(row))
        links = self._relationships_by_parent()
        governed = {
            str(record["id"]) for record in records if record.get("type") in GOVERNED_IN_ARDOQ
        }
        flows_read = self._is_on(FF_FEATURE_SERVICENOW_FLOW_RELATIONSHIPS)
        for record in records:
            resource_type = str(record.get("type") or "")
            group = groups.get(resource_type)
            if group is None:
                group = f"{GROUP_PREFIX}{resource_type.lower()}"
                groups[resource_type] = group
                nodes.append(
                    ResourceNode(
                        id=group,
                        name=resource_type,
                        depth=DEPTH_GROUP,
                        source=self.source_name,
                        parent_id=ROOT_ID,
                        description=f"ServiceNow records of type {resource_type}",
                        resource_type=GROUP_TYPE,
                    )
                )
            node = self._node(record, group, rollup, links, flows_read)
            node.relationships = [
                (record_node_id(target), self._decision_type())
                for target, kind in links.get(str(record["id"]), [])
                if kind == GOVERNS and target in governed
            ]
            nodes.append(node)
        self._log.info("Built resource tree: %d nodes (%d groups).", len(nodes), len(groups))
        # The tree holds them now as references; the cost rows stay for staging.
        self.last_relationships = []
        return nodes

    def _relationships_by_parent(self) -> Dict[str, List[Tuple[str, str]]]:
        by_parent: Dict[str, List[Tuple[str, str]]] = {}
        for parent, child, kind in self.last_relationships:
            by_parent.setdefault(parent, []).append((child, kind))
        return by_parent

    def _node(
        self,
        record: Mapping[str, Any],
        group: str,
        rollup: Mapping[str, Mapping[str, Any]],
        links: Mapping[str, List[Tuple[str, str]]],
        flows_read: bool = False,
    ) -> ResourceNode:
        sys_id = str(record["id"])
        fields: Dict[str, Any] = dict(record.get("fields") or {})
        resource_type = str(record.get("type") or "")
        # An application or product takes its own spend; any other CI only spend
        # booked against it, never that of the application or product it is tagged to.
        own_tag = {
            BUSINESS_APPLICATION_TYPE: fields.get(DOG_TAG_APM_FIELD),
            TECHNOLOGY_PRODUCT_TYPE: fields.get(DOG_TAG_TRMP_FIELD),
        }.get(resource_type)
        for key in (sys_id, own_tag):
            if isinstance(key, str) and key in rollup:
                fields.update(rollup[key])
                break
        related = links.get(sys_id, [])
        if related:
            # Typed for the canonical model; Ardoq gets them as Connects references,
            # except a flow or a connection, which is no reference there (ADR 0074),
            # and what a decision governs, which has a type of its own (ADR 0084).
            fields["cmdb_relationships"] = [
                [record_node_id(child), kind] for child, kind in related
            ]
        if flows_read:
            # Said only when the flow types were asked for, so a record without
            # the field is one whose flows were not read, not one that has none.
            fields[CMDB_FLOWS_FIELD] = (
                STATE_FOUND
                if any(kind in FLOW_RELATIONSHIP_KINDS for _, kind in related)
                else STATE_NONE_FOUND
            )
        address = canonical_ip(fields.get(CMDB_ADDRESS_FIELD))
        if address:
            # The address as every source writes it, for what joins on it. The
            # field the CMDB holds is published as it was read.
            fields[CMDB_CANONICAL_ADDRESS_FIELD] = address
        is_infrastructure = resource_type in INFRASTRUCTURE_CLASSES
        return ResourceNode(
            id=record_node_id(sys_id),
            name=str(record.get("name") or sys_id),
            depth=DEPTH_RECORD,
            source=self.source_name,
            parent_id=group,
            description=f"ServiceNow {resource_type}",
            resource_type=resource_type,
            c4_level=(
                "Context"
                if resource_type == BUSINESS_APPLICATION_TYPE
                else "InfrastructureNode"
                if is_infrastructure
                else None
            ),
            extra_fields=fields,
            # Two kinds of relationship to one record are still one connection.
            connections=list(
                dict.fromkeys(
                    record_node_id(child)
                    for child, kind in related
                    if kind not in FLOW_RELATIONSHIP_KINDS and kind != GOVERNS
                )
            ),
            technologies=(
                product_technologies(fields)
                if resource_type == TECHNOLOGY_PRODUCT_TYPE
                else list(record.get("technologies") or [])
            ),
            known_vulnerabilities=list(record.get("known_vulnerabilities") or []),
        )
