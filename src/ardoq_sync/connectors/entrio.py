import datetime as dt
import logging
from typing import Any, Dict, List, Optional

import requests

from ardoq_sync.config import Config
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.entrio.client import (
    ALERT_DATE_FORMAT,
    MAX_ALERT_WINDOW_DAYS,
    MAX_PAGE_SIZE,
    MAX_RESPONSE_BYTES,
    EntrioApiClient,
)
from ardoq_sync.entrio.settings import ANSWERS_API
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.feature_flags import FF_CONNECTOR_ENTRIO
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.security import (
    PostRetry,
    create_session_with_retries,
    validate_date,
    validate_id,
)

ENTRIO_PAGE_SIZE = MAX_PAGE_SIZE
# Hard stop so a server that ignores `page` cannot spin the fetch loop forever.
MAX_CATALOG_PAGES = 10_000
# An alert read reaches back at most this many windows of five days.
MAX_ALERT_WINDOWS = 73
# The key the engine's catalogue, state and delta know an Entrio record by. The
# documentation spells it ``entrioId`` in the catalogue and the alerts.
ENGINE_ID = "entrioID"
DOCUMENTED_ID = "entrioId"
# Who manages a product inside the organisation: people, so never kept.
PEOPLE_KEYS = frozenset({"managers"})


class EntrioConnector(SourceConnector):
    """
    Connector for Entrio (legacy/primary source), over the calls Entrio publishes
    (ADR 0059). Implements delta updates via the Alerts API.
    """

    def __init__(
        self,
        session: requests.Session,
        base_url: str,
        flags: Any = None,
        settings: Optional[EngineSettings] = None,
        api_key: str = "",
    ) -> None:
        super().__init__(source_name="Entrio", flags=flags, session=session, settings=settings)
        self.base_url = base_url.rstrip("/")
        self.client = EntrioApiClient(session, self.base_url, api_key)

    @classmethod
    def create(
        cls, flags: Any, session: Optional[Any] = None, settings: Optional[EngineSettings] = None
    ) -> Optional["SourceConnector"]:
        active = settings or Config.current()
        if not flags.is_enabled(FF_CONNECTOR_ENTRIO, default=True):
            return None
        if not active.entrio_base_url:
            return None
        if active.entrio_enrichment.answers != ANSWERS_API:
            # Nothing is asked of Entrio until an operator says a tenant answers:
            # not the catalogue and not an alert (ADR 0059).
            logging.getLogger(f"{__name__}.EntrioConnector").info(
                "ENTRIO_ANSWERS is not api: nothing is asked of Entrio and the Entrio "
                "connector is off."
            )
            return None
        if not active.entrio_api_key:
            logging.getLogger(f"{__name__}.EntrioConnector").error(
                "ENTRIO_API_KEY is not configured - the Entrio connector is off."
            )
            return None
        http_session = session or create_session_with_retries(
            post_retry=PostRetry.IDEMPOTENT, max_response_bytes=MAX_RESPONSE_BYTES
        )
        return cls(
            http_session,
            active.entrio_base_url,
            flags=flags,
            settings=settings,
            api_key=active.entrio_api_key,
        )

    @property
    def supports_native_delta(self) -> bool:
        return True

    def get_ardoq_workspace_id(self) -> str:
        return self.settings.ardoq_workspace_id

    def fetch_data(self) -> List[Dict[str, Any]]:
        """Entrio is synced through its alert-driven delta path, not a full fetch."""
        return []

    def fetch_full_catalog(self) -> List[Dict[str, Any]]:
        self._log.info("Fetching full Entrio catalog...")
        all_data: List[Dict[str, Any]] = []
        for page in range(1, MAX_CATALOG_PAGES + 1):
            items = self.client.catalogue_page(page, ENTRIO_PAGE_SIZE)
            if not items:
                break
            all_data.extend(self._catalogue_record(item) for item in items)
            if len(items) < ENTRIO_PAGE_SIZE:
                break
        else:
            # Saved as the catalog, a partial one would read the rest as deleted.
            raise APIError(f"Failed to fetch Entrio catalog: more than {MAX_CATALOG_PAGES} pages.")

        self._log.info("Fetched %d Entrio catalog entries.", len(all_data))
        return all_data

    @staticmethod
    def _catalogue_record(item: Dict[str, Any]) -> Dict[str, Any]:
        """A catalogue entry as the engine keeps it: keyed and named as its other
        records are, and without the people Entrio lists as its managers."""
        record: Dict[str, Any] = {key: value for key, value in item.items() if key != "statuses"}
        statuses: object = item.get("statuses")
        if is_json_array(statuses):
            record["statuses"] = [
                {key: value for key, value in status.items() if key not in PEOPLE_KEYS}
                for status in statuses
                if is_json_object(status)
            ]
        entrio_id = item.get(ENGINE_ID) or item.get(DOCUMENTED_ID)
        if entrio_id:
            record[ENGINE_ID] = str(entrio_id)
        if not record.get("name") and item.get("productName"):
            record["name"] = str(item["productName"])
        return record

    def fetch_alerts(self, start_date_str: str, end_date_str: str) -> List[Dict[str, Any]]:
        """The alerts between two days, each given as DD-MM-YYYY. Entrio answers
        for at most five days at a time, so a longer span is read in windows."""
        validate_date(start_date_str, "Alert start date")
        validate_date(end_date_str, "Alert end date")
        try:
            start = dt.datetime.strptime(start_date_str, ALERT_DATE_FORMAT).date()
            end = dt.datetime.strptime(end_date_str, ALERT_DATE_FORMAT).date()
        except ValueError:
            raise APIError("An Entrio alert date must be DD-MM-YYYY.") from None
        alerts: List[Dict[str, Any]] = []
        windows = 0
        while start <= end:
            windows += 1
            if windows > MAX_ALERT_WINDOWS:
                # Read as whole, a cut span would mark its later alerts as seen.
                raise APIError("Failed to fetch Entrio alerts: the span is too long.")
            stop = min(end, start + dt.timedelta(days=MAX_ALERT_WINDOW_DAYS - 1))
            # Any kind of alert may mean a record changed; none that names people.
            for alert in self.client.alerts(start, stop, every_type=True):
                company = alert.get(DOCUMENTED_ID) or alert.get("companyId")
                alerts.append({**alert, "companyId": str(company)} if company else dict(alert))
            start = stop + dt.timedelta(days=1)
        return alerts

    def fetch_company_by_id(self, company_id: str) -> Optional[Dict[str, Any]]:
        """The company, or None when Entrio holds no data for it.

        A company that could not be read raises APIError: the caller must be able
        to tell it from one that has nothing to sync, or its alert would be
        recorded as processed and the change never read.
        """
        validate_id(company_id, "Company ID")
        company = self.client.company(company_id)
        if company is None:
            return None
        return {**company, ENGINE_ID: str(company.get(ENGINE_ID) or company_id)}
