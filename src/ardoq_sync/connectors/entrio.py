import dataclasses
import logging
from typing import Any, Dict, List, Optional

import requests

from ardoq_sync.config import Config
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.feature_flags import FF_CONNECTOR_ENTRIO
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.security import (
    PostRetry,
    create_session_with_retries,
    sanitize_for_log,
    validate_date,
    validate_id,
)

ENTRIO_PAGE_SIZE = 100
ENTRIO_CLEANSE_BATCH_SIZE = 50
HTTP_TIMEOUT_SHORT = 10
# Hard stop so a server that ignores `page` cannot spin the fetch loop forever.
MAX_CATALOG_PAGES = 10_000

ROOT_DEPTH = 0


class EntrioConnector(SourceConnector):
    """
    Connector for Entrio (legacy/primary source).
    Implements delta updates via the Alerts API.
    """

    def __init__(
        self,
        session: requests.Session,
        base_url: str,
        flags: Any = None,
        settings: Optional[EngineSettings] = None,
    ) -> None:
        super().__init__(source_name="Entrio", flags=flags, session=session, settings=settings)
        self.base_url = base_url.rstrip("/")

    @classmethod
    def create(
        cls, flags: Any, session: Optional[Any] = None, settings: Optional[EngineSettings] = None
    ) -> Optional["SourceConnector"]:
        active = settings or Config.current()
        if not flags.is_enabled(FF_CONNECTOR_ENTRIO, default=True):
            return None
        if not active.entrio_base_url:
            return None
        if not active.entrio_api_key:
            logging.getLogger(f"{__name__}.EntrioConnector").error(
                "ENTRIO_API_KEY is not configured - the Entrio connector is off."
            )
            return None
        http_session = session or create_session_with_retries(post_retry=PostRetry.IDEMPOTENT)
        http_session.headers.update(
            {
                "t-api-key": active.entrio_api_key,
                "Content-Type": "application/json",
            }
        )
        return cls(http_session, active.entrio_base_url, flags=flags, settings=settings)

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
        url = f"{self.base_url}/web_api/getAllMyOrgCatalog"
        all_data: List[Dict[str, Any]] = []

        for page in range(1, MAX_CATALOG_PAGES + 1):
            try:
                resp = self.session.get(
                    url,
                    params={"page": page, "limit": ENTRIO_PAGE_SIZE},
                    timeout=HTTP_TIMEOUT_SHORT,
                )
                resp.raise_for_status()
                items = self._records(resp.json(), "catalog")
            except requests.RequestException as e:
                self._log.error("Full-catalog fetch error: %s", sanitize_for_log(e))
                raise APIError(f"Failed to fetch Entrio catalog: {sanitize_for_log(e)}") from e
            except ValueError as e:
                raise APIError(
                    f"Entrio returned a malformed catalog response: {sanitize_for_log(e)}"
                ) from e

            if not items:
                break
            all_data.extend(items)
            if len(items) < ENTRIO_PAGE_SIZE:
                break
        else:
            # Saved as the catalog, a partial one would read the rest as deleted.
            raise APIError(f"Failed to fetch Entrio catalog: more than {MAX_CATALOG_PAGES} pages.")

        self._log.info("Fetched %d Entrio catalog entries.", len(all_data))
        return all_data

    def fetch_alerts(self, start_date_str: str, end_date_str: str) -> List[Dict[str, Any]]:
        validate_date(start_date_str, "Alert start date")
        validate_date(end_date_str, "Alert end date")

        url = f"{self.base_url}/web_api/getAlerts"
        try:
            resp = self.session.get(
                url,
                params={"start_date": start_date_str, "end_date": end_date_str},
                timeout=HTTP_TIMEOUT_SHORT,
            )
            resp.raise_for_status()
            return self._records(resp.json(), "alerts")
        except requests.RequestException as e:
            self._log.error("Alert fetch error: %s", sanitize_for_log(e))
            raise APIError(f"Failed to fetch Entrio alerts: {sanitize_for_log(e)}") from e
        except ValueError as e:
            raise APIError(
                f"Entrio returned a malformed alerts response: {sanitize_for_log(e)}"
            ) from e

    def fetch_company_by_id(self, company_id: str) -> Optional[Dict[str, Any]]:
        """The company, or None when Entrio holds no data for it.

        A company that could not be read raises APIError: the caller must be able
        to tell it from one that has nothing to sync, or its alert would be
        recorded as processed and the change never read.
        """
        validate_id(company_id, "Company ID")
        url = f"{self.base_url}/web_api/getCompanyByID"
        try:
            resp = self.session.get(url, params={"id": company_id}, timeout=HTTP_TIMEOUT_SHORT)
            resp.raise_for_status()
            payload: object = resp.json()
        except requests.RequestException as e:
            self._log.error("Fetch company error: %s", sanitize_for_log(e))
            raise APIError(f"Failed to fetch Entrio company: {sanitize_for_log(e)}") from e
        except ValueError as e:
            raise APIError(
                f"Entrio returned a malformed company response: {sanitize_for_log(e)}"
            ) from e
        company: object = payload.get("data") if is_json_object(payload) else payload
        if company is None:
            return None
        if not is_json_object(payload) or not is_json_object(company):
            raise APIError("Entrio returned a malformed company response.")
        return company

    @staticmethod
    def _records(payload: object, what: str) -> List[Dict[str, Any]]:
        """The ``data`` list of an Entrio response; any other shape raises, since an
        empty list in its place would end the read early and look like a full one."""
        data: object = payload.get("data") if is_json_object(payload) else None
        if not is_json_array(data) or not all(is_json_object(item) for item in data):
            raise APIError(f"Entrio returned a malformed {what} response.")
        return data

    def cleanse_names(self, names: List[str]) -> Dict[str, str]:
        """
        Normalises vendor names via Entrio. Names the API cannot resolve are mapped
        to themselves so callers always get a total mapping.
        """
        if not names:
            return {}

        url = f"{self.base_url}/web_api/getCleanNames"
        cleaned: Dict[str, str] = {}

        for start in range(0, len(names), ENTRIO_CLEANSE_BATCH_SIZE):
            batch = names[start : start + ENTRIO_CLEANSE_BATCH_SIZE]
            try:
                resp = self.session.post(url, json={"names": batch}, timeout=HTTP_TIMEOUT_SHORT)
                resp.raise_for_status()
                payload: object = resp.json()
            except requests.RequestException as e:
                self._log.error("Clean Names API failed: %s", sanitize_for_log(e))
                raise APIError(f"Failed to cleanse names via Entrio: {sanitize_for_log(e)}") from e
            except ValueError as e:
                raise APIError(
                    f"Entrio returned a malformed clean-names response: {sanitize_for_log(e)}"
                ) from e
            data: object = payload.get("data", {}) if is_json_object(payload) else None

            if is_json_object(data):
                cleaned.update(data)
            elif is_json_array(data):
                for entry in data:
                    if not is_json_object(entry):
                        continue
                    original = entry.get("name") or entry.get("original")
                    normalised = entry.get("cleanName") or entry.get("normalised")
                    if original and normalised:
                        cleaned[original] = normalised

        for name in names:
            cleaned.setdefault(name, name)

        self._log.info("Cleansed %d names via Entrio.", len(names))
        return cleaned

    def cleanse_resource_nodes(self, nodes: List[ResourceNode]) -> List[ResourceNode]:
        """Rewrites root-level node names to their Entrio-normalised form."""
        root_names = [n.name for n in nodes if n.depth == ROOT_DEPTH and n.name]
        if not root_names:
            return nodes

        name_map = self.cleanse_names(root_names)
        # New nodes, so a caller's tree (copied for the canonical model) keeps its names.
        return [
            dataclasses.replace(node, name=name_map.get(node.name, node.name))
            if node.depth == ROOT_DEPTH
            else node
            for node in nodes
        ]
