"""Entrio's published API, as its documentation describes it (ADR 0059).

Every path, header and code is read from ``api.json`` beside this module, which
was written from docs.entrio.io and has not been checked against a tenant. The
client signs in with the key, keeps the token in memory, and gives each call's
``data`` or None where Entrio says it has none. It never logs the key, the
token or an answer's text.
"""

import datetime as dt
import json
import logging
from importlib import resources
from typing import Any, Dict, List, Mapping, Optional, Sequence

import requests

from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.numbers import is_ascii_digits
from ardoq_sync.utils.security import (
    ResponseTooLarge,
    sanitize_for_log,
    validate_id,
    validate_url,
)

API_FILE = "api.json"
HTTP_TIMEOUT = 60
# The most values Entrio is sent in one filter, and the widest alert window it takes.
MAX_FILTER_VALUES = 50
MAX_ALERT_WINDOW_DAYS = 5
ALERT_DATE_FORMAT = "%d-%m-%Y"
MAX_PAGE_SIZE = 100
# The most of one answer that is read and held: its body in bytes, which the
# session is built to refuse beyond, and its rows.
MAX_RESPONSE_BYTES = 64 * 1024 * 1024
MAX_ANSWER_ROWS = 200_000
_UNAUTHORISED = 401
_NO_CONTENT = 204
_NOT_FOUND = 404


def load_api() -> Mapping[str, Any]:
    """The description of Entrio's API shipped with the package."""
    held = resources.files(__package__ or "ardoq_sync.entrio").joinpath(API_FILE)
    document: object = json.loads(held.read_text(encoding="utf-8"))
    if not is_json_object(document):
        raise APIError("The Entrio API description is not an object.")
    return document


class AnswerTooLarge(APIError):
    """An answer holds more bytes or rows than one read may. What asked for it
    asks again for less."""


class EntrioApiClient:
    """One signed-in conversation with Entrio."""

    def __init__(self, session: requests.Session, base_url: str, api_key: str) -> None:
        self._log = logging.getLogger(f"{__name__}.EntrioApiClient")
        self._session = session
        self._base_url = validate_url(base_url, "ENTRIO_BASE_URL", allow_query=False).rstrip("/")
        self._api_key = api_key
        self._token: Optional[str] = None
        api = load_api()
        self._sign_in_call: Mapping[str, str] = api["signIn"]
        self._calls: Mapping[str, Mapping[str, str]] = api["calls"]
        self._entrio_id_type = int(api["typeOfId"]["entrio"])
        self._alert_types = ",".join(str(int(code)) for code in api["alertTypesRead"])
        people = {int(code) for code in api["alertTypesOfPeople"]}
        # Every documented type but those that name people: what the catalogue's
        # delta read needs, since any of them may mean a record changed.
        self._all_alert_types = ",".join(
            str(code)
            for code in sorted(int(key) for key in api["alertTypes"])
            if code not in people
        )
        notes: Mapping[str, Any] = api["versionNotes"]
        self.version_notes: Mapping[str, str] = {
            str(code): str(text) for code, text in notes.items() if is_ascii_digits(str(code))
        }
        self._no_data = frozenset(str(text).casefold() for text in api["noDataMessages"])

    # --- the calls ---------------------------------------------------------

    def clean_names(
        self, original_ids: Sequence[str] = (), original_names: Sequence[str] = ()
    ) -> List[Dict[str, Any]]:
        """The cleansed names Entrio holds: all of them, or those of one filter of
        at most fifty values. Entrio takes one filter at a time."""
        if original_ids and original_names:
            raise APIError("Entrio takes one clean-names filter at a time.")
        body: Dict[str, Any] = {}
        if original_ids:
            body["originalIDs"] = self._filter(original_ids)
        if original_names:
            body["originalNames"] = self._filter(original_names)
        return self._rows(self._call("cleanNames", body=body), "clean names")

    def map_ids(self, org_ids: Sequence[str]) -> List[Dict[str, Any]]:
        """Entrio's ID for each of the organisation's own IDs it recognises."""
        if not org_ids:
            return []
        body = {"orgIds": self._filter(org_ids)}
        return self._rows(self._call("mapIds", body=body), "ID mapping")

    def company(self, entrio_id: str) -> Optional[Dict[str, Any]]:
        """The company with ``entrio_id``, or None where Entrio gives none."""
        validate_id(entrio_id, "Entrio ID")
        data = self._call("company", params={"id": entrio_id, "typeOfId": self._entrio_id_type})
        if data is None:
            return None
        companies: object = data.get("company") if is_json_object(data) else None
        if not is_json_array(companies):
            raise APIError("Entrio returned a malformed company response.")
        return next((item for item in companies if is_json_object(item)), None)

    def alerts(
        self, start: dt.date, end: dt.date, every_type: bool = False
    ) -> List[Dict[str, Any]]:
        """The alerts from ``start`` to ``end``, at most five days: of the types a
        vendor's events are read from, or with ``every_type`` of every documented
        type. The types that name people are never asked for."""
        # Both days count: a window is its first day, its last and those between.
        if end < start or (end - start).days >= MAX_ALERT_WINDOW_DAYS:
            raise APIError(f"An alert window is at most {MAX_ALERT_WINDOW_DAYS} days.")
        data = self._call(
            "alerts",
            params={
                "start_date": start.strftime(ALERT_DATE_FORMAT),
                "end_date": end.strftime(ALERT_DATE_FORMAT),
                "alert_types": self._all_alert_types if every_type else self._alert_types,
            },
        )
        if data is None:
            return []
        alerts: object = data.get("alerts") if is_json_object(data) else None
        if alerts is None:
            # Taken as empty, an answer of another shape would read as a whole one.
            raise APIError("Entrio returned a malformed alerts response.")
        return self._rows(alerts, "alerts")

    def versions(self) -> List[Dict[str, Any]]:
        """What Entrio holds of the versions the organisation loaded: each product
        and version with its release, end of support and end of life dates."""
        return self._rows(self._call("versions"), "versions")

    def catalogue_page(self, page: int, limit: int = MAX_PAGE_SIZE) -> List[Dict[str, Any]]:
        """One page of the organisation's catalogue: its ``vendors``."""
        size = max(1, min(int(limit), MAX_PAGE_SIZE))
        data = self._call("catalogue", params={"page": max(1, int(page)), "limit": size})
        if data is None:
            return []
        vendors: object = data.get("vendors") if is_json_object(data) else None
        if vendors is None:
            # Taken as empty, an answer of another shape would read as a whole one.
            raise APIError("Entrio returned a malformed catalogue response.")
        return self._rows(vendors, "catalogue")

    # --- the transport -----------------------------------------------------

    @staticmethod
    def _filter(values: Sequence[str]) -> List[str]:
        if len(values) > MAX_FILTER_VALUES:
            raise APIError(f"Entrio is sent at most {MAX_FILTER_VALUES} values in one filter.")
        return [str(value) for value in values]

    @staticmethod
    def _rows(data: object, what: str) -> List[Dict[str, Any]]:
        if data is None:
            return []
        if not is_json_array(data) or not all(is_json_object(item) for item in data):
            raise APIError(f"Entrio returned a malformed {what} response.")
        if len(data) > MAX_ANSWER_ROWS:
            raise AnswerTooLarge(f"Entrio's {what} answer holds more than {MAX_ANSWER_ROWS} rows.")
        return list(data)

    def _sign_in(self) -> str:
        url = f"{self._base_url}/{self._sign_in_call['path']}"
        try:
            response = self._session.get(
                url,
                headers={self._sign_in_call["keyHeader"]: self._api_key},
                timeout=HTTP_TIMEOUT,
                allow_redirects=False,
            )
            response.raise_for_status()
            payload: object = response.json()
        except requests.RequestException as e:
            raise APIError(f"Entrio sign-in failed: {self._status(e)}") from None
        except ValueError:
            raise APIError("Entrio returned a malformed sign-in response.") from None
        token: object = (
            payload.get(self._sign_in_call["tokenField"]) if is_json_object(payload) else None
        )
        if not isinstance(token, str) or not token:
            raise APIError("Entrio's sign-in response holds no token.")
        return token

    @staticmethod
    def _status(error: requests.RequestException) -> str:
        """What may be said of a failed request: its status or its kind, never its
        text, which may repeat a header."""
        response = getattr(error, "response", None)
        status = getattr(response, "status_code", None)
        return f"HTTP {int(status)}" if isinstance(status, int) else type(error).__name__

    def _send(self, call: Mapping[str, str], params: Any, body: Any) -> requests.Response:
        if self._token is None:
            self._token = self._sign_in()
        headers = {
            self._sign_in_call["keyHeader"]: self._api_key,
            "Authorization": f"Bearer {self._token}",
        }
        url = f"{self._base_url}/{call['path']}"
        if call["method"] == "POST":
            return self._session.post(
                url, json=body or {}, headers=headers, timeout=HTTP_TIMEOUT, allow_redirects=False
            )
        return self._session.get(
            url, params=params, headers=headers, timeout=HTTP_TIMEOUT, allow_redirects=False
        )

    def _call(self, name: str, params: Any = None, body: Any = None) -> Optional[object]:
        """The ``data`` of one call, or None where Entrio says it has none."""
        call = self._calls[name]
        try:
            response = self._send(call, params, body)
            if response.status_code == _UNAUTHORISED:
                # The token's lifetime is not published: sign in again, once.
                self._token = None
                response = self._send(call, params, body)
            if response.status_code == _NO_CONTENT:
                return None
            payload = self._payload(response)
            if response.status_code == _NOT_FOUND and self._says_no_data(payload):
                return None
            response.raise_for_status()
        except ResponseTooLarge:
            raise AnswerTooLarge(
                f"Entrio's {name} answer is larger than {MAX_RESPONSE_BYTES} bytes."
            ) from None
        except requests.RequestException as e:
            self._log.warning("Entrio %s failed: %s", name, sanitize_for_log(self._status(e)))
            raise APIError(f"Entrio {name} failed: {self._status(e)}") from None
        if not is_json_object(payload):
            raise APIError(f"Entrio returned a malformed {name} response.")
        data: object = payload.get("data")
        if not data and self._says_no_data(payload):
            return None
        if data is None:
            # Taken as empty, an answer of another shape would unmatch every name.
            raise APIError(f"Entrio returned a malformed {name} response.")
        return data

    @staticmethod
    def _payload(response: requests.Response) -> object:
        try:
            parsed: object = response.json()
        except ValueError:
            return None
        return parsed

    def _says_no_data(self, payload: object) -> bool:
        message: object = payload.get("message") if is_json_object(payload) else None
        return isinstance(message, str) and message.strip().casefold() in self._no_data
