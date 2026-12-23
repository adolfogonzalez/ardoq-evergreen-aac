"""Read-only, paged listings of Microsoft Graph and Azure Resource Manager
(ADR 0047).

The Entra ID, Azure, Azure Migrate and VMware connectors and the reader of
Azure messaging all page through Microsoft listings with it; it belongs to none
of them, and imports nothing of the package but its utilities.

A Microsoft listing names its next page by a whole URL (``@odata.nextLink``, or
``nextLink`` on Resource Manager). The reader follows it only on the host it was
given, and only under the path its caller keeps it within when it names one,
never follows a redirect, and bounds the pages and the records it reads.
A listing either comes back whole or fails; an optional listing may instead come
back as None when the tenant's licence or the identity's consent does not cover
it, which the caller reports as "Not reported".
"""

import logging
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set
from urllib.parse import urlsplit

import requests

from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.security import sanitize_for_log, send_repeated

HTTP_TIMEOUT = 60
MAX_PAGES = 2000
MAX_RECORDS = 500_000
# What a tenant answers when a listing is outside its licence (403), the identity
# has no consent for it (403), or the service does not offer it there (400, 404).
NOT_OFFERED = frozenset({400, 403, 404})
NEXT_LINK_KEYS = ("@odata.nextLink", "nextLink")

TokenProvider = Callable[[], str]


class SignInError(APIError):
    """The identity could not get a token for the host a listing is read from."""


class PagedReader:
    """Lists ``value`` arrays from one host, page by page, as one bearer identity."""

    def __init__(
        self,
        session: requests.Session,
        base_url: str,
        token: TokenProvider,
        log: logging.Logger,
        source: str = "EntraID",
        required: bool = True,
        private_addresses: bool = False,
    ) -> None:
        """``required`` is whether the source cannot do without this host. A host
        that is not required reports "not offered" also when it refuses the
        identity itself (401), and its failed sign-in is a warning the caller may
        take as "not reported".

        ``private_addresses`` says the addresses read hold an identifier that
        must reach no log line, as Resource Manager's hold a subscription ID. A
        failure is then logged and raised by its kind alone, with no cause
        chained to it, since a request exception's text holds the address; and a
        ``GET`` is repeated here, on a session that must be built with
        ``retries=0``, since urllib3 names the address before each retry of its
        own."""
        self._session = session
        self._base_url = base_url.rstrip("/")
        self._token = token
        self._log = log
        self._source = source
        self._required = required
        self._private = private_addresses
        self._not_offered = NOT_OFFERED if required else NOT_OFFERED | {401}
        # The path every next page must stay under, or nothing for any path.
        self._within = ""

    def keep_next_pages_within(self, path: str) -> None:
        """Has every next page a listing names refused unless its path is under
        ``path``, whatever the case of its letters. The host alone does not
        bound what the identity's token is sent to read: Resource Manager serves
        every subscription from one."""
        self._within = path.lower()

    def _bearer(self, what: str) -> str:
        try:
            token = self._token()
        except Exception as e:
            said = type(e).__name__ if self._private else sanitize_for_log(e)
            self._failed("%s could not sign in to list %s: %s", self._source, what, said)
            failure = SignInError(f"{self._source} could not sign in to list {what}.")
            if self._private:
                # The identity's own failure may name the tenant it signed in to.
                raise failure from None
            raise failure from e
        if not token:
            # A credential that answers with no token has not signed in either.
            self._failed("%s was given no token to list %s.", self._source, what)
            raise SignInError(f"{self._source} could not sign in to list {what}.")
        return token

    def _failed(self, message: str, *arguments: object) -> None:
        """A failed sign-in is an error on a host the source cannot do without,
        and a warning on one whose records are then "not reported"."""
        log = self._log.error if self._required else self._log.warning
        log(message, *arguments)

    def _refused(self, message: str, *arguments: object) -> None:
        """A failed request is logged here on a required host. On another the
        caller, which decides what the failure means, says so once."""
        if self._required:
            self._log.error(message, *arguments)

    def _send(
        self,
        method: str,
        url: str,
        what: str,
        params: Optional[Mapping[str, str]],
        body: Optional[Dict[str, Any]],
    ) -> requests.Response:

        def send() -> requests.Response:
            return self._session.request(
                method,
                url,
                params=dict(params) if params else None,
                json=body,
                headers={"Authorization": f"Bearer {self._bearer(what)}"},
                timeout=HTTP_TIMEOUT,
                allow_redirects=False,
            )

        try:
            return send_repeated(send) if self._private and method == "GET" else send()
        except requests.RequestException as e:
            said = type(e).__name__ if self._private else sanitize_for_log(e)
            self._refused("%s %s listing failed: %s", self._source, what, said)
            failure = APIError(f"{self._source} {what} listing failed: {said}")
            if self._private:
                raise failure from None
            raise failure from e

    def _payload(self, response: requests.Response, what: str) -> Dict[str, Any]:
        if response.status_code != 200:
            self._refused(
                "%s %s listing answered status %s.", self._source, what, response.status_code
            )
            raise APIError(f"{self._source} {what} listing failed: status {response.status_code}.")
        try:
            payload: object = response.json()
        except ValueError as e:
            raise APIError(f"{self._source} returned a malformed {what} listing.") from e
        if not is_json_object(payload):
            raise APIError(f"{self._source} returned a malformed {what} listing.")
        return payload

    def _rows(self, payload: Mapping[str, Any], key: str, what: str) -> List[Dict[str, Any]]:
        rows: object = payload.get(key)
        if not is_json_array(rows) or not all(is_json_object(row) for row in rows):
            raise APIError(f"{self._source} returned a malformed {what} listing.")
        return [row for row in rows if is_json_object(row)]

    def _next(self, payload: Mapping[str, Any], seen: Set[str], what: str) -> Optional[str]:
        """The next page's URL, refused when it leaves the host or repeats."""
        link: object = next((payload[key] for key in NEXT_LINK_KEYS if payload.get(key)), None)
        if link is None:
            return None
        if not isinstance(link, str) or not link.startswith(f"{self._base_url}/"):
            raise APIError(f"{self._source} {what} listing names a next page on another host.")
        if self._within and not self._is_within(link):
            raise APIError(f"{self._source} {what} listing names a next page outside its scope.")
        if link in seen:
            raise APIError(f"{self._source} {what} listing names the same page twice.")
        seen.add(link)
        return link

    def _is_within(self, link: str) -> bool:
        """Whether ``link`` is read under the path next pages are kept within. A
        path with an escape, a backslash or a segment that begins with a dot is
        not: what is sent may not be the path that was checked."""
        path = urlsplit(link).path.lower()
        if "%" in path or "\\" in path or "/." in path or "//" in path:
            return False
        return path.startswith(self._within)

    def _listing(
        self, path: str, params: Optional[Mapping[str, str]], what: str, optional: bool
    ) -> Optional[List[Dict[str, Any]]]:
        records: List[Dict[str, Any]] = []
        seen: Set[str] = set()
        url = f"{self._base_url}{path}"
        for page in range(MAX_PAGES):
            # The first page takes the parameters; a next link carries its own.
            response = self._send("GET", url, what, params if page == 0 else None, None)
            if optional and page == 0 and response.status_code in self._not_offered:
                self._log.warning(
                    "%s does not report %s to this identity (status %s).",
                    self._source,
                    what,
                    response.status_code,
                )
                return None
            payload = self._payload(response, what)
            records.extend(self._rows(payload, "value", what))
            if len(records) > MAX_RECORDS:
                raise APIError(f"{self._source} holds more than {MAX_RECORDS} {what}.")
            following = self._next(payload, seen, what)
            if following is None:
                return records
            url = following
        raise APIError(f"{self._source} {what} listing needs more than {MAX_PAGES} pages.")

    def listing(
        self, path: str, what: str, params: Optional[Mapping[str, str]] = None
    ) -> List[Dict[str, Any]]:
        """Every record of the listing at ``path``; anything short of that fails."""
        records = self._listing(path, params, what, optional=False)
        return records if records is not None else []

    def optional_listing(
        self, path: str, what: str, params: Optional[Mapping[str, str]] = None
    ) -> Optional[List[Dict[str, Any]]]:
        """Every record of the listing, or None when the tenant does not offer it."""
        return self._listing(path, params, what, optional=True)

    def query(
        self, path: str, what: str, query: str, management_groups: Sequence[str] = ()
    ) -> Optional[List[Dict[str, Any]]]:
        """Every row of a Resource Graph ``query`` posted to ``path``, paged by skip
        token, or None when the identity may not run it. An answer that says it
        was cut short and names no next page fails: Resource Graph gives no skip
        token to a query it cannot page, and part of an answer is not the answer.
        ``management_groups`` scopes the query to those groups and all beneath."""
        records: List[Dict[str, Any]] = []
        skip_token: Optional[str] = None
        for page in range(MAX_PAGES):
            options: Dict[str, Any] = {"resultFormat": "objectArray", "$top": 1000}
            if skip_token:
                options["$skipToken"] = skip_token
            body: Dict[str, Any] = {"query": query, "options": options}
            if management_groups:
                body["managementGroups"] = list(management_groups)
            response = self._send("POST", f"{self._base_url}{path}", what, None, body)
            if page == 0 and response.status_code in self._not_offered:
                self._log.warning(
                    "%s does not report %s to this identity (status %s).",
                    self._source,
                    what,
                    response.status_code,
                )
                return None
            payload = self._payload(response, what)
            records.extend(self._rows(payload, "data", what))
            if len(records) > MAX_RECORDS:
                raise APIError(f"{self._source} holds more than {MAX_RECORDS} {what}.")
            token: object = payload.get("$skipToken")
            if not token:
                truncated: object = payload.get("resultTruncated")
                if truncated is True or str(truncated).lower() == "true":
                    raise APIError(f"{self._source} {what} query was cut short with no next page.")
                return records
            if not isinstance(token, str) or token == skip_token:
                raise APIError(f"{self._source} {what} query names the same page twice.")
            skip_token = token
        raise APIError(f"{self._source} {what} query needs more than {MAX_PAGES} pages.")
