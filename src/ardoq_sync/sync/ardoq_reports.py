"""Reads Ardoq reports through REST API v2 (ADR 0031).

Three documented requests, all GET:

- ``GET /api/v2/reports``, optionally ``?name=``: the report definitions;
- ``GET /api/v2/reports/{id}``: one definition;
- ``GET /api/v2/reports/{id}/run/objects?keyFormat=key``: a report's rows, keyed
  by column key so a renamed column label does not change them.

A list or a run names its next page in ``_links.next.href``. It is followed only
on the environment's own host and up to ``MAX_REPORT_PAGES`` pages, and no page is
requested once the caller's ``stop_reason`` gives a reason. A page that is not a
200 of the documented shape, or a read stopped part way, fails the whole read with
``ArdoqReportError``: some of the reports, or some of a report's rows, would make
a present report look missing or a full one look short. Nothing here writes to
Ardoq.

The readiness check needs the list alone: it judges whether each expected report
exists, never what one returns. Reading a definition and running a report
complete the documented reads for a caller that needs a report's rows.

The endpoints and their shapes are as Ardoq's developer guide gave them on
2026-12-05; ``tests/test_contract_ardoq.py`` checks all three against a tenant.
"""

import logging
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Mapping, Optional, Protocol, Tuple
from urllib.parse import parse_qsl, urljoin, urlsplit

import requests

from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.security import is_same_host, quote_path_segment

REPORTS_PATH = "/api/v2/reports"
# Keeps a run's row keys stable when a column is relabelled.
KEY_FORMAT = "key"
MAX_REPORT_PAGES = 200
MAX_REPORT_NAME_LENGTH = 255
REPORT_TIMEOUT_SECONDS = 30


class ArdoqReportError(APIError):
    """A report list, definition or run could not be read whole."""


class ReportTransport(Protocol):
    """What the reader needs of an environment's Ardoq client: where it is, how it
    authenticates and the session, with its retries, that it sends through."""

    @property
    def base_url(self) -> str: ...

    @property
    def headers(self) -> Dict[str, str]: ...

    @property
    def session(self) -> requests.Session: ...


@dataclass(frozen=True)
class ReportRun:
    """A report's columns, each with its ``key`` and ``label``, and every row."""

    columns: Tuple[Dict[str, Any], ...] = ()
    rows: List[Dict[str, Any]] = field(default_factory=list[Dict[str, Any]])


def _never_stop() -> str:
    return ""


class ArdoqReports:
    """Lists, reads and runs the reports of one Ardoq environment."""

    def __init__(
        self, transport: ReportTransport, stop_reason: Callable[[], str] = _never_stop
    ) -> None:
        """``stop_reason`` is asked before each page; a reason it gives, such as a
        passed deadline, ends the read with ``ArdoqReportError``."""
        self._transport = transport
        self._stop_reason = stop_reason
        self._log = logging.getLogger(f"{__name__}.ArdoqReports")

    def _url(self, *segments: str) -> str:
        return self._transport.base_url.rstrip("/") + "/".join((REPORTS_PATH, *segments))

    def _page(self, url: str, params: Optional[Mapping[str, str]], what: str) -> Dict[str, Any]:
        response: Optional[requests.Response] = None
        try:
            response = self._transport.session.get(
                url,
                headers=self._transport.headers,
                params=dict(params) if params else None,
                timeout=REPORT_TIMEOUT_SECONDS,
                allow_redirects=False,
            )
            status = response.status_code
            data: object = response.json() if status == 200 else None
        except requests.RequestException as error:
            # Only the type is logged: the exception's text may quote what was sent.
            self._log.error("Could not read %s (%s).", what, type(error).__name__)
            raise ArdoqReportError(f"Ardoq {what} could not be read.") from error
        except ValueError as error:
            raise ArdoqReportError(f"Ardoq {what} answered a body that is not JSON.") from error
        if status != 200:
            self._log.error("Reading %s answered status %s.", what, status)
            raise ArdoqReportError(f"Ardoq {what} answered status {status}.")
        if not is_json_object(data):
            raise ArdoqReportError(f"Ardoq {what} answered a body that is not an object.")
        return data

    def _next_url(self, data: Mapping[str, Any], what: str) -> Optional[str]:
        links: object = data.get("_links")
        link: object = links.get("next") if is_json_object(links) else None
        href: object = link.get("href") if is_json_object(link) else link
        if not isinstance(href, str) or not href:
            return None
        try:
            url = urljoin(f"{self._transport.base_url.rstrip('/')}/", href)
        except ValueError as error:
            # A link such as https://[bad is no URL: the list is refused, not cut short.
            self._log.error("Refusing a next link of %s that is not a URL.", what)
            raise ArdoqReportError(
                f"Ardoq {what} answered a next link that is not a URL."
            ) from error
        if not is_same_host(self._transport.base_url, url):
            self._log.error("Refusing to follow the pagination of %s to another host.", what)
            raise ArdoqReportError(f"Ardoq {what} pagination links to another host.")
        return url

    def _pages(
        self, url: str, params: Optional[Mapping[str, str]], what: str
    ) -> List[Dict[str, Any]]:
        """Every page of a list or a run, each checked to hold a ``values`` list of
        objects. Each request carries ``params``: a next link keeps a value it gives
        and gains one it leaves out, so a run's later rows keep their column keys."""
        pages: List[Dict[str, Any]] = []
        seen = {url}
        next_url: Optional[str] = url
        for _ in range(MAX_REPORT_PAGES):
            if next_url is None:
                return pages
            stopped = self._stop_reason()
            if stopped:
                raise ArdoqReportError(f"Ardoq {what} was not read whole: {stopped}.")
            data = self._page(next_url, _params_missing_from(next_url, params), what)
            values: object = data.get("values")
            if not is_json_array(values) or not all(is_json_object(value) for value in values):
                raise ArdoqReportError(f"Ardoq {what} answered no list of objects in 'values'.")
            pages.append(data)
            next_url = self._next_url(data, what)
            if next_url in seen:
                raise ArdoqReportError(f"Ardoq {what} pagination does not advance.")
            if next_url is not None:
                seen.add(next_url)
        if next_url is None:
            return pages
        self._log.error("Reached the %d page limit reading %s.", MAX_REPORT_PAGES, what)
        raise ArdoqReportError(
            f"Pagination limit ({MAX_REPORT_PAGES} pages) reached reading Ardoq {what}; "
            "refusing to return part of it."
        )

    def list_reports(self, name: Optional[str] = None) -> List[Dict[str, Any]]:
        """Every report definition, or those Ardoq returns for ``name``."""
        params: Optional[Dict[str, str]] = None
        if name is not None:
            if not name.strip() or len(name) > MAX_REPORT_NAME_LENGTH:
                raise ArdoqReportError("A report name must be 1-255 characters.")
            params = {"name": name}
        pages = self._pages(self._url(), params, "report list")
        return [report for page in pages for report in page["values"]]

    def get_report(self, report_id: str) -> Dict[str, Any]:
        """One report definition: its ``_id``, ``name`` and ``columns``."""
        segment = _report_segment(report_id)
        data = self._page(self._url(segment), None, "report definition")
        if not isinstance(data.get("name"), str):
            raise ArdoqReportError("Ardoq report definition answered no name.")
        return data

    def run_report(self, report_id: str) -> ReportRun:
        """The report's columns and every row, each row keyed by column key."""
        segment = _report_segment(report_id)
        url = self._url(segment, "run", "objects")
        pages = self._pages(url, {"keyFormat": KEY_FORMAT}, "report run")
        meta: object = pages[0].get("_meta") if pages else None
        columns: object = meta.get("columns") if is_json_object(meta) else None
        kept = (
            tuple(column for column in columns if is_json_object(column))
            if is_json_array(columns)
            else ()
        )
        return ReportRun(kept, [row for page in pages for row in page["values"]])


def _params_missing_from(url: str, params: Optional[Mapping[str, str]]) -> Optional[Dict[str, str]]:
    """The entries of ``params`` that ``url``'s query does not name."""
    if not params:
        return None
    named = {key for key, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)}
    missing = {key: value for key, value in params.items() if key not in named}
    return missing or None


def _report_segment(report_id: object) -> str:
    """``report_id`` as one path segment. A report ID is one Ardoq returned or an
    operator configured; neither may add a segment or a query to the path."""
    if not isinstance(report_id, str) or not report_id.strip() or len(report_id) > 256:
        raise ArdoqReportError("A report ID must be 1-256 characters.")
    if any(ch in report_id for ch in "/\\?#%") or any(ch.isspace() for ch in report_id):
        raise ArdoqReportError("A report ID is not a safe path segment.")
    try:
        return quote_path_segment(report_id, "Ardoq report ID")
    except APIError as error:
        raise ArdoqReportError("A report ID is not a safe path segment.") from error
