"""A stand-in for Entrio that answers as its public documentation shows.

Every answer below is an example from docs.entrio.io, so the client and what
reads it are tested against the documented shapes. Nothing here has been
checked against a tenant.
"""

import datetime as dt
from typing import Any, Dict, List, Optional, Tuple

import requests
from _testsupport import FakeResponse

from ardoq_sync.utils.security import ResponseTooLarge

BASE_URL = "https://api.entrio.io"
API_KEY = "key-for-tests"  # noqa: S105 - not a credential
TOKEN = "token-for-tests"  # noqa: S105 - not a credential

CLEAN_NAMES: List[Dict[str, Any]] = [
    {
        "originalName": "MICRO FOCUS LLC",
        "originalProductName": "LoadRunner",
        "repository": "File1",
        "entrioCompanyName": "OpenText",
        "entrioProductName": "OpenText Loadrunner by OpenText",
        "companyLevelReason": "M&A",
        "productLevelReason": "Equivalent Name",
    },
    {
        "originalName": "MICRO FOCUS LLC",
        "originalProductName": "PerformanceCenter",
        "repository": "File1",
        "entrioCompanyName": "OpenText",
        "entrioProductName": "OpenText Loadrunner by OpenText",
        "companyLevelReason": "M&A",
        "productLevelReason": "Rebranding",
    },
    {
        "originalName": "Atlassian",
        "originalProductName": "JIRA",
        "repository": "File2",
        "entrioCompanyName": "Atlassian",
        "entrioProductName": "Atlassian Jira Software by Atlassian",
        "companyLevelReason": "Correct Name",
        "productLevelReason": "Correct Name",
    },
    {
        "originalName": "Atlassian",
        "originalProductName": "Jira (SaaS)",
        "repository": "File2",
        "entrioCompanyName": "Atlassian",
        "entrioProductName": "Atlassian Jira Software by Atlassian",
        "companyLevelReason": "Correct Name",
        "productLevelReason": "Deployment Method",
    },
]

COMPANY: Dict[str, Any] = {
    "name": "Atlassian",
    "description": "A description that is never kept.",
    "hqLocation": "Sydney-Australia",
    "existInMyBank": True,
    "entrioID": "E-100",
    "url": "https://www.atlassian.com",
    "assetTypes": ["Software"],
    "engagementFields": [{"status": "Production", "country": "United States"}],
    "solutions": [
        {
            "entrioID": "S-1",
            "name": "Atlassian Jira Software by Atlassian",
            "vendorHostedIndicator": "Saas",
            "publicCloudProvider": ["AWS"],
            "versions": [{"versionName": "9.4", "releaseDate": "2022-11-15"}],
            "taxonomy": [
                {
                    "businessUnit": {"name": "A unit that is never kept"},
                    "category": {"name": "Collaboration", "cc": "C1"},
                    "bankProduct": {"name": "Work Management"},
                    "productFeature": {"name": "Issue Tracking"},
                }
            ],
            "categories": [{"name": "Project Management"}, {"name": "Issue Tracking"}],
        }
    ],
}

ALERTS: List[Dict[str, Any]] = [
    {
        "entrioId": "E-100",
        "entrioCompanyName": "Atlassian",
        "alertType": "Acquisitions",
        "alertText": "Text that is never kept.",
        "alertDate": "2026-12-10",
        "source": "Press",
        "url": "https://example.com/news",
    }
]

# The two rows of the Get Versions page, and one for the product of the tests.
VERSIONS: List[Dict[str, Any]] = [
    {
        "product": "Microsoft SQL Server by Microsoft",
        "version": "11",
        "originalEOSDate": "2017-01-10",
        "entrioDomain": "Data Management",
        "entrioReleaseDate": "2012-05-20",
        "entrioEOSDate": "2017-07-11",
        "entrioEOLDate": "2022-07-12",
        "note": 2,
    },
    {
        "product": "Microsoft SQL Server by Microsoft",
        "version": "12",
        "originalEOSDate": "2024-07-09",
        "entrioDomain": "Data Management",
        "entrioReleaseDate": "2014-06-05",
        "entrioEOSDate": "2019-07-09",
        "entrioEOLDate": "2024-07-09",
        "note": 2,
    },
    {
        "product": "OpenText Loadrunner by OpenText",
        "version": "12.6",
        "entrioDomain": "Testing",
        "entrioReleaseDate": "2018-06-01",
        "entrioEOSDate": "2023-06-30",
        "entrioEOLDate": "2025-06-30",
        "note": 7,
    },
]

CATALOGUE: List[Dict[str, Any]] = [
    {
        "website": "https://www.atlassian.com",
        "productName": "Jira",
        "entrioId": "E-100",
        "statuses": [
            {
                "status": "Production",
                "country": "United States",
                "managers": ["A Person"],
                "installTypes": ["SaaS"],
                "versions": ["9.4"],
            }
        ],
        "taxonomy": [],
    }
]


def envelope(data: Any, message: str = "OK", status: int = 200) -> FakeResponse:
    return FakeResponse(
        status_code=status,
        payload={"statusCode": status, "innerCode": 0, "message": message, "data": data},
    )


# The limits Entrio's documentation states, which the fake holds a caller to.
MAX_FILTER_VALUES = 50
MAX_ALERT_DAYS = 5
MAX_PAGE_LIMIT = 100
ALERT_DATE = "%d-%m-%Y"


def refused(message: str) -> FakeResponse:
    return envelope(None, message, 400)


class FakeEntrio(requests.Session):
    """A session that routes each request to a documented answer and records it."""

    def __init__(self) -> None:
        super().__init__()
        self.calls: List[Tuple[str, str, Dict[str, Any]]] = []
        self.clean_names: List[Dict[str, Any]] = list(CLEAN_NAMES)
        self.org_ids: Dict[str, str] = {}
        self.companies: Dict[str, Dict[str, Any]] = {"E-100": COMPANY}
        self.alerts: List[Dict[str, Any]] = list(ALERTS)
        self.catalogue: List[Dict[str, Any]] = list(CATALOGUE)
        self.versions: List[Dict[str, Any]] = list(VERSIONS)
        # The names each of the organisation's IDs was loaded under.
        self.loaded: Dict[str, Tuple[str, str]] = {}
        # Whether the whole clean-names answer is past what a session reads.
        self.whole_answer_too_large = False
        # Answers given before the routed one, such as a 401 or a failure.
        self.queued: List[FakeResponse] = []
        self.sign_ins = 0
        # Every day an alert window asked for, a day twice when two windows overlap.
        self.alert_days: List[dt.date] = []

    def paths(self) -> List[str]:
        return [path for _, path, _ in self.calls]

    def get(self, url: Any, **kwargs: Any) -> requests.Response:  # type: ignore[override]
        return self._answer("GET", str(url), kwargs)

    def post(
        self, url: Any, data: Any = None, json: Any = None, **kwargs: Any
    ) -> requests.Response:  # type: ignore[override]
        return self._answer("POST", str(url), {**kwargs, "json": json})

    def _answer(self, method: str, url: str, sent: Dict[str, Any]) -> requests.Response:
        assert url.startswith(BASE_URL + "/"), url
        assert sent.get("allow_redirects") is False
        assert sent.get("timeout")
        path = url[len(BASE_URL) + 1 :]
        self.calls.append((method, path, sent))
        headers: Dict[str, str] = sent.get("headers") or {}
        assert headers.get("x-api-key") == API_KEY
        if path == "auth/getToken":
            self.sign_ins += 1
            return FakeResponse(payload={"accessToken": TOKEN})
        assert headers.get("Authorization") == f"Bearer {TOKEN}"
        if self.queued:
            return self.queued.pop(0)
        return self._routed(path, sent)

    def _routed(self, path: str, sent: Dict[str, Any]) -> FakeResponse:
        body: Dict[str, Any] = sent.get("json") or {}
        params: Dict[str, Any] = sent.get("params") or {}
        if path == "web_api/cleanNames":
            return self._clean_names(body)
        if path == "web_api/MapIds":
            if len(body.get("orgIds", [])) > MAX_FILTER_VALUES:
                return refused("Too many IDs")
            rows = [
                {"orgId": org, "companyName": "Atlassian", "entrioId": self.org_ids[org]}
                for org in body.get("orgIds", [])
                if org in self.org_ids
            ]
            return envelope(rows) if rows else FakeResponse(status_code=204)
        if path == "web_api/companies/GetCompanyById":
            assert params.get("typeOfId") == 1
            company: Optional[Dict[str, Any]] = self.companies.get(str(params.get("id")))
            if company is None:
                return envelope(None, "No companies with this ID", 404)
            return envelope({"company": [company]})
        if path == "web_api/alerts/GetAlerts":
            start = dt.datetime.strptime(str(params["start_date"]), ALERT_DATE).date()
            end = dt.datetime.strptime(str(params["end_date"]), ALERT_DATE).date()
            # Both ends count: five days is the first, the last and three between.
            if end < start or (end - start).days + 1 > MAX_ALERT_DAYS:
                return refused("The date range is more than 5 days")
            self.alert_days.extend(
                start + dt.timedelta(days=day) for day in range((end - start).days + 1)
            )
            return envelope({"alerts": self.alerts, "total": len(self.alerts)})
        if path == "web_api/getVersions":
            return envelope(self.versions)
        if path == "web_api/getAllMyOrgCatalog":
            page, limit = int(params["page"]), int(params["limit"])
            if limit > MAX_PAGE_LIMIT:
                return refused("The limit is more than 100")
            rows = self.catalogue[(page - 1) * limit : page * limit]
            return envelope({"total": len(self.catalogue), "page": page, "vendors": rows})
        return FakeResponse(status_code=404, payload={"message": "Unknown path"})

    def _clean_names(self, body: Dict[str, Any]) -> FakeResponse:
        rows = self.clean_names
        filters = [name for name in ("originalIDs", "originalNames") if name in body]
        if len(filters) > 1:
            return refused("Send originalIDs or originalNames, not both")
        if any(len(body[name]) > MAX_FILTER_VALUES for name in filters):
            return refused("Too many values in the filter")
        if not body and self.whole_answer_too_large:
            raise ResponseTooLarge("Response body is larger than the bound.")
        if "originalIDs" in body:
            pairs = {self.loaded[org] for org in body["originalIDs"] if org in self.loaded}
            rows = [
                row for row in rows if (row["originalName"], row["originalProductName"]) in pairs
            ]
            if not rows:
                return envelope(None, "Not valid IDs/names", 404)
        if "originalNames" in body:
            wanted = set(body["originalNames"])
            rows = [row for row in rows if row["originalName"] in wanted]
            if not rows:
                return envelope(None, "Not valid IDs/names", 404)
        return envelope(rows)
