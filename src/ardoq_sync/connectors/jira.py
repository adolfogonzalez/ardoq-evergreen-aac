"""Jira Cloud projects and their epics through the Jira REST API (ADR 0034).

Projects are listed with ``GET /rest/api/3/project/search``, page after page by
``startAt``, and epics with ``GET /rest/api/3/search/jql``, page after page by the
``nextPageToken`` each answer gives. Every request carries the account's address
and API token as HTTP basic credentials and follows no redirect.

A read is whole or the source fails for the run (ADR 0016): a request that fails,
answers anything but 200, returns a body that is not the expected JSON, or needs
more pages than its bound raises ``APIError``.

The tree is the site, its projects, then each project's epics. An epic carries the
dog-tag its labels name, written as a repository topic is (``dog-tag-apm12345``),
and a project carries the keys of all its epics. Jira describes work on the
estate, not the estate: its records are related to an application by the
dog-tag and are never matched to a resource.
"""

import base64
import logging
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import requests

from ardoq_sync.config import Config
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.dog_tag import stamp_dog_tag_fields, topic_dog_tags
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.feature_flags import FF_CONNECTOR_JIRA
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.security import (
    create_session_with_retries,
    quote_path_segment,
    sanitize_for_log,
    validate_url,
)

SOURCE_NAME = "Jira"
HTTP_TIMEOUT = 30
PROJECTS_PAGE_SIZE = 50
EPICS_PAGE_SIZE = 100
# Bound each listing, and guard against a server that never says it is done.
MAX_PROJECT_PAGES = 200
MAX_EPIC_PAGES = 1000
EPIC_JQL = "issuetype = Epic ORDER BY key"
EPIC_FIELDS = "summary,status,labels,project,duedate"
MAX_LABELS = 100

DEPTH_SITE = 0
DEPTH_PROJECT = 1
DEPTH_EPIC = 2

SITE_RESOURCE_TYPE = "JiraSite"
PROJECT_RESOURCE_TYPE = "JiraProject"
EPIC_RESOURCE_TYPE = "JiraEpic"
PROJECT_ID_PREFIX = "jira-project-"
EPIC_ID_PREFIX = "jira-epic-"

# What an epic's status category key means for the work it tracks.
_OPEN_CATEGORIES = frozenset({"new", "indeterminate"})


def _text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _object(container: object, key: str) -> Dict[str, Any]:
    held: object = container.get(key) if is_json_object(container) else None
    return held if is_json_object(held) else {}


def _labels(value: object) -> List[str]:
    if not is_json_array(value):
        return []
    return sorted({label for label in (_text(item) for item in value) if label})[:MAX_LABELS]


class JiraConnector(SourceConnector):
    """Connector for the projects and epics a Jira Cloud account can read."""

    def __init__(
        self,
        session: requests.Session,
        base_url: str,
        flags: Any = None,
        settings: Optional[EngineSettings] = None,
    ) -> None:
        super().__init__(source_name=SOURCE_NAME, flags=flags, session=session, settings=settings)
        self.base_url = base_url.rstrip("/")
        self.site = urlparse(self.base_url).hostname or ""

    @classmethod
    def create(
        cls, flags: Any, session: Optional[Any] = None, settings: Optional[EngineSettings] = None
    ) -> Optional["SourceConnector"]:
        active = settings or Config.current()
        if not flags.is_enabled(FF_CONNECTOR_JIRA, default=False):
            return None
        if not active.jira_ardoq_workspace_id:
            return None
        if not (active.jira_base_url and active.jira_user_email and active.jira_api_token):
            logging.getLogger(f"{__name__}.JiraConnector").warning(
                "JIRA_BASE_URL, JIRA_USER_EMAIL or JIRA_API_TOKEN is not configured - skipping."
            )
            return None
        base_url = validate_url(active.jira_base_url, "JIRA_BASE_URL", allow_query=False)
        credentials = f"{active.jira_user_email}:{active.jira_api_token}".encode("utf-8")
        http_session = session or create_session_with_retries()
        http_session.headers.update(
            {
                "Authorization": "Basic " + base64.b64encode(credentials).decode("ascii"),
                "Accept": "application/json",
            }
        )
        return cls(http_session, base_url, flags=flags, settings=settings)

    def get_ardoq_workspace_id(self) -> str:
        # Never empty: create() builds no connector without it.
        return self.settings.jira_ardoq_workspace_id or ""

    # --- Reading -----------------------------------------------------------

    def _get(self, path: str, params: Dict[str, Any], what: str) -> Dict[str, Any]:
        """The JSON object of a 200 answer; anything else fails the source."""
        try:
            response = self.session.get(
                f"{self.base_url}{path}",
                params=params,
                timeout=HTTP_TIMEOUT,
                allow_redirects=False,
            )
        except requests.RequestException as e:
            self._log.error("Jira %s failed: %s", what, sanitize_for_log(e))
            raise APIError(f"Jira {what} failed: {sanitize_for_log(e)}") from e
        if response.status_code != 200:
            self._log.error("Jira %s answered status %s.", what, response.status_code)
            raise APIError(f"Jira {what} failed: status {response.status_code}.")
        try:
            payload: object = response.json()
        except ValueError as e:
            self._log.error("Jira %s is not JSON: %s", what, sanitize_for_log(e))
            raise APIError(f"Jira returned malformed {what}.") from e
        if not is_json_object(payload):
            raise APIError(f"Jira returned malformed {what}.")
        return payload

    def _rows(self, payload: Dict[str, Any], key: str, what: str) -> List[Dict[str, Any]]:
        rows: object = payload.get(key)
        if not is_json_array(rows) or not all(is_json_object(row) for row in rows):
            raise APIError(f"Jira returned malformed {what}.")
        return [row for row in rows if is_json_object(row)]

    def read_projects(self) -> List[Dict[str, Any]]:
        projects: List[Dict[str, Any]] = []
        for page in range(MAX_PROJECT_PAGES):
            payload = self._get(
                "/rest/api/3/project/search",
                {
                    "startAt": page * PROJECTS_PAGE_SIZE,
                    "maxResults": PROJECTS_PAGE_SIZE,
                    "orderBy": "key",
                    "expand": "lead,description",
                },
                "project listing",
            )
            rows = self._rows(payload, "values", "project listing")
            projects.extend(rows)
            if payload.get("isLast") is True or not rows:
                return projects
        raise APIError(f"Jira project listing needs more than {MAX_PROJECT_PAGES} pages.")

    def read_epics(self) -> List[Dict[str, Any]]:
        epics: List[Dict[str, Any]] = []
        token: Optional[str] = None
        for _ in range(MAX_EPIC_PAGES):
            params: Dict[str, Any] = {
                "jql": EPIC_JQL,
                "fields": EPIC_FIELDS,
                "maxResults": EPICS_PAGE_SIZE,
            }
            if token:
                params["nextPageToken"] = token
            payload = self._get("/rest/api/3/search/jql", params, "epic search")
            epics.extend(self._rows(payload, "issues", "epic search"))
            token = _text(payload.get("nextPageToken")) or None
            if token is None:
                return epics
        raise APIError(f"Jira epic search needs more than {MAX_EPIC_PAGES} pages.")

    def fetch_data(self) -> List[Dict[str, Any]]:
        """Jira is synced as a model tree; the flat catalog path is unused."""
        return []

    # --- The tree ----------------------------------------------------------

    def _project_node(
        self, project: Dict[str, Any], site_id: str, epics: List[Dict[str, Any]]
    ) -> ResourceNode:
        key = _text(project.get("key"))
        lead = _object(project, "lead")
        extra: Dict[str, Any] = {
            "project_key": key,
            "project_type": _text(project.get("projectTypeKey")),
            "url": f"{self.base_url}/browse/{quote_path_segment(key)}",
            "epic_count": len(epics),
            "open_epic_count": sum(
                1 for epic in epics if _status_category(epic) in _OPEN_CATEGORIES
            ),
        }
        category = _text(_object(project, "projectCategory").get("name"))
        if category:
            extra["project_category"] = category
        lead_name = _text(lead.get("displayName"))
        if lead_name:
            extra["lead_name"] = lead_name
        # Jira gives a lead's address only where the account's privacy allows it.
        lead_email = _text(lead.get("emailAddress"))
        if lead_email:
            extra["owner_email"] = lead_email
        if project.get("archived") is True:
            extra["archived"] = True
        labels = sorted({label for epic in epics for label in _labels(_fields(epic).get("labels"))})
        stamp_dog_tag_fields(extra, {"dog-tag": topic_dog_tags(labels)})
        return ResourceNode(
            id=f"{PROJECT_ID_PREFIX}{self.site}-{key}",
            name=_text(project.get("name")) or key,
            depth=DEPTH_PROJECT,
            source=self.source_name,
            parent_id=site_id,
            description=_text(project.get("description")),
            resource_type=PROJECT_RESOURCE_TYPE,
            extra_fields=extra,
        )

    def _epic_node(self, epic: Dict[str, Any], project_id: str) -> ResourceNode:
        key = _text(epic.get("key"))
        fields = _fields(epic)
        labels = _labels(fields.get("labels"))
        extra: Dict[str, Any] = {
            "issue_key": key,
            "status": _text(_object(fields, "status").get("name")),
            "status_category": _status_category(epic),
            "jira_labels": labels,
            "url": f"{self.base_url}/browse/{quote_path_segment(key)}",
        }
        due = _text(fields.get("duedate"))
        if due:
            extra["due_date"] = due
        stamp_dog_tag_fields(extra, {"dog-tag": topic_dog_tags(labels)})
        return ResourceNode(
            id=f"{EPIC_ID_PREFIX}{self.site}-{key}",
            name=_text(fields.get("summary")) or key,
            depth=DEPTH_EPIC,
            source=self.source_name,
            parent_id=project_id,
            description=f"Jira epic {key}",
            resource_type=EPIC_RESOURCE_TYPE,
            extra_fields=extra,
        )

    def fetch_resource_tree(self) -> List[ResourceNode]:
        projects = self.read_projects()
        by_project: Dict[str, List[Dict[str, Any]]] = {}
        for epic in self.read_epics():
            if not _text(epic.get("key")):
                raise APIError("Jira returned an epic without a key.")
            project_key = _text(_object(_fields(epic), "project").get("key"))
            by_project.setdefault(project_key, []).append(epic)
        site_id = f"jira-site-{self.site}"
        nodes = [
            ResourceNode(
                id=site_id,
                name=self.site,
                depth=DEPTH_SITE,
                source=self.source_name,
                description="Jira Cloud site",
                resource_type=SITE_RESOURCE_TYPE,
                extra_fields={"url": self.base_url},
            )
        ]
        seen: Dict[str, str] = {}
        for project in sorted(projects, key=lambda item: _text(item.get("key"))):
            key = _text(project.get("key"))
            if not key:
                raise APIError("Jira returned a project without a key.")
            if key in seen:
                continue
            epics = sorted(by_project.get(key, []), key=lambda item: _text(item.get("key")))
            node = self._project_node(project, site_id, epics)
            seen[key] = node.id
            nodes.append(node)
            listed: Dict[str, None] = {}
            for epic in epics:
                epic_key = _text(epic.get("key"))
                if epic_key not in listed:
                    listed[epic_key] = None
                    nodes.append(self._epic_node(epic, node.id))
        # An epic of a project the listing did not give, such as one created between
        # the two reads, has no parent to hang under; the next run places it.
        unplaced = sum(len(epics) for key, epics in by_project.items() if key not in seen)
        if unplaced:
            self._log.warning("Jira: %d epics belong to no listed project.", unplaced)
        self._log.info(
            "Jira: read %d projects and %d epics.", len(seen), len(nodes) - 1 - len(seen)
        )
        return nodes


def _fields(issue: Dict[str, Any]) -> Dict[str, Any]:
    return _object(issue, "fields")


def _status_category(issue: Dict[str, Any]) -> str:
    return _text(_object(_object(_fields(issue), "status"), "statusCategory").get("key"))
