import base64
import binascii
import concurrent.futures
import dataclasses
import json
import logging
import re
from typing import Any, Dict, FrozenSet, List, Optional, Set, Tuple
from urllib.parse import urlparse

import requests

from ardoq_sync.application_build.libraries import (
    NOT_AVAILABLE,
    DependencyReading,
    fields_of,
)
from ardoq_sync.architecture.technology import is_cve_id
from ardoq_sync.config import Config
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.github_dependencies import DependencyReader, Repository, api_session
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.read_surface import MAX_PAYLOAD_BYTES
from ardoq_sync.utils.dog_tag import stamp_dog_tag_fields, topic_dog_tags
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.flag_keys import (
    FF_CONNECTOR_GITHUB,
    FF_FEATURE_GITHUB_DEPENDABOT_ALERTS,
    FF_FEATURE_GITHUB_DEPENDENCY_REPORTS,
)
from ardoq_sync.utils.json_types import EMPTY_OBJECT, is_json_array, is_json_object
from ardoq_sync.utils.security import (
    PerThreadSession,
    PostRetry,
    create_session_with_retries,
    is_same_host,
    sanitize_for_log,
    validate_id,
)

GITHUB_API_BASE_URL = "https://api.github.com"
HTTP_TIMEOUT_SHORT = 10
REPOS_PAGE_SIZE = 100
# Bounds the repo listing for very large organisations and guards against a
# server that keeps returning a full page regardless of `page`.
MAX_REPO_PAGES = 100
ALERTS_PAGE_SIZE = 100
MAX_ALERT_PAGES = 100
MAX_CONTRIBUTOR_PAGES = 10
MAX_REPO_WORKERS = 8
# Matches the manifest contract's knownVulnerabilities cap.
MAX_CVES_PER_REPO = 200
# What the libraries of a run may take in all, as JSON. A record that is larger
# than MAX_PAYLOAD_BYTES is set aside whole, so a repository's libraries get what
# the rest of its record leaves, less a margin for what the sync adds to it.
MAX_LIBRARY_BYTES = 64 * 1024 * 1024
RECORD_MARGIN_BYTES = 8 * 1024
# An "owner/name" repository name, as it goes into a contents URL.
_REPO_FULL_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def _is_valid_full_name(full_name: str) -> bool:
    """Whether ``full_name`` is an "owner/name" that cannot leave the repository's
    path: no other characters, and neither part a "." or ".." segment."""
    if not _REPO_FULL_NAME_RE.fullmatch(full_name):
        return False
    return all(part not in (".", "..") and ".." not in part for part in full_name.split("/"))


_SEVERITY_ORDER = ("low", "medium", "high", "critical")
# The fields a repository carries only when the alerts were read.
ALERT_FIELDS = ("dependabot_open_alerts", "dependabot_highest_severity")
# Primary languages of repositories that may hold a package.json. Reading it from
# any other repository is a request that almost always returns 404. No language
# means GitHub could not tell, so the file is read.
PACKAGE_JSON_LANGUAGES = frozenset({"JavaScript", "TypeScript", "Vue", "Svelte", "HTML", "CSS"})

DEPTH_ORG = 0
DEPTH_REPO = 1
DEPTH_USER = 2
DEPTH_TECH = 3


REPOSITORY_RESOURCE_TYPE = "GitHubRepository"
SOURCE_NAME = "GitHub"


def repository_node(full_name: str, name: str) -> ResourceNode:
    """The identity a repository is pushed with: its node id, name, depth and type."""
    return ResourceNode(
        id=f"github-repo-{full_name}",
        name=name,
        depth=DEPTH_REPO,
        source=SOURCE_NAME,
        resource_type=REPOSITORY_RESOURCE_TYPE,
    )


class GitHubConnector(SourceConnector):
    """
    Extracts architectural metadata from the GitHub REST API.
    Maps Organization -> Repository -> contributors, languages and dependencies.
    """

    def __init__(
        self,
        session: requests.Session,
        org_name: str,
        flags: Any = None,
        settings: Optional[EngineSettings] = None,
    ) -> None:
        super().__init__(source_name=SOURCE_NAME, flags=flags, session=session, settings=settings)
        self.org_name = org_name
        self.base_url = GITHUB_API_BASE_URL
        self._alerts_available = False
        self._alerts_wanted = False
        # The connector's session is the calling thread's; each pooled worker reads
        # through one configured like it (TLS, proxy, headers), never through it.
        self._sessions = PerThreadSession(session, PostRetry.NEVER)
        self.dependency_reader = DependencyReader(self.base_url, lambda: api_session(session))

    def _http_session(self) -> Any:
        return self._sessions.get()

    def _close_worker_sessions(self) -> None:
        self._sessions.close()

    @classmethod
    def create(
        cls, flags: Any, session: Optional[Any] = None, settings: Optional[EngineSettings] = None
    ) -> Optional["SourceConnector"]:
        active = settings or Config.current()
        log = logging.getLogger(f"{__name__}.GitHubConnector")
        if not flags.is_enabled(FF_CONNECTOR_GITHUB, default=False):
            return None
        if not active.github_ardoq_workspace_id:
            return None
        if not active.github_org_name or not active.github_api_token:
            log.warning("GITHUB_ORG_NAME or GITHUB_API_TOKEN is not configured - skipping.")
            return None

        org_name = validate_id(active.github_org_name, "GitHub organisation")
        http_session = session or create_session_with_retries()
        http_session.headers.update(
            {
                "Authorization": f"Bearer {active.github_api_token}",
                "Accept": "application/vnd.github.v3+json",
            }
        )
        return cls(http_session, org_name, flags=flags, settings=settings)

    def get_ardoq_workspace_id(self) -> str:
        # Never empty: create() builds no connector without it.
        return self.settings.github_ardoq_workspace_id or ""

    def fetch_data(self) -> List[Dict[str, Any]]:
        """GitHub is synced as a model tree; the flat catalog path is unused."""
        return []

    def _fetch_repositories(self) -> List[Dict[str, Any]]:
        url = f"{self.base_url}/orgs/{self.org_name}/repos"
        repos: List[Dict[str, Any]] = []

        for page in range(1, MAX_REPO_PAGES + 1):
            try:
                resp = self.session.get(
                    url,
                    params={"per_page": REPOS_PAGE_SIZE, "page": page},
                    timeout=HTTP_TIMEOUT_SHORT,
                )
                resp.raise_for_status()
                chunk = resp.json()
            except (requests.RequestException, ValueError) as e:
                # The pages before it are not the whole organisation.
                self._log.error(
                    "GitHub repo fetch failed on page %d: %s",
                    page,
                    sanitize_for_log(e),
                )
                raise APIError(
                    f"GitHub repo fetch failed on page {page}: {sanitize_for_log(e)}"
                ) from e

            if not is_json_array(chunk):
                raise APIError(f"GitHub returned a malformed repository page {page}.")
            if not chunk:
                break
            repos.extend(chunk)
            if len(chunk) < REPOS_PAGE_SIZE:
                break
        else:
            raise APIError(f"GitHub repo fetch failed: more than {MAX_REPO_PAGES} pages.")

        self._log.info("Discovered %d repositories.", len(repos))
        return repos

    def _fetch_open_alerts(self) -> Dict[str, List[Dict[str, Any]]]:
        """Open Dependabot alerts grouped by repository full name, all or none.

        Needs the "Dependabot alerts: read" permission (fine-grained token) or the
        security_events scope. Without it, or when the alerts cannot all be read,
        the sync continues with no alerts: some of them would understate every
        repository's count.
        """
        url: Optional[str] = f"{self.base_url}/orgs/{self.org_name}/dependabot/alerts"
        params: Optional[Dict[str, Any]] = {"state": "open", "per_page": ALERTS_PAGE_SIZE}
        by_repo: Dict[str, List[Dict[str, Any]]] = {}
        self._alerts_available = False

        for _ in range(MAX_ALERT_PAGES):
            if not url:
                break
            try:
                resp = self.session.get(url, params=params, timeout=HTTP_TIMEOUT_SHORT)
                if resp.status_code in (403, 404):
                    self._log.warning(
                        "Dependabot alerts unavailable (status %s): the token lacks alert "
                        "read access or alerts are disabled. Continuing without them.",
                        resp.status_code,
                    )
                    return {}
                resp.raise_for_status()
                page = resp.json()
            except (requests.RequestException, ValueError) as e:
                self._log.error(
                    "Dependabot alert fetch failed; continuing without alerts: %s",
                    sanitize_for_log(e),
                )
                return {}
            if not is_json_array(page):
                self._log.error(
                    "Dependabot returned a malformed alert page; continuing without alerts."
                )
                return {}
            for alert in page:
                if not is_json_object(alert):
                    continue
                full_name = (alert.get("repository") or EMPTY_OBJECT).get("full_name")
                if isinstance(full_name, str):
                    by_repo.setdefault(full_name, []).append(alert)
            # The next URL carries the cursor and the original query.
            link = (resp.links.get("next") or EMPTY_OBJECT).get("url")
            next_url = link if isinstance(link, str) and link else None
            if next_url and not is_same_host(self.base_url, next_url):
                self._log.error(
                    "Refusing to follow Dependabot pagination to another host; "
                    "continuing without alerts."
                )
                return {}
            url, params = next_url, None
        else:
            if url:
                self._log.error(
                    "More than %d pages of Dependabot alerts; continuing without alerts.",
                    MAX_ALERT_PAGES,
                )
                return {}

        self._alerts_available = True
        self._log.info("Fetched open Dependabot alerts for %d repositories.", len(by_repo))
        return by_repo

    @staticmethod
    def _alert_summary(alerts: List[Dict[str, Any]]) -> Dict[str, Any]:
        """CVE IDs for threat-intel enrichment, plus count and highest severity fields.
        The highest severity is empty when no alert is open, and left out when an
        open alert has a severity this code does not know: the highest of the rest
        would understate it."""
        cves: List[str] = []
        highest = -1
        recognised = True
        for alert in alerts:
            advisory: Dict[str, Any] = alert.get("security_advisory") or {}
            cve_id = advisory.get("cve_id")
            if (
                isinstance(cve_id, str)
                and is_cve_id(cve_id)
                and cve_id not in cves
                and len(cves) < MAX_CVES_PER_REPO
            ):
                cves.append(cve_id)
            severity = (alert.get("security_vulnerability") or EMPTY_OBJECT).get("severity")
            known = severity.strip().lower() if isinstance(severity, str) else ""
            if known in _SEVERITY_ORDER:
                highest = max(highest, _SEVERITY_ORDER.index(known))
            else:
                recognised = False
        fields: Dict[str, Any] = {"dependabot_open_alerts": len(alerts)}
        if recognised:
            fields["dependabot_highest_severity"] = _SEVERITY_ORDER[highest] if highest >= 0 else ""
        return {"cves": cves, "fields": fields}

    def _fetch_contributor_nodes(self, repo: Dict[str, Any], repo_id: str) -> List[ResourceNode]:
        """The repository's contributors, or none for an empty repository (204) or one
        that is gone (404). Any other failure raises: the repository's contributors
        and their links would otherwise read as removed."""
        contrib_url = repo.get("contributors_url")
        if not contrib_url:
            return []
        if not is_same_host(self.base_url, contrib_url):
            # The session carries the token, so it is sent only to the API host.
            self._log.error(
                "Refusing contributors URL of %s outside %s.",
                sanitize_for_log(repo_id, 200),
                urlparse(self.base_url).netloc,
            )
            raise APIError("Refusing to follow off-host contributors_url.")

        all_contributors: List[Any] = []
        for page in range(1, MAX_CONTRIBUTOR_PAGES + 1):
            params: Dict[str, Any] = {"per_page": REPOS_PAGE_SIZE}
            if page > 1:
                params["page"] = page
            try:
                resp = self._http_session().get(
                    contrib_url, params=params, timeout=HTTP_TIMEOUT_SHORT
                )
                if resp.status_code in (204, 404):
                    return []
                if resp.status_code != 200:
                    self._log.error(
                        "Contributors of %s returned status %s.",
                        sanitize_for_log(repo_id, 200),
                        resp.status_code,
                    )
                    raise APIError(
                        f"GitHub contributors fetch failed for {sanitize_for_log(repo_id, 200)}: "
                        f"status {resp.status_code}"
                    )
                contributors: object = resp.json()
            except (requests.RequestException, ValueError) as e:
                self._log.error(
                    "Failed to fetch contributors for %s: %s",
                    sanitize_for_log(repo_id, 200),
                    sanitize_for_log(e),
                )
                raise APIError(
                    f"GitHub contributors fetch failed for {sanitize_for_log(repo_id, 200)}: "
                    f"{sanitize_for_log(e)}"
                ) from e

            if not is_json_array(contributors):
                self._log.error(
                    "Contributors of %s are not a list.", sanitize_for_log(repo_id, 200)
                )
                raise APIError(
                    "GitHub returned a malformed contributor list for "
                    f"{sanitize_for_log(repo_id, 200)}."
                )
            if not contributors:
                break
            all_contributors.extend(contributors)
            if len(contributors) < REPOS_PAGE_SIZE:
                break
        else:
            self._log.warning(
                "Contributors of %s reached %d pages; capping contributor list.",
                sanitize_for_log(repo_id, 200),
                MAX_CONTRIBUTOR_PAGES,
            )

        return [
            ResourceNode(
                id=f"github-user-{login}",
                name=login,
                depth=DEPTH_USER,
                source=self.source_name,
                resource_type="GitHubUser",
                connections=[repo_id],
            )
            for contributor in all_contributors
            if is_json_object(contributor) and (login := contributor.get("login"))
        ]

    @staticmethod
    def _may_have_package_json(repo: Dict[str, Any]) -> bool:
        language = repo.get("language")
        if not language:
            # Size 0 and no language is an empty repository.
            return repo.get("size") != 0
        # GitHub refreshes a repository's size after its language: one pushed to
        # lately has a language and still size 0, and is not empty.
        return language in PACKAGE_JSON_LANGUAGES

    def _fetch_dependency_names(self, full_name: str) -> List[str]:
        """The npm dependencies of the repository's package.json, or none when it has
        none (404) or the file it has cannot be parsed. A failed read raises: the
        repository's libraries would otherwise read as removed."""
        if not _is_valid_full_name(full_name):
            raise APIError(
                f"Invalid GitHub repository full_name: {sanitize_for_log(full_name, 120)}"
            )
        url = f"{self.base_url}/repos/{full_name}/contents/package.json"
        try:
            resp = self._http_session().get(url, timeout=HTTP_TIMEOUT_SHORT)
        except requests.RequestException as e:
            self._log.error(
                "Failed to read package.json for %s: %s",
                sanitize_for_log(full_name, 200),
                sanitize_for_log(e),
            )
            raise APIError(
                f"GitHub package.json fetch failed for {sanitize_for_log(full_name, 200)}: "
                f"{sanitize_for_log(e)}"
            ) from e
        if resp.status_code == 404:
            return []
        if resp.status_code != 200:
            self._log.error(
                "package.json of %s returned status %s.",
                sanitize_for_log(full_name, 200),
                resp.status_code,
            )
            raise APIError(
                f"GitHub package.json fetch failed for {sanitize_for_log(full_name, 200)}: "
                f"status {resp.status_code}"
            )
        try:
            document: object = resp.json()
            encoded = document.get("content", "") if is_json_object(document) else ""
            content = base64.b64decode(encoded if isinstance(encoded, str) else "").decode("utf-8")
            manifest: object = json.loads(content)
        except (ValueError, binascii.Error, UnicodeDecodeError) as e:
            # The repository's own file is malformed; its libraries are unknown, not gone.
            self._log.warning(
                "Could not parse package.json of %s: %s",
                sanitize_for_log(full_name, 200),
                sanitize_for_log(e),
            )
            return []
        dependencies: object = manifest.get("dependencies", {}) if is_json_object(manifest) else {}
        return list(dependencies) if is_json_object(dependencies) else []

    def _repo_enrichment(self, repo: Dict[str, Any]) -> Tuple[List[str], List[ResourceNode]]:
        full_name = str(repo["full_name"])
        repo_id = f"github-repo-{full_name}"
        deps = self._fetch_dependency_names(full_name) if self._may_have_package_json(repo) else []
        contributors = self._fetch_contributor_nodes(repo, repo_id)
        return deps, contributors

    def unloaded_inputs(self) -> Tuple[str, ...]:
        """The fields the last read was asked for and could not load: the alert
        fields, when the alerts are switched on and could not all be read. What
        is derived from every source's fields waits for a run that loads them."""
        if self._alerts_wanted and not self._alerts_available:
            return ALERT_FIELDS
        return ()

    def fetch_resource_tree(self) -> List[ResourceNode]:
        self._log.info("Fetching GitHub data for organization '%s'.", self.org_name)

        org_id = f"github-org-{self.org_name}"
        alerts_enabled = self._flags is not None and self._flags.is_enabled(
            FF_FEATURE_GITHUB_DEPENDABOT_ALERTS, default=False
        )
        self._alerts_wanted = alerts_enabled
        alerts_by_repo = self._fetch_open_alerts() if alerts_enabled else {}
        alerts_loaded = alerts_enabled and self._alerts_available
        nodes: List[ResourceNode] = [
            ResourceNode(
                id=org_id,
                name=self.org_name,
                depth=DEPTH_ORG,
                source=self.source_name,
                resource_type="GitHubOrganization",
            )
        ]

        usable_repos = [
            repo
            for repo in self._fetch_repositories()
            if repo.get("name") and repo.get("full_name")
        ]
        if len(usable_repos) >= MAX_REPO_WORKERS:
            workers = min(MAX_REPO_WORKERS, len(usable_repos))
            # Asked for here, so this thread keeps the connector's own session.
            self._http_session()
            try:
                with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
                    enrichments = list(executor.map(self._repo_enrichment, usable_repos))
            finally:
                self._close_worker_sessions()
        else:
            enrichments = [self._repo_enrichment(repo) for repo in usable_repos]

        for repo, (dependency_names, contributor_nodes) in zip(
            usable_repos, enrichments, strict=True
        ):
            repo_name = str(repo["name"])
            full_name = str(repo["full_name"])
            repo_id = f"github-repo-{full_name}"
            connections: List[str] = []

            language = repo.get("language")
            if language:
                lang_id = f"github-tech-{language.lower()}"
                connections.append(lang_id)
                nodes.append(
                    ResourceNode(
                        id=lang_id,
                        name=language,
                        depth=DEPTH_TECH,
                        source=self.source_name,
                        resource_type="ProgrammingLanguage",
                    )
                )

            for dep_name in dependency_names:
                dep_id = f"github-tech-dep-{dep_name}"
                connections.append(dep_id)
                nodes.append(
                    ResourceNode(
                        id=dep_id,
                        name=dep_name,
                        depth=DEPTH_TECH,
                        source=self.source_name,
                        resource_type="SoftwareLibrary",
                    )
                )

            topics = repo.get("topics")
            extra_fields: Dict[str, Any] = {
                "html_url": repo.get("html_url", ""),
                "default_branch": repo.get("default_branch", ""),
                "last_commit_date": repo.get("pushed_at", ""),
                "open_issues_count": repo.get("open_issues_count", 0),
                "topics": [t for t in topics if isinstance(t, str)]
                if is_json_array(topics)
                else [],
            }
            # A topic such as dog-tag-apm12345, or a custom property when the
            # repository listing carries the repository's properties.
            stamp_dog_tag_fields(
                extra_fields,
                {"dog-tag": topic_dog_tags(extra_fields["topics"])},
                repo.get("custom_properties"),
            )
            known_vulnerabilities: List[str] = []
            if alerts_loaded:
                summary = self._alert_summary(alerts_by_repo.get(full_name, []))
                known_vulnerabilities = summary["cves"]
                extra_fields.update(summary["fields"])

            nodes.append(
                ResourceNode(
                    id=repo_id,
                    name=repo_name,
                    depth=DEPTH_REPO,
                    source=self.source_name,
                    parent_id=org_id,
                    description=repo.get("description") or "",
                    resource_type=REPOSITORY_RESOURCE_TYPE,
                    connections=connections,
                    extra_fields=extra_fields,
                    known_vulnerabilities=known_vulnerabilities,
                )
            )

            nodes.extend(contributor_nodes)

        unique_nodes = self._deduplicate(nodes)
        if self._flags is not None and self._flags.is_enabled(
            FF_FEATURE_GITHUB_DEPENDENCY_REPORTS, default=False
        ):
            self._add_dependencies(
                unique_nodes,
                {
                    str(repo["full_name"]): frozenset(dependency_names)
                    for repo, (dependency_names, _) in zip(usable_repos, enrichments, strict=True)
                },
            )
        self._log.info("Built resource tree: %d unique nodes.", len(unique_nodes))
        return unique_nodes

    def _add_dependencies(
        self, nodes: List[ResourceNode], named: Dict[str, FrozenSet[str]]
    ) -> None:
        """Tells each repository's node what its dependencies were read as. Asked
        after everything else is read, so that it can take nothing from it.
        ``named`` gives what the package.json of each repository names."""
        readings = {
            full_name: DependencyReading(NOT_AVAILABLE, "its name cannot be written in a request")
            for full_name in named
            if not _is_valid_full_name(full_name)
        }
        readings.update(
            self.dependency_reader.read(
                [
                    Repository(full_name, names)
                    for full_name, names in named.items()
                    if full_name not in readings
                ]
            )
        )
        left = MAX_LIBRARY_BYTES
        by_id = {node.id: node for node in nodes}
        for full_name, reading in readings.items():
            node = by_id[f"github-repo-{full_name}"]
            record = len(json.dumps(dataclasses.asdict(node), default=str))
            room = MAX_PAYLOAD_BYTES - RECORD_MARGIN_BYTES - record
            fields, used = fields_of(reading, min(room, left))
            node.extra_fields.update(fields)
            left -= used

    @staticmethod
    def _deduplicate(nodes: List[ResourceNode]) -> List[ResourceNode]:
        """
        Collapses repeated nodes by id, merging their connections.

        Languages, dependencies and contributors recur across repositories; keeping
        only the last occurrence would silently drop every earlier repository edge.
        """
        merged: Dict[str, ResourceNode] = {}
        # A set per node beside its list, so merging stays linear however many
        # repositories share a language or a dependency.
        known: Dict[str, Set[str]] = {}
        for node in nodes:
            existing = merged.get(node.id)
            if existing is None:
                merged[node.id] = node
                known[node.id] = set(node.connections)
                continue
            seen = known[node.id]
            for connection in node.connections:
                if connection not in seen:
                    seen.add(connection)
                    existing.connections.append(connection)
        return list(merged.values())
