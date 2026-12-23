import logging
from typing import Any, Dict, List, NamedTuple, Optional, Tuple

import requests

from ardoq_sync.config import Config
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode, qualify_duplicate_names
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.flag_keys import FF_CONNECTOR_IRIUSRISK
from ardoq_sync.utils.json_types import EMPTY_OBJECT, is_json_array, is_json_object
from ardoq_sync.utils.security import (
    PerThreadSession,
    PostRetry,
    create_session_with_retries,
    quote_path_segment,
    sanitize_for_log,
)
from ardoq_sync.utils.text import clipped, words_within

HTTP_TIMEOUT_LONG = 30
ROOT_DEPTH = 0

# API v2, as used by IriusRisk's own client (github.com/iriusrisk/iriusrisk-cli).
# Collections are HAL: rows under _embedded.items, with a page object.
V2_PREFIX = "/api/v2"
V2_PAGE_SIZE = 500
MAX_V2_PAGES = 50
MAX_NAME_LENGTH = 250
# Projects, and library details, read at once: each is its own set of requests, and
# read one after another a model of many projects took a request's time for each.
MAX_READ_WORKERS = 6
_COMPONENTS_QUERY: Dict[str, Any] = {"filters": {"all": {"threats": {}}}}
_THREATS_QUERY: Dict[str, Any] = {
    "filters": {
        "all": {
            "states": ["expose", "partly-mitigate", "mitigate", "hidden"],
            "libraries": [],
            "componentTags": [],
            "currentRisks": [],
            "countermeasureProgressRanges": [],
            "countermeasureTestStatuses": [],
            "weaknessTestStatuses": [],
            "components": [],
            "useCases": [],
            "owners": [],
            "customFieldValues": [],
        }
    }
}
_COUNTERMEASURES_QUERY: Dict[str, Any] = {
    "filters": {
        "all": {
            "testResults": [],
            "states": [],
            "priorities": [],
            "testExpiryDateStates": [],
            "issueStates": [],
            "owners": [],
            "tags": [],
            "customFieldValues": [],
        },
        "any": {"components": [], "threats": [], "useCases": []},
    }
}

DEPTH_PROJECT = 0
DEPTH_COMPONENT = 1
DEPTH_FINDING = 2
COMPONENT_RESOURCE_TYPE = "IriusRiskComponent"
SOURCE_NAME = "IriusRisk"
# The knowledge base is published by the library migration, not by the sync. With a
# source of its own, the sync's aligner never takes a library component for an
# orphan of the threat-model tree that shares its workspace.
LIBRARY_SOURCE_NAME = "IriusRiskLibrary"
LIBRARY_RESOURCE_TYPES = ("Threat", "Weakness", "Countermeasure")
# Project and component referenceIds, as declared by architecture elements.
ComponentReference = Tuple[str, str]


class _ProjectReading(NamedTuple):
    """What one project's three per-project collections returned."""

    components: List[Dict[str, Any]]
    threats: List[Dict[str, Any]]
    countermeasures: List[Dict[str, Any]]


# What ends a name that was cut, within its limit.
_CUT_MARK = "..."


def _qualified(name: str, *within: str) -> str:
    """Ardoq upserts match on name, so names carry their component and project."""
    return f"{name} ({', '.join(within)})" if within else name


def _cut_between_words(text: str, fallback: str) -> str:
    """``text`` whole within the limit, else its whole words and the mark of a
    cut; ``fallback`` where its first word alone is too long."""
    if len(text) <= MAX_NAME_LENGTH:
        return text
    kept = words_within(text, MAX_NAME_LENGTH - len(_CUT_MARK))
    return kept + _CUT_MARK if kept else fallback


def node_name(identifier: str, name: str, *within: str) -> str:
    """What a project, a component, a threat or a countermeasure called
    ``name`` is named, with the component and the project it is in
    (``within``). A name longer than the limit ends between two words, never
    inside one (ADR 0068): the name is read as text where it is masked, and a
    host name or an address is replaced only whole. One whose first word is
    too long is named by ``identifier`` instead, the source's own ID, as one
    the source gave no name; an identifier too long for that is cut at the
    limit, being no words."""
    by_identifier = _qualified(identifier, *within)
    return _cut_between_words(
        _qualified(name, *within),
        _cut_between_words(by_identifier, clipped(by_identifier, MAX_NAME_LENGTH)),
    )


def name_cut_inside_a_word(name: str, *within: str) -> str:
    """What releases before ADR 0068 named the same node: cut at the limit,
    whatever stood there. Only to find the component such a release pushed
    and rename it in place; nothing is written with it."""
    return clipped(_qualified(name, *within), MAX_NAME_LENGTH)


def component_template() -> ResourceNode:
    """The identity threat-model components are pushed with, for type resolution."""
    return ResourceNode(
        id="iriusrisk-component-template",
        name="template",
        depth=DEPTH_COMPONENT,
        source=SOURCE_NAME,
        resource_type=COMPONENT_RESOURCE_TYPE,
    )


class IriusRiskConnector(SourceConnector):
    """
    Reads threat-model projects and threat libraries from IriusRisk.

    Used both for the routine sync and, via ``fetch_threat_libraries``, for the
    one-off migration of the threat knowledge base into Ardoq.
    """

    def __init__(
        self,
        base_url: str,
        api_token: str,
        flags: Any = None,
        session: Optional[requests.Session] = None,
        settings: Optional[EngineSettings] = None,
    ) -> None:
        super().__init__(
            source_name=SOURCE_NAME,
            flags=flags,
            # Its only POSTs are v2 queries, which read.
            session=session or create_session_with_retries(post_retry=PostRetry.IDEMPOTENT),
            settings=settings,
        )
        self.base_url = base_url.rstrip("/")
        self.session.headers.update(
            {
                "api-token": api_token,
                "Accept": "application/json, application/hal+json",
            }
        )
        # Component nodes from the latest tree, by (project, component) referenceId.
        self.last_component_index: Dict[ComponentReference, ResourceNode] = {}
        # The raw projects fetch_data read, so the tree reuses them (one read per run).
        self._last_projects: Optional[List[Dict[str, Any]]] = None
        # The threat libraries, read once a run however many of its steps ask.
        self._libraries: Optional[List[Dict[str, Any]]] = None
        # The connector's session is the calling thread's; each pooled worker reads
        # through one configured like it, never through it.
        self._sessions = PerThreadSession(self.session, PostRetry.IDEMPOTENT)

    def release_run_data(self) -> None:
        self._last_projects = None
        self._libraries = None
        self.last_component_index = {}

    @classmethod
    def create(
        cls,
        flags: Any = None,
        session: Optional[Any] = None,
        settings: Optional[EngineSettings] = None,
    ) -> Optional["IriusRiskConnector"]:
        active = settings or Config.current()
        log = logging.getLogger(f"{__name__}.IriusRiskConnector")
        if flags is not None and not flags.is_enabled(FF_CONNECTOR_IRIUSRISK, default=False):
            return None

        # Config.load() populates these; reading the attributes keeps create()
        # side-effect free and safe to call before configuration is loaded.
        base_url = active.iriusrisk_base_url
        api_token = active.iriusrisk_api_token
        if not base_url or not api_token:
            log.warning("IRIUSRISK_BASE_URL or IRIUSRISK_API_TOKEN is not configured - skipping.")
            return None

        return cls(base_url, api_token, flags=flags, session=session, settings=settings)

    def get_ardoq_workspace_id(self) -> str:
        return self.settings.iriusrisk_ardoq_workspace_id or self.settings.ardoq_workspace_id

    def _v2_rows(self, response: Any, key: str, what: str) -> Tuple[List[Dict[str, Any]], bool]:
        """Rows of one HAL page, and whether more pages follow."""
        if not is_json_object(response):
            raise APIError(f"IriusRisk returned a malformed {what} page.")
        embedded: object = response.get("_embedded") or {}
        # Recorded responses use "items"; IriusRisk's client also reads the type name.
        rows = embedded.get("items", embedded.get(key, [])) if is_json_object(embedded) else None
        if not is_json_array(rows):
            raise APIError(f"IriusRisk returned a malformed {what} page.")
        page: Dict[str, Any] = response.get("page") or {}
        number, total = page.get("number"), page.get("totalPages")
        more = isinstance(number, int) and isinstance(total, int) and number + 1 < total
        return [row for row in rows if is_json_object(row)], more

    def _v2_collect(
        self, path: str, key: str, what: str, body: Optional[Dict[str, Any]] = None
    ) -> List[Dict[str, Any]]:
        """Every page of a v2 collection; GET without a body, POST query with one."""
        url = f"{self.base_url}{V2_PREFIX}{path}"
        rows: List[Dict[str, Any]] = []
        for page in range(MAX_V2_PAGES):
            params = {"page": page, "size": V2_PAGE_SIZE}
            try:
                session = self._sessions.get()
                if body is None:
                    resp = session.get(url, params=params, timeout=HTTP_TIMEOUT_LONG)
                else:
                    resp = session.post(url, params=params, json=body, timeout=HTTP_TIMEOUT_LONG)
                resp.raise_for_status()
                payload = resp.json()
            except (requests.RequestException, ValueError) as e:
                self._log.error("IriusRisk %s request failed: %s", what, sanitize_for_log(e))
                raise APIError(f"IriusRisk {what} request failed.") from e
            page_rows, more = self._v2_rows(payload, key, what)
            rows.extend(page_rows)
            if not more or not page_rows:
                return rows
        raise APIError(f"IriusRisk {what} request failed: more than {MAX_V2_PAGES} pages.")

    def fetch_projects(self) -> List[Dict[str, Any]]:
        return self._v2_collect("/projects", "projects", "projects")

    def fetch_data(self) -> List[Dict[str, Any]]:
        """Threat-model projects for the catalogue, keyed by name as under API v1.

        The v2 UUID is left out of the item: the catalogue identity is the name, and
        changing it would make every stored item look deleted and trip the breaker.
        """
        self._log.info("Fetching threat-model projects from IriusRisk...")
        self._last_projects = self.fetch_projects()
        return [
            {
                "name": project.get("name"),
                "ref": project.get("referenceId"),
                "description": project.get("description") or "",
                "state": project.get("state"),
                "type": "Threat Model",
            }
            for project in self._last_projects
            if project.get("name") and not project.get("isArchived")
        ]

    def fetch_resource_tree(self) -> List[ResourceNode]:
        """Project -> component -> threat and countermeasure, for IRIUSRISK_PROJECTS only."""
        if not self.settings.iriusrisk_projects:
            self.last_component_index = {}
            self._log.debug("IRIUSRISK_PROJECTS is empty - no threat-model tree to build.")
            return []
        return self.resource_tree_from(self.fetch_data())

    def resource_tree_from(self, data: List[Dict[str, Any]]) -> List[ResourceNode]:
        """The threat-model tree from the projects ``fetch_data`` read this run.

        ``data`` is the catalogue's reshaped view, without project UUIDs, so the raw
        projects ``fetch_data`` kept are used; components, threats and
        countermeasures are per-project endpoints read here.
        """
        self.last_component_index = {}
        self._state(former_names={})
        wanted = set(self.settings.iriusrisk_projects)
        if not wanted:
            self._log.debug("IRIUSRISK_PROJECTS is empty - no threat-model tree to build.")
            return []
        source = self._last_projects if self._last_projects is not None else self.fetch_projects()
        projects = [
            p
            for p in source
            if p.get("referenceId") in wanted and p.get("id") and not p.get("isArchived")
        ]
        missing = wanted - {str(p["referenceId"]) for p in projects}
        if missing:
            self._log.warning(
                "IriusRisk projects not found or archived: %s",
                sanitize_for_log(", ".join(sorted(missing))),
            )
        ordered = sorted(projects, key=lambda p: str(p["referenceId"]))
        # Read at once; built here, in order, so the tree and the component index
        # are the same whichever project answered first.
        readings = self._sessions.map(self._read_project, ordered, MAX_READ_WORKERS, "iriusrisk")
        nodes: List[ResourceNode] = []
        # By node ID, the name a release that cut inside a word gave a node
        # whose name differs now (ADR 0068).
        former: Dict[str, str] = {}
        for project, reading in zip(ordered, readings, strict=True):
            nodes.extend(self._project_nodes(project, reading, former))
        self._state(former_names=former)
        self._log.info("Built IriusRisk threat-model tree: %d nodes.", len(nodes))
        # The tree stands for them now.
        self._last_projects = None
        return nodes

    def _read_project(self, project: Dict[str, Any]) -> _ProjectReading:
        quoted = quote_path_segment(str(project["id"]), "IriusRisk project ID")
        return _ProjectReading(
            self._v2_collect(
                f"/projects/{quoted}/components/query",
                "components",
                "components",
                _COMPONENTS_QUERY,
            ),
            self._v2_collect(
                f"/projects/{quoted}/threats/query", "threats", "threats", _THREATS_QUERY
            ),
            self._v2_collect(
                f"/projects/{quoted}/countermeasures/query",
                "countermeasures",
                "countermeasures",
                _COUNTERMEASURES_QUERY,
            ),
        )

    def _project_nodes(
        self, project: Dict[str, Any], reading: _ProjectReading, former: Dict[str, str]
    ) -> List[ResourceNode]:
        """One project's nodes. ``former`` is given the former name of each
        whose name is cut otherwise now."""

        def named(node_id: str, identifier: str, name: str, *within: str) -> str:
            shown = node_name(identifier, name, *within)
            before = name_cut_inside_a_word(name, *within)
            if before != shown:
                former[node_id] = before
            return shown

        project_id, project_ref = str(project["id"]), str(project["referenceId"])
        project_name = str(project.get("name") or project_ref)
        project_node_id = f"iriusrisk-project-{project_id}"
        nodes = [
            ResourceNode(
                id=project_node_id,
                name=named(project_node_id, project_ref, project_name),
                depth=DEPTH_PROJECT,
                source=self.source_name,
                resource_type="IriusRiskProject",
                description=str(project.get("description") or ""),
                extra_fields={"reference_id": project_ref, "state": project.get("state")},
            )
        ]
        components: Dict[str, Tuple[ResourceNode, str]] = {}
        for component in reading.components:
            component_id = component.get("id")
            if not component_id:
                continue
            name = str(component.get("name") or component_id)
            node_id = f"iriusrisk-component-{component_id}"
            node = ResourceNode(
                id=node_id,
                name=named(node_id, str(component_id), name, project_name),
                depth=DEPTH_COMPONENT,
                source=self.source_name,
                parent_id=project_node_id,
                resource_type=COMPONENT_RESOURCE_TYPE,
                description=str(component.get("description") or ""),
                extra_fields={
                    "reference_id": component.get("referenceId"),
                    "tags": [t for t in component.get("tags") or () if isinstance(t, str)],
                },
            )
            components[str(component_id)] = (node, name)
            reference = component.get("referenceId")
            if isinstance(reference, str):
                self.last_component_index[(project_ref, reference)] = node
            nodes.append(node)

        for key, findings, resource_type in (
            ("threats", reading.threats, "IriusRiskThreat"),
            ("countermeasures", reading.countermeasures, "IriusRiskCountermeasure"),
        ):
            orphaned = 0
            for finding in findings:
                owner = components.get(str((finding.get("component") or EMPTY_OBJECT).get("id")))
                if owner is None or not finding.get("id"):
                    orphaned += 1
                    continue
                component_node, component_name = owner
                priority = (finding.get("priority") or EMPTY_OBJECT).get("calculated")
                node_id = f"iriusrisk-{key}-{finding['id']}"
                nodes.append(
                    ResourceNode(
                        id=node_id,
                        name=named(
                            node_id,
                            str(finding["id"]),
                            str(finding.get("name") or finding["id"]),
                            component_name,
                            project_name,
                        ),
                        depth=DEPTH_FINDING,
                        source=self.source_name,
                        parent_id=component_node.id,
                        resource_type=resource_type,
                        extra_fields={
                            "reference_id": finding.get("referenceId"),
                            "state": finding.get("state"),
                            "risk": finding.get("risk"),
                            **({"priority": priority} if priority else {}),
                        },
                    )
                )
            if orphaned:
                self._log.warning(
                    "Skipped %d IriusRisk %s without a known component in %s.",
                    orphaned,
                    key,
                    sanitize_for_log(project_ref),
                )
        return nodes

    def fetch_threat_libraries(self) -> List[Dict[str, Any]]:
        """Extracts the threat libraries (threats, weaknesses, countermeasures), once
        a run: a later call of the same run is answered from the first.

        A library list or detail that cannot be read, or is not the expected shape,
        raises: a migration of part of the knowledge base would read the rest as
        removed."""
        if self._libraries is not None:
            return self._libraries
        self._log.info("Fetching threat libraries from IriusRisk (migration mode)...")

        libraries_raw = self._read_library_api(f"{self.base_url}/api/v1/libraries", "list")
        if not is_json_array(libraries_raw):
            raise APIError("IriusRisk returned a malformed library list.")

        references: List[str] = []
        for library in libraries_raw:
            lib_ref = library.get("ref") if is_json_object(library) else None
            if not isinstance(lib_ref, str) or not lib_ref:
                raise APIError("IriusRisk returned a library without a reference.")
            references.append(lib_ref)
        libraries: List[Dict[str, Any]] = self._sessions.map(
            self._read_library, references, MAX_READ_WORKERS, "iriusrisk"
        )
        self._log.info("Fetched %d threat libraries.", len(libraries))
        self._libraries = libraries
        return libraries

    def _read_library(self, lib_ref: str) -> Dict[str, Any]:
        detail_url = f"{self.base_url}/api/v1/libraries/{quote_path_segment(lib_ref, 'library')}"
        detail = self._read_library_api(detail_url, sanitize_for_log(lib_ref, 120))
        if not is_json_object(detail):
            raise APIError(
                f"IriusRisk returned a malformed library {sanitize_for_log(lib_ref, 120)}."
            )
        return detail

    def _read_library_api(self, url: str, what: str) -> object:
        try:
            resp = self._sessions.get().get(url, timeout=HTTP_TIMEOUT_LONG)
            resp.raise_for_status()
            return resp.json()
        except (requests.RequestException, ValueError) as e:
            self._log.error("IriusRisk library %s request failed: %s", what, sanitize_for_log(e))
            raise APIError(f"IriusRisk library {what} request failed: {sanitize_for_log(e)}") from e

    def _knowledge_node(
        self,
        id_prefix: str,
        ref: Any,
        record: Dict[str, Any],
        resource_type: str,
        default_name: str,
        extra_fields: Dict[str, Any],
    ) -> Optional[ResourceNode]:
        if not ref:
            return None
        return ResourceNode(
            id=f"{id_prefix}{ref}",
            name=record.get("name", default_name),
            resource_type=resource_type,
            source=LIBRARY_SOURCE_NAME,
            depth=ROOT_DEPTH,
            description=record.get("desc", ""),
            extra_fields=extra_fields,
        )

    def parse_libraries(self, libraries: List[Dict[str, Any]]) -> List[ResourceNode]:
        """
        Flattens libraries into Threat, Weakness and Countermeasure nodes for the
        Ardoq knowledge base.

        Records of different libraries that share a name are told apart here, so
        the migration and the threat-engine links, which both start from this
        list, name each component the same way.
        """
        nodes: List[ResourceNode] = []

        for library in libraries:
            lib_ref = library.get("ref")
            for risk_pattern in library.get("riskPatterns") or ():
                pattern_name = risk_pattern.get("name")
                for threat in risk_pattern.get("threats") or ():
                    threat_ref = threat.get("ref")
                    threat_node = self._knowledge_node(
                        "iriusrisk_threat_",
                        threat_ref,
                        threat,
                        "Threat",
                        "Unknown Threat",
                        {"library": lib_ref, "riskPattern": pattern_name},
                    )
                    if threat_node is None:
                        continue
                    nodes.append(threat_node)

                    child_specs = (
                        ("weaknesses", "iriusrisk_weakness_", "Weakness", "Unknown Weakness"),
                        (
                            "countermeasures",
                            "iriusrisk_cm_",
                            "Countermeasure",
                            "Unknown Countermeasure",
                        ),
                    )
                    for key, prefix, resource_type, default_name in child_specs:
                        for record in threat.get(key) or ():
                            child = self._knowledge_node(
                                prefix,
                                record.get("ref"),
                                record,
                                resource_type,
                                default_name,
                                {"library": lib_ref, "threatRef": threat_ref},
                            )
                            if child is not None:
                                nodes.append(child)

        qualify_duplicate_names(nodes)
        self._log.info("Parsed %d knowledge-base nodes from IriusRisk libraries.", len(nodes))
        return nodes
