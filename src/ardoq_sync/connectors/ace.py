import logging
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

import requests
from requests.auth import HTTPBasicAuth

from ardoq_sync.config import Config
from ardoq_sync.connectors import active_placement
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.estate_reads import PlacementReads
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.dog_tag import stamp_dog_tag_fields
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.feature_flags import FF_CONNECTOR_IBM_ACE
from ardoq_sync.utils.json_types import is_json_array, is_mapping
from ardoq_sync.utils.security import (
    PerThreadSession,
    create_session_with_retries,
    quote_path_segment,
    sanitize_for_log,
)

HTTP_TIMEOUT_LONG = 30
MAX_ACE_WORKERS = 8

DEPTH_SERVER = 0
DEPTH_APPLICATION = 1
DEPTH_FLOW = 2
DEPTH_NODE = 3

# A listing gives a child's properties and state only when asked two levels deep.
LISTING_DEPTH = {"depth": "2"}
# An integration server lists its REST APIs and services apart from its applications.
APPLICATION_COLLECTIONS = ("applications", "rest-apis", "services")
SERVER_STOPPED = "stopped"

# Message node class fragment -> transport protocol reported to Ardoq. The HTTP
# nodes are the ``ComIbmWS`` classes.
_PROTOCOL_BY_NODE_TYPE = (
    ("ComIbmWS", "HTTP/HTTPS"),
    ("HTTP", "HTTP/HTTPS"),
    ("REST", "HTTP/HTTPS"),
    ("SOAP", "SOAP"),
    ("MQ", "MQSuite"),
)
DEFAULT_PROTOCOL = "TCP/IP"


def run_state(item: Dict[str, Any]) -> Optional[str]:
    """The state in an ACE resource's ``active`` block, as the node reported it."""
    active = item.get("active")
    state = active.get("state") if is_mapping(active) else None
    return state if isinstance(state, str) and state else None


def _dog_tag_fields(extra: Dict[str, Any], item: Dict[str, Any]) -> Dict[str, Any]:
    """``extra`` with the dog-tag an ACE item, or its properties, carry."""
    stamp_dog_tag_fields(extra, item, item.get("properties"), item.get("descriptiveProperties"))
    return extra


class ACEConnector(PlacementReads):
    """
    Extracts integration servers, applications, message flows and message nodes
    from the IBM App Connect Enterprise (ACE) administration REST API.
    """

    def __init__(
        self,
        session: requests.Session,
        base_url: str,
        flags: Any = None,
        settings: Optional[EngineSettings] = None,
    ) -> None:
        super().__init__(source_name="IBM_ACE", flags=flags, session=session, settings=settings)
        self.base_url = base_url.rstrip("/")
        self._sessions = PerThreadSession(session)

    def close(self) -> None:
        self._sessions.close()
        super().close()

    @classmethod
    def create(
        cls, flags: Any, session: Optional[Any] = None, settings: Optional[EngineSettings] = None
    ) -> Optional["SourceConnector"]:
        active = settings or Config.current()
        if not flags.is_enabled(FF_CONNECTOR_IBM_ACE, default=False):
            return None
        if not active.ace_ardoq_workspace_id or not active.ace_base_url:
            return None
        if not active.ace_api_user or not active.ace_api_password:
            # Never an unauthenticated read of the integration estate by accident.
            logging.getLogger(f"{__name__}.ACEConnector").error(
                "ACE_API_USER and ACE_API_PASSWORD are required; the ACE source is off."
            )
            return None
        http_session = session or create_session_with_retries()
        http_session.auth = HTTPBasicAuth(active.ace_api_user, active.ace_api_password)
        http_session.headers.update({"Accept": "application/json"})
        return cls(http_session, active.ace_base_url, flags=flags, settings=settings)

    def get_ardoq_workspace_id(self) -> str:
        # Never empty: create() builds no connector without it.
        return self.settings.ace_ardoq_workspace_id or ""

    def fetch_data(self) -> List[Dict[str, Any]]:
        """ACE is synced as a model tree; the flat catalog path is unused."""
        return []

    def _fetch_children(self, url: str, root: bool = False) -> List[Dict[str, Any]]:
        """Reads one level of the ACE administration resource tree.

        A level that cannot be read raises APIError, since the tree without it is
        not the whole landscape. Below the server list, a 404 means the parent went
        away between the two reads, so it has no children.
        """
        try:
            resp = self._sessions.get().get(url, params=LISTING_DEPTH, timeout=HTTP_TIMEOUT_LONG)
            if resp.status_code == 404 and not root:
                self._log.debug("ACE resource is gone (status 404).")
                return []
            if resp.status_code != 200:
                self._log.error("ACE endpoint returned status %s.", resp.status_code)
                raise APIError(f"ACE fetch failed: status {resp.status_code}")
            children = resp.json().get("children", [])
        except (requests.RequestException, ValueError, AttributeError) as e:
            self._log.error("Failed to fetch ACE resource: %s", sanitize_for_log(e))
            raise APIError(f"ACE fetch failed: {sanitize_for_log(e)}") from e
        if not is_json_array(children):
            raise APIError("ACE returned a malformed children list.")
        return children

    @staticmethod
    def _child_url(parent_url: str, name: str, collection: str) -> str:
        """Builds a child URL, percent-encoding the server-supplied name segment."""
        return f"{parent_url}/{quote_path_segment(name, 'ACE child name')}/{collection}"

    def _applications(
        self, server: Dict[str, Any], server_url: str
    ) -> List[Tuple[Dict[str, Any], str]]:
        """A server's applications, REST APIs and services, each with its flows' URL.

        A stopped server answers 503 for its children, so it is not asked.
        """
        if run_state(server) == SERVER_STOPPED:
            return []
        found: List[Tuple[Dict[str, Any], str]] = []
        for collection in APPLICATION_COLLECTIONS:
            listing_url = f"{server_url}/{collection}"
            for app in self._fetch_children(listing_url):
                app_name = app.get("name") or "UnknownApp"
                found.append((app, self._child_url(listing_url, app_name, "messageflows")))
        return found

    @staticmethod
    def _node_type(message_node: Dict[str, Any]) -> str:
        """The node's class where the listing gives it, else the listing's type."""
        described = message_node.get("descriptiveProperties")
        class_name = described.get("className") if is_mapping(described) else None
        return str(class_name or message_node.get("type") or "UnknownType")

    @staticmethod
    def _protocol_for(node_type: str) -> str:
        for fragment, protocol in _PROTOCOL_BY_NODE_TYPE:
            if fragment in node_type:
                return protocol
        return DEFAULT_PROTOCOL

    def fetch_resource_tree(self) -> List[ResourceNode]:
        self._log.info("Fetching IBM ACE integration landscape...")
        servers_url = f"{self.base_url}/apiv2/servers"
        servers = self._fetch_children(servers_url, root=True)
        if not servers:
            return []

        server_entries: List[Tuple[Dict[str, Any], str, str]] = []
        for server in servers:
            server_name = server.get("name") or "UnknownServer"
            server_id = f"ace-server-{server_name}"
            server_url = f"{servers_url}/{quote_path_segment(server_name, 'ACE child name')}"
            server_entries.append((server, server_id, server_url))

        apps_by_server = self._sessions.map(
            lambda entry: self._applications(entry[0], entry[2]),
            server_entries,
            MAX_ACE_WORKERS,
            "ace-apps",
        )

        app_entries: List[Tuple[int, Dict[str, Any], str, str]] = []
        for s_idx, ((_, server_id, _), apps) in enumerate(
            zip(server_entries, apps_by_server, strict=True)
        ):
            for app, flows_url in apps:
                app_name = app.get("name") or "UnknownApp"
                app_id = f"{server_id}-app-{app_name}"
                app_entries.append((s_idx, app, app_id, flows_url))

        flows_by_app = self._sessions.map(
            lambda entry: self._fetch_children(entry[3]),
            app_entries,
            MAX_ACE_WORKERS,
            "ace-flows",
        )

        flow_entries: List[Tuple[int, Dict[str, Any], str, str]] = []
        for a_idx, ((_, _, app_id, flows_url), flows) in enumerate(
            zip(app_entries, flows_by_app, strict=True)
        ):
            for flow in flows:
                flow_name = flow.get("name") or "UnknownFlow"
                flow_id = f"{app_id}-flow-{flow_name}"
                nodes_url = self._child_url(flows_url, flow_name, "nodes")
                flow_entries.append((a_idx, flow, flow_id, nodes_url))

        msg_nodes_by_flow = self._sessions.map(
            lambda entry: self._fetch_children(entry[3]),
            flow_entries,
            MAX_ACE_WORKERS,
            "ace-nodes",
        )

        apps_for_server: Dict[int, List[Tuple[int, Dict[str, Any], str]]] = {}
        for a_idx, (s_idx, app, app_id, _) in enumerate(app_entries):
            apps_for_server.setdefault(s_idx, []).append((a_idx, app, app_id))
        flows_for_app: Dict[int, List[Tuple[int, Dict[str, Any], str]]] = {}
        for f_idx, (a_idx, flow, flow_id, _) in enumerate(flow_entries):
            flows_for_app.setdefault(a_idx, []).append((f_idx, flow, flow_id))

        # The state each listing already gave, and the endpoint's own host (ADR 0033).
        site = urlsplit(self.base_url).hostname or ""
        placement = self.placement_on()

        def placed(item: Dict[str, Any], server_name: object) -> Dict[str, Any]:
            return (
                dict(active_placement.ace(run_state(item), site, server_name)) if placement else {}
            )

        nodes: List[ResourceNode] = []
        for s_idx, (server, server_id, _) in enumerate(server_entries):
            server_name = server.get("name") or "UnknownServer"
            nodes.append(
                ResourceNode(
                    id=server_id,
                    name=server_name,
                    depth=DEPTH_SERVER,
                    source=self.source_name,
                    resource_type="IntegrationServer",
                    extra_fields=_dog_tag_fields(placed(server, server_name), server),
                )
            )
            for a_idx, app, app_id in apps_for_server.get(s_idx, ()):
                app_name = app.get("name") or "UnknownApp"
                nodes.append(
                    ResourceNode(
                        id=app_id,
                        name=app_name,
                        depth=DEPTH_APPLICATION,
                        source=self.source_name,
                        parent_id=server_id,
                        resource_type="ACEApplication",
                        extra_fields=_dog_tag_fields(placed(app, server_name), app),
                    )
                )
                for f_idx, flow, flow_id in flows_for_app.get(a_idx, ()):
                    flow_name = flow.get("name") or "UnknownFlow"
                    nodes.append(
                        ResourceNode(
                            id=flow_id,
                            name=flow_name,
                            depth=DEPTH_FLOW,
                            source=self.source_name,
                            parent_id=app_id,
                            resource_type="ACEMessageFlow",
                            extra_fields=_dog_tag_fields(
                                {
                                    "deployment_status": run_state(flow) or "UNKNOWN",
                                    **placed(flow, server_name),
                                },
                                flow,
                            ),
                        )
                    )
                    for message_node in msg_nodes_by_flow[f_idx]:
                        node_name = message_node.get("name") or "UnknownNode"
                        node_type = self._node_type(message_node)
                        nodes.append(
                            ResourceNode(
                                id=f"{flow_id}-node-{node_name}",
                                name=node_name,
                                depth=DEPTH_NODE,
                                source=self.source_name,
                                parent_id=flow_id,
                                resource_type="ACEMessageNode",
                                extra_fields={
                                    "protocol_type": self._protocol_for(node_type),
                                    "original_node_type": node_type,
                                },
                            )
                        )

        unique_nodes = {node.id: node for node in nodes}
        self._log.info("Built resource tree: %d unique nodes.", len(unique_nodes))
        return list(unique_nodes.values())
