"""The one reader of every declared source (ADR 0041).

It follows a mapping file (``ardoq_sync.declared_sources.definition``): lists each
collection page by page, under each record lists the collection's children, and
makes a node of each record. A source that cannot be read whole fails for the
run; nothing is guessed and no partial tree is returned.
"""

import logging
from typing import Any, Dict, List, Mapping, Optional, Tuple

import requests

from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.declared_sources.definition import (
    Collection,
    Definition,
    placeholders,
)
from ardoq_sync.declared_sources.enrichments import ENRICHMENTS
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.source_descriptors import SOURCES_BY_NAME, WORKSPACES_BY_ROLE
from ardoq_sync.utils.dog_tag import stamp_dog_tag_fields, topic_dog_tags
from ardoq_sync.utils.exceptions import APIError, ConfigurationError
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.security import (
    create_session_with_retries,
    quote_path_segment,
    sanitize_for_log,
    validate_url,
)
from ardoq_sync.utils.text import words_within

HTTP_TIMEOUT = 30
MAX_NODE_ID_LENGTH = 128
MAX_TEXT_LENGTH = 1000
MAX_LIST_LENGTH = 100

logger = logging.getLogger(__name__)


def value_at(record: object, path: str) -> object:
    """What ``record`` holds at the dotted ``path``, or None when it holds nothing."""
    held: object = record
    for key in path.split("."):
        if not is_json_object(held):
            return None
        held = held.get(key)
    return held


def _text(value: object) -> str:
    if isinstance(value, bool):
        return ""
    if isinstance(value, (int, float)):
        return str(value)
    return value.strip() if isinstance(value, str) else ""


def _field(value: object) -> object:
    """A record's value as a node field: a text, a number, a truth value or a list
    of texts, bounded; anything else, and an empty text or list, is not carried.
    A text longer than is kept is cut between two words, and is not carried
    when its first word is longer (ADR 0067)."""
    if isinstance(value, bool) or isinstance(value, (int, float)):
        return value
    if isinstance(value, str):
        return words_within(value.strip(), MAX_TEXT_LENGTH) or None
    if is_json_array(value):
        texts = [
            words_within(item.strip(), MAX_TEXT_LENGTH) for item in value if isinstance(item, str)
        ]
        return sorted({text for text in texts if text})[:MAX_LIST_LENGTH] or None
    return None


class DeclaredSourceConnector(SourceConnector):
    """A source read from its mapping file."""

    def __init__(
        self,
        definition: Definition,
        session: requests.Session,
        base_url: str,
        workspace_id: str,
        flags: Any = None,
        settings: Optional[EngineSettings] = None,
    ) -> None:
        super().__init__(
            source_name=definition.source, flags=flags, session=session, settings=settings
        )
        self.definition = definition
        self.base_url = base_url.rstrip("/")
        self._workspace_id = workspace_id

    @classmethod
    def create(
        cls, flags: Any, session: Optional[Any] = None, settings: Optional[EngineSettings] = None
    ) -> Optional["SourceConnector"]:
        """None: a declared source is built from its file by ``declared_connectors``,
        one connector for each file, not one for this class."""
        return None

    def get_ardoq_workspace_id(self) -> str:
        return self._workspace_id

    def fetch_data(self) -> List[Dict[str, Any]]:
        """A declared source is synced as a model tree; the flat catalog path is unused."""
        return []

    # --- Reading -----------------------------------------------------------

    def _get(self, path: str, params: Mapping[str, Any], what: str) -> Dict[str, Any]:
        """The JSON object of a 200 answer; anything else fails the source."""
        name = self.source_name
        try:
            response = self.session.get(
                f"{self.base_url}{path}",
                params=dict(params),
                timeout=HTTP_TIMEOUT,
                allow_redirects=False,
            )
        except requests.RequestException as e:
            self._log.error("%s %s listing failed: %s", name, what, sanitize_for_log(e))
            raise APIError(f"{name} {what} listing failed: {sanitize_for_log(e)}") from e
        if response.status_code != 200:
            self._log.error("%s %s listing answered status %s.", name, what, response.status_code)
            raise APIError(f"{name} {what} listing failed: status {response.status_code}.")
        try:
            payload: object = response.json()
        except ValueError as e:
            raise APIError(f"{name} returned a malformed {what} listing.") from e
        if not is_json_object(payload):
            raise APIError(f"{name} returned a malformed {what} listing.")
        return payload

    def _fill(self, template: str, ancestors: Mapping[str, Dict[str, Any]], quote: bool) -> str:
        """``template`` with each ``{Type.path}`` replaced by what that ancestor holds."""
        filled = template
        for record_type, path in placeholders(template):
            value = _text(value_at(ancestors[record_type], path))
            if not value:
                raise APIError(
                    f"{self.source_name}: a {record_type} record holds no {path} to list under."
                )
            if quote:
                value = quote_path_segment(value, f"{record_type} {path}")
            filled = filled.replace(f"{{{record_type}.{path}}}", value)
        return filled

    def _records(
        self, collection: Collection, ancestors: Mapping[str, Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """Every record of ``collection`` under ``ancestors``, all its pages."""
        what = collection.record_type
        path = self._fill(collection.path, ancestors, quote=True)
        params: Dict[str, Any] = {
            key: self._fill(value, ancestors, quote=False)
            for key, value in collection.params.items()
        }
        paging = self.definition.paging
        records: List[Dict[str, Any]] = []
        pages = paging.max_pages if paging else 1
        for page in range(1, pages + 1):
            if paging:
                params[paging.page_param] = page
                params[paging.size_param] = paging.size
            payload = self._get(path, params, what)
            rows: object = value_at(payload, self.definition.records_path)
            if not is_json_array(rows) or not all(is_json_object(row) for row in rows):
                raise APIError(f"{self.source_name} returned a malformed {what} listing.")
            records.extend(row for row in rows if is_json_object(row))
            if paging is None:
                return records
            # The answer says whether a page follows; one that does not say is
            # read until a page comes back short.
            if paging.next_page:
                if value_at(payload, paging.next_page) is None:
                    return records
            elif len(rows) < paging.size:
                return records
        raise APIError(f"{self.source_name} {what} listing needs more than {pages} pages.")

    # --- The tree ----------------------------------------------------------

    def _node(
        self, collection: Collection, record: Dict[str, Any], parent_id: Optional[str]
    ) -> ResourceNode:
        record_id = _text(value_at(record, collection.id_path))
        if not record_id:
            raise APIError(
                f"{self.source_name} returned a {collection.record_type} without its "
                f"{collection.id_path}."
            )
        node_id = f"{self.source_name.lower()}-{collection.record_type.lower()}-{record_id}"
        if len(node_id) > MAX_NODE_ID_LENGTH:
            raise APIError(
                f"{self.source_name}: a {collection.record_type} ID is longer than the "
                f"{MAX_NODE_ID_LENGTH} characters a node ID may hold."
            )
        extra: Dict[str, Any] = {}
        for name, path in collection.fields.items():
            value = _field(value_at(record, path))
            if value is not None:
                extra[name] = value
        if collection.dog_tag_topics:
            topics: object = value_at(record, collection.dog_tag_topics)
            tags = topic_dog_tags(topics) if is_json_array(topics) else []
            stamp_dog_tag_fields(extra, {"dog-tag": tags})
        name = _text(value_at(record, collection.name_path)) if collection.name_path else ""
        description = (
            _text(value_at(record, collection.description_path))
            if collection.description_path
            else ""
        )
        return ResourceNode(
            id=node_id,
            name=name or record_id,
            depth=collection.depth,
            source=self.source_name,
            parent_id=parent_id,
            description=words_within(description, MAX_TEXT_LENGTH),
            resource_type=collection.record_type,
            extra_fields=extra,
        )

    def _read(
        self,
        collections: Tuple[Collection, ...],
        ancestors: Mapping[str, Dict[str, Any]],
        parent_id: Optional[str],
        nodes: Dict[str, ResourceNode],
    ) -> None:
        for collection in collections:
            records = self._records(collection, ancestors)
            keyed = sorted(records, key=lambda record: _text(value_at(record, collection.id_path)))
            for record in keyed:
                node = self._node(collection, record, parent_id)
                if node.id in nodes:
                    raise APIError(
                        f"{self.source_name} returned the {collection.record_type} "
                        f"{sanitize_for_log(node.id, MAX_NODE_ID_LENGTH)} more than once."
                    )
                if len(nodes) >= self.definition.max_records:
                    raise APIError(
                        f"{self.source_name} holds more than the "
                        f"{self.definition.max_records} records its file allows."
                    )
                nodes[node.id] = node
                self._read(
                    collection.children,
                    {**ancestors, collection.record_type: record},
                    node.id,
                    nodes,
                )

    def fetch_resource_tree(self) -> List[ResourceNode]:
        """Every record of every collection as a node, a parent before its children."""
        nodes: Dict[str, ResourceNode] = {}
        self._read(self.definition.collections, {}, None, nodes)
        self._log.info("%s: read %d records.", self.source_name, len(nodes))
        tree = list(nodes.values())
        # What the source reads beyond its listings, each behind its own flag.
        for enrich in ENRICHMENTS.get(self.source_name, ()):
            enrich(tree, self.session, self.base_url, self._flags, self._log)
        return tree


def _setting(settings: EngineSettings, name: str) -> str:
    value: object = getattr(settings, name.lower(), None)
    return value.strip() if isinstance(value, str) else ""


def _workspace_id(settings: EngineSettings, source_name: str) -> str:
    """The workspace the described source pushes to: its own, or the default one
    when its workspace falls back."""
    workspace = WORKSPACES_BY_ROLE[SOURCES_BY_NAME[source_name].workspace]
    own = _setting(settings, workspace.setting)
    if own or not workspace.falls_back_to_default:
        return own
    return settings.ardoq_workspace_id


def declared_connector(
    definition: Definition,
    flags: Any,
    settings: EngineSettings,
    session: Optional[requests.Session] = None,
) -> Optional[DeclaredSourceConnector]:
    """The connector of ``definition``, or None when its flag is off or it is not
    configured. A base URL that is not safe to call raises."""
    source = SOURCES_BY_NAME.get(definition.source)
    if source is None or not source.flag:
        raise ConfigurationError(
            f"The declared source {definition.source} is not in the source descriptors."
        )
    if not flags.is_enabled(source.flag, default=False):
        return None
    workspace_id = _workspace_id(settings, definition.source)
    if not workspace_id:
        return None
    base_url = _setting(settings, definition.base_url_setting)
    token = _setting(settings, definition.token_setting)
    if not base_url or not token:
        logger.warning(
            "%s or %s is not configured - skipping %s.",
            definition.base_url_setting,
            definition.token_setting,
            definition.source,
        )
        return None
    base_url = validate_url(base_url, definition.base_url_setting, allow_query=False)
    http_session = session or create_session_with_retries()
    http_session.headers.update({"Authorization": f"Bearer {token}", "Accept": definition.accept})
    return DeclaredSourceConnector(
        definition, http_session, base_url, workspace_id, flags=flags, settings=settings
    )
