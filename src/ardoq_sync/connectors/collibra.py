import logging
import re
from typing import Any, Dict, Iterator, List, Mapping, Optional, Sequence, Set, Tuple

import requests

from ardoq_sync.config import Config
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.dog_tag import stamp_dog_tag_fields
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.feature_flags import FF_CONNECTOR_COLLIBRA
from ardoq_sync.utils.json_types import EMPTY_OBJECT, is_json_array, is_json_object
from ardoq_sync.utils.security import create_session_with_retries, sanitize_for_log

HTTP_TIMEOUT_LONG = 30
ASSETS_PAGE_SIZE = 500
RELATIONS_PAGE_SIZE = 1000
DOMAINS_PAGE_SIZE = 500
# The Core API's maximum page. Attributes are read sorted by ID with a cursor, as
# the Core API documents for large collections: an offset is deprecated there, and
# the server reads past every earlier row to answer one.
ATTRIBUTES_PAGE_SIZE = 1000
MAX_CURSOR_LENGTH = 4096
# Bounds the paged reads against a server that ignores `offset`.
MAX_PAGES = 200

SYSTEM_ASSET_TYPES = ("System", "Application")
TABLE_ASSET_TYPES = ("Table", "Data Set")

DEPTH_SYSTEM = 0
DEPTH_TABLE = 1
# Governance branch: a separate tree beside the systems, so asset node IDs and
# depths are unchanged. Assets reference their domain instead of nesting in it.
DEPTH_COMMUNITY = 0
DEPTH_DOMAIN = 1

# Both spellings the platform reads a sensitivity under: the Ardoq mapper's risk score
# reads Data_Sensitivity, and the canonical model's survivorship reads either.
SENSITIVITY_FIELDS = ("Data_Sensitivity", "data_sensitivity")
MAX_SENSITIVITY_LENGTH = 100
# Sensitivity words, most sensitive first. A word counts only when no prefix negates
# it, so "unrestricted" and "non-confidential" are not restricted or confidential.
# Neither is a word after "not", "non" or "no" ("Not Public"), nor one joined to
# others by hyphens ("public-facing"): reading either as its level would call
# data less sensitive, or more, than anything says it is.
_NOT_A_LEVEL = re.compile(r"\b(?:not|non|no)[\s_-]+\w+|\w+(?:-\w+)+")
_SENSITIVITY_RANKS: Tuple[Tuple[int, "re.Pattern[str]"], ...] = (
    (3, re.compile(r"(?<![\w-])(?:restricted|secret|high)\b")),
    (2, re.compile(r"(?<![\w-])(?:confidential|medium)\b")),
    (1, re.compile(r"(?<![\w-])internal\b")),
    (0, re.compile(r"(?<![\w-])(?:public|low)\b")),
)
_MARKUP = re.compile(r"<[^>]{0,200}>")
_WHITESPACE = re.compile(r"\s+")


def sensitivity_rank(value: str) -> int:
    """3 restricted, secret or high; 2 confidential or medium; 1 internal; 0 public or
    low; -1 for a value that names none of them. A level that is negated, or that
    is part of a hyphenated word, is not named."""
    lowered = _NOT_A_LEVEL.sub(" ", value.lower())
    return next((rank for rank, words in _SENSITIVITY_RANKS if words.search(lowered)), -1)


def sensitivity_text(value: Any) -> Optional[str]:
    """An attribute value as plain text: Collibra rich text loses its markup, spaces
    collapse, and the text is bounded. None for a value that is not text."""
    if not isinstance(value, str):
        return None
    text = _WHITESPACE.sub(" ", _MARKUP.sub(" ", value)).strip()
    return text[:MAX_SENSITIVITY_LENGTH] or None


def most_sensitive(values: Sequence[str]) -> Optional[str]:
    """The value of highest rank; among equals, the last in sorted order, so the choice
    does not depend on the order Collibra returned them in."""
    return max(values, key=lambda value: (sensitivity_rank(value), value)) if values else None


class CollibraConnector(SourceConnector):
    """
    Extracts dataset/table schemas and system/application containers from the
    Collibra Core REST API, deriving coarse-grained system lineage from the
    fine-grained table-to-table flows.
    """

    def __init__(
        self,
        session: requests.Session,
        base_url: str,
        flags: Any = None,
        sensitivity_type_ids: Sequence[str] = (),
        dog_tag_type_ids: Sequence[str] = (),
        settings: Optional[EngineSettings] = None,
    ) -> None:
        """``sensitivity_type_ids`` are the attribute types (UUIDs) holding an asset's
        data sensitivity or classification, and ``dog_tag_type_ids`` those holding its
        dog-tag; without any, none is read."""
        super().__init__(source_name="Collibra", flags=flags, session=session, settings=settings)
        self.base_url = base_url.rstrip("/")
        self.sensitivity_type_ids = list(sensitivity_type_ids)
        self.dog_tag_type_ids = list(dog_tag_type_ids)

    @classmethod
    def create(
        cls, flags: Any, session: Optional[Any] = None, settings: Optional[EngineSettings] = None
    ) -> Optional["SourceConnector"]:
        active = settings or Config.current()
        if not flags.is_enabled(FF_CONNECTOR_COLLIBRA, default=False):
            return None
        if not active.collibra_ardoq_workspace_id or not active.collibra_base_url:
            return None
        if not active.collibra_api_key:
            logging.getLogger(f"{__name__}.CollibraConnector").error(
                "COLLIBRA_API_KEY is not configured - the Collibra connector is off."
            )
            return None
        http_session = session or create_session_with_retries()
        http_session.headers.update(
            {
                "Authorization": f"Bearer {active.collibra_api_key}",
                "Accept": "application/json",
            }
        )
        return cls(
            http_session,
            active.collibra_base_url,
            flags=flags,
            sensitivity_type_ids=active.collibra_sensitivity_attribute_type_ids,
            dog_tag_type_ids=active.collibra_dog_tag_attribute_type_ids,
            settings=settings,
        )

    def get_ardoq_workspace_id(self) -> str:
        # Never empty: create() builds no connector without it.
        return self.settings.collibra_ardoq_workspace_id or ""

    def fetch_data(self) -> List[Dict[str, Any]]:
        """Collibra is synced as a model tree; the flat catalog path is unused."""
        return []

    def _page(self, endpoint: str, query: Mapping[str, Any], page: int) -> Dict[str, Any]:
        """One page of a Collibra collection endpoint: the response object, whose
        ``results`` is a list. Raises APIError for any other answer."""
        url = f"{self.base_url}/rest/2.0/{endpoint}"
        try:
            resp = self.session.get(url, params=dict(query), timeout=HTTP_TIMEOUT_LONG)
            if resp.status_code != 200:
                self._log.error(
                    "Collibra %s returned status %s.",
                    sanitize_for_log(endpoint, 120),
                    resp.status_code,
                )
                raise APIError(
                    f"Collibra {endpoint} fetch failed on page {page}: status {resp.status_code}"
                )
            payload: object = resp.json()
        except (requests.RequestException, ValueError) as e:
            self._log.error(
                "Failed to fetch Collibra %s: %s",
                sanitize_for_log(endpoint, 120),
                sanitize_for_log(e),
            )
            raise APIError(
                f"Collibra {endpoint} fetch failed on page {page}: {sanitize_for_log(e)}"
            ) from e
        if not is_json_object(payload) or not is_json_array(payload.get("results", [])):
            raise APIError(f"Collibra {endpoint} fetch failed on page {page}: malformed response")
        return payload

    def _fetch_paged(
        self, endpoint: str, page_size: int, params: Optional[Mapping[str, Any]] = None
    ) -> List[Dict[str, Any]]:
        """Reads every page of a Collibra collection endpoint, with ``params`` added to
        each page's query.

        A page that fails raises APIError: the pages before it are not a complete
        collection, and syncing them would read the rest as deleted.
        """
        results: List[Dict[str, Any]] = []
        for page in range(MAX_PAGES):
            query = {**(params or {}), "limit": page_size, "offset": page * page_size}
            batch: List[Dict[str, Any]] = self._page(endpoint, query, page).get("results", [])
            if not batch:
                break
            results.extend(batch)
            if len(batch) < page_size:
                break
        else:
            raise APIError(f"Collibra {endpoint} fetch failed: more than {MAX_PAGES} pages.")

        return results

    def _attribute_batches(self, type_ids: Sequence[str]) -> Iterator[List[Dict[str, Any]]]:
        """The attributes of ``type_ids``, a page at a time, sorted by ID.

        Read with a cursor. The Core API filters attributes by type and by one
        asset only, so the pages hold every asset's attributes of those types; the
        caller keeps the ones of the assets it read. A server that does not know
        cursors, and answers the first request as an offset page or refuses it,
        is read by offset from there. Any other page that fails raises APIError.
        """
        base = {
            "typeIds": list(type_ids),
            "sortField": "ID",
            "sortOrder": "ASC",
            "limit": ATTRIBUTES_PAGE_SIZE,
        }
        cursor = ""
        by_cursor = True
        for page in range(MAX_PAGES):
            query = (
                {**base, "cursor": cursor}
                if by_cursor
                else {**base, "offset": page * ATTRIBUTES_PAGE_SIZE}
            )
            try:
                payload = self._page("attributes", query, page)
            except APIError:
                if page or not by_cursor:
                    raise
                # A server that refuses the cursor outright is asked once more, by
                # offset; a failure that is not about the cursor fails that read too.
                self._log.warning(
                    "Collibra refused a cursor for attributes; reading them by offset."
                )
                by_cursor = False
                payload = self._page("attributes", {**base, "offset": 0}, page)
            batch: List[Dict[str, Any]] = payload.get("results", [])
            if batch:
                yield batch
            following = payload.get("nextCursor")
            if by_cursor and following is not None:
                if not isinstance(following, str) or not 0 < len(following) <= MAX_CURSOR_LENGTH:
                    raise APIError(
                        f"Collibra attributes fetch failed on page {page}: malformed cursor"
                    )
                cursor = following
                continue
            # With a cursor the API reports an offset of -1; any other answer to the
            # first request is an offset page, and a full one has more after it.
            if page == 0 and by_cursor and payload.get("offset") != -1:
                by_cursor = False
            if by_cursor or len(batch) < ATTRIBUTES_PAGE_SIZE:
                return
        raise APIError(f"Collibra attributes fetch failed: more than {MAX_PAGES} pages.")

    def _asset_type_ids(self, type_names: Tuple[str, ...]) -> List[str]:
        """The IDs of the asset types named ``type_names``; empty when Collibra names
        none of them, and the asset read is then not filtered by type."""
        wanted = {name.lower() for name in type_names}
        return sorted(
            str(asset_type["id"])
            for asset_type in self._fetch_paged("assetTypes", DOMAINS_PAGE_SIZE)
            if is_json_object(asset_type)
            and str(asset_type.get("name", "")).lower() in wanted
            and isinstance(asset_type.get("id"), str)
        )

    def _relation_type_ids(self, roles: Tuple[str, ...]) -> List[str]:
        """The IDs of the relation types matching ``roles``; empty when Collibra names
        none of them, and the relation read is then not filtered by type."""
        wanted = tuple(role.lower() for role in roles)
        return sorted(
            {
                str(rel_type["id"])
                for rel_type in self._fetch_paged("relationTypes", DOMAINS_PAGE_SIZE)
                if is_json_object(rel_type)
                and isinstance(rel_type.get("id"), str)
                and any(
                    needle in str(rel_type.get(field, "")).lower()
                    for needle in wanted
                    for field in ("name", "role", "coRole")
                )
            }
        )

    @staticmethod
    def _has_type(record: Dict[str, Any], type_names: Tuple[str, ...]) -> bool:
        name = str((record.get("type") or EMPTY_OBJECT).get("name", ""))
        return name.lower() in {t.lower() for t in type_names}

    def _build_governance_nodes(
        self, domains: List[Dict[str, Any]]
    ) -> Tuple[Dict[str, ResourceNode], Dict[str, Tuple[str, str]]]:
        """Community and domain nodes, plus domain id -> (domain name, community name)."""
        nodes: Dict[str, ResourceNode] = {}
        names: Dict[str, Tuple[str, str]] = {}
        for domain in domains:
            domain_id = domain.get("id")
            if not domain_id:
                continue
            community: Dict[str, Any] = domain.get("community") or {}
            community_id = community.get("id")
            community_node_id = f"collibra-community-{community_id}" if community_id else None
            if community_node_id and community_node_id not in nodes:
                nodes[community_node_id] = ResourceNode(
                    id=community_node_id,
                    name=community.get("name") or "Unknown Community",
                    depth=DEPTH_COMMUNITY,
                    source=self.source_name,
                    resource_type="CollibraCommunity",
                )
            domain_name = domain.get("name") or "Unknown Domain"
            node_id = f"collibra-domain-{domain_id}"
            nodes[node_id] = ResourceNode(
                id=node_id,
                name=domain_name,
                # A domain without a community stays a root at its usual depth.
                depth=DEPTH_DOMAIN if community_node_id else DEPTH_COMMUNITY,
                source=self.source_name,
                parent_id=community_node_id,
                resource_type="CollibraDomain",
            )
            names[str(domain_id)] = (domain_name, community.get("name") or "")
        return nodes, names

    def _build_asset_nodes(
        self,
        assets: List[Dict[str, Any]],
        type_names: Tuple[str, ...],
        id_prefix: str,
        depth: int,
        resource_type: str,
        default_name: str,
        domain_names: Dict[str, Tuple[str, str]],
    ) -> Dict[str, ResourceNode]:
        nodes: Dict[str, ResourceNode] = {}
        for asset in assets:
            asset_id = asset.get("id")
            if not asset_id or not self._has_type(asset, type_names):
                continue
            node_id = f"{id_prefix}{asset_id}"
            domain_id = str((asset.get("domain") or EMPTY_OBJECT).get("id") or "")
            domain_name, community_name = domain_names.get(domain_id, ("", ""))
            nodes[node_id] = ResourceNode(
                id=node_id,
                name=asset.get("name") or default_name,
                depth=depth,
                source=self.source_name,
                resource_type=resource_type,
                extra_fields={"domain": domain_name, "community": community_name},
                connections=[f"collibra-domain-{domain_id}"] if domain_name else [],
            )
        return nodes

    @staticmethod
    def _relation_endpoints(relation: Dict[str, Any]) -> Tuple[Optional[str], Optional[str]]:
        source_id = (relation.get("source") or EMPTY_OBJECT).get("id")
        target_id = (relation.get("target") or EMPTY_OBJECT).get("id")
        return source_id, target_id

    def _filter_relations(
        self, relations: List[Dict[str, Any]], relation_type: str
    ) -> List[Dict[str, Any]]:
        needle = relation_type.lower()
        return [
            relation
            for relation in relations
            if needle in str((relation.get("type") or EMPTY_OBJECT).get("name", "")).lower()
        ]

    def fetch_resource_tree(self) -> List[ResourceNode]:
        self._log.info("Fetching Collibra data lineage...")

        # Both asset categories come from one paged read, of only their asset types
        # when Collibra names them: columns and terms are most of a catalogue, and an
        # unfiltered read reaches the page limit on a large one. Sorted by ID, so
        # offset pages are stable while the catalogue changes.
        type_ids = self._asset_type_ids(SYSTEM_ASSET_TYPES + TABLE_ASSET_TYPES)
        asset_params: Dict[str, Any] = {"sortField": "ID", "sortOrder": "ASC"}
        if type_ids:
            asset_params["typeIds"] = type_ids
        assets = self._fetch_paged("assets", ASSETS_PAGE_SIZE, asset_params)
        governance_nodes, domain_names = self._build_governance_nodes(
            self._fetch_paged("domains", DOMAINS_PAGE_SIZE)
        )
        nodes_map = self._build_asset_nodes(
            assets,
            SYSTEM_ASSET_TYPES,
            "collibra-system-",
            DEPTH_SYSTEM,
            "CollibraSystem",
            "Unknown System",
            domain_names,
        )
        nodes_map.update(
            self._build_asset_nodes(
                assets,
                TABLE_ASSET_TYPES,
                "collibra-table-",
                DEPTH_TABLE,
                "CollibraDataset",
                "Unknown Table",
                domain_names,
            )
        )

        relation_type_ids = self._relation_type_ids(("contains", "flows to"))
        if relation_type_ids:
            seen_rel_ids: Set[str] = set()
            relations: List[Dict[str, Any]] = []
            for rel_type_id in relation_type_ids:
                for rel in self._fetch_paged(
                    "relations",
                    RELATIONS_PAGE_SIZE,
                    {"relationTypeId": rel_type_id, "sortField": "ID", "sortOrder": "ASC"},
                ):
                    rel_id = rel.get("id")
                    if isinstance(rel_id, str) and rel_id:
                        if rel_id in seen_rel_ids:
                            continue
                        seen_rel_ids.add(rel_id)
                    relations.append(rel)
        else:
            relations = self._fetch_paged(
                "relations", RELATIONS_PAGE_SIZE, {"sortField": "ID", "sortOrder": "ASC"}
            )
        table_to_system = self._apply_containment(
            nodes_map, self._filter_relations(relations, "Contains")
        )
        self._apply_flows(nodes_map, self._filter_relations(relations, "Flows To"), table_to_system)
        # The assets of the tree: an attribute of any other asset is dropped as its
        # page is read, so a catalogue's column attributes are never all held.
        in_tree = {
            node_id.removeprefix("collibra-system-").removeprefix("collibra-table-")
            for node_id in nodes_map
        }
        self._apply_sensitivity(nodes_map, self._fetch_sensitivity(in_tree), table_to_system)
        self._apply_dog_tags(nodes_map, self._fetch_dog_tags(in_tree))

        return list(governance_nodes.values()) + list(nodes_map.values())

    def _fetch_sensitivity(self, asset_ids: Optional[Set[str]] = None) -> Dict[str, str]:
        """Asset ID -> its most sensitive value among the configured attribute types,
        for the assets in ``asset_ids``, or for every asset without them.

        One paged read of ``/rest/2.0/attributes`` filtered by type, so a page that
        fails fails the source rather than leaving assets looking unclassified.
        Nothing is read without configured types.
        """
        if not self.sensitivity_type_ids:
            return {}
        values: Dict[str, List[str]] = {}
        for batch in self._attribute_batches(self.sensitivity_type_ids):
            for attribute in batch:
                asset_id = (attribute.get("asset") or EMPTY_OBJECT).get("id")
                if not asset_id or (asset_ids is not None and str(asset_id) not in asset_ids):
                    continue
                raw = attribute.get("value")
                items = raw if is_json_array(raw) else [raw]
                texts = [text for item in items if (text := sensitivity_text(item))]
                if texts:
                    values.setdefault(str(asset_id), []).extend(texts)
        self._log.info("Read a data sensitivity for %d Collibra assets.", len(values))
        return {
            asset_id: value
            for asset_id, texts in values.items()
            if (value := most_sensitive(texts)) is not None
        }

    def _fetch_dog_tags(self, asset_ids: Optional[Set[str]] = None) -> Dict[str, List[object]]:
        """Asset ID -> the values of its dog-tag attributes: one paged read of the
        configured types, like the sensitivity read, and nothing without them."""
        if not self.dog_tag_type_ids:
            return {}
        values: Dict[str, List[object]] = {}
        for batch in self._attribute_batches(self.dog_tag_type_ids):
            for attribute in batch:
                asset_id = (attribute.get("asset") or EMPTY_OBJECT).get("id")
                if not asset_id or (asset_ids is not None and str(asset_id) not in asset_ids):
                    continue
                if attribute.get("value") is not None:
                    values.setdefault(str(asset_id), []).append(attribute["value"])
        return values

    @staticmethod
    def _apply_dog_tags(nodes_map: Dict[str, ResourceNode], tags: Dict[str, List[object]]) -> None:
        for prefix in ("collibra-system-", "collibra-table-"):
            for asset_id, values in tags.items():
                node = nodes_map.get(f"{prefix}{asset_id}")
                if node is not None:
                    stamp_dog_tag_fields(node.extra_fields, {"dog-tag": values})

    @staticmethod
    def _apply_sensitivity(
        nodes_map: Dict[str, ResourceNode],
        sensitivity: Dict[str, str],
        table_to_system: Dict[str, str],
    ) -> None:
        """Sets each asset's sensitivity, and gives each system the most sensitive of
        its own and its tables', so a system holding restricted tables is restricted."""
        held: Dict[str, List[str]] = {}
        for prefix in ("collibra-system-", "collibra-table-"):
            for asset_id, value in sensitivity.items():
                if f"{prefix}{asset_id}" in nodes_map:
                    held.setdefault(f"{prefix}{asset_id}", []).append(value)
        for table_id, system_node_id in table_to_system.items():
            table_value = sensitivity.get(table_id)
            if table_value is not None:
                held.setdefault(system_node_id, []).append(table_value)
        for node_id, candidates in held.items():
            chosen = most_sensitive(candidates)
            if chosen is not None:
                for name in SENSITIVITY_FIELDS:
                    nodes_map[node_id].extra_fields[name] = chosen

    def _apply_containment(
        self, nodes_map: Dict[str, ResourceNode], relations: List[Dict[str, Any]]
    ) -> Dict[str, str]:
        """
        Parents each table under its containing system. Collibra does not guarantee
        the relation direction, so both orientations are attempted.
        """
        table_to_system: Dict[str, str] = {}

        for relation in relations:
            source_id, target_id = self._relation_endpoints(relation)
            if not source_id or not target_id:
                continue

            for system_raw, table_raw in ((source_id, target_id), (target_id, source_id)):
                system_node_id = f"collibra-system-{system_raw}"
                table_node_id = f"collibra-table-{table_raw}"
                if system_node_id in nodes_map and table_node_id in nodes_map:
                    nodes_map[table_node_id].parent_id = system_node_id
                    table_to_system[table_raw] = system_node_id

        return table_to_system

    def _apply_flows(
        self,
        nodes_map: Dict[str, ResourceNode],
        relations: List[Dict[str, Any]],
        table_to_system: Dict[str, str],
    ) -> None:
        """Records table-level flows and aggregates them into system-level lineage."""
        system_flows: Set[Tuple[str, str]] = set()

        # What each node already connects to, as a set: a system with thousands of
        # flows was searched as a list for every one of them.
        connected: Dict[str, Set[str]] = {}

        def connect(source: str, target: str) -> None:
            connections = nodes_map[source].connections
            seen = connected.get(source)
            if seen is None:
                seen = connected[source] = set(connections)
            if target not in seen:
                seen.add(target)
                connections.append(target)

        for relation in relations:
            source_id, target_id = self._relation_endpoints(relation)
            if not source_id or not target_id:
                continue

            source_node_id = f"collibra-table-{source_id}"
            target_node_id = f"collibra-table-{target_id}"
            if source_node_id in nodes_map and target_node_id in nodes_map:
                connect(source_node_id, target_node_id)

            source_system = table_to_system.get(source_id)
            target_system = table_to_system.get(target_id)
            if source_system and target_system and source_system != target_system:
                system_flows.add((source_system, target_system))

        self._log.info("Derived %d coarse-grain lineage edges from table flows.", len(system_flows))
        for source_system, target_system in system_flows:
            connect(source_system, target_system)
