import logging
import re
import time
from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, Iterator, List, Mapping, Optional, Sequence, Set, Tuple

import requests

from ardoq_sync.collibra_relation_rules import (
    CONNECTS,
    CONTAINMENT_FIELD,
    CONTAINS,
    DEFAULT_RELATION_RULES,
    ELEMENT,
    FLOWS,
    FLOWS_FIELD,
    FLOWS_TO,
    FOUND,
    HEAD,
    MEANINGS,
    NONE_FOUND,
    NOT_READ_OFF,
    NOT_REPORTED_UNDRAWN,
    RELATIONSHIPS_FIELD,
    ROLLED_UP_RANK_FIELD,
    RelationRule,
    state_without,
)
from ardoq_sync.config import Config
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.collibra_relations import Relations, ends_of, resolve_rules, uuid_of
from ardoq_sync.data_architecture.sensitivity import sensitivity_rank
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.dog_tag import stamp_dog_tag_fields
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.flag_keys import FF_CONNECTOR_COLLIBRA
from ardoq_sync.utils.json_types import EMPTY_OBJECT, is_json_array, is_json_object
from ardoq_sync.utils.security import create_session_with_retries, sanitize_for_log
from ardoq_sync.utils.text import words_within

HTTP_TIMEOUT_LONG = 30
ASSETS_PAGE_SIZE = 500
RELATIONS_PAGE_SIZE = 1000
# The Core API's maximum page: its relation types have no cursor and no unique
# sort, so the fewer pages their list takes, the less a change between two
# pages can move a row out of it.
RELATION_TYPES_PAGE_SIZE = 1000
# How many ends of flows are asked for one at a time, after the whole read of
# what data elements belong to was cut: each costs a request for each type.
MAX_ELEMENT_LOOKUPS = 1000
# And for no longer than this in all: they are one request after another.
ELEMENT_LOOKUPS_SECONDS = 300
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
SYSTEM_PREFIX = "collibra-system-"
TABLE_PREFIX = "collibra-table-"
# How many of the configured types Collibra lacks are named in one log line.
MAX_TYPES_LOGGED = 10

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
_MARKUP = re.compile(r"<[^>]{0,200}>")
_WHITESPACE = re.compile(r"\s+")


def sensitivity_text(value: Any) -> Optional[str]:
    """An attribute value as plain text: Collibra rich text loses its markup, spaces
    collapse, and a text longer than is kept is cut between two words (ADR 0067).
    None for a value that is not text, and for one word longer than is kept."""
    if not isinstance(value, str):
        return None
    text = _WHITESPACE.sub(" ", _MARKUP.sub(" ", value)).strip()
    return words_within(text, MAX_SENSITIVITY_LENGTH) or None


def most_sensitive(values: Sequence[str]) -> Optional[str]:
    """The value of highest rank; among equals, the last in sorted order, so the choice
    does not depend on the order Collibra returned them in."""
    return max(values, key=lambda value: (sensitivity_rank(value), value)) if values else None


class ReadCut(APIError):
    """A paged read reached ``MAX_PAGES`` with more to come."""


@dataclass
class RelationTally:
    """What was read of the relation types of one meaning.

    configured: a rule of the meaning is set. types: how many of its types
    Collibra holds. relations: the relations of those types that were read.
    skipped: answers that were no relation of the type asked for, or lacked an
    end. cut: a read stopped at the limit.
    """

    configured: bool = False
    types: int = 0
    relations: int = 0
    skipped: int = 0
    cut: bool = False


@dataclass
class FlowsDrawn:
    """What the flows that were read did to the tree.

    targets: node -> the nodes a flow connects it to. ends: the nodes a drawn
    flow starts from, reaches or was lifted to. without: the nodes only flows
    that drew nothing were lifted to. placed: flows that connected something.
    undrawn: flows lifted to the tree that connected nothing. unlifted: flows
    with an end no asset of the tree was found for.
    """

    targets: Dict[str, Set[str]] = field(default_factory=dict[str, Set[str]])
    ends: Set[str] = field(default_factory=set[str])
    without: Set[str] = field(default_factory=set[str])
    placed: int = 0
    undrawn: int = 0
    unlifted: int = 0


class CollibraConnector(SourceConnector):
    """
    Extracts dataset/table schemas and system/application containers from the
    Collibra Core REST API, deriving coarse-grained system lineage from the
    fine-grained flows Collibra records, between tables or between their
    columns (ADR 0073).
    """

    def __init__(
        self,
        session: requests.Session,
        base_url: str,
        flags: Any = None,
        sensitivity_type_ids: Sequence[str] = (),
        dog_tag_type_ids: Sequence[str] = (),
        settings: Optional[EngineSettings] = None,
        relation_rules: Optional[Sequence[RelationRule]] = None,
    ) -> None:
        """``sensitivity_type_ids`` are the attribute types (UUIDs) holding an asset's
        data sensitivity or classification, and ``dog_tag_type_ids`` those holding its
        dog-tag; without any, none is read. ``relation_rules`` say which relation
        types are read and what each means: the documented defaults when left out,
        and no relation at all when empty."""
        super().__init__(source_name="Collibra", flags=flags, session=session, settings=settings)
        self.base_url = base_url.rstrip("/")
        self.sensitivity_type_ids = list(sensitivity_type_ids)
        self.dog_tag_type_ids = list(dog_tag_type_ids)
        self.relation_rules: Tuple[RelationRule, ...] = (
            DEFAULT_RELATION_RULES if relation_rules is None else tuple(relation_rules)
        )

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
            relation_rules=active.collibra_relation_types,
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

    def _cursor_batches(
        self, endpoint: str, base: Mapping[str, Any], page_size: int
    ) -> Iterator[List[Dict[str, Any]]]:
        """A collection of ``endpoint``, filtered by ``base``, a page at a time.

        Read with a cursor, which the Core API prefers to an offset: an offset is
        deprecated there, and the server reads past every earlier row to answer
        one. A server that does not know cursors, and answers the first request
        as an offset page or refuses it, is read by offset from there. Any other
        page that fails raises APIError, and a collection of more than
        ``MAX_PAGES`` pages raises ``ReadCut`` after the last page it gave. No
        sort is asked for: the relations endpoint documents none, so pages read
        by offset may repeat or miss a row of a catalogue that changes meanwhile.
        """
        asked = {**base, "limit": page_size}
        cursor = ""
        by_cursor = True
        for page in range(MAX_PAGES):
            query = (
                {**asked, "cursor": cursor} if by_cursor else {**asked, "offset": page * page_size}
            )
            try:
                payload = self._page(endpoint, query, page)
            except APIError:
                if page or not by_cursor:
                    raise
                # A server that refuses the cursor outright is asked once more, by
                # offset; a failure that is not about the cursor fails that read too.
                self._log.warning(
                    "Collibra refused a cursor for %s; reading them by offset.",
                    sanitize_for_log(endpoint, 120),
                )
                by_cursor = False
                payload = self._page(endpoint, {**asked, "offset": 0}, page)
            batch: List[Dict[str, Any]] = payload.get("results", [])
            if batch:
                yield batch
            following = payload.get("nextCursor")
            if by_cursor and following is not None:
                if not isinstance(following, str) or not 0 < len(following) <= MAX_CURSOR_LENGTH:
                    raise APIError(
                        f"Collibra {endpoint} fetch failed on page {page}: malformed cursor"
                    )
                cursor = following
                continue
            # With a cursor the API reports an offset of -1; any other answer to the
            # first request is an offset page, and a full one has more after it.
            if page == 0 and by_cursor and payload.get("offset") != -1:
                by_cursor = False
            if by_cursor or len(batch) < page_size:
                return
        # By cursor the last page named a next one. By offset it was only full:
        # one row past the limit tells a longer collection from one that ends there.
        beyond = {**base, "limit": 1, "offset": MAX_PAGES * page_size}
        if by_cursor or self._page(endpoint, beyond, MAX_PAGES).get("results"):
            raise ReadCut(f"Collibra {endpoint} fetch failed: more than {MAX_PAGES} pages.")

    def _attribute_batches(self, type_ids: Sequence[str]) -> Iterator[List[Dict[str, Any]]]:
        """The attributes of ``type_ids``, a page at a time, sorted by ID.

        The Core API filters attributes by type and by one asset only, so the
        pages hold every asset's attributes of those types; the caller keeps the
        ones of the assets it read.
        """
        base = {"typeIds": list(type_ids), "sortField": "ID", "sortOrder": "ASC"}
        return self._cursor_batches("attributes", base, ATTRIBUTES_PAGE_SIZE)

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

        systems = frozenset(
            node_id.removeprefix(SYSTEM_PREFIX)
            for node_id in nodes_map
            if node_id.startswith(SYSTEM_PREFIX)
        )
        tables = frozenset(
            node_id.removeprefix(TABLE_PREFIX)
            for node_id in nodes_map
            if node_id.startswith(TABLE_PREFIX)
        )
        relations, tallies, listed = self._read_relations(systems | tables)
        table_to_system = self._apply_containment(nodes_map, relations, systems, tables)
        drawn = self._apply_flows(nodes_map, relations, table_to_system, systems, tables)
        self._state_relations(nodes_map, tallies, table_to_system, drawn, listed)
        # The assets of the tree: an attribute of any other asset is dropped as its
        # page is read, so a catalogue's column attributes are never all held.
        in_tree = set(systems | tables)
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
        its own and its tables', so a system holding restricted tables is restricted.

        A system whose value is its tables' and not its own says so, with the
        value's rank: it is a conclusion of this read and no statement of
        Collibra's about the system, and the curated model does not let it
        lower what another source states (ADR 0073).
        """
        held: Dict[str, List[str]] = {}
        stated: Dict[str, str] = {}
        for prefix in (SYSTEM_PREFIX, TABLE_PREFIX):
            for asset_id, value in sensitivity.items():
                if f"{prefix}{asset_id}" in nodes_map:
                    held.setdefault(f"{prefix}{asset_id}", []).append(value)
                    stated[f"{prefix}{asset_id}"] = value
        for table_id, system_node_id in table_to_system.items():
            table_value = sensitivity.get(table_id)
            if table_value is not None:
                held.setdefault(system_node_id, []).append(table_value)
        for node_id, candidates in held.items():
            chosen = most_sensitive(candidates)
            if chosen is None:
                continue
            fields = nodes_map[node_id].extra_fields
            for name in SENSITIVITY_FIELDS:
                fields[name] = chosen
            own = stated.get(node_id)
            if own is None or sensitivity_rank(chosen) > sensitivity_rank(own):
                fields[ROLLED_UP_RANK_FIELD] = sensitivity_rank(chosen)

    def _relation_types(self) -> Optional[List[object]]:
        """Collibra's relation types, or None when the list may not be whole.

        The endpoint has no cursor and sorts only by a role, which is not
        unique, so two pages of it are not known to hold every row once. The
        list is taken as whole when it is as long as the total Collibra gives
        and names no type twice; one page needs no total. A list that fails
        either is not resolved from: a configured type missing from it would
        read as a type Collibra lacks.
        """
        rows: List[object] = []
        total: object = None
        pages = 0
        for page in range(MAX_PAGES):
            query = {"limit": RELATION_TYPES_PAGE_SIZE, "offset": page * RELATION_TYPES_PAGE_SIZE}
            payload = self._page("relationTypes", query, page)
            batch: List[object] = payload.get("results", [])
            total = payload.get("total", total)
            pages += 1
            rows.extend(batch)
            if len(batch) < RELATION_TYPES_PAGE_SIZE:
                break
        counted = total if isinstance(total, int) and not isinstance(total, bool) else -1
        ids = [uuid_of(row.get("id")) for row in rows if is_json_object(row)]
        distinct = len({type_id for type_id in ids if type_id is not None})
        whole = (
            distinct == len([type_id for type_id in ids if type_id is not None])
            and (counted < 0 or counted == len(rows))
            and (pages == 1 or counted >= 0)
        )
        if whole:
            return rows
        self._log.warning(
            "Collibra's relation types were not read whole: %d rows in %d pages, %d "
            "distinct types, a total of %d given; no relation is read.",
            len(rows),
            pages,
            distinct,
            counted,
        )
        return None

    def _read_relations(
        self, tree: FrozenSet[str]
    ) -> Tuple[Relations, Dict[str, RelationTally], bool]:
        """The relations of the configured types, what was read of each
        meaning, and whether the relation types could be listed whole. A
        relation is told by the ID of its type (ADR 0073).

        Containment is read whole: a page that fails, or more pages than the
        limit, fails the source, since half a catalogue's structure would move
        tables out of their systems. Flows are read next, and only then the
        relations that say which table or data set a data element belongs to,
        of which the ones that name an end of a flow are kept. A read of
        either that reaches the limit is cut there, counted and logged; after
        a cut read of the elements, the ends of flows still without a table
        are asked for one at a time, to a limit.
        """
        relations = Relations()
        tallies = {
            meaning: RelationTally(any(rule.meaning == meaning for rule in self.relation_rules))
            for meaning in MEANINGS
        }
        if not self.relation_rules:
            return relations, tallies, True
        listed = self._relation_types()
        if listed is None:
            if tallies[CONTAINS].configured:
                # No table can be placed, so every table would leave its system and
                # every system lose its tables' sensitivity: as for cut containment.
                raise APIError("Collibra relationTypes fetch failed: the list was not read whole.")
            return relations, tallies, False
        resolved, missing = resolve_rules(self.relation_rules, listed)
        if missing:
            self._log.info(
                "Collibra holds %d of the %d configured relation types; it lacks: %s",
                len(resolved),
                len(self.relation_rules),
                sanitize_for_log(", ".join(missing[:MAX_TYPES_LOGGED]), 1200),
            )
        for meaning in (CONTAINS, FLOWS, ELEMENT):
            # The ends of the flows that are data elements; with none, the
            # largest read of a catalogue is not made.
            wanted = relations.flow_ends(tree) if meaning == ELEMENT else set[str]()
            if meaning == ELEMENT and not wanted:
                continue
            of_meaning = [
                (tid, rule) for tid, rule in sorted(resolved.items()) if rule.meaning == meaning
            ]
            for type_id, rule in of_meaning:
                tallies[meaning].types += 1
                self._read_type(type_id, rule, relations, tallies[meaning], wanted)
            if meaning == ELEMENT and tallies[meaning].cut:
                self._read_elements(of_meaning, relations, tallies[meaning], wanted)
        return relations, tallies, True

    def _read_elements(
        self,
        rules: Sequence[Tuple[str, RelationRule]],
        relations: Relations,
        tally: RelationTally,
        wanted: Set[str],
    ) -> None:
        """Asks, one element at a time, what the ends of flows belong to that
        the cut read did not reach. The relations endpoint filters by one
        source or one target, so each element costs one request for each type:
        ``MAX_ELEMENT_LOOKUPS`` elements are asked for, in the order of their
        IDs, and only an ID that is a UUID is sent. The read counts as whole
        again when every such element was asked for and no answer was a full
        page, which is more than an element belongs to and what a server that
        ignores the filter answers. A request that fails, or the end of
        ``ELEMENT_LOOKUPS_SECONDS``, stops the asking and leaves the read cut:
        it does not fail the source."""
        open_ends = sorted(end for end in wanted if end not in relations.element_holders)
        asked = [end for end in open_ends if uuid_of(end) is not None][:MAX_ELEMENT_LOOKUPS]
        # The end a rule names is the holder, so the element is the other one.
        planned = [
            (type_id, rule, "targetId" if rule.end == HEAD else "sourceId", element)
            for type_id, rule in rules
            for element in asked
        ]
        full = answered = 0
        stopped = ""
        started = time.monotonic()
        for type_id, rule, side, element in planned:
            if time.monotonic() - started >= ELEMENT_LOOKUPS_SECONDS:
                stopped = "the time allowed ran out"
                break
            query = {"relationTypeId": type_id, side: element, "limit": RELATIONS_PAGE_SIZE}
            try:
                batch: List[object] = self._page("relations", query, 0).get("results", [])
            except APIError as error:
                # The flows are lineage already marked cut: one lookup that fails
                # leaves them so, and the tree that was read is kept.
                stopped = f"a request failed: {sanitize_for_log(error, 300)}"
                break
            answered += 1
            full += len(batch) >= RELATIONS_PAGE_SIZE
            for relation in batch:
                self._keep(relation, type_id, rule, relations, tally, wanted)
        tally.cut = full > 0 or len(asked) < len(open_ends) or answered < len(planned)
        self._log.warning(
            "After the cut, %d of the %d ends of flows without a table were asked for "
            "one at a time, in %d of %d requests, %d answers were full pages; the read "
            "of data elements is %s.",
            len(asked),
            len(open_ends),
            answered,
            len(planned),
            full,
            "still cut" if tally.cut else "whole for them",
        )
        if stopped:
            self._log.warning(
                "The requests for the ends of flows stopped after %d of %d: %s",
                answered,
                len(planned),
                sanitize_for_log(stopped, 400),
            )

    @staticmethod
    def _keep(
        relation: object,
        type_id: str,
        rule: RelationRule,
        relations: Relations,
        tally: RelationTally,
        wanted: Set[str],
    ) -> None:
        """Counts one answer, and keeps it when it is a relation of the type."""
        ends = ends_of(relation, type_id, rule)
        if ends is None:
            tally.skipped += 1
            return
        tally.relations += 1
        named, other = ends
        if rule.meaning == CONTAINS:
            relations.add_containment(named, other)
        elif rule.meaning == FLOWS:
            relations.flows.add(ends)
        elif other in wanted:
            relations.add_element(named, other)

    def _read_type(
        self,
        type_id: str,
        rule: RelationRule,
        relations: Relations,
        tally: RelationTally,
        wanted: Set[str],
    ) -> None:
        try:
            for batch in self._cursor_batches(
                "relations", {"relationTypeId": type_id}, RELATIONS_PAGE_SIZE
            ):
                for relation in batch:
                    self._keep(relation, type_id, rule, relations, tally, wanted)
        except ReadCut:
            if rule.meaning == CONTAINS:
                raise
            tally.cut = True
            self._log.warning(
                "The Collibra relations of one %s type were cut at %d pages; %d of the "
                "meaning are read so far.",
                rule.meaning,
                MAX_PAGES,
                tally.relations,
            )

    def _holds_relations(self) -> bool:
        """Whether Collibra holds a relation of any type: one request for one."""
        return bool(self._page("relations", {"limit": 1}, 0).get("results"))

    def _apply_containment(
        self,
        nodes_map: Dict[str, ResourceNode],
        relations: Relations,
        systems: FrozenSet[str],
        tables: FrozenSet[str],
    ) -> Dict[str, str]:
        """Parents each table under the nearest system that contains it, through
        whatever Collibra records between them. Of several systems equally near,
        the first by ID is taken, so the choice does not depend on the order
        Collibra answered in."""
        table_to_system: Dict[str, str] = {}
        several = 0
        for table in sorted(tables):
            found = relations.nearest(table, systems)
            if not found:
                continue
            several += len(found) > 1
            system_node_id = f"{SYSTEM_PREFIX}{found[0]}"
            nodes_map[f"{TABLE_PREFIX}{table}"].parent_id = system_node_id
            table_to_system[table] = system_node_id
        if several:
            self._log.warning(
                "%d Collibra tables are contained by more than one system; each is "
                "placed under the first by ID.",
                several,
            )
        return table_to_system

    def _apply_flows(
        self,
        nodes_map: Dict[str, ResourceNode],
        relations: Relations,
        table_to_system: Dict[str, str],
        systems: FrozenSet[str],
        tables: FrozenSet[str],
    ) -> "FlowsDrawn":
        """Records each flow between the tables it lifts to, and between their
        systems. A flow counts as drawn only when it connected something: one
        inside a single asset, or between a table under no system and a system,
        is lifted and draws nothing."""
        tree = systems | tables
        drawn = FlowsDrawn()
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
            drawn.targets.setdefault(source, set()).add(target)

        def node_of(asset: str) -> str:
            return f"{SYSTEM_PREFIX if asset in systems else TABLE_PREFIX}{asset}"

        def system_of(asset: str) -> Optional[str]:
            return f"{SYSTEM_PREFIX}{asset}" if asset in systems else table_to_system.get(asset)

        for sender, receiver in sorted(relations.flows):
            senders = relations.nearest(sender, tree, elements=True)
            receivers = relations.nearest(receiver, tree, elements=True)
            if not senders or not receivers:
                drawn.unlifted += 1
                continue
            joined = False
            for source in senders:
                for target in receivers:
                    if source == target:
                        continue
                    if source in tables and target in tables:
                        connect(f"{TABLE_PREFIX}{source}", f"{TABLE_PREFIX}{target}")
                        joined = True
                    source_system, target_system = system_of(source), system_of(target)
                    if source_system and target_system and source_system != target_system:
                        system_flows.add((source_system, target_system))
                        drawn.ends.update((source_system, target_system))
                        joined = True
            ends = {node_of(asset) for asset in (*senders, *receivers)}
            if joined:
                drawn.placed += 1
                drawn.ends.update(ends)
            else:
                drawn.undrawn += 1
                drawn.without.update(ends)

        self._log.info("Derived %d coarse-grain lineage edges from table flows.", len(system_flows))
        for source_system, target_system in sorted(system_flows):
            connect(source_system, target_system)
        drawn.without -= drawn.ends
        return drawn

    def _state_relations(
        self,
        nodes_map: Dict[str, ResourceNode],
        tallies: Mapping[str, RelationTally],
        table_to_system: Mapping[str, str],
        drawn: "FlowsDrawn",
        listed: bool,
    ) -> None:
        """Says on every asset what was found of its containment and its flows,
        or why nothing was: none found, not reported or not read. Keeps the type
        of each connection for the curated model, which Ardoq is not sent."""
        contains, flows, elements = tallies[CONTAINS], tallies[FLOWS], tallies[ELEMENT]
        unread = listed and (
            (contains.configured and not contains.relations)
            or (flows.configured and not flows.relations)
        )
        others = self._holds_relations() if unread else False
        # A list of types not read whole fails the source where containment is
        # configured, so its state never has to say so.
        without_containment = state_without(
            contains.configured, False, contains.relations, len(table_to_system), others
        )
        # While the read that lifts a flow to its table is cut, a flow is not
        # known to be absent from any asset.
        flows_cut = flows.cut or elements.cut
        without_flows = state_without(
            flows.configured, flows_cut, flows.relations, drawn.placed, others, listed
        )
        holding = set(table_to_system.values())
        for node_id, node in nodes_map.items():
            held = node.parent_id is not None or node_id in holding
            node.extra_fields[CONTAINMENT_FIELD] = FOUND if held else without_containment
            node.extra_fields[FLOWS_FIELD] = (
                FOUND
                if node_id in drawn.ends
                else NOT_REPORTED_UNDRAWN
                if node_id in drawn.without
                else without_flows
            )
            if node.connections:
                targets = drawn.targets.get(node_id, set())
                node.extra_fields[RELATIONSHIPS_FIELD] = [
                    [target, FLOWS_TO if target in targets else CONNECTS]
                    for target in node.connections
                ]
        self._log.info(
            "Collibra relations: %d of containment in %d types placed %d tables; %d flows in "
            "%d types, %d drawn, %d lifted and not drawn, %d not lifted; %d of data elements "
            "in %d types; %d answers skipped.",
            contains.relations,
            contains.types,
            len(table_to_system),
            flows.relations,
            flows.types,
            drawn.placed,
            drawn.undrawn,
            drawn.unlifted,
            elements.relations,
            elements.types,
            contains.skipped + flows.skipped + elements.skipped,
        )
        for what, state in (("containment", without_containment), ("flows", without_flows)):
            if state not in (NONE_FOUND, NOT_READ_OFF):
                self._log.warning("Collibra %s for assets that show none: %s", what, state)
        if drawn.without:
            self._log.warning(
                "%d Collibra assets have flows that join no two tables and no two systems.",
                len(drawn.without),
            )
