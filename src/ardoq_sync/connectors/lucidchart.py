"""Lucidchart documents through the Lucid REST API (ADR 0026).

Documents are found with ``POST /documents/search``, page after page through the
``Link`` header's ``next`` URL, and each one's contents read with
``GET /documents/{id}/contents`` by a small pool of workers. Every request carries
the static API key as a bearer token and ``Lucid-Api-Version: 1``.

A read is whole or the source fails for the run (ADR 0016): a search or contents
request that fails, answers anything but 200, returns a malformed body, points its
next page at another host, or needs more than ``MAX_PAGES`` pages raises
``APIError``. The one exception is a document that answers 404 after the search
listed it: it is gone, so it is skipped, as the GitHub connector skips a repository
that disappears.

The tree is document, page, then the page's groups and shapes, each under the
innermost container shape or group that holds it. Lines become connections between
shapes. ``fetch_data`` makes the run's one read, checks every page's containment,
and keeps each document's pages on the connector until the tree is built from
them; its records stay small, with a digest of the pages, because the sync keeps
them in its catalogue.
"""

import concurrent.futures
import hashlib
import html
import json
import logging
import re
import threading
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse

import requests

from ardoq_sync.config import Config
from ardoq_sync.connectors import lucidchart_design as design
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import (
    CRITICALITY_KEYS,
    MAX_HIERARCHY_DEPTH,
    OWNER_EMAIL_KEYS,
    SENSITIVITY_KEYS,
    C4Level,
    ResourceNode,
)
from ardoq_sync.setting_parsers import DEFAULT_LUCIDCHART_BASE_URL
from ardoq_sync.utils.bounded_lists import joined_within
from ardoq_sync.utils.dog_tag import stamp_dog_tag_fields
from ardoq_sync.utils.exceptions import APIError, ConfigurationError
from ardoq_sync.utils.flag_keys import (
    FF_CONNECTOR_LUCIDCHART,
    FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE,
)
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.security import (
    PerThreadSession,
    PostRetry,
    is_same_host,
    quote_path_segment,
    redact_sensitive_fields,
    sanitize_for_log,
    validate_url,
)
from ardoq_sync.utils.text import LINE_CONTROLS, MARKUP, markup_as_words, words_within

SOURCE_NAME = "Lucidchart"
PRODUCT = "lucidchart"
API_VERSION = "1"
SEARCH_PATH = "/documents/search"
SEARCH_BODY: Dict[str, Any] = {"product": [PRODUCT]}
HTTP_TIMEOUT = 30
# Lucid allows 100 contents requests per 5 seconds per account, shared with every
# other client of the account; four workers stay well below it.
MAX_WORKERS = 4
# The skipped kit documents one log line names, each whole, in at most this many
# characters with the count of the rest.
MAX_KITS_NAMED = 10
MAX_KITS_TEXT = 400
# Every request waits its turn at this rate, so a burst of small documents stays
# under the limit too: 75 requests in any 5 seconds.
MAX_REQUESTS_PER_SECOND = 15
# A 429 is retried after 1.5, 3 and 6 seconds, which outlasts Lucid's 5 second window.
RETRY_BACKOFF_FACTOR = 1.5
# Bounds a body read whole; a larger document fails the source rather than the job.
MAX_RESPONSE_BYTES = 64 * 1024 * 1024

DOCUMENT_TYPE = "LucidchartDocument"
PAGE_TYPE = "LucidchartPage"
GROUP_TYPE = "LucidchartGroup"
SHAPE_TYPE = "LucidchartShape"
DEPTH_DOCUMENT = 0
DEPTH_PAGE = 1
DEPTH_ITEM = 2

MAX_NODE_ID_LENGTH = 128
MAX_ITEM_ID_LENGTH = 256
MAX_NAME_LENGTH = 250
MAX_TEXT_LENGTH = 1024
# Text is cut to this before markup is stripped, so stripping is bounded too.
MAX_RAW_TEXT_LENGTH = 64 * 1024
MAX_CUSTOM_DATA_PAIRS = 100
# Pairs looked at for a later value of a name already kept, once the mapping is full.
MAX_CUSTOM_DATA_SCANNED = 1000
MAX_CUSTOM_DATA_KEY_LENGTH = 128
MAX_TAGS = 50
_NODE_ID_DIGEST_HEX = 32
# A part of a plain node ID: no ":", which joins the parts.
_SAFE_NODE_ID_PART = re.compile(r"^[A-Za-z0-9_\-.]+$")
SHAPE = "shape"
GROUP = "group"
# A page's item: its kind and its ID. A shape and a group may share an ID.
ItemKey = Tuple[str, str]
# A tag starts with a letter, "/" and a letter, or "!"; "lag < 5s -> worker" has none.
_KEY_NOISE = re.compile(r"[\s_\-]+")
_C4_LEVELS = {level.value.lower(): level.value for level in C4Level}


def _custom_key(name: str) -> str:
    """A custom data key as it is compared: lower-cased, without spaces, "_" or "-"."""
    return _KEY_NOISE.sub("", name).lower()


_C4_KEY = _custom_key("c4_level")
_OWNER_KEYS = tuple(_custom_key(key) for key in OWNER_EMAIL_KEYS)
_CRITICALITY_KEYS = tuple(_custom_key(key) for key in CRITICALITY_KEYS)
_SENSITIVITY_KEYS = tuple(_custom_key(key) for key in SENSITIVITY_KEYS)


def node_id(kind: str, *parts: str) -> str:
    """The ID of a node of ``kind`` named by ``parts``, joined with ":"; a digest of
    the parts when the plain ID would be too long for a batch ID or a part holds ":"
    or another character. Two different lists of parts never share an ID, whatever
    order the nodes are built in."""
    plain = f"lucidchart-{kind}-" + ":".join(parts)
    if len(plain) <= MAX_NODE_ID_LENGTH and all(_SAFE_NODE_ID_PART.fullmatch(p) for p in parts):
        return plain
    encoded = json.dumps(list(parts), ensure_ascii=True, separators=(",", ":")).encode("ascii")
    return f"lucidchart-{kind}-{hashlib.sha256(encoded).hexdigest()[:_NODE_ID_DIGEST_HEX]}"


def _one_line(value: str) -> str:
    """``value`` with markup stripped, entities decoded, and control characters
    and runs of whitespace collapsed. Text longer than ``MAX_RAW_TEXT_LENGTH``
    is read up to a space before it."""
    return markup_as_words(value, MAX_RAW_TEXT_LENGTH, LINE_CONTROLS)


def plain_text(value: object, limit: int = MAX_TEXT_LENGTH) -> str:
    """``value`` as one line of text, cut between two words to ``limit``
    characters, or nothing when its first word is longer: masking finds a host,
    an address or an identifier only whole, so a part of one would reach a
    masked environment as it stands."""
    if not isinstance(value, str):
        return ""
    return words_within(_one_line(value), limit)


def name_cut_inside_a_word(value: object, limit: int) -> str:
    """``value`` as releases before ADR 0026's note of 2026-12-22 cut it: at
    ``limit`` characters, whatever stood there. Only to find the component such
    a release pushed a name as, and rename it in place
    (``sync/cut_name_rename.py``); nothing is written with it."""
    if not isinstance(value, str):
        return ""
    text = html.unescape(MARKUP.sub(" ", value[:MAX_RAW_TEXT_LENGTH]))
    return " ".join(LINE_CONTROLS.sub(" ", text).split())[:limit]


def item_name(kind: str, text: str, shape_class: str, item_id: str) -> str:
    """The name a shape or group is pushed under: a shape's text, cut between two
    words to ``MAX_NAME_LENGTH``; without it, its class, or "Shape", and its ID;
    a group's "Group" and its ID. A name of a class and an ID longer than the
    bound is "Shape" or "Group" and a digest of the ID: never cut, and the same
    on every read."""
    if kind == SHAPE:
        named = words_within(text, MAX_NAME_LENGTH)
        if named:
            return named
        label = shape_class or "Shape"
    else:
        label = "Group"
    name = f"{label} {item_id}"
    if len(name) <= MAX_NAME_LENGTH:
        return name
    digest = hashlib.sha256(item_id.encode("utf-8")).hexdigest()[:_NODE_ID_DIGEST_HEX]
    return f"{'Shape' if kind == SHAPE else 'Group'} {digest}"


def _text_value(value: object) -> Optional[str]:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        return value
    return None


def _named_values(pairs: object, join_lists: bool) -> Tuple[Dict[str, str], List[str]]:
    """Lucid's pairs of a name and a value as one mapping of name to text, bounded,
    and the names whose value was cut to the bound. Pairs without a name, or with a
    name longer than ``MAX_CUSTOM_DATA_KEY_LENGTH``, are left out and a later pair of
    a name wins. Once the mapping holds MAX_CUSTOM_DATA_PAIRS names, no new name is
    taken. A value is cut between two words, a list between two entries with a count
    of the rest (``bounded_lists``). The value of a name that reads as a credential
    is redacted."""
    flattened: Dict[str, str] = {}
    cut: Set[str] = set()
    if not is_json_array(pairs):
        return flattened, []
    for pair in pairs[:MAX_CUSTOM_DATA_SCANNED]:
        if not is_json_object(pair):
            continue
        # Lucid's reference calls the name ``name``; its service answers ``key``.
        named = (pair.get("key"), pair.get("name"))
        name = next((text for text in named if isinstance(text, str) and text.strip()), None)
        value = pair.get("value")
        if name is None:
            continue
        key = name.strip()
        if len(key) > MAX_CUSTOM_DATA_KEY_LENGTH:
            continue
        if key not in flattened and len(flattened) >= MAX_CUSTOM_DATA_PAIRS:
            continue
        if join_lists and is_json_array(value):
            entries = [item for item in value if isinstance(item, str)]
            whole = ",".join(entries)
            text = joined_within(entries, MAX_TEXT_LENGTH, separator=",")
        else:
            whole = _text_value(value) or ""
            text = words_within(whole, MAX_TEXT_LENGTH)
        if text == whole:
            cut.discard(key)
        else:
            cut.add(key)
        flattened[key] = text
    redacted: Dict[str, str] = redact_sensitive_fields(flattened)
    return redacted, sorted(cut)


def custom_data(pairs: object) -> Dict[str, str]:
    """A shape's, group's or page's ``customData`` as one mapping of name to text."""
    return _named_values(pairs, join_lists=False)[0]


def custom_data_read(pairs: object) -> Tuple[Dict[str, str], List[str]]:
    """``custom_data`` and the names whose value was cut to the bound: a design
    takes none of those for a value of its own (``lucidchart_design``)."""
    return _named_values(pairs, join_lists=False)


def custom_attributes(attributes: object) -> Dict[str, str]:
    """A search result's ``customAttributes`` as one mapping of name to text; a list
    value is joined with commas."""
    return _named_values(attributes, join_lists=True)[0]


def _first(lookup: Mapping[str, str], keys: Sequence[str]) -> Optional[str]:
    for key in keys:
        value = lookup.get(key, "").strip()
        if value:
            return value
    return None


def attribute_fields(data: Mapping[str, str]) -> Tuple[Dict[str, Any], Optional[str]]:
    """The owner, criticality, sensitivity and C4 level fields ``data`` names, and
    the C4 level when it is one."""
    lookup: Dict[str, str] = {}
    for key, value in data.items():
        if value.strip():
            # A blank alias must not hide a later spelling of the key that has a value.
            lookup.setdefault(_custom_key(key), value)
    fields: Dict[str, Any] = {}
    for field_name, keys in (
        ("owner_email", _OWNER_KEYS),
        ("application_criticality", _CRITICALITY_KEYS),
        ("data_sensitivity", _SENSITIVITY_KEYS),
        ("c4_level", (_C4_KEY,)),
    ):
        found = _first(lookup, keys)
        if found is not None:
            fields[field_name] = found
    level = fields.get("c4_level")
    return fields, _C4_LEVELS.get(level.lower()) if isinstance(level, str) else None


def _item_id(item: Mapping[str, Any], what: str) -> str:
    value = item.get("id")
    if not isinstance(value, str) or not value or len(value) > MAX_ITEM_ID_LENGTH:
        raise APIError(f"Lucidchart returned a {what} without a usable ID.")
    return value


def _ids(value: object) -> List[str]:
    return (
        [item for item in value if isinstance(item, str) and item] if is_json_array(value) else []
    )


def _list_of_objects(container: Mapping[str, Any], key: str, what: str) -> List[Dict[str, Any]]:
    value = container.get(key)
    if value is None:
        return []
    if not is_json_array(value) or not all(is_json_object(item) for item in value):
        raise APIError(f"Lucidchart returned malformed {what}.")
    return list(value)


def _endpoint(line: Mapping[str, Any], key: str) -> Optional[str]:
    endpoint = line.get(key)
    if not is_json_object(endpoint):
        return None
    target = endpoint.get("connectedTo")
    return target if isinstance(target, str) and target else None


def _with_cuts(item: Dict[str, Any], container: Mapping[str, Any]) -> Dict[str, Any]:
    """``item`` with its container's custom data, and the names whose value was
    cut, where there are any."""
    data, cut = custom_data_read(container.get("customData"))
    item["custom_data"] = data
    if cut:
        item["custom_data_cut"] = cut
    return item


def _shape(shape: Mapping[str, Any]) -> Dict[str, Any]:
    texts = [
        area.get("text")
        for area in _list_of_objects(shape, "textAreas", "text areas")
        if isinstance(area.get("text"), str)
    ]
    contains = shape.get("contains")
    held: Dict[str, List[str]] = {"shapes": [], "groups": []}
    if is_json_object(contains):
        held = {"shapes": _ids(contains.get("shapes")), "groups": _ids(contains.get("groups"))}
    raw_class = shape.get("class")
    raw_class = raw_class if isinstance(raw_class, str) else ""
    # A class is an identifier: one longer than a name is left out, never cut.
    shape_class = raw_class if len(raw_class) <= MAX_NAME_LENGTH else ""
    item_id = _item_id(shape, "shape")
    joined = " ".join(str(text) for text in texts)
    read: Dict[str, Any] = {
        "id": item_id,
        "class": shape_class,
        "text": plain_text(joined),
        "contains": held,
    }
    _with_cuts(read, shape)
    # The name a release that cut inside a word pushed the shape as, where it
    # differs from the name it is pushed as now.
    former = (
        name_cut_inside_a_word(joined, MAX_NAME_LENGTH)
        or (f"{raw_class[:MAX_NAME_LENGTH] or 'Shape'} {item_id}"[:MAX_NAME_LENGTH])
    )
    if former != item_name(SHAPE, read["text"], shape_class, item_id):
        read["former_name"] = former
    return read


def _line(line: Mapping[str, Any], with_label: bool) -> Dict[str, Any]:
    read: Dict[str, Any] = {
        "id": _item_id(line, "line"),
        "from": _endpoint(line, "endpoint1"),
        "to": _endpoint(line, "endpoint2"),
    }
    if with_label:
        read["text"] = design.line_label(line)
    return read


def page_contents(page: Mapping[str, Any], with_labels: bool = False) -> Dict[str, Any]:
    """One page as the tree needs it, checked: every item an object with an ID.
    ``with_labels`` also keeps the text on each line, which a design reads."""
    items: object = page.get("items")
    if items is None:
        items = dict[str, Any]()
    if not is_json_object(items):
        raise APIError("Lucidchart returned a malformed page.")
    index = page.get("index")
    title = page.get("title")
    read: Dict[str, Any] = {
        "id": _item_id(page, "page"),
        "title": plain_text(title, MAX_NAME_LENGTH),
        "index": index if isinstance(index, int) and not isinstance(index, bool) else 0,
        "custom_data": custom_data(page.get("customData")),
        "shapes": [_shape(shape) for shape in _list_of_objects(items, "shapes", "shapes")],
        "groups": [
            _with_cuts(
                {"id": _item_id(group, "group"), "members": _ids(group.get("members"))}, group
            )
            for group in _list_of_objects(items, "groups", "groups")
        ],
        "lines": [_line(line, with_labels) for line in _list_of_objects(items, "lines", "lines")],
    }
    former = name_cut_inside_a_word(title, MAX_NAME_LENGTH)
    if former != read["title"]:
        read["former_title"] = former
    return read


def document_fields(document: Mapping[str, Any]) -> Dict[str, Any]:
    """The search result's metadata a document node carries."""
    fields: Dict[str, Any] = {}
    for field_name, key in (
        ("view_url", "viewUrl"),
        ("edit_url", "editUrl"),
        ("last_modified", "lastModified"),
    ):
        value = document.get(key)
        # A link or a time cut short is no longer one: one too long is left out.
        if isinstance(value, str) and value and len(value) <= MAX_TEXT_LENGTH:
            fields[field_name] = value
    for field_name, key in (("version", "version"), ("page_count", "pageCount")):
        value = document.get(key)
        if isinstance(value, int) and not isinstance(value, bool):
            fields[field_name] = value
    tags = document.get("customTags")
    if is_json_array(tags):
        fields["custom_tags"] = sorted(
            {plain_text(tag, MAX_NAME_LENGTH) for tag in tags[:MAX_TAGS] if isinstance(tag, str)}
            - {""}
        )
    return fields


class _PageTree:
    """The parents and depths of one page's groups and shapes.

    An item's parent is the holder with the longest chain of holders above it: the
    innermost, whether a container lists only what it holds directly or everything
    inside it. Building the tree fails on an ID two items of one kind share, on a
    containment cycle and on nesting deeper than the model allows.
    """

    def __init__(self, page: Mapping[str, Any], where: str) -> None:
        self._where = where
        shapes: List[Dict[str, Any]] = page["shapes"]
        groups: List[Dict[str, Any]] = page["groups"]
        known: Set[ItemKey] = set()
        for kind, items in ((SHAPE, shapes), (GROUP, groups)):
            for item in items:
                key = (kind, str(item["id"]))
                if key in known:
                    raise APIError(f"Lucidchart {where} holds two {kind}s with one ID.")
                known.add(key)
        self.candidates: Dict[ItemKey, Set[ItemKey]] = {}
        for shape in shapes:
            holder = (SHAPE, str(shape["id"]))
            self._hold(holder, [(SHAPE, held) for held in shape["contains"]["shapes"]], known)
            self._hold(holder, [(GROUP, held) for held in shape["contains"]["groups"]], known)
        for group in groups:
            # A member is named by its ID alone, so it is whichever items have it.
            members = [(kind, held) for held in group["members"] for kind in (SHAPE, GROUP)]
            self._hold((GROUP, str(group["id"])), members, known)
        # The length of the longest chain of holders above each item.
        self._height: Dict[ItemKey, int] = {}
        for key in sorted(known):
            self._measure(key)
        self.parent: Dict[ItemKey, Optional[ItemKey]] = {key: self._innermost(key) for key in known}
        self.depth: Dict[ItemKey, int] = {
            key: DEPTH_ITEM + height for key, height in self._height.items()
        }

    def _hold(self, holder: ItemKey, held: Sequence[ItemKey], known: Set[ItemKey]) -> None:
        for item in held:
            if item in known and item != holder:
                self.candidates.setdefault(item, set()).add(holder)

    def _measure(self, start: ItemKey) -> None:
        """Sets ``_height`` for ``start`` and every holder above it, without recursion:
        a page may nest further than the interpreter's stack before it is refused."""
        stack = [start]
        on_path: Set[ItemKey] = set()
        while stack:
            item = stack[-1]
            if item in self._height:
                stack.pop()
                continue
            holders = self.candidates.get(item, set())
            pending = sorted(holder for holder in holders if holder not in self._height)
            if pending:
                on_path.add(item)
                if on_path.intersection(pending):
                    raise APIError(f"Lucidchart {self._where} holds a containment cycle.")
                stack.extend(pending)
                continue
            height = 1 + max(self._height[holder] for holder in holders) if holders else 0
            if DEPTH_ITEM + height > MAX_HIERARCHY_DEPTH:
                raise APIError(f"Lucidchart {self._where} nests deeper than the model allows.")
            self._height[item] = height
            on_path.discard(item)
            stack.pop()

    def _innermost(self, item: ItemKey) -> Optional[ItemKey]:
        holders = self.candidates.get(item)
        if not holders:
            return None
        return max(holders, key=lambda holder: (self._height[holder], holder))


class _Pacer:
    """Spaces the calls of every thread at least ``1 / per_second`` apart."""

    def __init__(self, per_second: float) -> None:
        self._interval = 1.0 / per_second
        self._lock = threading.Lock()
        self._next = 0.0

    def wait(self) -> None:
        with self._lock:
            now = time.monotonic()
            turn = max(now, self._next)
            self._next = turn + self._interval
        if turn > now:
            time.sleep(turn - now)


class LucidchartConnector(SourceConnector):
    """Connector for every Lucidchart document a Lucid API key can read."""

    MAX_PAGES = 500

    def __init__(
        self,
        api_key: str,
        base_url: str = DEFAULT_LUCIDCHART_BASE_URL,
        flags: Any = None,
        session: Optional[requests.Session] = None,
        settings: Optional[EngineSettings] = None,
        design_workspace: bool = False,
    ) -> None:
        super().__init__(source_name=SOURCE_NAME, flags=flags, session=session, settings=settings)
        # With the design workspace on, shapes are read as a C4 design (ADR 0065).
        self._design = design_workspace
        # How many documents of the last read were the kit of ready-made shapes.
        self.design_kits_skipped = 0
        self.base_url = base_url.rstrip("/")
        # Every request carries these explicitly: a worker's session is created bare.
        self._headers = {
            "Authorization": f"Bearer {api_key}",
            "Lucid-Api-Version": API_VERSION,
            "Accept": "application/json",
        }
        # The search's POSTs only read, so they are retried as GETs are.
        self._sessions = PerThreadSession(
            session,
            PostRetry.IDEMPOTENT,
            max_response_bytes=MAX_RESPONSE_BYTES,
            backoff_factor=RETRY_BACKOFF_FACTOR,
        )
        self._pacer = _Pacer(MAX_REQUESTS_PER_SECOND)
        # Each document's pages from the run's one read, by document ID.
        self._last_pages: Optional[Dict[str, List[Dict[str, Any]]]] = None
        # By document ID, the title a release that cut inside a word gave it,
        # where that differs from the one it is given now.
        self._former_titles: Dict[str, str] = {}
        # By node ID, the name a release that cut inside a word pushed the node
        # as, where it differs from the one the last tree built gives it: the
        # run renames such a component in place (``sync/cut_name_rename.py``).
        # The report holds this mapping itself, filled while a tree is built.
        self._former_names: Dict[str, str] = {}

    @property
    def design_workspace(self) -> bool:
        """Whether this connector was built to read designs. The run asks this,
        and not the flag again, so one run follows one decision."""
        return self._design

    @classmethod
    def create(
        cls, flags: Any, session: Optional[Any] = None, settings: Optional[EngineSettings] = None
    ) -> Optional["SourceConnector"]:
        active = settings or Config.current()
        if not flags.is_enabled(FF_CONNECTOR_LUCIDCHART, default=False):
            return None
        if not active.lucidchart_api_key:
            logging.getLogger(f"{__name__}.LucidchartConnector").warning(
                "LUCIDCHART_API_KEY is not configured - skipping."
            )
            return None
        if not (active.lucidchart_ardoq_workspace_id or active.ardoq_workspace_id):
            return None
        design_workspace = bool(
            flags.is_enabled(FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE, default=False)
        )
        if design_workspace:
            problem = design.isolation_problem(active)
            if problem is not None:
                # A design workspace shared with the running estate is refused, and
                # the run with it: nothing is written to either side by mistake.
                raise ConfigurationError(
                    f"{FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE} is on and {problem}."
                )
        base_url = validate_url(
            active.lucidchart_base_url or DEFAULT_LUCIDCHART_BASE_URL,
            "LUCIDCHART_BASE_URL",
            allow_query=False,
        )
        return cls(
            active.lucidchart_api_key,
            base_url,
            flags=flags,
            session=session,
            settings=settings,
            design_workspace=design_workspace,
        )

    def get_ardoq_workspace_id(self) -> str:
        return self.settings.lucidchart_ardoq_workspace_id or self.settings.ardoq_workspace_id

    def release_run_data(self) -> None:
        self._last_pages = None

    def close(self) -> None:
        self._sessions.close()
        super().close()

    # --- Reading -----------------------------------------------------------

    def _payload(self, response: requests.Response, what: str) -> object:
        """The JSON of a 200 response; anything else fails the source."""
        if response.status_code != 200:
            self._log.error("Lucidchart %s answered status %s.", what, response.status_code)
            raise APIError(f"Lucidchart {what} failed: status {response.status_code}.")
        if len(response.content) > MAX_RESPONSE_BYTES:
            raise APIError(f"Lucidchart {what} is larger than {MAX_RESPONSE_BYTES} bytes.")
        try:
            return response.json()
        except ValueError as e:
            self._log.error("Lucidchart %s is not JSON: %s", what, sanitize_for_log(e))
            raise APIError(f"Lucidchart returned malformed {what}.") from e

    def _send(self, method: str, url: str, what: str, body: Optional[Any] = None) -> Any:
        session = self._sessions.get()
        self._pacer.wait()
        try:
            if method == "POST":
                return session.post(
                    url,
                    json=body,
                    headers=self._headers,
                    timeout=HTTP_TIMEOUT,
                    allow_redirects=False,
                )
            return session.get(
                url, headers=self._headers, timeout=HTTP_TIMEOUT, allow_redirects=False
            )
        except requests.RequestException as e:
            self._log.error("Lucidchart %s failed: %s", what, sanitize_for_log(e))
            raise APIError(f"Lucidchart {what} failed: {sanitize_for_log(e)}") from e

    def _next_url(self, response: requests.Response) -> Optional[str]:
        link: object = (response.links.get("next") or {}).get("url")
        if not isinstance(link, str) or not link:
            return None
        if not is_same_host(self.base_url, link):
            # The request carries the key, so it goes only to the configured host.
            self._log.error("Refusing a Lucidchart search page link to another host.")
            raise APIError("Lucidchart pointed its next search page at another host.")
        search_path = urlparse(self.base_url).path.rstrip("/") + SEARCH_PATH
        if urlparse(link).path.rstrip("/") != search_path:
            # The search body is POSTed to the link, so it must be the search.
            self._log.error("Refusing a Lucidchart search page link outside the search.")
            raise APIError("Lucidchart pointed its next search page outside the search.")
        return link

    def search_documents(self) -> List[Dict[str, Any]]:
        """Every Lucidchart document the key can read, by ID, without trashed ones."""
        url = f"{self.base_url}{SEARCH_PATH}"
        found: Dict[str, Dict[str, Any]] = {}
        for page in range(1, self.MAX_PAGES + 1):
            what = f"document search page {page}"
            response = self._send("POST", url, what, SEARCH_BODY)
            documents = self._payload(response, what)
            if not is_json_array(documents) or not all(is_json_object(d) for d in documents):
                raise APIError(f"Lucidchart returned a malformed {what}.")
            for document in documents:
                document_id = document.get("documentId")
                if not isinstance(document_id, str) or not document_id:
                    raise APIError(f"Lucidchart returned a document without an ID on {what}.")
                if document.get("trashed") or document.get("product", PRODUCT) != PRODUCT:
                    continue
                found.setdefault(document_id, document)
            next_url = self._next_url(response)
            if next_url is None:
                break
            url = next_url
        else:
            raise APIError(f"Lucidchart search failed: more than {self.MAX_PAGES} pages.")
        self._log.info("Found %d Lucidchart documents.", len(found))
        return [found[document_id] for document_id in sorted(found)]

    def read_pages(self, document_id: str) -> Optional[List[Dict[str, Any]]]:
        """The document's pages in index order, or None when it no longer exists."""
        segment = quote_path_segment(document_id, "Lucidchart document ID")
        url = f"{self.base_url}/documents/{segment}/contents"
        what = f"contents of document {sanitize_for_log(document_id, 80)}"
        response = self._send("GET", url, what)
        if response.status_code == 404:
            self._log.warning(
                "Lucidchart document %s vanished after the search; skipping it.",
                sanitize_for_log(document_id, 80),
            )
            return None
        contents = self._payload(response, what)
        if not is_json_object(contents):
            raise APIError(f"Lucidchart returned malformed {what}.")
        pages = [
            page_contents(page, self._design) for page in _list_of_objects(contents, "pages", what)
        ]
        where = f"document {sanitize_for_log(document_id, 80)}"
        if len({page["id"] for page in pages}) != len(pages):
            raise APIError(f"Lucidchart {where} holds two pages with one ID.")
        for page in pages:
            # Checked while reading: a page the tree cannot be built from fails the
            # source before anything of this run is kept.
            _PageTree(page, where)
        return sorted(pages, key=lambda page: (page["index"], page["id"]))

    def _read_all(self, documents: Sequence[Mapping[str, Any]]) -> List[Optional[List[Any]]]:
        """Each document's pages, in the documents' order, by at most MAX_WORKERS
        workers. The first failure cancels what has not started and is raised."""
        ids = [str(document["documentId"]) for document in documents]
        if len(ids) < 2:
            return [self.read_pages(document_id) for document_id in ids]
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(MAX_WORKERS, len(ids)), thread_name_prefix="lucidchart"
        ) as pool:
            futures = [pool.submit(self.read_pages, document_id) for document_id in ids]
            try:
                concurrent.futures.wait(futures, return_when=concurrent.futures.FIRST_EXCEPTION)
            finally:
                # After a failure, and when this thread is interrupted while waiting.
                for future in futures:
                    future.cancel()
            return [future.result() for future in futures]

    def fetch_data(self) -> List[Dict[str, Any]]:
        """The run's one read: one record per document, its pages kept for the tree."""
        try:
            documents = self.search_documents()
            contents = self._read_all(documents)
        finally:
            self._sessions.close()
        records: List[Dict[str, Any]] = []
        pages_by_document: Dict[str, List[Dict[str, Any]]] = {}
        former_titles: Dict[str, str] = {}
        kits: List[str] = []
        for document, pages in zip(documents, contents, strict=True):
            if pages is None:
                continue
            document_id = str(document["documentId"])
            if self._design and design.is_design_kit(pages):
                # The kit's shapes design nothing until they are copied.
                kits.append(document_id)
                continue
            pages_by_document[document_id] = pages
            encoded = json.dumps(pages, sort_keys=True, separators=(",", ":")).encode("utf-8")
            title = document.get("title")
            name = plain_text(title, MAX_NAME_LENGTH)
            former = name_cut_inside_a_word(title, MAX_NAME_LENGTH)
            if former != name:
                former_titles[document_id] = former
            records.append(
                {
                    "id": document_id,
                    "name": name,
                    "type": DOCUMENT_TYPE,
                    "fields": document_fields(document),
                    "attributes": custom_attributes(document.get("customAttributes")),
                    "content_sha256": hashlib.sha256(encoded).hexdigest(),
                }
            )
        self._last_pages = pages_by_document
        self._former_titles = former_titles
        self.design_kits_skipped = len(kits)
        if kits:
            self._log.warning(
                "Skipped %d Lucidchart document(s) that are the C4 design kit itself, which "
                "designs nothing: %s. Stop sharing the kit with the integration user.",
                len(kits),
                sanitize_for_log(
                    joined_within(sorted(kits), MAX_KITS_TEXT, most=MAX_KITS_NAMED),
                    MAX_KITS_TEXT,
                ),
            )
        self._log.info("Read %d Lucidchart documents.", len(records))
        return records

    # --- Tree --------------------------------------------------------------

    def fetch_resource_tree(self) -> List[ResourceNode]:
        return self.resource_tree_from(self.fetch_data())

    def resource_tree_from(self, data: List[Dict[str, Any]]) -> List[ResourceNode]:
        """The document, page, group and shape tree of the records ``fetch_data``
        returned this run. Names are as drawn: the sync qualifies the ones that
        repeat when it pushes the tree. The pages kept from the read are released."""
        if self._last_pages is None:
            data = self.fetch_data()
        pages_by_document, self._last_pages = self._last_pages or {}, None
        self._former_names = {}
        self._state(former_names=self._former_names)
        nodes: List[ResourceNode] = []
        for record in sorted(
            (r for r in data if isinstance(r.get("id"), str) and r["id"] in pages_by_document),
            key=lambda r: str(r["id"]),
        ):
            nodes.extend(self._document_nodes(record, pages_by_document[str(record["id"])]))
        self._log.info("Built Lucidchart tree: %d nodes.", len(nodes))
        return nodes

    def _document_nodes(
        self, record: Mapping[str, Any], pages: Sequence[Mapping[str, Any]]
    ) -> List[ResourceNode]:
        document_id = str(record["id"])
        fields: Dict[str, Any] = dict(record.get("fields") or {})
        stamp_dog_tag_fields(fields, record.get("attributes") or {})
        doc_node = node_id("doc", document_id)
        name = str(record.get("name") or document_id)
        if document_id in self._former_titles:
            self._former(doc_node, self._former_titles[document_id] or document_id, name)
        nodes = [
            ResourceNode(
                id=doc_node,
                name=name,
                depth=DEPTH_DOCUMENT,
                source=self.source_name,
                description="Lucidchart document",
                resource_type=DOCUMENT_TYPE,
                extra_fields=fields,
            )
        ]
        for page in pages:
            nodes.extend(self._page_nodes(document_id, doc_node, page))
        return nodes

    def _page_nodes(
        self, document_id: str, doc_node: str, page: Mapping[str, Any]
    ) -> List[ResourceNode]:
        page_id = str(page["id"])
        page_node = node_id("page", document_id, page_id)
        numbered = f"Page {int(page.get('index') or 0) + 1}"
        page_title = str(page.get("title") or numbered)
        if "former_title" in page:
            self._former(page_node, str(page["former_title"] or numbered), page_title)
        page_fields: Dict[str, Any] = {"page_index": page.get("index", 0)}
        if page.get("custom_data"):
            page_fields["custom_data"] = dict(page["custom_data"])
        nodes = [
            ResourceNode(
                id=page_node,
                name=page_title,
                depth=DEPTH_PAGE,
                source=self.source_name,
                parent_id=doc_node,
                description="Lucidchart page",
                resource_type=PAGE_TYPE,
                extra_fields=page_fields,
            )
        ]
        tree = _PageTree(page, f"document {sanitize_for_log(document_id, 80)}")
        ids: Dict[ItemKey, str] = {
            (kind, str(item["id"])): node_id(kind, document_id, page_id, str(item["id"]))
            for kind, items in ((GROUP, page["groups"]), (SHAPE, page["shapes"]))
            for item in items
        }
        connections = self._connections(page, ids)
        for item in page["groups"]:
            nodes.append(self._item_node(item, GROUP, tree, ids, page_node, page_title, []))
        for item in page["shapes"]:
            nodes.append(
                self._item_node(
                    item,
                    SHAPE,
                    tree,
                    ids,
                    page_node,
                    page_title,
                    connections.get(item["id"], []),
                )
            )
        if self._design:
            shapes = {str(item["id"]): ids[(SHAPE, str(item["id"]))] for item in page["shapes"]}
            by_node = {node.id: node for node in nodes}
            design.stamp_relationships(
                page["lines"],
                {shape: by_node[node].name for shape, node in shapes.items()},
                {shape: by_node[node].extra_fields for shape, node in shapes.items()},
            )
        return nodes

    @staticmethod
    def _connections(page: Mapping[str, Any], ids: Mapping[ItemKey, str]) -> Dict[str, List[str]]:
        """Shape ID -> the node IDs of the shapes its lines reach, sorted, distinct."""
        shapes = {shape["id"] for shape in page["shapes"]}
        found: Dict[str, Set[str]] = {}
        for line in page["lines"]:
            start, end = line.get("from"), line.get("to")
            if start in shapes and end in shapes and start != end:
                found.setdefault(str(start), set()).add(ids[(SHAPE, str(end))])
        return {shape: sorted(targets) for shape, targets in found.items()}

    def _item_node(
        self,
        item: Mapping[str, Any],
        kind: str,
        tree: _PageTree,
        ids: Mapping[ItemKey, str],
        page_node: str,
        page_title: str,
        connections: List[str],
    ) -> ResourceNode:
        item_id = str(item["id"])
        resource_type = SHAPE_TYPE if kind == SHAPE else GROUP_TYPE
        data: Dict[str, str] = dict(item.get("custom_data") or {})
        fields: Dict[str, Any] = {"page_title": page_title}
        name = item_name(kind, str(item.get("text") or ""), str(item.get("class") or ""), item_id)
        if resource_type == SHAPE_TYPE:
            fields["shape_class"] = item.get("class", "")
            if item.get("text"):
                fields["text"] = item["text"]
            if "former_name" in item:
                self._former(ids[(kind, item_id)], str(item["former_name"]), name)
        else:
            fields["member_count"] = len(item.get("members") or [])
            self._former(ids[(kind, item_id)], f"Group {item_id}"[:MAX_NAME_LENGTH], name)
        if data:
            fields["custom_data"] = data
        attributes, c4_level = attribute_fields(data)
        fields.update(attributes)
        stamp_dog_tag_fields(fields, data)
        if self._design:
            designed, design_type = design.design_fields(
                data, c4_level, item.get("custom_data_cut") or ()
            )
            fields.update(designed)
            resource_type = design_type or resource_type
        parent = tree.parent.get((kind, item_id))
        return ResourceNode(
            id=ids[(kind, item_id)],
            name=name,
            depth=tree.depth[(kind, item_id)],
            source=self.source_name,
            parent_id=ids[parent] if parent is not None else page_node,
            description=f"Lucidchart {'shape' if kind == SHAPE else 'group'}",
            resource_type=resource_type,
            c4_level=c4_level,
            extra_fields=fields,
            connections=connections,
        )

    def _former(self, node: str, former: str, name: str) -> None:
        """Notes the name a release that cut inside a word pushed ``node`` as,
        where it differs from ``name``, the one it is pushed as now."""
        if former != name:
            self._former_names[node] = former
