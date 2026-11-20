"""vSphere tags of the inventory, through the vSphere Automation tagging API.

The VMware connector reads the tags attached to every inventory item it lists, so
a dog-tag kept as a vSphere tag reaches the item's node (ADR 0022). A tag belongs
to a category: the category's name is the tag's key and the tag's name its value,
so a dog-tag is a tag named ``APM12345`` in a category named ``dog-tag``.

Tags only enrich the inventory. When vCenter refuses the account the tagging
privilege (401 or 403), the inventory still syncs without them, as AWX job
templates do; any other failure fails the source (ADR 0016).
"""

import logging
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple
from urllib.parse import quote

import requests

from ardoq_sync.utils.exceptions import APIError, IntegrationError
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.security import PerThreadSession, sanitize_for_log, validate_id

TAGGING_PATH = "/api/cis/tagging"
ATTACHED_TAGS_ACTION = "/tag-association?action=list-attached-tags-on-objects"
# The vSphere managed object type of each inventory kind the connector lists.
OBJECT_TYPES: Mapping[str, str] = {
    "datacenter": "Datacenter",
    "cluster": "ClusterComputeResource",
    "host": "HostSystem",
    "vm": "VirtualMachine",
    "datastore": "Datastore",
    "network": "Network",
}
OBJECTS_PER_REQUEST = 500
# Bounds the distinct tags and categories read; more fails the source.
MAX_TAGS = 10_000
# Tag and category details read at once: each is one request, and an estate with
# thousands of distinct tags read them one after another.
MAX_DETAIL_WORKERS = 6
_DENIED = frozenset({401, 403})
_THREADS = "vsphere-tags"

ObjectKey = Tuple[str, str]


class TaggingDenied(APIError):
    """vCenter refused the account the tagging privilege."""


class VSphereTagReader:
    """Reads the tags attached to inventory items, keyed by (kind, vCenter ID)."""

    def __init__(self, sessions: PerThreadSession, base_url: str, timeout: int) -> None:
        self._log = logging.getLogger(f"{__name__}.VSphereTagReader")
        # Each thread that reads takes its own session from it.
        self._sessions = sessions
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout

    def read(self, objects: Iterable[ObjectKey]) -> Dict[ObjectKey, Dict[str, List[str]]]:
        """Each object's tags, as category name to its sorted tag names. Objects
        without a tag are left out. Raises TaggingDenied on a refusal and APIError
        on any other failure."""
        keys = [(kind, item) for kind, item in objects if kind in OBJECT_TYPES]
        attached: Dict[ObjectKey, List[str]] = {}
        for start in range(0, len(keys), OBJECTS_PER_REQUEST):
            chunk = keys[start : start + OBJECTS_PER_REQUEST]
            attached.update(self._attached(chunk))
        tag_ids = sorted({tag for tags in attached.values() for tag in tags})
        if len(tag_ids) > MAX_TAGS:
            raise APIError(f"VMware Fetch Failed: more than {MAX_TAGS} distinct tags.")
        tags = dict(
            zip(
                tag_ids,
                self._sessions.map(self._tag, tag_ids, MAX_DETAIL_WORKERS, _THREADS),
                strict=True,
            )
        )
        category_ids = sorted({category for _, category in tags.values()})
        if len(category_ids) > MAX_TAGS:
            raise APIError(f"VMware Fetch Failed: more than {MAX_TAGS} tag categories.")
        categories = dict(
            zip(
                category_ids,
                self._sessions.map(self._category, category_ids, MAX_DETAIL_WORKERS, _THREADS),
                strict=True,
            )
        )
        result: Dict[ObjectKey, Dict[str, List[str]]] = {}
        for key, ids in attached.items():
            by_category: Dict[str, List[str]] = {}
            for tag_id in ids:
                name, category = tags[tag_id]
                by_category.setdefault(categories[category], []).append(name)
            if by_category:
                result[key] = {name: sorted(values) for name, values in by_category.items()}
        self._log.info("Read vSphere tags of %d inventory items.", len(result))
        return result

    def _attached(self, chunk: List[ObjectKey]) -> Dict[ObjectKey, List[str]]:
        kind_of = {(OBJECT_TYPES[kind], item): kind for kind, item in chunk}
        body = {"object_ids": [{"type": OBJECT_TYPES[kind], "id": item} for kind, item in chunk]}
        payload = self._request("post", ATTACHED_TAGS_ACTION, body)
        if not is_json_array(payload):
            raise APIError("VMware Fetch Failed: vCenter returned malformed tag associations.")
        attached: Dict[ObjectKey, List[str]] = {}
        for entry in payload:
            object_id = entry.get("object_id") if is_json_object(entry) else None
            tag_ids = entry.get("tag_ids") if is_json_object(entry) else None
            if not is_json_object(object_id) or not is_json_array(tag_ids):
                raise APIError("VMware Fetch Failed: vCenter returned a malformed tag association.")
            kind = kind_of.get((str(object_id.get("type")), str(object_id.get("id"))))
            if kind is None:
                continue
            attached[(kind, str(object_id["id"]))] = [str(tag) for tag in tag_ids if tag]
        return attached

    def _tag(self, tag_id: str) -> Tuple[str, str]:
        detail = self._request("get", f"/tag/{self._quoted(tag_id)}")
        name = detail.get("name") if is_json_object(detail) else None
        category = detail.get("category_id") if is_json_object(detail) else None
        if not isinstance(name, str) or not isinstance(category, str) or not category:
            raise APIError("VMware Fetch Failed: vCenter returned a malformed tag.")
        return name, category

    def _category(self, category_id: str) -> str:
        detail = self._request("get", f"/category/{self._quoted(category_id)}")
        name = detail.get("name") if is_json_object(detail) else None
        if not isinstance(name, str):
            raise APIError("VMware Fetch Failed: vCenter returned a malformed tag category.")
        return name

    @staticmethod
    def _quoted(identifier: str) -> str:
        try:
            return quote(validate_id(identifier, "vSphere tag", 256), safe="")
        except IntegrationError as e:
            raise APIError("VMware Fetch Failed: a tag has no valid identifier.") from e

    def _request(self, method: str, path: str, body: Optional[Any] = None) -> object:
        url = f"{self._base_url}{TAGGING_PATH}{path}"
        session = self._sessions.get()
        try:
            response = (
                session.post(url, json=body, timeout=self._timeout)
                if method == "post"
                else session.get(url, timeout=self._timeout)
            )
            if response.status_code in _DENIED:
                raise TaggingDenied(
                    f"VMware tags not read: vCenter refused the tagging privilege "
                    f"(status {response.status_code})."
                )
            response.raise_for_status()
            return response.json()
        except requests.RequestException as e:
            self._log.error("vSphere tagging request failed: %s", sanitize_for_log(e))
            raise APIError(f"VMware Fetch Failed: {sanitize_for_log(e)}") from e
        except ValueError as e:
            raise APIError(f"VMware Fetch Failed: {sanitize_for_log(e)}") from e
