"""A stand-in for Collibra's Core API (ADR 0073): what ``/rest/2.0`` answers,
by endpoint, in the shape its documentation gives.

A relation names its type by ``id`` and ``resourceType`` and carries no name
of it; a relation type has an ``id``, a ``publicId``, a ``role`` and a
``coRole``. Collections are paged by cursor, with ``nextCursor`` while more
follows and an ``offset`` of -1, or by offset for a server told to know no
cursor. Only ``get`` exists: the connector reads Collibra and never writes.

No Collibra instance stands behind any of it. The shapes are those of the
documentation, and nothing a test proves here is proven against an instance.
"""

from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, cast

import requests
from _testsupport import FakeResponse

BASE_URL = "https://collibra.example.com"
MAX_LIMIT = 1000


def uuid(number: int) -> str:
    """A resource ID of the documented form, told apart by ``number``."""
    return f"00000000-0000-0000-0000-{number:012x}"


def asset(asset_id: str, name: str, type_name: str, **more: Any) -> Dict[str, Any]:
    return {"id": asset_id, "name": name, "type": {"name": type_name}, **more}


def relation_type(
    number: int, public_id: Optional[str], role: str = "", co_role: str = ""
) -> Dict[str, Any]:
    held: Dict[str, Any] = {
        "id": uuid(number),
        "resourceType": "RelationType",
        "role": role,
        "coRole": co_role,
    }
    if public_id is not None:
        held["publicId"] = public_id
    return held


def relation(source: str, target: str, type_number: int, number: int = 0) -> Dict[str, Any]:
    return {
        "id": uuid(0xF000 + number),
        "resourceType": "Relation",
        "source": {"id": source, "resourceType": "Asset"},
        "target": {"id": target, "resourceType": "Asset"},
        "type": {"id": uuid(type_number), "resourceType": "RelationType"},
    }


class FakeCollibra:
    """Collibra's answers, and every question it was asked."""

    def __init__(
        self,
        assets: Sequence[Mapping[str, Any]] = (),
        relation_types: Sequence[Mapping[str, Any]] = (),
        relations: Sequence[Mapping[str, Any]] = (),
        domains: Sequence[Mapping[str, Any]] = (),
        attributes: Sequence[Mapping[str, Any]] = (),
    ) -> None:
        self.held: Dict[str, List[Mapping[str, Any]]] = {
            "assets": list(assets),
            "assetTypes": [],
            "relationTypes": list(relation_types),
            "relations": list(relations),
            "domains": list(domains),
            "attributes": list(attributes),
        }
        self.asked: List[Tuple[str, Dict[str, Any]]] = []
        self.headers: Dict[str, str] = {}
        # A server that answers every relation whatever type was asked for.
        self.ignores_the_type = False
        # A server that knows no cursor and answers an offset page.
        self.knows_cursors = True
        # A server that answers every relation whatever source or target was asked for.
        self.ignores_the_end = False
        # The most relations one page holds, below what the request allows.
        self.page_size = MAX_LIMIT
        # The total an endpoint gives in place of its count of rows; None gives none.
        self.totals: Dict[str, Optional[int]] = {}

    def session(self) -> requests.Session:
        return cast(requests.Session, self)

    def asked_of(self, endpoint: str) -> List[Dict[str, Any]]:
        return [params for asked, params in self.asked if asked == endpoint]

    def get(
        self, url: str, params: Optional[Mapping[str, Any]] = None, **_: object
    ) -> FakeResponse:
        prefix = f"{BASE_URL}/rest/2.0/"
        if not url.startswith(prefix):
            raise AssertionError(f"asked outside the Core API: {url}")
        endpoint = url[len(prefix) :]
        query = dict(params or {})
        self.asked.append((endpoint, query))
        if endpoint not in self.held:
            return FakeResponse(404)
        rows = list(self.held[endpoint])
        if endpoint == "relations" and "relationTypeId" in query and not self.ignores_the_type:
            rows = [row for row in rows if row["type"]["id"] == query["relationTypeId"]]
        if endpoint == "relations" and not self.ignores_the_end:
            for end, key in (("source", "sourceId"), ("target", "targetId")):
                if key in query:
                    rows = [row for row in rows if row[end]["id"] == query[key]]
        if endpoint == "attributes":
            rows = [row for row in rows if row["type"]["id"] in query["typeIds"]]
        limit = int(query.get("limit") or MAX_LIMIT)
        if endpoint == "relations":
            limit = min(limit, self.page_size)
        by_cursor = "cursor" in query and self.knows_cursors
        start = int(query["cursor"] or 0) if by_cursor else int(query.get("offset") or 0)
        payload: Dict[str, Any] = {
            "results": rows[start : start + limit],
            "limit": limit,
            "offset": -1 if by_cursor else start,
            "total": -1 if by_cursor else len(rows),
        }
        if endpoint in self.totals and not by_cursor:
            payload["total"] = self.totals[endpoint]
            if payload["total"] is None:
                del payload["total"]
        if by_cursor and start + limit < len(rows):
            payload["nextCursor"] = str(start + limit)
        return FakeResponse(200, payload)

    def close(self) -> None:
        """Nothing is open."""
