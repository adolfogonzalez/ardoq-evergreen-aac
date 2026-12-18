"""The sources the API knows: API identifier, engine source name and display metadata.

``source_name`` is the name a connector publishes under (the Unity Catalog
``source_id`` and the value ``ardoq-sync --sources`` accepts); ``id`` is the
API's lowercase identifier for it. The list is built from the source descriptors
(ADR 0040), which is where a source is added.
"""

from typing import Dict, List, Optional

from ardoq_sync.source_descriptors import LISTED_SOURCES

SOURCES: List[Dict[str, str]] = [
    {
        "id": source.api_id,
        "source_name": source.name,
        "display_name": source.display_name,
        "kind": source.kind,
        "sync_mode": source.sync_mode,
        "feature_flag": source.flag,
    }
    for source in LISTED_SOURCES
]

_BY_ID = {source["id"]: source for source in SOURCES}
_BY_SOURCE_NAME = {source["source_name"]: source for source in SOURCES}


def by_id(source_id: str) -> Optional[Dict[str, str]]:
    return _BY_ID.get(source_id)


def by_source_name(source_name: str) -> Optional[Dict[str, str]]:
    return _BY_SOURCE_NAME.get(source_name)


def metadata(source: Dict[str, str]) -> Dict[str, str]:
    """The API representation's static fields (everything but the engine name)."""
    return {key: value for key, value in source.items() if key != "source_name"}
