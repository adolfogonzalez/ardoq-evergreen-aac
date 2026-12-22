import logging
from dataclasses import dataclass
from typing import List, Optional, Set, Tuple

from ardoq_sync.config import Config
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.source_descriptors import TRAIT_RUNTIME, sources_with

# Only cloud and virtualisation inventory is evaluated; other sources carry no
# infrastructure resource types the threat registry can match against.
CLOUD_SOURCES = frozenset(sources_with(TRAIT_RUNTIME))
# Every cloud and VMware tree holds its resources at this depth, below the account
# or datacenter and the region, type folder or cluster that group them.
RESOURCE_DEPTH = 2


@dataclass(frozen=True)
class ThreatMatch:
    """A cloud resource whose type matches a ``THREAT_REGISTRY`` rule.

    ``threat_id`` is the knowledge-base threat's node ID, the form the IriusRisk
    library migration publishes (``iriusrisk_threat_<ref>``). The sync turns each
    match into a reference from that threat to the resource.
    """

    resource: ResourceNode
    threat_id: str


def _resource_view(node: ResourceNode) -> ResourceNode:
    """Lightweight link-view projection stripping heavyweight push-only payloads."""
    if (
        not node.description
        and not node.connections
        and not node.relationships
        and not node.technologies
        and not node.known_vulnerabilities
        and not node.nfr_requirements
        and not node.security_interfaces
    ):
        return node
    return ResourceNode(
        id=node.id,
        name=node.name,
        depth=node.depth,
        source=node.source,
        parent_id=node.parent_id,
        resource_type=node.resource_type,
        c4_level=node.c4_level,
        extra_fields=node.extra_fields,
    )


class ThreatEngine:
    """Matches discovered cloud resources to the knowledge-base threats that
    ``THREAT_REGISTRY`` assigns to their resource types; it creates nothing itself."""

    def __init__(self, settings: Optional[EngineSettings] = None) -> None:
        self._log = logging.getLogger(f"{__name__}.ThreatEngine")
        self._settings = settings

    @property
    def settings(self) -> EngineSettings:
        """The settings this object was built with, or the ones in force when it
        was built with none."""
        return self._settings if self._settings is not None else Config.current()

    def process(self, nodes: List[ResourceNode]) -> List[ThreatMatch]:
        """One match per (resource, threat) whose registry key occurs in the resource type."""
        registry = self.settings.threat_registry
        if not registry:
            return []

        matches: List[ThreatMatch] = []
        seen: Set[Tuple[str, str]] = set()
        for node in nodes:
            # Accounts, regions, type folders and clusters only group resources; a
            # threat matched to one would name a resource type, not a resource.
            if node.source not in CLOUD_SOURCES or node.depth < RESOURCE_DEPTH:
                continue
            resource_type = (node.resource_type or "").lower()
            view: Optional[ResourceNode] = None
            for key, threat_id in registry.items():
                if key not in resource_type or (node.id, threat_id) in seen:
                    continue
                seen.add((node.id, threat_id))
                if view is None:
                    view = _resource_view(node)
                matches.append(ThreatMatch(view, threat_id))

        if matches:
            self._log.info("ThreatEngine matched %d resource threat(s).", len(matches))
        return matches
