"""Provider-neutral threat-intelligence records, named after STIX 2.1 kinds."""

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple

from ardoq_sync.utils.security import sanitize_for_log
from ardoq_sync.utils.text import words_within

# The evidence category of a complete threat-intelligence snapshot.
THREAT_INTEL_CATEGORY = "threat_intel"
KIND_VULNERABILITY = "vulnerability"
KIND_THREAT_ACTOR = "threat-actor"
KIND_INTRUSION_SET = "intrusion-set"
KIND_CAMPAIGN = "campaign"
KIND_MALWARE = "malware"
KIND_ATTACK_PATTERN = "attack-pattern"

# Edge directions: actor/campaign/malware -> vulnerability; vulnerability -> technique.
RELATION_TARGETS = "targets"
RELATION_USES = "uses"

PROVIDER_GTI = "GTI"
PROVIDER_SENTINEL = "Sentinel"

MAX_NAME_LENGTH = 200
MAX_DESCRIPTION_LENGTH = 2000
MAX_ATTRIBUTE_LENGTH = 200


def log_safe_text(value: Any, max_len: int) -> str:
    """Untrusted provider text, without control characters and without a truncation marker."""
    if value is None:
        return ""
    return sanitize_for_log(value, max_len + 1)[:max_len]


def clean_words(value: Any, max_len: int) -> str:
    """``log_safe_text`` for a text of several words, such as a description: one
    longer than ``max_len`` is cut between two words, never inside one, and
    is empty when its first word is longer (ADR 0067)."""
    if value is None:
        return ""
    return words_within(sanitize_for_log(value, max_len + 1)[: max_len + 1], max_len)


@dataclass(frozen=True)
class IntelObject:
    provider: str
    provider_id: str
    kind: str
    name: str
    description: str = ""
    cve_id: Optional[str] = None
    cpes: Tuple[str, ...] = ()
    # Sorted for deterministic evidence output.
    attributes: Tuple[Tuple[str, str], ...] = ()

    @property
    def key(self) -> str:
        return f"{self.provider}:{self.provider_id}"

    @classmethod
    def build(
        cls,
        provider: str,
        provider_id: str,
        kind: str,
        name: Any,
        description: Any = "",
        cve_id: Optional[str] = None,
        cpes: Iterable[str] = (),
        attributes: Optional[Dict[str, Any]] = None,
    ) -> "IntelObject":
        cleaned_attributes = tuple(
            sorted(
                (log_safe_text(k, 64), log_safe_text(v, MAX_ATTRIBUTE_LENGTH))
                for k, v in (attributes or {}).items()
                if v not in (None, "", [], {})
            )
        )
        return cls(
            provider=provider,
            provider_id=log_safe_text(provider_id, MAX_NAME_LENGTH),
            kind=kind,
            name=log_safe_text(name, MAX_NAME_LENGTH)
            or log_safe_text(provider_id, MAX_NAME_LENGTH),
            description=clean_words(description, MAX_DESCRIPTION_LENGTH),
            cve_id=cve_id,
            cpes=tuple(cpes),
            attributes=cleaned_attributes,
        )

    def attribute(self, name: str) -> Optional[str]:
        return dict(self.attributes).get(name)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "key": self.key,
            "provider": self.provider,
            "providerId": self.provider_id,
            "kind": self.kind,
            "name": self.name,
            "description": self.description,
            "cveId": self.cve_id,
            "cpes": list(self.cpes),
            "attributes": dict(self.attributes),
        }


@dataclass(frozen=True)
class IntelLink:
    source_key: str
    target_key: str
    relation: str

    def to_dict(self) -> Dict[str, str]:
        return {"source": self.source_key, "target": self.target_key, "relation": self.relation}


@dataclass(frozen=True)
class Exposure:
    """A component that runs something an intel record describes."""

    component_node_id: str
    intel_key: str
    match: str
    matched_on: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "component": self.component_node_id,
            "intel": self.intel_key,
            "match": self.match,
            "matchedOn": self.matched_on,
        }


@dataclass
class IntelBundle:
    """Objects and links gathered from one provider for one lookup."""

    objects: List[IntelObject] = field(default_factory=list[IntelObject])
    links: List[IntelLink] = field(default_factory=list[IntelLink])
