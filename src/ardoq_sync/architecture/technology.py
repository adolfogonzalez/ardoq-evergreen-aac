"""Technologies declared on architecture components, and CPE matching.

A CPE match requires equal part, vendor and product; versions are not
range-checked. Technologies without a CPE match on provider name search only.
"""

import re
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from ardoq_sync.utils.json_types import is_json_array, is_json_object

MAX_TECHNOLOGIES_PER_COMPONENT = 50
MAX_TECHNOLOGY_NAME_LENGTH = 100
MAX_VERSION_LENGTH = 50

# Safe to embed in a provider search filter without escaping.
_TECHNOLOGY_NAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._+/-]{0,99}$")
_CPE_PATTERN = re.compile(r"^cpe:2\.3:[aho*-]:[^:\s]+:[^:\s]+(:[^\s]*)?$")
_CVE_PATTERN = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,7}$")
_ALLOWED_KEYS = frozenset({"name", "cpe", "version"})

MATCH_CPE = "cpe"
MATCH_NAME = "name"
MATCH_DECLARED_CVE = "declared-cve"


class TechnologyError(ValueError):
    """Raised when a declared technology or CVE does not satisfy the contract."""


@dataclass(frozen=True)
class Technology:
    name: str
    cpe: Optional[str] = None
    version: Optional[str] = None

    @property
    def cpe_product_key(self) -> Optional[Tuple[str, str, str]]:
        return cpe_product_key(self.cpe) if self.cpe else None

    def to_dict(self) -> Dict[str, str]:
        result = {"name": self.name}
        if self.cpe:
            result["cpe"] = self.cpe
        if self.version:
            result["version"] = self.version
        return result


def is_safe_technology_name(value: Any) -> bool:
    return isinstance(value, str) and bool(_TECHNOLOGY_NAME_PATTERN.fullmatch(value))


def is_cve_id(value: Any) -> bool:
    return isinstance(value, str) and bool(_CVE_PATTERN.fullmatch(value))


def is_cpe(value: Any) -> bool:
    return isinstance(value, str) and bool(_CPE_PATTERN.fullmatch(value))


def cpe_product_key(cpe: str) -> Optional[Tuple[str, str, str]]:
    """Returns (part, vendor, product) for a CPE 2.3 name, or None if it is malformed."""
    if not is_cpe(cpe):
        return None
    parts = cpe.split(":")
    return parts[2].lower(), parts[3].lower(), parts[4].lower()


def cpe_strings(values: Iterable[Any]) -> List[str]:
    """
    Extracts CPE 2.3 names from a provider's CPE list.

    Providers wrap CPEs in objects whose key names are not part of a stable
    contract, so every string value that is a well-formed CPE is collected.
    """
    found: List[str] = []
    for value in values:
        if isinstance(value, str):
            candidates: Iterable[Any] = (value,)
        elif is_json_object(value):
            candidates = value.values()
        else:
            continue
        found.extend(c for c in candidates if is_cpe(c))
    return found


def matches_cpe(technology: Technology, cpes: Iterable[str]) -> bool:
    key = technology.cpe_product_key
    if key is None:
        return False
    return any(cpe_product_key(cpe) == key for cpe in cpes)


def parse_technologies(raw: Any, context: str) -> List[Technology]:
    if not is_json_array(raw) or len(raw) > MAX_TECHNOLOGIES_PER_COMPONENT:
        raise TechnologyError(
            f"{context}.technologies must be a list of at most "
            f"{MAX_TECHNOLOGIES_PER_COMPONENT} entries."
        )
    technologies: List[Technology] = []
    seen: Set[Tuple[str, Optional[str]]] = set()
    for index, entry in enumerate(raw):
        where = f"{context}.technologies[{index}]"
        if not is_json_object(entry):
            raise TechnologyError(f"{where} must be an object.")
        unknown = set(entry) - _ALLOWED_KEYS
        if unknown:
            raise TechnologyError(f"{where} has unsupported keys: {sorted(unknown)}.")
        name = entry.get("name")
        if not isinstance(name, str) or not _TECHNOLOGY_NAME_PATTERN.fullmatch(name):
            raise TechnologyError(
                f"{where}.name must be 1-{MAX_TECHNOLOGY_NAME_LENGTH} letters, digits, "
                "spaces, dots, underscores, plus signs, slashes or hyphens."
            )
        cpe = entry.get("cpe")
        if cpe is not None and not is_cpe(cpe):
            raise TechnologyError(f"{where}.cpe must be a CPE 2.3 name (cpe:2.3:...).")
        version = entry.get("version")
        if version is not None and (
            not isinstance(version, str) or not version.strip() or len(version) > MAX_VERSION_LENGTH
        ):
            raise TechnologyError(
                f"{where}.version must be a non-empty string of at most "
                f"{MAX_VERSION_LENGTH} characters."
            )
        key = (name.lower(), cpe)
        if key in seen:
            raise TechnologyError(f"{where} duplicates an earlier technology.")
        seen.add(key)
        technologies.append(Technology(name=name, cpe=cpe, version=version))
    return technologies


def parse_cve_ids(raw: Any, context: str, limit: int = 200) -> List[str]:
    if not is_json_array(raw) or len(raw) > limit:
        raise TechnologyError(
            f"{context}.knownVulnerabilities must be a list of at most {limit} CVE IDs."
        )
    for index, value in enumerate(raw):
        if not is_cve_id(value):
            raise TechnologyError(
                f"{context}.knownVulnerabilities[{index}] must be a CVE ID like CVE-2021-44228."
            )
    if len(set(raw)) != len(raw):
        raise TechnologyError(f"{context}.knownVulnerabilities contains duplicates.")
    return list(raw)


def technologies_from_node_payload(payload: Iterable[Dict[str, str]]) -> List[Technology]:
    """Rebuilds Technology objects from ResourceNode.technologies dictionaries."""
    return [
        Technology(name=item["name"], cpe=item.get("cpe"), version=item.get("version"))
        for item in payload
        if is_json_object(item) and isinstance(item.get("name"), str)
    ]
