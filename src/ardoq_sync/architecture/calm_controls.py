"""FINOS Common Cloud Controls (CCC): the pinned core catalogue, CALM controls,
and what each control means to this platform.

A CALM control lists requirements by URL. A requirement is a CCC control when its
URL is a control URI of the pinned release, or names a control-requirement
document whose ``control-id`` is one of the release's identifiers; a ``CCC.``
identifier outside the release fails. The mapping is static and reviewed with the
code (ADR 0029): a node's controls imply NFRs, and each capability a check
compares (an NFR a runtime node provides, or an interface's authentication) names
the CCC control that check gives evidence for. Nothing here is fetched and no
policy language is evaluated.

This module imports nothing of the policy engine, so the policy configuration can
import it.
"""

import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Dict, Iterable, List, Mapping, Optional, Protocol, Sequence, Tuple

from ardoq_sync.architecture.aigf_controls import (
    aigf_control_from_uri,
    declared_aigf_control_id,
    sorted_mitigations,
    unqualified,
)
from ardoq_sync.architecture.c4 import C4Error, closed_object
from ardoq_sync.utils.json_types import is_json_array, is_json_object

CCC_RELEASE = "v2025.10"
CCC_URI_PREFIX = f"https://ccc.finos.org/catalogs/core/core/controls/{CCC_RELEASE}/"

# The core catalogue of the pinned release, which has no CN12.
CCC_CONTROLS: Mapping[str, str] = {
    "CCC.Core.CN01": "Encrypt Data for Transmission",
    "CCC.Core.CN02": "Encrypt Data for Storage",
    "CCC.Core.CN03": "Implement Multi-factor Authentication (MFA) for Access",
    "CCC.Core.CN04": "Log All Access and Changes",
    "CCC.Core.CN05": "Prevent Access from Untrusted Entities",
    "CCC.Core.CN06": "Restrict Deployments to Trust Perimeter",
    "CCC.Core.CN07": "Alert on Unusual Enumeration Activity",
    "CCC.Core.CN08": "Replicate Data to Multiple Locations",
    "CCC.Core.CN09": "Ensure Integrity of Access Logs",
    "CCC.Core.CN10": "Restrict Data Replication to Trust Perimeter",
    "CCC.Core.CN11": "Protect Encryption Keys",
    "CCC.Core.CN13": "Minimize Lifetime of Encryption and Authentication Certificates",
    "CCC.Core.CN14": "Maintain Recent Backups",
    "CCC.Core.CN15": "Enforce Transaction Rate Limits",
    "CCC.Core.CN16": "Alert on Changes to Protective Configuration",
}

CN_TRANSIT = "CCC.Core.CN01"
CN_STORAGE = "CCC.Core.CN02"
CN_LOGGING = "CCC.Core.CN04"
CN_UNTRUSTED = "CCC.Core.CN05"
CN_REPLICATION = "CCC.Core.CN08"
CN_BACKUPS = "CCC.Core.CN14"

BACKUP_RETENTION_KEY = "backupRetentionDays"
# CN14 asks for recent backups, so it implies a retention of at least a day.
_MIN_BACKUP_RETENTION_DAYS = 1
_MAX_BACKUP_RETENTION_DAYS = 3650
# A node's CCC control -> the boolean NFR it requires.
_NODE_NFR: Mapping[str, str] = {
    CN_TRANSIT: "encryptionInTransit",
    CN_STORAGE: "encryptionAtRest",
    CN_LOGGING: "monitored",
    CN_REPLICATION: "multiZone",
}

# A capability a check compares -> the CCC control the comparison gives evidence
# for: an NFR a runtime node provides (nfr-resiliency, pattern-conformance and the
# drift check), "backup" as nfr-resiliency requires a retention, and an interface's
# authentication (interface-security).
AUTHENTICATION = "authentication"
_CAPABILITY_CONTROLS: Mapping[str, str] = {
    **{nfr: control for control, nfr in _NODE_NFR.items()},
    BACKUP_RETENTION_KEY: CN_BACKUPS,
    "backup": CN_BACKUPS,
    AUTHENTICATION: CN_UNTRUSTED,
}

SCOPE_NODE = "node"
SCOPE_RELATIONSHIP = "relationship"
SCOPE_FLOW = "flow"
SCOPE_ARCHITECTURE = "architecture"

CONTROL_ID_PATTERN = re.compile(r"^[a-zA-Z0-9-]{1,100}$")
MAX_CONTROLS = 100
MAX_REQUIREMENTS = 100
MAX_DESCRIPTION_LENGTH = 2000
_CONTROL_KEYS = frozenset({"description", "requirements"})
_REQUIREMENT_KEYS = frozenset({"requirement-url", "config-url", "config"})


class ControlReferences(Protocol):
    """Resolves a control's URLs offline; the CALM loader implements it."""

    def requirement_control_id(self, url: str, where: str) -> Optional[str]:
        """The control-id the requirement at ``url`` declares, or None for a
        requirement that declares none."""
        ...

    def configuration(self, url: str, where: str) -> Mapping[str, Any]:
        """The configuration document at ``url``."""
        ...


@dataclass(frozen=True)
class ControlRequirement:
    requirement_url: str
    control_id: Optional[str]
    # Read-only: a configuration document named by several requirements is shared.
    config: Mapping[str, Any]

    @property
    def ccc_control_id(self) -> Optional[str]:
        return self.control_id if self.control_id in CCC_CONTROLS else None

    @property
    def aigf_control_id(self) -> Optional[str]:
        """The FINOS AIGF mitigation the requirement names, as ``MI-NN``."""
        return unqualified(self.control_id)


@dataclass(frozen=True)
class CalmControl:
    """One entry of a CALM ``controls`` object, on the element it was declared on."""

    scope: str
    owner_id: Optional[str]
    control_id: str
    description: str
    requirements: Tuple[ControlRequirement, ...]

    @property
    def ccc_control_ids(self) -> Tuple[str, ...]:
        return tuple(sorted({r.ccc_control_id for r in self.requirements if r.ccc_control_id}))

    @property
    def aigf_control_ids(self) -> Tuple[str, ...]:
        return sorted_mitigations(r.aigf_control_id or "" for r in self.requirements)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "scope": self.scope,
            "element_id": self.owner_id,
            "control_id": self.control_id,
            "description": self.description,
            "requirement_urls": [r.requirement_url for r in self.requirements],
            "ccc_control_ids": list(self.ccc_control_ids),
            "aigf_control_ids": list(self.aigf_control_ids),
        }


def ccc_control_from_uri(url: str, where: str) -> Optional[str]:
    """The CCC control a pinned control URI names; None for another URL. A URL under
    the pinned catalogue that names no control of the release fails."""
    if not url.startswith(CCC_URI_PREFIX):
        return None
    control_id = url[len(CCC_URI_PREFIX) :]
    if control_id not in CCC_CONTROLS:
        raise C4Error(
            f"{where} names {control_id!r}, which is not a control of the CCC core "
            f"catalogue {CCC_RELEASE}."
        )
    return control_id


def pinned_control_from_uri(url: str, where: str) -> Optional[str]:
    """The control a URL pinned in the code names: a CCC control, or a FINOS AIGF
    mitigation as ``AIGF.MI-NN`` (ADR 0030); None for any other URL."""
    return ccc_control_from_uri(url, where) or aigf_control_from_uri(url, where)


def declared_control_id(control_id: str, where: str) -> str:
    """The ``control-id`` of a control-requirement document; a CCC or AIGF identifier
    must be one of its pinned release's, as a control URI's must."""
    declared_aigf_control_id(control_id, where)
    if control_id.startswith("CCC.") and control_id not in CCC_CONTROLS:
        raise C4Error(
            f"{where} {control_id!r} is not a control of the CCC core catalogue {CCC_RELEASE}."
        )
    return control_id


def capability_ccc_controls(capabilities: Iterable[str]) -> Tuple[str, ...]:
    """The CCC controls comparing ``capabilities`` gives evidence for, sorted."""
    return tuple(
        sorted({_CAPABILITY_CONTROLS[c] for c in capabilities if c in _CAPABILITY_CONTROLS})
    )


def _description(raw: Any, where: str) -> str:
    if not isinstance(raw, str) or not raw.strip() or len(raw) > MAX_DESCRIPTION_LENGTH:
        raise C4Error(
            f"{where}.description must be a non-empty string of at most "
            f"{MAX_DESCRIPTION_LENGTH} characters."
        )
    return raw


def _requirement(raw: Any, where: str, references: ControlReferences) -> ControlRequirement:
    record = closed_object(raw, _REQUIREMENT_KEYS, where)
    url = record.get("requirement-url")
    if not isinstance(url, str) or not url:
        raise C4Error(f"{where}.requirement-url must be a non-empty string.")
    if ("config-url" in record) == ("config" in record):
        raise C4Error(f"{where} must have exactly one of config-url and config.")
    control_id = references.requirement_control_id(url, f"{where}.requirement-url")
    if "config" in record:
        if not is_json_object(record["config"]):
            raise C4Error(f"{where}.config must be an object.")
        return ControlRequirement(url, control_id, MappingProxyType(record["config"]))
    config_url = record["config-url"]
    if not isinstance(config_url, str) or not config_url:
        raise C4Error(f"{where}.config-url must be a non-empty string.")
    config = references.configuration(config_url, f"{where}.config-url")
    return ControlRequirement(url, control_id, MappingProxyType(config))


def parse_controls(
    raw: Any, scope: str, owner_id: Optional[str], where: str, references: ControlReferences
) -> List[CalmControl]:
    """A CALM ``controls`` object: control ID -> ``{description, requirements}``."""
    if not is_json_object(raw) or len(raw) > MAX_CONTROLS:
        raise C4Error(f"{where} must be an object of at most {MAX_CONTROLS} controls.")
    controls: List[CalmControl] = []
    for control_id in sorted(raw):
        entry = raw[control_id]
        at = f"{where}.{control_id}"
        if not CONTROL_ID_PATTERN.fullmatch(control_id):
            raise C4Error(f"{where} key {control_id!r} must be letters, digits and hyphens.")
        entry = closed_object(entry, _CONTROL_KEYS, at)
        requirements = entry.get("requirements")
        if not is_json_array(requirements) or not 1 <= len(requirements) <= MAX_REQUIREMENTS:
            raise C4Error(f"{at}.requirements must be a list of 1-{MAX_REQUIREMENTS} entries.")
        controls.append(
            CalmControl(
                scope=scope,
                owner_id=owner_id,
                control_id=control_id,
                description=_description(entry.get("description"), at),
                requirements=tuple(
                    _requirement(item, f"{at}.requirements[{index}]", references)
                    for index, item in enumerate(requirements)
                ),
            )
        )
    return controls


def implied_nfr(controls: Sequence[CalmControl], where: str) -> Dict[str, Tuple[Any, str]]:
    """NFR key -> (value, the CCC control implying it) for one node's controls.

    CN14 implies a retention only when its configuration gives
    ``backupRetentionDays``, of at least a day; two CN14 requirements giving
    different days fail.
    """
    implied: Dict[str, Tuple[Any, str]] = {}
    for control in controls:
        for requirement in control.requirements:
            ccc = requirement.ccc_control_id
            if ccc is None:
                continue
            if ccc in _NODE_NFR:
                implied[_NODE_NFR[ccc]] = (True, ccc)
            elif ccc == CN_BACKUPS and BACKUP_RETENTION_KEY in requirement.config:
                days = requirement.config[BACKUP_RETENTION_KEY]
                if (
                    type(days) is not int
                    or not _MIN_BACKUP_RETENTION_DAYS <= days <= _MAX_BACKUP_RETENTION_DAYS
                ):
                    raise C4Error(
                        f"{where} control {control.control_id!r}: {BACKUP_RETENTION_KEY} must "
                        f"be an integer from {_MIN_BACKUP_RETENTION_DAYS} to "
                        f"{_MAX_BACKUP_RETENTION_DAYS}."
                    )
                held = implied.get(BACKUP_RETENTION_KEY)
                if held is not None and held[0] != days:
                    raise C4Error(
                        f"{where} gives {CN_BACKUPS} two backup retentions, {held[0]} and {days}."
                    )
                implied[BACKUP_RETENTION_KEY] = (days, ccc)
    return implied


def merge_nfr(
    declared: Optional[Mapping[str, Any]], implied: Mapping[str, Tuple[Any, str]], where: str
) -> Dict[str, Any]:
    """The declared NFRs with the implied ones added; a contradiction fails naming both.
    A declared value of another type contradicts too (``1`` is not ``true``)."""
    merged: Dict[str, Any] = dict(declared or {})
    for key in sorted(implied):
        value, control = implied[key]
        if key in merged and (type(merged[key]) is not type(value) or merged[key] != value):
            raise C4Error(
                f"{where}: {control} implies nfr.{key} = {value!r}, but the element declares "
                f"{merged[key]!r}."
            )
        merged[key] = value
    return merged
