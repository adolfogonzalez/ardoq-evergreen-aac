"""The rules of hosting and internet exposure, read from ``rules.json`` (ADR 0076).

One data file says which relationships lead from an application to what it
runs on, which sources' records are running resources, what each cloud calls
its account, and why a resource the exposure assessment found reachable is
reachable: an ordered list of reasons, each with one evidence word. The Gold
views and their comments are built from it, so a change of the file changes
all of them together.

Every value of the file ends in the text of a statement, so each is held to a
closed vocabulary or to a strict pattern when the file is read. The module
reads no configuration and no network.
"""

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ardoq_sync.utils.json_types import is_json_array, is_json_object

RULES_FILE = "rules.json"

# What a row rests on: a person or a record of the CMDB said so, or the fact was
# read on the running resource itself.
BASIS_DECLARED = "declared"
BASIS_OBSERVED = "observed"
BASES: Tuple[str, ...] = (BASIS_DECLARED, BASIS_OBSERVED)

# One word for how an exposure is known: the provider's own setting or record
# says so, or it was worked out from rules and the paths that lead in.
STATED = "Stated"
INFERRED = "Inferred"
EVIDENCE_WORDS: Tuple[str, ...] = (STATED, INFERRED)

# The parts the exposure assessment gives a resource that a row can be of.
ROLE_RESOURCE = "Resource"
ROLE_ENTRY_POINT = "Entry point"
ROLE_PUBLIC_ADDRESS = "Public address"
ROLES: Tuple[str, ...] = (ROLE_RESOURCE, ROLE_ENTRY_POINT, ROLE_PUBLIC_ADDRESS)

# On a cluster's service of the type LoadBalancer: what its own status states
# of the address it is reached at, never the address (ADR 0083). A host name,
# as AWS gives one, does not say whether what answers it is public, and a
# service that names the only sources it accepts is not open to any.
SERVICE_ADDRESS_FIELD = "load_balancer_address"
ADDRESS_PUBLIC = "Public"
ADDRESS_LIMITED = "Public, for named sources"
ADDRESS_INTERNAL = "Internal"
ADDRESS_HOST_NAME = "Host name only"
ADDRESS_NOT_STATED = "Not reported"

# What a reason may ask of a reachable resource beyond its role.
REQUIRES_PORTS = "ports"
REQUIRES_ENTRY_POINTS = "entry points"
REQUIREMENTS: Tuple[str, ...] = (REQUIRES_PORTS, REQUIRES_ENTRY_POINTS)

MAX_RULES_BYTES = 256 * 1024
MAX_REASONS = 50
MAX_RESOURCE_TYPES = 100
MAX_LISTED = 50
_KEYS = frozenset(
    {
        "$comment",
        "hostingRelations",
        "runningSources",
        "accountScopes",
        "exposureReasons",
        "ingress",
        "loadBalancerService",
        "privilegeLevels",
        "highPrivilege",
        "identitySources",
        "notIdentityKinds",
    }
)
_RELATION_KEYS = frozenset({"type", "basis"})
_SCOPE_KEYS = frozenset({"source", "kind"})
_REASON_KEYS = frozenset({"reason", "evidence", "role", "resourceTypes", "requires"})
_INGRESS_KEYS = frozenset({"reason", "evidence", "internalHostSuffixes"})
_SERVICE_KEYS = frozenset({"reason"})
# What may stand in the text of a statement between quotes: no quote, no
# backslash and nothing a pattern reads as more than itself.
_WORD = re.compile(r"[A-Za-z0-9][A-Za-z0-9 _-]{0,79}")
# A resource type as a cleansed table holds it: lower case, with the marks the
# clouds use in a type's name.
_RESOURCE_TYPE = re.compile(r"[a-z0-9][a-z0-9._/-]{0,119}")
# The end of a host name: a full stop and one label.
_SUFFIX = re.compile(r"[.][a-z0-9][a-z0-9-]{0,29}")


class HostingRulesError(ValueError):
    """The rules file does not say what it must."""


@dataclass(frozen=True)
class HostingRelation:
    """One canonical relationship type that leads from an application to what it
    runs on, and what a row of it rests on."""

    relationship_type: str
    basis: str


@dataclass(frozen=True)
class AccountScope:
    """What one provider calls the account a resource is in."""

    source: str
    kind: str


@dataclass(frozen=True)
class ExposureReason:
    """Why a reachable resource is reachable: the first rule that fits it."""

    reason: str
    evidence_word: str
    role: str
    resource_types: Tuple[str, ...]
    requires: Tuple[str, ...]


@dataclass(frozen=True)
class IngressRule:
    """How an ingress of a cluster is read: the reason and evidence of one that
    publishes a public host name, and the endings that mark a host as internal."""

    reason: str
    evidence_word: str
    internal_suffixes: Tuple[str, ...]


@dataclass(frozen=True)
class HostingRules:
    """The rules file, checked."""

    relations: Tuple[HostingRelation, ...]
    running_sources: Tuple[str, ...]
    account_scopes: Tuple[AccountScope, ...]
    reasons: Tuple[ExposureReason, ...]
    ingress: IngressRule
    load_balancer_reason: str
    privilege_levels: Tuple[str, ...]
    high_privilege: str
    identity_sources: Tuple[str, ...]
    not_identity_kinds: Tuple[str, ...]

    @property
    def relation_types(self) -> Tuple[str, ...]:
        return tuple(relation.relationship_type for relation in self.relations)

    @property
    def reason_words(self) -> Tuple[str, ...]:
        """Every reason a row may give, once, in the order of the file."""
        words = [rule.reason for rule in self.reasons]
        words += [self.ingress.reason, self.load_balancer_reason]
        return tuple(dict.fromkeys(words))


def _word(raw: object, where: str, allowed: Optional[Sequence[str]] = None) -> str:
    if not isinstance(raw, str) or not _WORD.fullmatch(raw):
        raise HostingRulesError(
            f"{where} must hold letters, digits, spaces, hyphens and underscores, at most 80."
        )
    if allowed is not None and raw not in allowed:
        raise HostingRulesError(f"{where} must be one of {', '.join(allowed)}.")
    return raw


def _listed(raw: object, where: str, limit: int = MAX_LISTED) -> Sequence[Any]:
    if not is_json_array(raw) or len(raw) > limit:
        raise HostingRulesError(f"{where} must be a list of at most {limit}.")
    return raw


def _distinct(values: Sequence[str], where: str) -> Tuple[str, ...]:
    if len(set(values)) != len(values):
        raise HostingRulesError(f"{where} names a value twice.")
    return tuple(values)


def _words(raw: object, where: str, allowed: Optional[Sequence[str]] = None) -> Tuple[str, ...]:
    """A list of distinct words of the file, each one a statement may quote."""
    return _distinct([_word(item, where, allowed) for item in _listed(raw, where)], where)


def _matching(raw: object, where: str, pattern: "re.Pattern[str]", limit: int) -> Tuple[str, ...]:
    found: List[str] = []
    for item in _listed(raw, where, limit):
        if not isinstance(item, str) or not pattern.fullmatch(item):
            raise HostingRulesError(f"{where} holds a value that is not of its form.")
        found.append(item)
    return _distinct(found, where)


def _object(raw: object, keys: frozenset[str], where: str) -> Dict[str, Any]:
    if not is_json_object(raw) or frozenset(raw) != keys:
        raise HostingRulesError(f"{where} must hold exactly {', '.join(sorted(keys))}.")
    return dict(raw)


def _relations(raw: object) -> Tuple[HostingRelation, ...]:
    found: List[HostingRelation] = []
    for number, item in enumerate(_listed(raw, "hostingRelations")):
        where = f"hostingRelations[{number}]"
        held = _object(item, _RELATION_KEYS, where)
        found.append(
            HostingRelation(
                _word(held["type"], f"{where}.type"),
                _word(held["basis"], f"{where}.basis", BASES),
            )
        )
    if not found:
        raise HostingRulesError("hostingRelations must name a relationship type.")
    _distinct([relation.relationship_type for relation in found], "hostingRelations")
    return tuple(found)


def _scopes(raw: object) -> Tuple[AccountScope, ...]:
    found: List[AccountScope] = []
    for number, item in enumerate(_listed(raw, "accountScopes")):
        where = f"accountScopes[{number}]"
        held = _object(item, _SCOPE_KEYS, where)
        found.append(
            AccountScope(
                _word(held["source"], f"{where}.source"), _word(held["kind"], f"{where}.kind")
            )
        )
    _distinct([scope.source for scope in found], "accountScopes")
    return tuple(found)


def _reasons(raw: object) -> Tuple[ExposureReason, ...]:
    found: List[ExposureReason] = []
    for number, item in enumerate(_listed(raw, "exposureReasons", MAX_REASONS)):
        where = f"exposureReasons[{number}]"
        held = _object(item, _REASON_KEYS, where)
        found.append(
            ExposureReason(
                _word(held["reason"], f"{where}.reason"),
                _word(held["evidence"], f"{where}.evidence", EVIDENCE_WORDS),
                _word(held["role"], f"{where}.role", ROLES),
                _matching(
                    held["resourceTypes"],
                    f"{where}.resourceTypes",
                    _RESOURCE_TYPE,
                    MAX_RESOURCE_TYPES,
                ),
                _words(held["requires"], f"{where}.requires", REQUIREMENTS),
            )
        )
    for role in ROLES:
        # Without a rule that asks nothing more, a reachable resource of the
        # role could be left without a reason.
        if not any(
            rule.role == role and not rule.resource_types and not rule.requires for rule in found
        ):
            raise HostingRulesError(
                f"exposureReasons must end the role {role} with a rule that names no "
                "resourceTypes and requires nothing."
            )
    return tuple(found)


def parse_rules(text: str) -> HostingRules:
    """The rules ``text`` states, or HostingRulesError saying what is wrong with it."""
    if len(text.encode("utf-8")) > MAX_RULES_BYTES:
        raise HostingRulesError(f"The hosting rules are larger than {MAX_RULES_BYTES} bytes.")
    try:
        raw: object = json.loads(text)
    except ValueError as error:
        raise HostingRulesError("The hosting rules are not valid JSON.") from error
    held = _object(raw, _KEYS, "The hosting rules")
    ingress = _object(held["ingress"], _INGRESS_KEYS, "ingress")
    service = _object(held["loadBalancerService"], _SERVICE_KEYS, "loadBalancerService")
    levels = _words(held["privilegeLevels"], "privilegeLevels")
    running = _words(held["runningSources"], "runningSources")
    if not running:
        # Every view reads the running sources: none leaves no statement to build.
        raise HostingRulesError("runningSources must name a source.")
    return HostingRules(
        relations=_relations(held["hostingRelations"]),
        running_sources=running,
        account_scopes=_scopes(held["accountScopes"]),
        reasons=_reasons(held["exposureReasons"]),
        ingress=IngressRule(
            _word(ingress["reason"], "ingress.reason"),
            _word(ingress["evidence"], "ingress.evidence", EVIDENCE_WORDS),
            _matching(
                ingress["internalHostSuffixes"], "ingress.internalHostSuffixes", _SUFFIX, MAX_LISTED
            ),
        ),
        load_balancer_reason=_word(service["reason"], "loadBalancerService.reason"),
        privilege_levels=levels,
        high_privilege=_word(held["highPrivilege"], "highPrivilege", levels),
        identity_sources=_words(held["identitySources"], "identitySources"),
        not_identity_kinds=_words(held["notIdentityKinds"], "notIdentityKinds"),
    )


@lru_cache(maxsize=1)
def load_rules() -> HostingRules:
    """The rules that ship with the package."""
    text = resources.files(__package__ or "ardoq_sync.hosting_exposure").joinpath(RULES_FILE)
    return parse_rules(text.read_text(encoding="utf-8"))
