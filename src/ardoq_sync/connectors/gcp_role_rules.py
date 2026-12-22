"""The rules that class a Google Cloud role, read from one data file (ADR 0055).

``gcp_role_classes.json`` is the one place to extend: the roles that are high
privilege by name, the permissions that make any role high, the roles and
permissions that let a holder act as a service account, the permission that
ties each of those roles to the search that must explain it, and the domains
and roles of Google's own service agents. Role IDs, permissions and domains are
matched exactly as written, as Google writes them; only the endings of an ID
are compared without regard to case.

The file is read on first use and never at import, so a file that cannot be
read stops the identity source alone, with an error that names the key, and
never a module that only imports this one. A key written twice, a role of
two classes and a file nested past its lists are refused like a missing key.
"""

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Mapping, Tuple, cast

from ardoq_sync.utils.json_types import is_json_array, is_json_object

# The one file that says how a role is classed, for whoever extends it.
ROLE_CLASSES_FILE = Path(__file__).with_name("gcp_role_classes.json")

_ROLE_ID = re.compile(r"^roles/[A-Za-z0-9_.]{1,128}$")
_PERMISSION = re.compile(r"^[A-Za-z0-9]+(\.[A-Za-z0-9]+)+$")
_WORD = re.compile(r"^[A-Za-z0-9.]{1,128}$")
_ENDING = re.compile(r"^[A-Za-z]{1,64}$")
_VERSION_WORD = re.compile(r"^v[0-9]+[a-z0-9]*$")
_DOMAIN = re.compile(r"^[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})*\.gserviceaccount\.com$")

# Every key the file may hold, so a misspelt one is refused and not ignored.
_KEYS: FrozenSet[str] = frozenset(
    {
        "about",
        "high_roles",
        "high_id_endings",
        "high_permissions",
        "broad_read_roles",
        "act_as_roles",
        "act_as_permissions",
        "permission_words",
        "custom_role_words",
        "custom_role_broad_write_services",
        "service_agent_roles",
        "service_agent_domains",
        "witness_permissions",
    }
)
# No list in the file nests deeper: the file, a part of it, the roles of a
# domain, their list.
_MAX_DEPTH = 4
# Domains whose accounts are a project's own, never an agent of Google's: the
# default accounts of Compute Engine and App Engine, and the bare domain under
# which every project's own accounts live.
_NEVER_AGENT_DOMAINS: FrozenSet[str] = frozenset(
    {
        "developer.gserviceaccount.com",
        "appspot.gserviceaccount.com",
        "iam.gserviceaccount.com",
    }
)


class RoleRulesError(ValueError):
    """The role classes file cannot be used; the message names the key."""


@dataclass(frozen=True)
class RoleRules:
    """The role classes file, checked."""

    # A predefined role that is high privilege by its ID, with why.
    high_roles: Mapping[str, str]
    # The endings of the last word of an ID that say a role administers or
    # owns its service, in lower case.
    high_id_endings: Tuple[str, ...]
    # A permission that makes any role that holds it high privilege, with why:
    # the value of a secret, a way onto a host.
    high_permissions: Mapping[str, str]
    broad_read_roles: FrozenSet[str]
    # The predefined roles, and the permissions, that let their holder act as a
    # service account, mint a credential for one or set its policy.
    act_as_roles: FrozenSet[str]
    act_as_permissions: FrozenSet[str]
    # The words Cloud Asset is asked for of every role in use.
    permission_words: Tuple[str, ...]
    custom_read_words: FrozenSet[str]
    custom_write_words: FrozenSet[str]
    broad_write_services: int
    agent_role_endings: Tuple[str, ...]
    agent_roles: FrozenSet[str]
    agent_domains: FrozenSet[str]
    # For a domain, the roles Google's reference says it grants its agent.
    agent_domain_roles: Mapping[str, FrozenSet[str]]
    # For each role of ``high_roles`` and ``act_as_roles``, one permission it
    # holds that the search of what roles allow asks for.
    witness_permissions: Mapping[str, str]

    def high_by_ending(self, role: str) -> bool:
        """Whether the last word of a predefined role's ID, a version word such
        as ``v1`` left out, ends as a role that administers or owns its service
        does: ``roles/compute.instanceAdmin.v1`` as ``roles/compute.admin``."""
        words = [
            word for word in role.split("/", 1)[-1].split(".") if not _VERSION_WORD.fullmatch(word)
        ]
        last = words[-1].lower() if words else ""
        return any(last.endswith(ending) for ending in self.high_id_endings)

    @property
    def witness_roles(self) -> FrozenSet[str]:
        """The roles a search of what roles allow must explain wherever one is
        bound: every role of ``high_roles`` and of ``act_as_roles``, each tied
        to a permission the search asks for."""
        return frozenset(self.witness_permissions)

    @property
    def permission_query(self) -> str:
        """The search of every role in use for the permissions that grant
        access, act as a service account or are high by name. Cloud Asset
        matches whole words of a permission, so each word is the last of one."""
        words = dict.fromkeys((*self.permission_words, *self._high_words()))
        return "policy.role.permissions:(" + " OR ".join(words) + ")"

    @property
    def custom_words(self) -> Tuple[str, ...]:
        """The words asked for of the custom roles in use alone."""
        return tuple(
            sorted({*self.custom_read_words, *self.custom_write_words, *self._high_words()})
        )

    @property
    def asked_words(self) -> Tuple[str, ...]:
        """The last word of each permission that is high by itself."""
        return tuple(self._high_words())

    def _high_words(self) -> List[str]:
        return [permission.rsplit(".", 1)[-1] for permission in self.high_permissions]


def _fail(key: str, why: str) -> RoleRulesError:
    return RoleRulesError(f"{ROLE_CLASSES_FILE.name}: {key} {why}")


def _texts(data: Mapping[str, Any], key: str, shape: "re.Pattern[str]", some: bool) -> List[str]:
    """The list of texts at ``key``, each of ``shape``; not empty when ``some``."""
    found: object = data.get(key)
    if not is_json_array(found):
        raise _fail(key, "must be a list")
    texts: List[str] = []
    for item in found:
        if not isinstance(item, str) or not shape.fullmatch(item):
            raise _fail(key, "holds an entry that is not written as its kind is")
        texts.append(item)
    if some and not texts:
        raise _fail(key, "must not be empty: the rule it feeds would never match")
    return texts


def _reasons(data: Mapping[str, Any], key: str, shape: "re.Pattern[str]") -> Dict[str, str]:
    """The object at ``key``: each name of ``shape``, each value why it is there."""
    found: object = data.get(key)
    if not is_json_object(found) or not found:
        raise _fail(key, "must be an object that is not empty")
    reasons: Dict[str, str] = {}
    for name, why in found.items():
        if not shape.fullmatch(name) or not isinstance(why, str) or not why.strip():
            raise _fail(key, "must give each entry, written as its kind is, a reason")
        reasons[name] = why
    return reasons


def _part(data: Mapping[str, Any], key: str, names: FrozenSet[str]) -> Mapping[str, Any]:
    found: object = data.get(key)
    if not is_json_object(found):
        raise _fail(key, "must be an object")
    unknown = sorted(set(found) - names)
    if unknown:
        raise _fail(f"{key}.{unknown[0]}", "is not a key this file has")
    return {f"{key}.{name}": found.get(name) for name in names}


def _depth(data: object) -> int:
    """How deep the lists and objects of ``data`` nest, counted no further
    than one past the bound."""
    depth = 0
    level: List[object] = [data]
    while level and depth <= _MAX_DEPTH:
        nested = False
        inner: List[object] = []
        for item in level:
            if is_json_object(item):
                inner.extend(item.values())
            elif is_json_array(item):
                inner.extend(item)
            else:
                continue
            nested = True
        if not nested:
            break
        depth += 1
        level = inner
    return depth


def _asked_for(permission: str, asked: FrozenSet[str]) -> bool:
    """Whether the search asks for ``permission``: by its whole name or by its
    last word, as Cloud Asset matches the words of a permission."""
    return permission in asked or permission.rsplit(".", 1)[-1] in asked


def _check_classes(found: RoleRules) -> None:
    """What no one list can show: that a role is of one class only, that no
    domain of a project's own accounts is taken for Google's, and that every
    role the search must explain is tied to a permission it asks for."""
    named = {*found.high_roles, *found.act_as_roles}
    for role in sorted(found.agent_roles & named):
        raise _fail("service_agent_roles.roles", f"holds {role}, which is a high or act-as role")
    for role in sorted(named):
        if role.lower().endswith(found.agent_role_endings):
            raise _fail(
                "service_agent_roles.id_endings",
                f"would make {role}, a high or act-as role, a service agent's",
            )
    for ending in found.agent_role_endings:
        if any(ending.endswith(high) or high.endswith(ending) for high in found.high_id_endings):
            raise _fail(
                "service_agent_roles.id_endings", f"holds {ending}, which high_id_endings covers"
            )
    for domain in sorted(found.agent_domains & _NEVER_AGENT_DOMAINS):
        raise _fail(
            "service_agent_domains.names", f"holds {domain}, the domain of a project's own accounts"
        )
    for role in sorted(found.agent_roles):
        if found.high_by_ending(role):
            raise _fail(
                "service_agent_roles.roles", f"holds {role}, which high_id_endings makes high"
            )
    for domain, roles in sorted(found.agent_domain_roles.items()):
        for role in sorted(roles):
            if found.high_by_ending(role):
                raise _fail(
                    "service_agent_domains.roles",
                    f"gives {domain} the role {role}, which high_id_endings makes high",
                )
        if domain not in found.agent_domains:
            raise _fail("service_agent_domains.roles", f"holds {domain}, which names does not")
        for role in sorted(roles):
            if role not in found.agent_roles and not role.lower().endswith(
                found.agent_role_endings
            ):
                raise _fail(
                    "service_agent_domains.roles",
                    f"gives {domain} the role {role}, which is no service agent's role",
                )
    for role in sorted(named - set(found.witness_permissions)):
        raise _fail(f"witness_permissions.{role}", "is missing")
    for role in sorted(set(found.witness_permissions) - named):
        raise _fail(f"witness_permissions.{role}", "is not a role of high_roles or act_as_roles")
    asked = frozenset({*found.permission_words, *found.asked_words})
    for role, permission in sorted(found.witness_permissions.items()):
        if not _asked_for(permission, asked):
            raise _fail(
                f"witness_permissions.{role}",
                "names a permission the search does not ask for: no search would explain the role",
            )


def checked(data: object) -> RoleRules:
    """The rules ``data`` holds, or ``RoleRulesError`` naming the key at fault."""
    if not is_json_object(data):
        raise RoleRulesError(f"{ROLE_CLASSES_FILE.name} holds no object")
    if _depth(data) > _MAX_DEPTH:
        raise RoleRulesError(f"{ROLE_CLASSES_FILE.name} nests deeper than its lists do")
    data = cast(Mapping[str, Any], data)
    unknown = sorted(set(data) - _KEYS)
    if unknown:
        raise _fail(unknown[0], "is not a key this file has")
    missing = sorted(_KEYS - {"about"} - set(data))
    if missing:
        raise _fail(missing[0], "is missing")
    threshold: object = data.get("custom_role_broad_write_services")
    if isinstance(threshold, bool) or not isinstance(threshold, int) or threshold < 1:
        raise _fail("custom_role_broad_write_services", "must be a whole number above zero")
    words = _part(data, "custom_role_words", frozenset({"read", "write"}))
    agents = _part(data, "service_agent_roles", frozenset({"id_endings", "roles"}))
    domains = _part(data, "service_agent_domains", frozenset({"names", "roles"}))
    found = RoleRules(
        high_roles=_reasons(data, "high_roles", _ROLE_ID),
        high_id_endings=tuple(
            ending.lower() for ending in _texts(data, "high_id_endings", _ENDING, True)
        ),
        high_permissions=_reasons(data, "high_permissions", _PERMISSION),
        broad_read_roles=frozenset(_texts(data, "broad_read_roles", _ROLE_ID, False)),
        act_as_roles=frozenset(_texts(data, "act_as_roles", _ROLE_ID, True)),
        act_as_permissions=frozenset(_texts(data, "act_as_permissions", _PERMISSION, True)),
        permission_words=tuple(_texts(data, "permission_words", _WORD, True)),
        custom_read_words=frozenset(_texts(words, "custom_role_words.read", _WORD, True)),
        custom_write_words=frozenset(_texts(words, "custom_role_words.write", _WORD, True)),
        broad_write_services=threshold,
        agent_role_endings=tuple(
            ending.lower()
            for ending in _texts(agents, "service_agent_roles.id_endings", _ENDING, False)
        ),
        agent_roles=frozenset(_texts(agents, "service_agent_roles.roles", _ROLE_ID, False)),
        agent_domains=frozenset(_texts(domains, "service_agent_domains.names", _DOMAIN, True)),
        agent_domain_roles=_domain_roles(domains),
        witness_permissions=_witnesses(data),
    )
    _check_classes(found)
    return found


def _domain_roles(domains: Mapping[str, Any]) -> Dict[str, FrozenSet[str]]:
    key = "service_agent_domains.roles"
    found: object = domains.get(key)
    if not is_json_object(found):
        raise _fail(key, "must be an object")
    roles: Dict[str, FrozenSet[str]] = {}
    for domain in found:
        if not _DOMAIN.fullmatch(domain):
            raise _fail(key, "holds a domain that is not written as one is")
        named = {f"{key}.{domain}": found[domain]}
        roles[domain] = frozenset(_texts(named, f"{key}.{domain}", _ROLE_ID, True))
    return roles


def _witnesses(data: Mapping[str, Any]) -> Dict[str, str]:
    key = "witness_permissions"
    found: object = data.get(key)
    if not is_json_object(found):
        raise _fail(key, "must be an object")
    witnesses: Dict[str, str] = {}
    for role, permission in found.items():
        if (
            not _ROLE_ID.fullmatch(role)
            or not isinstance(permission, str)
            or not _PERMISSION.fullmatch(permission)
        ):
            raise _fail(key, "must give each role one permission, each written as its kind is")
        witnesses[role] = permission
    return witnesses


def _no_key_twice(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    """An object of the file; a key written twice would hide the first."""
    found: Dict[str, Any] = {}
    for key, value in pairs:
        if key in found:
            raise _fail(key[:64], "is written twice")
        found[key] = value
    return found


def load(path: Path) -> RoleRules:
    """The rules of the file at ``path``."""
    try:
        data: object = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_no_key_twice)
    except RoleRulesError:
        raise
    except (OSError, ValueError, RecursionError) as e:
        # A file nested past what the parser follows is refused like any other
        # that cannot be read.
        raise RoleRulesError(f"{path.name} cannot be read ({type(e).__name__})") from None
    return checked(data)


@lru_cache(maxsize=1)
def rules() -> RoleRules:
    """The packaged rules, read once, on first use."""
    return load(ROLE_CLASSES_FILE)
