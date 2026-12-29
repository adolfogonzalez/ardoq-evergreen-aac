"""The Datadog organisations the Kubernetes connector asks which service called
which, as one secret setting lists them (ADR 0089).

``DATADOG_ORGANISATIONS`` is a JSON array with one object for each organisation:
what it is called, its Datadog site, a service access token with the one scope
``apm_read``, and the clusters whose workloads report to it. A site holds
accounts of its own, so one service name in two organisations is two services,
and nothing on a workload says which one it reports to: the operator does.

A value that does not parse is refused whole, and no message repeats any part of
it but a name that passed its check: a token put under the wrong key must not
reach a log.
"""

import json
import re
from dataclasses import dataclass, field
from typing import Any, Collection, Dict, List, Mapping, Tuple

from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.security import validate_url

SETTING = "DATADOG_ORGANISATIONS"
MAX_ORGANISATIONS = 5
MAX_TOKEN_LENGTH = 1024
# Datadog cuts the name of a service here, and a tag at 200 characters with its key.
MAX_SERVICE_LENGTH = 100
MAX_ENVIRONMENT_LENGTH = 200 - len("env:")
# Every site of Datadog, as its documentation lists them; the API of each is at
# ``api.`` before it. The token goes to no other host.
SITES = (
    "ap1.datadoghq.com",
    "ap2.datadoghq.com",
    "datadoghq.com",
    "datadoghq.eu",
    "ddog-gov.com",
    "uk1.datadoghq.com",
    "us2.ddog-gov.com",
    "us3.datadoghq.com",
    "us5.datadoghq.com",
)

_NAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
# The characters of a bearer token (RFC 6750): nothing that could split a header.
_TOKEN = re.compile(r"[A-Za-z0-9._~+/=-]+")
# Datadog drops an underscore at either end and writes several in a row as one.
_TAG = re.compile(r"(?!_)(?!.*__)[a-z0-9_:./-]+(?<!_)")
_KEYS = frozenset({"name", "site", "token", "clusters"})
_CLUSTER_KEYS = frozenset({"name", "environment"})


@dataclass(frozen=True)
class Organisation:
    """One Datadog organisation and the clusters that report to it, each with
    the environment its agent sets for all of it, or nothing. The token is kept
    out of the object's text."""

    name: str
    site: str
    token: str = field(repr=False)
    clusters: Mapping[str, str]

    @property
    def api(self) -> str:
        return validate_url(f"https://api.{self.site}", f"{SETTING} site", allow_query=False)


def tag_value(value: object, longest: int) -> str:
    """``value`` as Datadog holds the value of a tag, which is in lower case, or
    nothing where Datadog would write it in another way than it is stated or cut
    it, as it does one of more than ``longest`` characters."""
    text = value.strip().lower() if isinstance(value, str) else ""
    return text if len(text) <= longest and _TAG.fullmatch(text) else ""


def _refuse(where: str, why: str) -> ConfigurationError:
    return ConfigurationError(f"{SETTING}: {where} {why}.")


def _clusters(value: object, where: str, read: Collection[str]) -> Dict[str, str]:
    if not is_json_array(value) or not value:
        raise _refuse(where, "has no list of clusters")
    held: Dict[str, str] = {}
    for position, entry in enumerate(value, start=1):
        at = f"{where}, cluster {position},"
        if not is_json_object(entry) or set(entry) - _CLUSTER_KEYS:
            raise _refuse(at, "is not an object of a name and an environment")
        name: object = entry.get("name")
        if not isinstance(name, str) or name not in read:
            raise _refuse(at, "is not a name of KUBERNETES_CLUSTERS")
        if name in held:
            raise _refuse(where, f"names the cluster {name} twice")
        environment = tag_value(entry.get("environment"), MAX_ENVIRONMENT_LENGTH)
        if "environment" in entry and not environment:
            raise _refuse(at, "has an environment that is not the value of a Datadog tag")
        held[name] = environment
    return held


def _organisation(entry: object, position: int, read: Collection[str]) -> Organisation:
    where = f"organisation {position}"
    if not is_json_object(entry):
        raise _refuse(where, "is not an object")
    fields: Dict[str, Any] = entry
    if set(fields) - _KEYS:
        raise _refuse(where, "has a key that is not one of " + ", ".join(sorted(_KEYS)))
    name: object = fields.get("name")
    if not isinstance(name, str) or not _NAME.fullmatch(name):
        raise _refuse(where, "has no name of lower-case letters, digits and hyphens")
    where = f"organisation {name}"
    site: object = fields.get("site")
    if not isinstance(site, str) or site not in SITES:
        raise _refuse(where, "has a site that is not one of " + ", ".join(SITES))
    token: object = fields.get("token")
    if (
        not isinstance(token, str)
        or len(token) > MAX_TOKEN_LENGTH
        or not _TOKEN.fullmatch(token.strip())
    ):
        raise _refuse(where, "has no token that is a bearer token")
    return Organisation(
        name=name,
        site=site,
        token=token.strip(),
        clusters=_clusters(fields.get("clusters"), where, read),
    )


def parse_organisations(raw: str, read: Collection[str]) -> Tuple[Organisation, ...]:
    """The organisations ``raw`` lists, in name order, or ``ConfigurationError``.
    ``read`` are the names of the clusters the Kubernetes source reads: a cluster
    that is none of them, or that two organisations name, is refused."""
    try:
        listed: object = json.loads(raw)
    except (ValueError, RecursionError):
        # The parser's message quotes the text it failed on, which holds tokens.
        raise ConfigurationError(f"{SETTING} is not JSON.") from None
    if not is_json_array(listed) or not listed:
        raise ConfigurationError(f"{SETTING} must be a JSON array of at least one organisation.")
    if len(listed) > MAX_ORGANISATIONS:
        raise ConfigurationError(f"{SETTING} lists more than {MAX_ORGANISATIONS} organisations.")
    found: List[Organisation] = []
    reports_to: Dict[str, str] = {}
    for position, entry in enumerate(listed, start=1):
        organisation = _organisation(entry, position, read)
        if any(organisation.name == other.name for other in found):
            raise ConfigurationError(f"{SETTING} names an organisation twice.")
        for cluster in organisation.clusters:
            first = reports_to.setdefault(cluster, organisation.name)
            if first != organisation.name:
                raise ConfigurationError(
                    f"{SETTING}: organisations {first} and {organisation.name} both name the "
                    f"cluster {cluster}."
                )
        found.append(organisation)
    return tuple(sorted(found, key=lambda organisation: organisation.name))
