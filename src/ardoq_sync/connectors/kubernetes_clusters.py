"""The clusters the Kubernetes connector reads, as one secret setting lists them
(ADR 0036).

``KUBERNETES_CLUSTERS`` is a JSON array with one object for each cluster: the name
the cluster is known by, the address of its API server, the bearer token of a
service account that may only read, and the certificate authority that signed the
API server's certificate. Every flavour of Kubernetes takes that sign-in, so one
shape covers them all.

A value that does not parse is refused whole, and no message repeats any part of
it but a name that passed its check: a token put under the wrong key must not
reach a log.
"""

import base64
import binascii
import json
import re
import ssl
from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, List, Optional, Tuple
from urllib.parse import urlsplit

from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.security import validate_url

SETTING = "KUBERNETES_CLUSTERS"
MAX_CLUSTERS = 50
MAX_EXCLUDED_NAMESPACES = 100
MAX_TOKEN_LENGTH = 8192
MAX_CA_LENGTH = 65536
PEM_HEADER = "-----BEGIN CERTIFICATE-----"

# A DNS label, as a namespace's name is and a cluster's name is held to.
_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
# The characters of a bearer token (RFC 6750): nothing that could split a header.
_TOKEN = re.compile(r"^[A-Za-z0-9._~+/=-]+$")
_KEYS = frozenset({"name", "server", "token", "caCertificate", "excludeNamespaces"})
_REQUIRED = ("name", "server", "token")


@dataclass(frozen=True)
class Cluster:
    """One cluster and how to read it. The token and the certificate are kept out
    of the object's text."""

    name: str
    server: str
    token: str = field(repr=False)
    ca_certificate: Optional[str] = field(default=None, repr=False)
    exclude_namespaces: FrozenSet[str] = frozenset()


def _refuse(where: str, why: str) -> ConfigurationError:
    return ConfigurationError(f"{SETTING}: {where} {why}.")


def _certificate(value: object, where: str) -> Optional[str]:
    """The certificate authority as PEM text, given as PEM or as the base64 of it
    that a kubeconfig holds; None when the cluster names none."""
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip() or len(value) > MAX_CA_LENGTH:
        raise _refuse(where, "has a caCertificate that is not PEM text")
    text = value.strip()
    if not text.startswith(PEM_HEADER):
        try:
            text = base64.b64decode(text, validate=True).decode("ascii").strip()
        except (binascii.Error, ValueError) as e:
            raise _refuse(where, "has a caCertificate that is not PEM text") from e
    if not text.startswith(PEM_HEADER):
        raise _refuse(where, "has a caCertificate that is not PEM text")
    try:
        ssl.create_default_context(cadata=text)
    except (ssl.SSLError, ValueError) as e:
        raise _refuse(where, "has a caCertificate that holds no certificate") from e
    return text + "\n"


def _excluded(value: object, where: str) -> FrozenSet[str]:
    if value is None:
        return frozenset()
    if not is_json_array(value) or len(value) > MAX_EXCLUDED_NAMESPACES:
        raise _refuse(where, "has excludeNamespaces that is not a list of namespace names")
    names: List[str] = []
    for item in value:
        if not isinstance(item, str) or not _LABEL.fullmatch(item):
            raise _refuse(where, "has excludeNamespaces that is not a list of namespace names")
        names.append(item)
    return frozenset(names)


def _cluster(entry: object, position: int) -> Cluster:
    where = f"cluster {position}"
    if not is_json_object(entry):
        raise _refuse(where, "is not an object")
    if set(entry) - _KEYS:
        raise _refuse(where, "has a key that is not one of " + ", ".join(sorted(_KEYS)))
    fields: Dict[str, Any] = entry
    for key in _REQUIRED:
        if not isinstance(fields.get(key), str) or not fields[key].strip():
            raise _refuse(where, f"has no {key}")
    name = fields["name"].strip()
    if not _LABEL.fullmatch(name):
        raise _refuse(where, "has a name that is not lower-case letters, digits and hyphens")
    where = f"cluster {name}"
    token = fields["token"].strip()
    if len(token) > MAX_TOKEN_LENGTH or not _TOKEN.fullmatch(token):
        raise _refuse(where, "has a token that is not a bearer token")
    server = validate_url(fields["server"].strip(), f"{SETTING} server", allow_query=False)
    return Cluster(
        name=name,
        server=server.rstrip("/"),
        token=token,
        ca_certificate=_certificate(fields.get("caCertificate"), where),
        exclude_namespaces=_excluded(fields.get("excludeNamespaces"), where),
    )


def _address(server: str) -> str:
    """``server`` as it is compared: host without regard to case, the port
    ``https`` implies where none is stated, and the path, because a proxy may
    serve several clusters under one host."""
    parsed = urlsplit(server)
    host = (parsed.hostname or "").lower().rstrip(".")
    return f"{host}:{parsed.port or 443}{parsed.path.rstrip('/')}"


def parse_clusters(raw: str, one_per_address: bool = False) -> Tuple[Cluster, ...]:
    """The clusters ``raw`` lists, in name order, or ``ConfigurationError``.
    With ``one_per_address``, two entries of one server address are refused:
    the caller asks for that only where a cluster is matched to a record by
    its address, so that a list accepted before is accepted still."""
    try:
        listed: object = json.loads(raw)
    except ValueError:
        # The parser's message quotes the text it failed on, which holds tokens.
        raise ConfigurationError(f"{SETTING} is not JSON.") from None
    if not is_json_array(listed) or not listed:
        raise ConfigurationError(f"{SETTING} must be a JSON array of at least one cluster.")
    if len(listed) > MAX_CLUSTERS:
        raise ConfigurationError(f"{SETTING} lists more than {MAX_CLUSTERS} clusters.")
    clusters = [_cluster(entry, position) for position, entry in enumerate(listed, start=1)]
    names = [cluster.name for cluster in clusters]
    if len(set(names)) != len(names):
        raise ConfigurationError(f"{SETTING} names a cluster twice.")
    # One API server under two names is one cluster pushed twice, and two
    # clusters that each say they are the cluster a record names.
    by_address: Dict[str, str] = {}
    for cluster in clusters if one_per_address else ():
        address = _address(cluster.server)
        first = by_address.setdefault(address, cluster.name)
        if first != cluster.name:
            raise ConfigurationError(
                f"{SETTING}: clusters {first} and {cluster.name} have the same server address."
            )
    return tuple(sorted(clusters, key=lambda cluster: cluster.name))
