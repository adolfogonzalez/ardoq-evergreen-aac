"""The Red Hat OpenShift Service on AWS clusters of an organisation, as Red
Hat's cluster manager lists them (ADR 0063).

AWS lists no resource for such a cluster, so the cloud inventory can only guess
at one from its instances' tags. Red Hat's cluster manager holds the cluster's
own record: its version and the versions it can move to, its state, its region
and AWS account, whether its control plane is hosted, how its API server and
its ingresses listen, and its node pools or machine pools.

The reading is the Kubernetes source's, behind
``feature.openshift_cluster_manager.enabled``. It signs in as a Red Hat service
account: its client ID and client secret are exchanged at Red Hat's single
sign-on for an access token (the client credentials grant, as Red Hat's own
SDK sends it), and the token is sent on ``GET`` requests to Red Hat's API host
alone. Both hosts are fixed here and are no setting. Neither
the secret nor the token is logged, kept on the session or shown by ``repr``.

These requests are made:

- ``POST`` the token endpoint, and again wherever a request is answered 401,
  because a token lasts minutes and a long reading can outlast it more than
  once; the exchanges of one reading are bounded;
- ``GET /api/clusters_mgmt/v1/clusters``, asked for the service's clusters
  alone (``search``), to its last page;
- ``GET /api/accounts_mgmt/v1/current_account``, once and only where the first
  page of that listing answers 422: Red Hat holds no record of an account that
  was never used, and makes one when the account asks for it. The listing is
  then asked for again;
- for each cluster whose product is ``rosa``,
  ``GET .../clusters/{id}/node_pools`` where its control plane is hosted and
  ``.../machine_pools`` where it is not, and ``GET .../clusters/{id}/ingresses``.

A service account that is refused, at the token endpoint or at the cluster
listing, leaves the reading unmade: ``read`` answers ``None`` and the caller
says ``Not reported``. A cluster's pools or ingresses that are refused or not
found, or that a lapsed token a renewal did not mend, leave those fields
saying ``Not reported``. Any other failure (Red Hat unreachable, an answer
that is no listing, a listing beyond its bound) leaves the reading unmade in
the same way, with one warning: the reading enriches clusters the source has
already read, and an outage at Red Hat is no reason to push none of them. A
reading is whole or unmade, never part of one.

Only the named properties are kept. A cluster's record also holds AWS access
keys, role names, subnets, tags, a trust bundle, an identity provider's
password file and its console's address: none of them is read into a field.
"""

import dataclasses
import logging
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple
from urllib.parse import urlsplit

import requests

from ardoq_sync.connectors.kubernetes_nodes import MAX_FIELD_TEXT, safe_text
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.openshift_attributes import (
    CLUSTER_MANAGER_RECORD_LEAF,
    NONE,
    NOT_REPORTED,
    ROSA_SERVICE,
)
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.identity_names import keyed_description
from ardoq_sync.utils.json_types import is_json_array, is_json_object, is_mapping
from ardoq_sync.utils.security import (
    create_session_with_retries,
    sanitize_for_log,
    validate_url,
)
from ardoq_sync.utils.text import entries_within

# Red Hat's single sign-on and its API, as its SDK names them. Fixed: a setting
# that moved either would send the service account's secret wherever it said.
TOKEN_URL = "https://sso.redhat.com/auth/realms/redhat-external/protocol/openid-connect/token"  # noqa: S105 - an address, not a credential
API_BASE = "https://api.openshift.com"
CLUSTERS_PATH = "/api/clusters_mgmt/v1/clusters"
# What Red Hat holds of the account that asks. Its first request makes that
# record; until there is one, the cluster listing answers UNKNOWN_ACCOUNT.
ACCOUNT_PATH = "/api/accounts_mgmt/v1/current_account"
TOKEN_SCOPE = "openid"  # noqa: S105 - an OpenID scope, not a credential
CLIENT_ID_SETTING = "RED_HAT_CLUSTER_MANAGER_CLIENT_ID"
CLIENT_SECRET_SETTING = "RED_HAT_CLUSTER_MANAGER_CLIENT_SECRET"  # noqa: S105 - a setting's name

HTTP_TIMEOUT = 60
PAGE_SIZE = 100
# Bound every listing: 5,000 clusters, and 500 pools or ingresses of one.
MAX_CLUSTER_PAGES = 50
MAX_CHILD_PAGES = 5
# The clusters whose pools and ingresses are read; those beyond say Not reported.
MAX_CLUSTERS = 500
MAX_POOLS = 50
MAX_UPGRADES = 20
# The answers by which the token endpoint and the API refuse a service account.
TOKEN_REFUSED = frozenset({400, 401, 403})
REFUSED = frozenset({401, 403})
UNKNOWN_ACCOUNT = 422
# For a cluster's own listings a lapsed token that a renewal did not mend is
# one more answer that leaves that cluster's fields unsaid.
NOT_SERVED = frozenset({401, 403, 404})
# How often one reading may exchange the account again: a token lasts minutes
# and each exchange must be followed by an answer other than 401.
MAX_RENEWALS = 20
# The clusters of the service, as its own command line asks for them. The
# listing's ``search`` takes the attributes of a cluster in the syntax of a
# SQL ``where`` clause.
ROSA_SEARCH = "product.id = 'rosa'"
# The listing's ``order`` takes a cluster's attributes in the syntax of a SQL
# ``order by`` clause; without one the order of the answer is undefined, and
# pages of an undefined order may repeat or miss a cluster.
ROSA_ORDER = "id"

PRODUCT_ROSA = "rosa"
HOSTED = "Hosted control plane"
CLASSIC = "Classic"
MIXED = "Mixed"
YES = "Yes"
NO = "No"
# What the cluster's record of the cluster manager says of a cluster.
KEY_NAMESPACE = "openshift-cluster-manager:"
RECORD_FOUND = "Found"
RECORD_NOT_LISTED = "Not listed"
# Two clusters read here each say they are the one listed cluster: one of them
# is wrong, and nothing read here says which.
RECORD_CONTESTED = "Claimed by more than one cluster"
# The cluster reports the ID of a listed cluster whose record states another
# API server address than the one the cluster was read from.
RECORD_ELSEWHERE = "Listed at another address"
TRUNCATED = "truncated"
DEFAULT_POOL = "worker"

# A cluster manager ID is put in a path: only one of this form is.
_ID = re.compile(r"^[A-Za-z0-9]{1,64}$")
# The ID a cluster reports of itself, as its cluster version writes it.
_CLUSTER_ID = re.compile(r"[0-9a-f][0-9a-f-]{7,63}")
_ACCOUNT = re.compile(r"^[0-9]{12}$")
_ROLE_ACCOUNT = re.compile(r"^arn:aws[a-z-]{0,16}:iam::([0-9]{12}):role/")

Row = Dict[str, Any]


@dataclass(frozen=True)
class Credentials:
    """A Red Hat service account. Neither part is shown by ``repr``."""

    client_id: str = field(repr=False)
    client_secret: str = field(repr=False)


@dataclass
class _Bearer:
    """The access token of one reading. It lasts minutes, so a long reading
    renews it; ``repr`` does not show it."""

    token: str = field(repr=False)
    renewals: int = 0


@dataclass(frozen=True)
class ManagedCluster:
    """One cluster of the service: what names it and what joins it to the
    cluster the Kubernetes source read, and the fields it says."""

    manager_id: str
    external_id: str
    name: str
    server: str
    region: str
    fields: Row
    # Two clusters read each say they are this one: it stands alone, and is
    # not known to be the component either of them holds.
    contested: bool = False
    # A cluster read that reports no ID of its own may be this one, which
    # states no address to tell it by: whether it is, no reading can say.
    undecided: bool = False


def _object(container: object, key: str) -> Mapping[str, Any]:
    held: object = container.get(key) if is_mapping(container) else None
    return held if is_mapping(held) else {}


def _whole(value: object) -> Optional[int]:
    return value if type(value) is int and value >= 0 else None


def _yes_no(value: object) -> str:
    return (YES if value else NO) if type(value) is bool else ""


def _one_of(values: Sequence[str]) -> str:
    found = sorted({value for value in values if value})
    if not found:
        return ""
    return found[0] if len(found) == 1 else MIXED


def aws_account(aws: Mapping[str, Any]) -> str:
    """The AWS account the cluster runs in: the one its record names, or the
    one its installer role's ARN is in. The role's name is not kept."""
    named: object = aws.get("account_id")
    if isinstance(named, str) and _ACCOUNT.match(named):
        return named
    role: object = _object(aws, "sts").get("role_arn")
    found = _ROLE_ACCOUNT.match(role) if isinstance(role, str) else None
    return found.group(1) if found else ""


def _upgrades(version: Mapping[str, Any]) -> str:
    held: object = version.get("available_upgrades")
    if not is_json_array(held):
        return ""
    found = [text for text in map(safe_text, held) if text]
    # Each version whole: the text is cut between two of them (ADR 0067).
    kept = entries_within(found[:MAX_UPGRADES], MAX_FIELD_TEXT)
    text = ", ".join(kept)
    if len(kept) < len(found):
        # An entry is far shorter than the field, so one is always kept.
        return f"{text} ({TRUNCATED}: {len(kept)} of {len(found)})"
    return text or NONE


def _pool(name: str, replicas: object, low: object, high: object, size: object) -> Row:
    return {
        "name": name,
        "replicas": _whole(replicas),
        "min": _whole(low),
        "max": _whole(high),
        "size": safe_text(size),
    }


def node_pool(row: Mapping[str, Any]) -> Row:
    """A node pool of a cluster with a hosted control plane."""
    scaling = _object(row, "autoscaling")
    return _pool(
        safe_text(row.get("id")),
        row.get("replicas"),
        scaling.get("min_replica"),
        scaling.get("max_replica"),
        _object(row, "aws_node_pool").get("instance_type"),
    )


def machine_pool(row: Mapping[str, Any]) -> Row:
    """A machine pool of a classic cluster."""
    scaling = _object(row, "autoscaling")
    return _pool(
        safe_text(row.get("id")),
        row.get("replicas"),
        scaling.get("min_replicas"),
        scaling.get("max_replicas"),
        row.get("instance_type"),
    )


def default_pool(nodes: Mapping[str, Any]) -> Optional[Row]:
    """The pool a classic cluster is installed with, from the cluster's own
    record, for a listing of machine pools that leaves it out."""
    scaling = _object(nodes, "autoscale_compute")
    pool = _pool(
        DEFAULT_POOL,
        nodes.get("compute"),
        scaling.get("min_replicas"),
        scaling.get("max_replicas"),
        _object(nodes, "compute_machine_type").get("id"),
    )
    said = pool["replicas"] is not None or pool["min"] is not None
    return pool if said else None


def _pool_text(pool: Mapping[str, Any]) -> str:
    if pool["replicas"] is not None:
        machines = str(pool["replicas"])
    elif pool["min"] is not None and pool["max"] is not None:
        machines = f"{pool['min']} to {pool['max']} autoscaled"
    else:
        machines = NOT_REPORTED
    return f"{pool['name']}: {machines}" + (f" {pool['size']}" if pool["size"] else "")


def pool_fields(pools: Optional[Sequence[Mapping[str, Any]]]) -> Row:
    """The pools as one text, and their machines where every pool has a fixed
    number: a pool that scales states a range and no number. Beyond the bound
    the text says how many pools it leaves out, and no number is given: a sum
    of some of the pools is not the cluster's."""
    if pools is None:
        return {"rosa_worker_pools": NOT_REPORTED}
    named: Dict[str, Mapping[str, Any]] = {}
    for pool in pools:
        if pool["name"]:
            named.setdefault(pool["name"], pool)
    if not named:
        return {"rosa_worker_pools": NONE}
    names = sorted(named)[:MAX_POOLS]
    # Each pool whole: the text is cut between two of them (ADR 0067).
    kept = entries_within([_pool_text(named[name]) for name in names], MAX_FIELD_TEXT)
    text = ", ".join(kept)
    if len(kept) < len(named):
        logging.getLogger(__name__).warning(
            "A cluster has %d pools; %d are kept and its machines are not counted.",
            len(named),
            len(kept),
        )
        return {"rosa_worker_pools": f"{text} ({TRUNCATED}: {len(kept)} of {len(named)} pools)"}
    found: Row = {"rosa_worker_pools": text}
    fixed = [named[name]["replicas"] for name in names]
    if all(count is not None for count in fixed):
        found["rosa_worker_count"] = sum(count for count in fixed if count is not None)
    return found


def is_hosted(cluster: Mapping[str, Any]) -> Optional[bool]:
    held: object = _object(cluster, "hypershift").get("enabled")
    return held if type(held) is bool else None


def cluster_fields(
    cluster: Mapping[str, Any],
    pools: Optional[Sequence[Mapping[str, Any]]],
    ingresses: Optional[Sequence[Mapping[str, Any]]],
) -> Row:
    """What the cluster manager's record says of one cluster. ``pools`` and
    ``ingresses`` are ``None`` where their listing was not read."""
    version = _object(cluster, "version")
    aws = _object(cluster, "aws")
    hosted = is_hosted(cluster)
    listening = (
        None
        if ingresses is None
        else _one_of([safe_text(row.get("listening")) for row in ingresses]) or NONE
    )
    texts: Row = {
        "rosa_cluster_manager_id": safe_text(cluster.get("id")),
        "rosa_cluster_name": safe_text(cluster.get("name")),
        "rosa_state": safe_text(cluster.get("state"))
        or safe_text(_object(cluster, "status").get("state")),
        "rosa_version": safe_text(cluster.get("openshift_version"))
        or safe_text(version.get("raw_id")),
        "rosa_channel_group": safe_text(version.get("channel_group")),
        "rosa_available_upgrades": _upgrades(version),
        "rosa_region": safe_text(_object(cluster, "region").get("id")),
        "rosa_aws_account_id": aws_account(aws),
        "rosa_control_plane": "" if hosted is None else (HOSTED if hosted else CLASSIC),
        "rosa_api_listening": safe_text(_object(cluster, "api").get("listening")),
        "rosa_ingress_listening": listening,
        "rosa_private_link": _yes_no(aws.get("private_link")),
        "rosa_multi_az": _yes_no(cluster.get("multi_az")),
        "rosa_fips": _yes_no(cluster.get("fips")),
    }
    found: Row = {key: value or NOT_REPORTED for key, value in texts.items()}
    found.update(pool_fields(pools))
    reasons = _whole(_object(cluster, "status").get("limited_support_reason_count"))
    if reasons is not None:
        found["rosa_limited_support_reasons"] = reasons
    return found


def managed_cluster(
    cluster: Mapping[str, Any],
    pools: Optional[Sequence[Mapping[str, Any]]],
    ingresses: Optional[Sequence[Mapping[str, Any]]],
) -> ManagedCluster:
    region = safe_text(_object(cluster, "region").get("id"))
    return ManagedCluster(
        manager_id=safe_text(cluster.get("id")),
        external_id=safe_text(cluster.get("external_id")).lower(),
        name=safe_text(cluster.get("name")),
        server=server_address(_object(cluster, "api").get("url")),
        region=region,
        fields=cluster_fields(cluster, pools, ingresses),
    )


def component_key(description: str, manager_id: str) -> str:
    """``description`` with the key of the cluster manager's own ID of a
    cluster. A cluster read here and one that stands alone are named
    differently, and Ardoq finds a component by its name: both forms carry
    this key, so that when a cluster passes from one to the other its
    component is renamed in place (``sync/identity_rename.py``) and keeps what
    was attached to it. The ID is the one thing every record has."""
    return (
        keyed_description(description, f"{KEY_NAMESPACE}{manager_id}")
        if manager_id
        else description
    )


def _address(url: str) -> str:
    """The host and port an ``https`` address names, for comparison."""
    try:
        parsed = urlsplit(url.strip())
        port = parsed.port
    except ValueError:
        return ""
    host = (parsed.hostname or "").lower().rstrip(".")
    return f"{host}:{port or 443}" if parsed.scheme == "https" and host else ""


def server_address(url: object) -> str:
    """The API server address a record states, as it is kept: its scheme, host
    and port and nothing else, so that neither a user name, a password, a
    path nor a query an address was written with is."""
    address = _address(url) if isinstance(url, str) else ""
    return safe_text(f"https://{address}") if address else ""


def _own_id(platform: Mapping[str, Any]) -> str:
    """The cluster ID a cluster read here reports, or nothing where it reports
    none: ``Not reported`` is no ID and is looked up as none."""
    held: object = platform.get("cluster_id")
    text = held.strip().lower() if isinstance(held, str) else ""
    return text if _CLUSTER_ID.fullmatch(text) else ""


def _candidate(
    server: str,
    platform: Mapping[str, Any],
    by_id: Mapping[str, ManagedCluster],
    by_server: Mapping[str, ManagedCluster],
) -> Tuple[Optional[ManagedCluster], bool]:
    """The listed cluster a cluster read here is, by what both say; and
    whether a listed cluster names its ID at another address."""
    own = _own_id(platform)
    address = _address(server)
    named = by_id.get(own) if own else None
    if named is not None:
        # A cluster states its own ID, and any cluster can state another's.
        # Where Red Hat names the API server, the cluster must have been read
        # from it.
        listed_at = _address(named.server)
        agrees = not listed_at or listed_at == address
        return (named, False) if agrees else (None, True)
    at = by_server.get(address) if address else None
    # The address alone joins only where one side states no ID: two IDs that
    # differ are two clusters, whatever address they are reached at.
    if at is not None and (not own or not at.external_id):
        return at, False
    return None, False


def _unique(listed: Sequence[ManagedCluster]) -> List[ManagedCluster]:
    """``listed`` by cluster manager ID, each ID once: pages of a listing that
    changed while it was read may hold a cluster twice."""
    by_manager_id: Dict[str, ManagedCluster] = {}
    for cluster in sorted(listed, key=lambda held: (held.external_id, held.server, held.name)):
        by_manager_id.setdefault(cluster.manager_id, cluster)
    return [by_manager_id[manager_id] for manager_id in sorted(by_manager_id)]


def join(read: Sequence[Tuple[str, Row]], listed: Sequence[ManagedCluster]) -> List[ManagedCluster]:
    """Writes each listed cluster's fields onto the cluster of ``read`` it is,
    and returns the listed clusters that are none of them. ``read`` holds, for
    each OpenShift cluster the source read itself, its API server address and
    its own fields.

    A cluster is the listed one that names its cluster ID as its external ID,
    provided it was read from the API server that record names, where it names
    one. Where the cluster reports no ID, or the record states none, it is the
    one whose API server is the address it was read from. A listed cluster two
    clusters claim is given to neither: both say so, and it stands alone. A
    cluster that is none of those listed says so and is left as it was; one
    whose ID a record names at another address says that instead, because it
    is as likely the cluster reached by another name as a cluster that states
    an ID that is not its own. A record is taken once, whatever the order
    either list came in.

    A cluster that reports no ID, and is none of those listed by its address,
    may still be one whose record states no address, which only its ID could
    tell. Where such a record is left, the cluster says ``Not reported`` and
    each such record is returned ``undecided``: whether one is the cluster, no
    reading made this run can say."""
    listed = _unique(listed)
    by_id = {cluster.external_id: cluster for cluster in reversed(listed) if cluster.external_id}
    by_server = {
        _address(cluster.server): cluster for cluster in reversed(listed) if cluster.server
    }
    by_server.pop("", None)
    claims: Dict[str, List[Tuple[Row, ManagedCluster]]] = {}
    unsure: List[Row] = []
    elsewhere = 0
    for server, platform in read:
        found, at_another_address = _candidate(server, platform, by_id, by_server)
        if found is not None:
            claims.setdefault(found.manager_id, []).append((platform, found))
        elif at_another_address:
            elsewhere += 1
            platform[CLUSTER_MANAGER_RECORD_LEAF] = RECORD_ELSEWHERE
        else:
            platform[CLUSTER_MANAGER_RECORD_LEAF] = RECORD_NOT_LISTED
            if not _own_id(platform):
                unsure.append(platform)
    taken: Set[str] = set()
    disputed: Set[str] = set()
    for manager_id, claimants in sorted(claims.items()):
        if len(claimants) > 1:
            disputed.add(manager_id)
            for platform, _ in claimants:
                platform[CLUSTER_MANAGER_RECORD_LEAF] = RECORD_CONTESTED
            continue
        platform, found = claimants[0]
        taken.add(manager_id)
        platform.update(found.fields)
        platform[CLUSTER_MANAGER_RECORD_LEAF] = RECORD_FOUND
        platform["managed_service"] = ROSA_SERVICE
    if disputed:
        logging.getLogger(__name__).warning(
            "%d clusters of the cluster manager are each claimed by more than one "
            "cluster read; none of them is given to a cluster.",
            len(disputed),
        )
    if elsewhere:
        logging.getLogger(__name__).warning(
            "%d clusters read report the ID of a cluster the cluster manager lists "
            "at another API server address; each says so, takes no record and the "
            "listed cluster stands beside it. Read the cluster from the address "
            "its record states.",
            elsewhere,
        )
    untold = {
        cluster.manager_id
        for cluster in listed
        if unsure
        and cluster.manager_id not in taken
        and cluster.external_id
        and not _address(cluster.server)
    }
    if untold:
        for platform in unsure:
            platform[CLUSTER_MANAGER_RECORD_LEAF] = NOT_REPORTED
    return [
        dataclasses.replace(
            cluster,
            contested=cluster.manager_id in disputed,
            undecided=cluster.manager_id in untold,
        )
        for cluster in listed
        if cluster.manager_id not in taken
    ]


class ClusterManager:
    """Reads the organisation's clusters of the service as a service account."""

    def __init__(
        self,
        credentials: Credentials,
        session: Optional[requests.Session] = None,
    ) -> None:
        self._credentials = credentials
        self._session = session or create_session_with_retries()
        self._log = logging.getLogger(f"{__name__}.ClusterManager")
        self._token_url = validate_url(TOKEN_URL, "Red Hat token URL", allow_query=False)
        self._api = validate_url(API_BASE, "Red Hat API URL", allow_query=False)

    @classmethod
    def create(cls, settings: EngineSettings) -> Optional["ClusterManager"]:
        """The reader, or none where the service account is not configured."""
        client_id = settings.red_hat_cluster_manager_client_id
        client_secret = settings.red_hat_cluster_manager_client_secret
        if not client_id or not client_secret:
            logging.getLogger(f"{__name__}.ClusterManager").warning(
                "%s or %s is not configured; the cluster manager is not read.",
                CLIENT_ID_SETTING,
                CLIENT_SECRET_SETTING,
            )
            return None
        return cls(Credentials(client_id, client_secret))

    def close(self) -> None:
        self._session.close()

    def _token(self) -> Optional[str]:
        """An access token for the service account, or none where Red Hat
        refuses it. The answer's body is never logged: it may repeat what was
        sent."""
        try:
            response = self._session.post(
                self._token_url,
                data={
                    "grant_type": "client_credentials",
                    "client_id": self._credentials.client_id,
                    "scope": TOKEN_SCOPE,
                },
                auth=(self._credentials.client_id, self._credentials.client_secret),
                headers={"Accept": "application/json"},
                timeout=HTTP_TIMEOUT,
                allow_redirects=False,
            )
        except requests.RequestException as e:
            raise APIError(f"Red Hat token request failed: {sanitize_for_log(e)}") from e
        if response.status_code in TOKEN_REFUSED:
            self._log.warning(
                "Red Hat refused the service account with status %s; "
                "the cluster manager is not read.",
                response.status_code,
            )
            return None
        if response.status_code != 200:
            raise APIError(f"Red Hat token request failed: status {response.status_code}.")
        try:
            issued: object = response.json()
        except ValueError as e:
            raise APIError("Red Hat returned a malformed token response.") from e
        token: object = issued.get("access_token") if is_json_object(issued) else None
        if not isinstance(token, str) or not token:
            raise APIError("Red Hat's token response held no access token.")
        return token

    def _get(
        self, bearer: _Bearer, path: str, page: int, what: str, search: str
    ) -> requests.Response:
        params: Dict[str, Any] = {"page": page, "size": PAGE_SIZE}
        if search:
            # The cluster listing: filtered, and in an order that does not
            # change between its pages.
            params["search"] = search
            params["order"] = ROSA_ORDER
        return self._send(bearer, path, params, what)

    def _send(
        self, bearer: _Bearer, path: str, params: Dict[str, Any], what: str
    ) -> requests.Response:
        try:
            response: requests.Response = self._session.get(
                f"{self._api}{path}",
                params=params,
                headers={"Authorization": f"Bearer {bearer.token}", "Accept": "application/json"},
                timeout=HTTP_TIMEOUT,
                allow_redirects=False,
            )
        except requests.RequestException as e:
            raise APIError(f"Cluster manager {what} failed: {sanitize_for_log(e)}") from e
        return response

    def _page(
        self, bearer: _Bearer, path: str, page: int, what: str, search: str
    ) -> requests.Response:
        """One page, asked once more with a new token where the first answer
        is 401: a token lasts minutes and a reading can outlast it, more than
        once. The exchanges of one reading are bounded."""
        response = self._get(bearer, path, page, what, search)
        if response.status_code != 401 or bearer.renewals >= MAX_RENEWALS:
            return response
        bearer.renewals += 1
        token = self._token()
        if token is None:
            return response
        bearer.token = token
        return self._get(bearer, path, page, what, search)

    def _account_status(self, bearer: _Bearer) -> int:
        """What asking for the service account's own record answered. An
        account that was never used has none, and asking once makes it."""
        return self._send(bearer, ACCOUNT_PATH, {}, "account request").status_code

    def _listing(
        self,
        bearer: _Bearer,
        path: str,
        what: str,
        unread: frozenset[int],
        max_pages: int,
        search: str = "",
    ) -> Optional[List[Row]]:
        """Every item of a listing, or none where it answers a status of
        ``unread``. A listing longer than its bound fails the source."""
        rows: List[Row] = []
        seen = 0
        for page in range(1, max_pages + 1):
            response = self._page(bearer, path, page, what, search)
            asked = ""
            first = path == CLUSTERS_PATH and page == 1
            if first and response.status_code == UNKNOWN_ACCOUNT:
                account = self._account_status(bearer)
                asked = f" The account request answered status {account}."
                if account == 200:
                    response = self._page(bearer, path, page, what, search)
            if response.status_code in unread:
                self._log.warning(
                    "Cluster manager %s answered status %s; what it holds is not reported.",
                    what,
                    response.status_code,
                )
                return None
            if response.status_code != 200:
                raise APIError(
                    f"Cluster manager {what} failed: status {response.status_code}.{asked}"
                )
            try:
                payload: object = response.json()
            except ValueError as e:
                raise APIError(f"Cluster manager returned a malformed {what}.") from e
            items: object = payload.get("items", []) if is_json_object(payload) else None
            if not is_json_object(payload) or not is_json_array(items):
                raise APIError(f"Cluster manager returned a malformed {what}.")
            rows.extend(item for item in items if is_json_object(item))
            seen += len(items)
            total = _whole(payload.get("total"))
            # The answer's own total says when the listing ends, whatever the
            # size of the pages the server chose to send; without one, a
            # short page does.
            if not items or (seen >= total if total is not None else len(items) < PAGE_SIZE):
                return rows
        raise APIError(f"Cluster manager {what} has more than {max_pages} pages.")

    def _children(self, bearer: _Bearer, manager_id: str, kind: str) -> Optional[List[Row]]:
        if not _ID.match(manager_id):
            return None
        return self._listing(
            bearer,
            f"{CLUSTERS_PATH}/{manager_id}/{kind}",
            kind.replace("_", " "),
            NOT_SERVED,
            MAX_CHILD_PAGES,
        )

    def _pools(self, bearer: _Bearer, cluster: Mapping[str, Any]) -> Optional[List[Row]]:
        manager_id = safe_text(cluster.get("id"))
        if is_hosted(cluster):
            listed = self._children(bearer, manager_id, "node_pools")
            return None if listed is None else [node_pool(row) for row in listed]
        listed = self._children(bearer, manager_id, "machine_pools")
        if listed is None:
            return None
        pools = [machine_pool(row) for row in listed]
        installed = default_pool(_object(cluster, "nodes"))
        if installed is not None and all(pool["name"] != DEFAULT_POOL for pool in pools):
            pools.append(installed)
        return pools

    def read(self) -> Optional[List[ManagedCluster]]:
        """The clusters of the service the account may see, sorted by their
        cluster manager ID, or none where they could not be read: the account
        is refused, or Red Hat cannot be reached or answers what is no
        listing. The reading is whole or not made, and says why in one
        warning; it never fails the source it enriches."""
        try:
            return self._read()
        except APIError as e:
            self._log.warning(
                "The cluster manager was not read; what it holds is not reported: %s",
                sanitize_for_log(e),
            )
            return None

    def _read(self) -> Optional[List[ManagedCluster]]:
        token = self._token()
        if token is None:
            return None
        bearer = _Bearer(token)
        listed = self._listing(
            bearer, CLUSTERS_PATH, "cluster listing", REFUSED, MAX_CLUSTER_PAGES, ROSA_SEARCH
        )
        if listed is None:
            return None
        # By cluster manager ID, each once: a listing that changed between
        # its pages may hold a cluster twice.
        by_manager_id: Dict[str, Row] = {}
        for row in listed:
            manager_id = safe_text(row.get("id"))
            if _object(row, "product").get("id") == PRODUCT_ROSA and _ID.match(manager_id):
                by_manager_id.setdefault(manager_id, row)
        clusters = [by_manager_id[manager_id] for manager_id in sorted(by_manager_id)]
        if len(clusters) > MAX_CLUSTERS:
            self._log.warning(
                "The cluster manager lists %d clusters; the pools and ingresses of "
                "the first %d are read.",
                len(clusters),
                MAX_CLUSTERS,
            )
        found: List[ManagedCluster] = []
        for index, cluster in enumerate(clusters):
            within = index < MAX_CLUSTERS
            manager_id = safe_text(cluster.get("id"))
            pools = self._pools(bearer, cluster) if within else None
            ingresses = self._children(bearer, manager_id, "ingresses") if within else None
            found.append(managed_cluster(cluster, pools, ingresses))
        self._log.info("The cluster manager lists %d clusters of the service.", len(found))
        return found
