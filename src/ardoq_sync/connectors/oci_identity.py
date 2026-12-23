"""Oracle Cloud identity as a source: who and what may sign in to a tenancy,
and what each may do there (ADR 0056).

Reads, through the Identity API and with the key the OCI source signs with, the
tenancy's users, groups, dynamic groups and policies, the credentials each user
holds and the identity domains. Only metadata is read: of a credential the day
it was made and the day it lapses, never its value, its fingerprint or its
identifier; of a user no address.

The tree is the tenancy and, under it, each identity domain, user, group,
dynamic group and policy. A user connects to its groups and a policy to the
groups and dynamic groups its statements name. An identity names its
application by a dog-tag among its free-form or defined tags.

Users and groups are read whole or the source fails. Every other listing is
optional: one the reader is refused says ``Not reported`` on what it would have
filled, with one warning, and never fails the run. A kind of component that
could not be listed is named in ``unread_resource_types``, so that what Ardoq
holds of it is kept.

The resources a dynamic group admits are searched for in every region the
tenancy is subscribed to. The search answers with what its caller may see, so a
rule's resources are counted only when the policies show the reader to see
every resource of the tenancy.
"""

import logging
import re
from datetime import datetime, timezone
from typing import Any, Callable, Dict, FrozenSet, List, Mapping, Optional, Sequence, Set, Tuple

from ardoq_sync.config import Config
from ardoq_sync.connectors import oci_identity_facts as facts
from ardoq_sync.connectors import oci_policy as policy
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.identity_attributes import (
    KIND_OCI_DYNAMIC_GROUP,
    KIND_OCI_GROUP,
    KIND_OCI_POLICY,
    KIND_OCI_USER,
)
from ardoq_sync.models import ResourceNode
from ardoq_sync.oci_identity_attributes import (
    DOMAIN_TYPE,
    DYNAMIC_GROUP_TYPE,
    GROUP_TYPE,
    POLICY_TYPE,
    SOURCE,
    TENANCY_TYPE,
    USER_TYPE,
)
from ardoq_sync.utils.dog_tag import stamp_dog_tag_fields
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.flag_keys import FF_CONNECTOR_OCI_IDENTITY
from ardoq_sync.utils.identity_names import (
    NAMES_HIDDEN_FIELD,
    PERSON_TYPES_FIELD,
    keyed_description,
    names_hidden,
    person_name,
)
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.optional_imports import optional
from ardoq_sync.utils.security import sanitize_for_log

oci = optional("oci")
# Importing the submodules also makes them available on the package.
OciIdentityClient = optional("oci.identity", "IdentityClient")
OciSearchClient = optional("oci.resource_search", "ResourceSearchClient")
StructuredSearchDetails = optional("oci.resource_search.models", "StructuredSearchDetails")
OciSigner = optional("oci.signer", "Signer")
oci_util = optional("oci.util")

PAGE_SIZE = 100
# Hard stops for paging, as the other connectors have.
MAX_PAGES = 1000
MAX_RECORDS = 100_000
# The compartments whose policies are read, and the users whose credentials
# are: each is one or four requests, so a tenancy beyond the bound is read in
# part and says so.
MAX_COMPARTMENTS = 2000
MAX_CREDENTIAL_USERS = 2000
MAX_DYNAMIC_GROUPS = 2000
# The groups whose members are listed, one request each.
MAX_MEMBERSHIP_GROUPS = 2000
# The resources kept of the search a matching rule is resolved against.
MAX_INVENTORY_RECORDS = 200_000
# A region the tenancy can be read in.
REGION_READY = "READY"
# A region's name as Oracle writes one (``eu-frankfurt-1``). The name becomes
# part of the address a search client calls, so nothing else is taken for one.
_REGION_NAME = re.compile(r"[a-z0-9-]{1,64}")


def is_region_name(name: str) -> bool:
    """Whether ``name`` may name the region a search client is built for."""
    return _REGION_NAME.fullmatch(name) is not None


USER_LABEL = "OCI user"
# Seconds to connect and to read, for each request.
TIMEOUT_SECONDS = (10.0, 60.0)
# What a reader without the permission is answered: Oracle answers 404 where it
# will not say whether the resource exists.
REFUSED_STATUSES = frozenset({401, 403, 404})
INVENTORY_QUERY = "query all resources"
DEFAULT_DOMAIN = "DEFAULT"

DEPTH_TENANCY = 0
DEPTH_IDENTITY = 1
# What each identity is, in the field every identity source says it in.
_KINDS: Mapping[str, str] = {
    "user": KIND_OCI_USER,
    "group": KIND_OCI_GROUP,
    "dynamic-group": KIND_OCI_DYNAMIC_GROUP,
    "policy": KIND_OCI_POLICY,
}

Record = Dict[str, Any]
Lister = Callable[..., Any]
# The search client of a region, by the region's name.
SearchFor = Callable[[str], Any]
# What the search returned: each resource's OCID with its compartment's, and
# the resource types the search lists.
Searched = Tuple[Dict[str, str], FrozenSet[str]]


class _Refused(Exception):
    """A listing the reader may not make."""

    def __init__(self, status: int) -> None:
        super().__init__(f"status {status}")
        self.status = status


def _status(error: Exception) -> Optional[int]:
    status: object = getattr(error, "status", None)
    return status if isinstance(status, int) and not isinstance(status, bool) else None


def _reason(error: Exception) -> str:
    """What is said of a failed request: its status and the service's code, or
    the kind of error. The SDK's own text names the address asked, which holds
    the OCID of whoever was asked about, so it is not logged."""
    status = _status(error)
    if status is None:
        return type(error).__name__
    code: object = getattr(error, "code", None)
    return (
        f"status {status} {sanitize_for_log(code)}" if isinstance(code, str) else f"status {status}"
    )


def _same(value: Any) -> Any:
    return value


def node_id(kind: str, ocid: str) -> str:
    return f"ociidentity-{kind}-{ocid}"


class OciIdentityConnector(SourceConnector):
    """Connector for the identities and policies of an Oracle Cloud tenancy."""

    def __init__(
        self,
        client: Any,
        search_for: Optional[SearchFor],
        tenancy_id: str,
        flags: Any = None,
        settings: Optional[EngineSettings] = None,
        to_dict: Optional[Callable[[Any], Any]] = None,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
        reader_id: str = "",
    ) -> None:
        super().__init__(source_name=SOURCE, flags=flags, settings=settings)
        # The kinds the reader may be refused without failing the source.
        self._state(
            optional_resource_types=frozenset({DYNAMIC_GROUP_TYPE, DOMAIN_TYPE, POLICY_TYPE}),
        )
        self.client = client
        self._search_for = search_for
        self._search_clients: Dict[str, Any] = {}
        self.tenancy_id = tenancy_id
        # The user the requests are signed as, whose own rights decide what the
        # search shows.
        self._reader_id = reader_id
        sdk_to_dict: Optional[Callable[[Any], Any]] = getattr(oci_util, "to_dict", None)
        self._to_dict: Callable[[Any], Any] = to_dict or sdk_to_dict or _same
        self._clock = clock
        self._warned: Set[str] = set()

    @classmethod
    def create(
        cls, flags: Any, session: Optional[Any] = None, settings: Optional[EngineSettings] = None
    ) -> Optional["SourceConnector"]:
        active = settings or Config.current()
        if not flags.is_enabled(FF_CONNECTOR_OCI_IDENTITY, default=False):
            return None
        if not active.identity_ardoq_workspace_id:
            return None
        log = logging.getLogger(f"{__name__}.OciIdentityConnector")
        if oci is None or OciIdentityClient is None or OciSigner is None or oci_util is None:
            log.warning("The OCI identity source is on but the OCI SDK is not installed.")
            return None
        tenancy = active.get("OCI_CONFIG_TENANCY")
        key_content = active.get("OCI_CONFIG_KEY_CONTENT")
        if not tenancy or not key_content:
            return None
        # The key and the user the OCI source reads the estate with.
        oci_config = {
            "user": active.get("OCI_CONFIG_USER"),
            "fingerprint": active.get("OCI_CONFIG_FINGERPRINT"),
            "tenancy": tenancy,
            "region": active.get("OCI_CONFIG_REGION"),
            # The SDK validates the configuration even when it is handed a signer,
            # and refuses one that names neither a key file nor a key.
            "key_content": key_content,
        }
        signer = OciSigner(
            tenancy=tenancy,
            user=oci_config["user"],
            fingerprint=oci_config["fingerprint"],
            # The SDK requires the argument; the key comes as content, never a file.
            private_key_file_location=None,
            private_key_content=key_content,
            pass_phrase=None,
        )
        options: Dict[str, Any] = {"config": oci_config, "signer": signer}
        options["timeout"] = TIMEOUT_SECONDS
        retry: object = getattr(getattr(oci, "retry", None), "DEFAULT_RETRY_STRATEGY", None)
        if retry is not None:
            # Throttled and failed requests are tried again, a bounded number of times.
            options["retry_strategy"] = retry

        search_class = OciSearchClient

        def search_for(region: str) -> Any:
            # The search answers for the region its endpoint is in.
            if not is_region_name(region):
                raise ValueError("a search client is built for a region's name alone")
            regional = {**options, "config": {**oci_config, "region": region}}
            return search_class(**regional)

        return cls(
            OciIdentityClient(**options),
            search_for if search_class is not None else None,
            tenancy,
            flags=flags,
            settings=settings,
            reader_id=oci_config["user"] or "",
        )

    def close(self) -> None:
        try:
            for client in (self.client, *self._search_clients.values()):
                base_client = getattr(client, "base_client", None)
                close_session = getattr(getattr(base_client, "session", None), "close", None)
                if callable(close_session):
                    close_session()
        finally:
            super().close()

    def get_ardoq_workspace_id(self) -> str:
        # Never empty: create() builds no connector without it.
        return self.settings.identity_ardoq_workspace_id or ""

    def fetch_data(self) -> List[Dict[str, Any]]:
        """Identity is synced as a model tree; the flat catalog path is unused."""
        return []

    # --- Reading -------------------------------------------------------------

    def _records(self, data: object, what: str) -> List[Record]:
        items: object = self._to_dict(data)
        if not is_json_array(items):
            raise APIError(f"OCIIdentity returned no list of {what}.")
        return [item for item in items if is_json_object(item)]

    def _listing(
        self, what: str, call: Lister, *args: Any, paged: bool = True, **kwargs: Any
    ) -> List[Record]:
        """Every record of one listing. A refusal raises ``_Refused``; anything
        else that goes wrong, or a listing beyond the bounds, fails the source."""
        records: List[Record] = []
        page: Optional[str] = None
        for _ in range(MAX_PAGES):
            request = dict(kwargs)
            if paged:
                request["limit"] = PAGE_SIZE
                if page:
                    request["page"] = page
            try:
                response = call(*args, **request)
            except Exception as e:
                status = _status(e)
                if status in REFUSED_STATUSES:
                    raise _Refused(status or 0) from None
                self._log.error("OCIIdentity could not list %s: %s", what, _reason(e))
                raise APIError(f"OCIIdentity could not list {what}: {_reason(e)}") from None
            records.extend(self._records(getattr(response, "data", None), what))
            if len(records) > MAX_RECORDS:
                raise APIError(f"OCIIdentity returned more than {MAX_RECORDS} {what}.")
            next_page: object = getattr(response, "next_page", None) if paged else None
            page = next_page if isinstance(next_page, str) and next_page else None
            if page is None:
                return records
        raise APIError(f"OCIIdentity returned more than {MAX_PAGES} pages of {what}.")

    def _required(self, what: str, call: Lister, *args: Any, **kwargs: Any) -> List[Record]:
        try:
            return self._listing(what, call, *args, **kwargs)
        except _Refused as e:
            raise APIError(f"OCIIdentity may not list {what} (status {e.status}).") from None

    def _warn_once(self, what: str, status: int) -> None:
        if what not in self._warned:
            self._warned.add(what)
            self._log.warning(
                "OCIIdentity: %s are not reported: the reader was refused (status %d).",
                what,
                status,
            )

    def _optional(
        self, what: str, call: Lister, *args: Any, paged: bool = True, **kwargs: Any
    ) -> Optional[List[Record]]:
        """The listing, or None, with one warning for the kind, when it is refused."""
        try:
            return self._listing(what, call, *args, paged=paged, **kwargs)
        except _Refused as e:
            self._warn_once(what, e.status)
            return None

    def _tenancy_name(self) -> str:
        try:
            record: object = self._to_dict(self.client.get_tenancy(self.tenancy_id).data)
        except Exception as e:
            if _status(e) in REFUSED_STATUSES:
                self._warn_once("the tenancy's name", _status(e) or 0)
                return ""
            raise APIError(f"OCIIdentity could not read the tenancy: {_reason(e)}") from None
        return facts.text_of(record.get("name")) if is_json_object(record) else ""

    def _policies(self) -> Tuple[Optional[List[Record]], bool, Dict[str, str]]:
        """The policies of the tenancy and of each compartment under it, whether
        every compartment was read, and each compartment's name."""
        root = self._optional("policies", self.client.list_policies, self.tenancy_id)
        if root is None:
            return None, False, {}
        compartments = self._optional(
            "compartments",
            self.client.list_compartments,
            self.tenancy_id,
            compartment_id_in_subtree=True,
            # Every compartment of the tenancy, whatever the reader may see in it.
            access_level="ANY",
            lifecycle_state="ACTIVE",
        )
        if compartments is None:
            return root, False, {}
        names = {
            facts.text_of(c.get("id")): facts.text_of(c.get("name"))
            for c in compartments
            if facts.text_of(c.get("id"))
        }
        whole = len(names) <= MAX_COMPARTMENTS
        if not whole:
            self._log.warning(
                "OCIIdentity: policies are read in %d of %d compartments.",
                MAX_COMPARTMENTS,
                len(names),
            )
        found = list(root)
        for compartment_id in sorted(names)[:MAX_COMPARTMENTS]:
            held = self._optional(
                "policies of a compartment", self.client.list_policies, compartment_id
            )
            if held is None:
                whole = False
            else:
                found.extend(held)
        return found, whole, names

    def _memberships(self, groups: Sequence[Record]) -> Dict[str, Optional[List[str]]]:
        """Group OCID to the OCIDs of its users; None for a group whose members
        could not be listed, or that is beyond the bound."""
        members: Dict[str, Optional[List[str]]] = {}
        ordered = sorted(groups, key=_ocid)
        for group in ordered[:MAX_MEMBERSHIP_GROUPS]:
            group_id = facts.text_of(group.get("id"))
            listed = self._optional(
                "group memberships",
                self.client.list_user_group_memberships,
                self.tenancy_id,
                group_id=group_id,
            )
            members[group_id] = (
                None
                if listed is None
                else sorted({facts.text_of(m.get("user_id")) for m in listed} - {""})
            )
        for group in ordered[MAX_MEMBERSHIP_GROUPS:]:
            members[facts.text_of(group.get("id"))] = None
        if len(ordered) > MAX_MEMBERSHIP_GROUPS:
            self._log.warning(
                "OCIIdentity: the members of %d of %d groups are not reported: beyond the bound.",
                len(ordered) - MAX_MEMBERSHIP_GROUPS,
                len(ordered),
            )
        return members

    def _credentials(self, users: Sequence[Record]) -> Dict[str, facts.Credentials]:
        """User OCID to its credentials by kind, a kind refused being None. Users
        beyond the bound are left out, so say ``Not reported``."""
        calls: Tuple[Tuple[str, Lister, bool], ...] = (
            (facts.API_KEY, self.client.list_api_keys, False),
            (facts.AUTH_TOKEN, self.client.list_auth_tokens, False),
            (facts.CUSTOMER_SECRET_KEY, self.client.list_customer_secret_keys, False),
            (facts.OAUTH_CLIENT_CREDENTIAL, self.client.list_o_auth_client_credentials, True),
            (facts.SMTP_CREDENTIAL, self.client.list_smtp_credentials, False),
            (facts.DB_CREDENTIAL, self.client.list_db_credentials, True),
        )
        found: Dict[str, facts.Credentials] = {}
        refused = 0
        for user in sorted(users, key=_ocid)[:MAX_CREDENTIAL_USERS]:
            user_id = facts.text_of(user.get("id"))
            held: Dict[str, Optional[List[Record]]] = {}
            for kind, call, paged in calls:
                try:
                    listed = self._listing("the credentials of a user", call, user_id, paged=paged)
                except _Refused:
                    held[kind] = None
                    continue
                # Only what a node shows is kept: no key, token, fingerprint or identifier.
                held[kind] = [facts.credential_metadata(kind, record) for record in listed]
            refused += any(value is None for value in held.values())
            found[user_id] = held
        skipped = max(0, len(users) - MAX_CREDENTIAL_USERS)
        if refused or skipped:
            self._log.warning(
                "OCIIdentity: the credentials of %d of %d users are not reported "
                "(%d refused, %d beyond the bound).",
                refused + skipped,
                len(users),
                refused,
                skipped,
            )
        return found

    def _matching_rules(self, groups: Sequence[Record]) -> Dict[str, Optional[str]]:
        """Dynamic group OCID to its matching rule. The listing does not return
        the rule, so each group is read by itself; one that is refused, or beyond
        the bound, has None."""
        rules: Dict[str, Optional[str]] = {}
        for group in groups:
            group_id = facts.text_of(group.get("id"))
            listed: object = group.get("matching_rule")
            if isinstance(listed, str) and listed.strip():
                rules[group_id] = listed
                continue
            rules[group_id] = None
            if len(rules) > MAX_DYNAMIC_GROUPS:
                continue
            try:
                record: object = self._to_dict(self.client.get_dynamic_group(group_id).data)
            except Exception as e:
                status = _status(e)
                if status not in REFUSED_STATUSES:
                    raise APIError(
                        f"OCIIdentity could not read a dynamic group: {_reason(e)}"
                    ) from None
                self._warn_once("matching rules of dynamic groups", status or 0)
                continue
            rule: object = record.get("matching_rule") if is_json_object(record) else None
            rules[group_id] = rule if isinstance(rule, str) and rule.strip() else None
        return rules

    def _regions(self) -> Optional[List[str]]:
        """Every region the tenancy is subscribed to; None when they could not
        be listed or one of them is not ready, which is a search that cannot be
        whole."""
        try:
            listed = self._optional(
                "region subscriptions",
                self.client.list_region_subscriptions,
                self.tenancy_id,
                paged=False,
            )
        except APIError:
            return None
        if not listed:
            return None
        names: Set[str] = set()
        for region in listed:
            name = facts.text_of(region.get("region_name"))
            if not name or facts.text_of(region.get("status")).upper() != REGION_READY:
                self._log.warning(
                    "OCIIdentity: the resources dynamic groups admit are not reported: "
                    "a subscribed region is not ready."
                )
                return None
            if not is_region_name(name):
                # The name would be part of the address a search client calls.
                self._log.warning(
                    "OCIIdentity: the resources dynamic groups admit are not reported: "
                    "a subscribed region's name is no region name: %s",
                    sanitize_for_log(name, 64),
                )
                return None
            names.add(name)
        return sorted(names)

    def _search_types(self, client: Any) -> Set[str]:
        """The resource types a region's search lists, in lower case; none when
        they could not be listed, which leaves a type to be shown by a resource."""
        found: Set[str] = set()
        page: Optional[str] = None
        try:
            for _ in range(MAX_PAGES):
                response = (
                    client.list_resource_types(page=page) if page else client.list_resource_types()
                )
                for item in response.data or ():
                    name: object = getattr(item, "name", None)
                    if isinstance(name, str) and name:
                        found.add(name.lower())
                next_page: object = getattr(response, "next_page", None)
                page = next_page if isinstance(next_page, str) and next_page else None
                if page is None:
                    break
        except Exception as e:
            self._log.warning(
                "OCIIdentity: the resource types the search lists were not read: %s", _reason(e)
            )
            return set()
        return found

    def _search_region(self, client: Any, details: Any, resources: Dict[str, str]) -> bool:
        """Adds every resource one region's search returns to ``resources``;
        False when the region has more than the bounds allow."""
        page: Optional[str] = None
        for _ in range(MAX_PAGES):
            response = (
                client.search_resources(details, page=page)
                if page
                else client.search_resources(details)
            )
            items: List[Any] = response.data.items if response.data else []
            for item in items:
                identifier: object = getattr(item, "identifier", None)
                compartment: object = getattr(item, "compartment_id", None)
                if isinstance(identifier, str) and identifier:
                    resources[identifier] = compartment if isinstance(compartment, str) else ""
            if len(resources) > MAX_INVENTORY_RECORDS:
                return False
            next_page: object = getattr(response, "next_page", None)
            page = next_page if isinstance(next_page, str) and next_page else None
            if page is None:
                return True
        return False

    def _inventory(self) -> Optional[Searched]:
        """The OCID and the compartment of every resource the reader's search
        lists, in every region the tenancy is subscribed to, which a matching
        rule is resolved against; None when the search was not whole: a region
        failed, was not ready or holds more than the bounds allow."""
        if self._search_for is None or StructuredSearchDetails is None:
            return None
        regions = self._regions()
        if not regions:
            return None
        details = StructuredSearchDetails(
            query=INVENTORY_QUERY, type="Structured", matching_context_type="NONE"
        )
        resources: Dict[str, str] = {}
        types: Set[str] = set()
        for region in regions:
            try:
                client = self._search_clients.get(region)
                if client is None:
                    client = self._search_clients[region] = self._search_for(region)
                types |= self._search_types(client)
                whole = self._search_region(client, details, resources)
            except Exception as e:
                self._log.warning(
                    "OCIIdentity: the resources dynamic groups admit are not reported: "
                    "the search of %s failed: %s",
                    sanitize_for_log(region, 64),
                    _reason(e),
                )
                return None
            if not whole:
                self._log.warning(
                    "OCIIdentity: the resources dynamic groups admit are not reported: "
                    "the search of %s returned more than the bounds allow.",
                    sanitize_for_log(region, 64),
                )
                return None
        return resources, frozenset(types)

    def fetch_resource_tree(self) -> List[ResourceNode]:
        """The tenancy with its identity domains, users, groups, dynamic groups
        and policies."""
        self._state(former_names={})
        client = self.client
        tenancy = self.tenancy_id
        users = self._required("users", client.list_users, tenancy)
        groups = self._required("groups", client.list_groups, tenancy)
        dynamic_groups = self._optional("dynamic groups", client.list_dynamic_groups, tenancy)
        policies, policies_whole, compartments = self._policies()
        domains = self._optional("identity domains", client.list_domains, tenancy)
        builder = _TreeBuilder(
            tenancy_id=tenancy,
            tenancy_name=self._tenancy_name(),
            domains=domains,
            users=users,
            groups=groups,
            dynamic_groups=dynamic_groups,
            rules=self._matching_rules(dynamic_groups or []),
            searched=self._inventory() if dynamic_groups else None,
            policies=policies,
            policies_whole=policies_whole,
            compartments=compartments,
            members=self._memberships(groups),
            credentials=self._credentials(users),
            now=self._clock(),
            reader_id=self._reader_id,
            flags=self._flags,
        )
        nodes = builder.nodes()
        # What Ardoq holds of a kind that could not be listed is kept as it is.
        unread = {
            DYNAMIC_GROUP_TYPE: dynamic_groups is None,
            DOMAIN_TYPE: domains is None,
            POLICY_TYPE: policies is None or not policies_whole,
        }
        self._state(
            unread_resource_types=frozenset(kind for kind, missed in unread.items() if missed),
            former_names=builder.names_before,
        )
        self._log.info(
            "OCIIdentity: read %d users, %d groups, %d dynamic groups and %d policies; "
            "built %d nodes.",
            len(users),
            len(groups),
            len(dynamic_groups or []),
            len(policies or []),
            len(nodes),
        )
        return nodes


class _TreeBuilder:
    """Turns what one read returned into nodes; makes no request."""

    def __init__(
        self,
        tenancy_id: str,
        tenancy_name: str,
        domains: Optional[Sequence[Mapping[str, Any]]],
        users: Sequence[Mapping[str, Any]],
        groups: Sequence[Mapping[str, Any]],
        dynamic_groups: Optional[Sequence[Mapping[str, Any]]],
        rules: Mapping[str, Optional[str]],
        searched: Optional[Searched],
        policies: Optional[Sequence[Mapping[str, Any]]],
        policies_whole: bool,
        compartments: Mapping[str, str],
        members: Mapping[str, Optional[Sequence[str]]],
        credentials: Mapping[str, facts.Credentials],
        now: datetime,
        reader_id: str = "",
        flags: Any = None,
    ) -> None:
        # By node ID, the name a release that cut inside a word gave a node
        # whose name differs now (ADR 0068).
        self.names_before: Dict[str, str] = {}
        self._tenancy_id = tenancy_id
        self._tenancy_name = tenancy_name
        self._domains = _sorted(domains or ())
        self._users = _sorted(users)
        self._groups = _sorted(groups)
        self._dynamic_groups = _sorted(dynamic_groups or ())
        self._dynamic_groups_read = dynamic_groups is not None
        self._rules = rules
        self._flags = flags
        self._policies = None if policies is None else _sorted(policies)
        self._compartments = compartments
        self._members = members
        # Whether every group's members were listed: only then is it known which
        # groups a user is in.
        self._members_whole = all(members.get(_ocid(group)) is not None for group in self._groups)
        self._credentials = credentials
        self._now = now
        self._root = node_id("tenancy", tenancy_id)
        self._grants: List[policy.Grant] = []
        self._by_policy: Dict[str, policy.Parsed] = {}
        # The root compartment is the tenancy, whether a statement names it by
        # its OCID or by its name.
        root = policy.Root(tenancy_id, tenancy_name, named=bool(tenancy_name))
        unread = denies = 0
        for record in self._policies or ():
            parsed = policy.parse_statements(
                _texts(record.get("statements")), facts.text_of(record.get("name")), root
            )
            self._by_policy[_ocid(record)] = parsed
            self._grants.extend(parsed.grants)
            unread += parsed.unread
            denies += parsed.denies
        # A statement that could not be read may grant anyone anything.
        self._whole = self._policies is not None and policies_whole and not unread
        self._everyone = [grant for grant in self._grants if grant.everyone]
        # By the groups and dynamic groups they name: a group's grants are then
        # looked up, not searched for among every grant.
        self._index = policy.GrantIndex(self._grants)
        # A condition that reads a tag makes whoever applies tags decide access.
        self._tags_decide = any(grant.tag_condition for grant in self._grants)
        self._signs_in_dated = facts.signs_in_dated(self._users)
        self._inventory = (
            None
            if searched is None
            else facts.Inventory(
                searched[0], searched[1], self._reader_sees_everything(reader_id, denies)
            )
        )

    def _reader_sees_everything(self, reader_id: str, denies: int) -> bool:
        """Whether the statements show the reader to see every resource of the
        tenancy: every policy and every group's members were read, nothing is
        denied, and a statement with no condition gives a group of the reader, or
        everyone, a verb on all resources over the tenancy."""
        if not reader_id or not self._whole or denies or not self._members_whole:
            return False
        held = list(self._everyone)
        for group in self._groups:
            if reader_id in (self._members.get(_ocid(group)) or ()):
                held.extend(self._named(policy.GROUP, group))
        return any(grant.sees_everything for grant in held)

    def _named(self, kind: str, record: Mapping[str, Any]) -> List[policy.Grant]:
        return self._index.named(kind, facts.text_of(record.get("name")), _ocid(record))

    def _privilege(self, grants: Sequence[policy.Grant], whole: bool = True) -> Dict[str, Any]:
        if self._policies is None:
            return facts.privilege_fields(None)
        held = list(dict.fromkeys([*grants, *self._everyone]))
        return facts.privilege_fields(held, self._whole and whole, tags_decide=self._tags_decide)

    def _node(
        self,
        kind: str,
        resource_type: str,
        record: Mapping[str, Any],
        name: str,
        before: str,
        description: str,
        extra: Dict[str, Any],
        connections: Sequence[str] = (),
    ) -> ResourceNode:
        """The node of ``record``, called ``name``, or by its OCID without one.
        ``before`` is what a release that cut a name inside a word called it,
        or nothing where the component is found by other means."""
        fields: Dict[str, Any] = {
            "oci_id": _ocid(record),
            "identity_kind": _KINDS[kind],
            **facts.common_fields(record),
            **extra,
        }
        fields.update(facts.ownership_fields(record))
        stamp_dog_tag_fields(fields, *facts.tag_sources(record))
        node, ocid = node_id(kind, _ocid(record)), _ocid(record)
        return ResourceNode(
            id=node,
            name=facts.named(self.names_before, node, name or ocid, before or name or ocid),
            depth=DEPTH_IDENTITY,
            source=SOURCE,
            parent_id=self._root,
            description=description,
            resource_type=resource_type,
            extra_fields=fields,
            connections=sorted(connections),
        )

    def _domain_nodes(self) -> List[ResourceNode]:
        nodes: List[ResourceNode] = []
        for record in self._domains:
            kind = facts.text_of(record.get("type")).upper()
            extra: Dict[str, Any] = {
                # The Identity API answers for the default domain; the users and
                # groups of any other domain are held by that domain's own API.
                "oci_identity_coverage": (
                    facts.READ if kind == DEFAULT_DOMAIN else facts.NOT_REPORTED
                ),
            }
            if kind:
                extra["oci_identity_domain_type"] = kind.capitalize()
            license_type = facts.text_of(record.get("license_type"))
            if license_type:
                extra["oci_identity_domain_license"] = license_type
            node, ocid = node_id("domain", _ocid(record)), _ocid(record)
            nodes.append(
                ResourceNode(
                    id=node,
                    name=facts.named(
                        self.names_before,
                        node,
                        facts.name_of(record.get("display_name")) or ocid,
                        facts.text_of(record.get("display_name")) or ocid,
                    ),
                    depth=DEPTH_IDENTITY,
                    source=SOURCE,
                    parent_id=self._root,
                    description="OCI identity domain",
                    resource_type=DOMAIN_TYPE,
                    extra_fields={"oci_id": _ocid(record), **extra},
                )
            )
        return nodes

    def _user_nodes(self) -> List[ResourceNode]:
        groups_of: Dict[str, List[Mapping[str, Any]]] = {}
        for group in self._groups:
            for user_id in self._members.get(_ocid(group)) or ():
                groups_of.setdefault(user_id, []).append(group)
        nodes: List[ResourceNode] = []
        for record in self._users:
            user_id = _ocid(record)
            mine = groups_of.get(user_id, [])
            grants = [grant for group in mine for grant in self._named(policy.GROUP, group)]
            extra: Dict[str, Any] = {
                **facts.mfa_fields(record),
                **facts.sign_in_fields(record, self._now, self._signs_in_dated),
                **facts.credential_fields(self._credentials.get(user_id, {}), self._now),
                # A user holds what its groups hold; without the memberships that is not known.
                **self._privilege(grants, self._members_whole),
            }
            if self._members_whole:
                # Each named as its node is: by its OCID when its name is one
                # word too long. A group without a name is left out, as it
                # always was.
                extra["oci_identity_groups"] = facts.bounded(
                    [
                        facts.name_of(group.get("name"))
                        or (_ocid(group) if facts.text_of(group.get("name")) else "")
                        for group in mine
                    ]
                )
            nodes.append(
                self._node(
                    "user",
                    USER_TYPE,
                    record,
                    # The name the console shows, never the address it may be.
                    person_name(
                        self._flags, USER_LABEL, facts.name_of(record.get("name")), user_id
                    ),
                    # The component is found by its key (ADR 0056); the former
                    # name says how the names beside it were told apart.
                    person_name(
                        self._flags, USER_LABEL, facts.text_of(record.get("name")), user_id
                    ),
                    # The key the component is found by when its name changes.
                    keyed_description("OCI user", user_id),
                    extra,
                    [node_id("group", _ocid(group)) for group in mine],
                )
            )
        return nodes

    def _group_nodes(self) -> List[ResourceNode]:
        nodes: List[ResourceNode] = []
        for record in self._groups:
            extra = self._privilege(self._named(policy.GROUP, record))
            listed = self._members.get(_ocid(record))
            if listed is not None:
                extra["oci_identity_member_count"] = len(listed)
            nodes.append(
                self._node(
                    "group",
                    GROUP_TYPE,
                    record,
                    facts.name_of(record.get("name")),
                    facts.text_of(record.get("name")),
                    "OCI group",
                    extra,
                )
            )
        return nodes

    def _dynamic_group_nodes(self) -> List[ResourceNode]:
        nodes: List[ResourceNode] = []
        for record in self._dynamic_groups:
            extra: Dict[str, Any] = {
                **facts.rule_fields(self._rules.get(_ocid(record)), self._inventory),
                **self._privilege(self._named(policy.DYNAMIC_GROUP, record)),
                # An instance or a function signs in with a certificate Oracle renews.
                "identity_credential_status": facts.PLATFORM_MANAGED,
                # No listing says when a resource last signed in as its group.
                "identity_activity": facts.NOT_REPORTED,
            }
            nodes.append(
                self._node(
                    "dynamic-group",
                    DYNAMIC_GROUP_TYPE,
                    record,
                    facts.name_of(record.get("name")),
                    facts.text_of(record.get("name")),
                    "OCI dynamic group",
                    extra,
                )
            )
        return nodes

    def _policy_nodes(self) -> List[ResourceNode]:
        # Each group and dynamic group by the keys a statement can name it with.
        subjects: Dict[policy.SubjectKey, List[str]] = {}
        for grant_kind, kind, records in (
            (policy.GROUP, "group", self._groups),
            (policy.DYNAMIC_GROUP, "dynamic-group", self._dynamic_groups),
        ):
            for subject in records:
                name = facts.text_of(subject.get("name"))
                for key in policy.subject_keys(grant_kind, name, _ocid(subject)):
                    subjects.setdefault(key, []).append(node_id(kind, _ocid(subject)))
        nodes: List[ResourceNode] = []
        for record in self._policies or ():
            parsed = self._by_policy[_ocid(record)]
            statements = [policy.shown(text) for text in _texts(record.get("statements"))]
            extra = facts.privilege_fields(
                parsed.grants, not parsed.unread, one_holder=False, tags_decide=self._tags_decide
            )
            # Every statement is counted and shown, a denial and a definition too.
            extra["identity_permission_count"] = len(statements)
            if statements:
                extra["identity_permissions"] = facts.bounded(statements)
            compartment = facts.text_of(record.get("compartment_id"))
            extra["oci_identity_compartment"] = (
                facts.TENANCY_ROOT
                if compartment == self._tenancy_id
                else self._compartments.get(compartment, "") or compartment
            )
            linked = sorted(
                {
                    found
                    for grant in parsed.grants
                    for key in policy.grant_keys(grant)
                    for found in subjects.get(key, ())
                }
            )
            nodes.append(
                self._node(
                    "policy",
                    POLICY_TYPE,
                    record,
                    facts.name_of(record.get("name")),
                    facts.text_of(record.get("name")),
                    "OCI policy",
                    extra,
                    linked,
                )
            )
        return nodes

    def nodes(self) -> List[ResourceNode]:
        """The tenancy, then each kind of identity in OCID order, parents first."""
        root = ResourceNode(
            id=self._root,
            name=self._tenancy_name or "OCI tenancy",
            depth=DEPTH_TENANCY,
            source=SOURCE,
            description="OCI tenancy",
            resource_type=TENANCY_TYPE,
            extra_fields={
                "oci_id": self._tenancy_id,
                facts.DYNAMIC_GROUPS_READ_FIELD: self._dynamic_groups_read,
                # Read by the rename in place, which then gives the component of a
                # person who has left its stable label too: of a user, and of
                # nothing else.
                NAMES_HIDDEN_FIELD: names_hidden(self._flags),
                PERSON_TYPES_FIELD: [USER_TYPE],
            },
        )
        return [
            root,
            *self._domain_nodes(),
            *self._user_nodes(),
            *self._group_nodes(),
            *self._dynamic_group_nodes(),
            *self._policy_nodes(),
        ]


def _ocid(record: Mapping[str, Any]) -> str:
    return facts.text_of(record.get("id"))


def _sorted(records: Sequence[Mapping[str, Any]]) -> List[Mapping[str, Any]]:
    """The records that have an OCID, once each, in OCID order."""
    by_id = {_ocid(record): record for record in records if _ocid(record)}
    return [by_id[key] for key in sorted(by_id)]


def _texts(value: object) -> List[str]:
    return [item for item in value if isinstance(item, str)] if is_json_array(value) else []
