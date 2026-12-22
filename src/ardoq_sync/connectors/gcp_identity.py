"""Google Cloud IAM as a source: the service accounts workloads run as (ADR 0055).

Reads, from Cloud Asset Inventory and as the service account the Google Cloud
source already uses, a project's service accounts, their user-managed keys, the
resources that run as each and every IAM policy of the project, with those of
the folders and the organisation above it where the reader may search them.
Only metadata is read: Cloud Asset holds no key material, and none is asked for.

The tree is the project, under it each service account, and under an account
its user-managed keys. An account names its application by a
``dog-tag-apm12345`` word in its description, as an Entra ID tag does, or takes
the dog-tag of the resources that run as it.
"""

import json
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import (
    Any,
    Callable,
    Dict,
    FrozenSet,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
)

from ardoq_sync.config import Config
from ardoq_sync.connectors import gcp_identity_facts as facts
from ardoq_sync.connectors import gcp_tags
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.gcp_identity_tree import (
    ACTIVITY_PREFIX,
    DOCUMENT_READ,
    RUNNER_LABELS,
    Estate,
    Reads,
)
from ardoq_sync.connectors.gcp_role_rules import RoleRulesError
from ardoq_sync.connectors.gcp_role_rules import rules as role_rules
from ardoq_sync.connectors.identity_values import moment_of
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.gcp_identity_attributes import (
    ACCOUNT_TYPE,
    EXTERNAL_ACCOUNT_TYPE,
    KEY_TYPE,
    SOURCE,
)
from ardoq_sync.identity_attributes import UNUSED_AFTER_DAYS
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.feature_flags import (
    FF_CONNECTOR_GCP_IDENTITY,
    FF_FEATURE_GCP_IDENTITY_ACTIVITY,
    FF_FEATURE_GCP_RESOURCE_MANAGER_TAGS,
)
from ardoq_sync.utils.identity_names import names_hidden
from ardoq_sync.utils.json_types import is_json_array, is_json_object, is_mapping, is_sequence
from ardoq_sync.utils.optional_imports import optional
from ardoq_sync.utils.security import create_session_with_retries, sanitize_for_log, validate_url

asset_v1 = optional("google.cloud.asset_v1")
gcp_service_account = optional("google.oauth2.service_account")
field_mask_pb2 = optional("google.protobuf.field_mask_pb2")
google_transport = optional("google.auth.transport.requests")

ASSET_PAGE_SIZE = 500
SEARCH_TIMEOUT_SECONDS = 60.0
# Each path is the field's name in the protocol buffer, as Cloud Asset takes a
# read mask over gRPC. ``versioned_resources`` holds the resource's own document.
RESOURCE_READ_MASK: Tuple[str, ...] = (
    "name",
    "asset_type",
    "display_name",
    "description",
    "state",
    "project",
    "folders",
    "organization",
    "labels",
    "parent_full_resource_name",
    "versioned_resources",
)
TAGS_RECORD = "resourceManagerTags"
MAX_STRUCT_DEPTH = 20
# A policy holds at most 1,500 principals; a binding read past this is cut, and
# what depends on its members then says Not reported.
MAX_MEMBERS = 1500
# The folders and the organisation above one project are searched one by one;
# beyond this many, what is held above the project says Not reported.
MAX_ANCESTORS = 20
MAX_LABELS = 64
# The answers that say a search is not this reader's to make, or not offered.
NOT_OFFERED_STATUSES = frozenset({400, 403, 404})

ACTIVITY_HOST = "https://policyanalyzer.googleapis.com"
ACTIVITY_SCOPE = "https://www.googleapis.com/auth/cloud-platform"
ACCOUNT_ACTIVITY = "serviceAccountLastAuthentication"
KEY_ACTIVITY = "serviceAccountKeyLastAuthentication"
ACTIVITY_MAX_PAGES = 1000
HTTP_TIMEOUT_SECONDS = 30
HTTP_OK = 200

_PROJECT_ID = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
_FOLDER = re.compile(r"^folders/[0-9]{1,20}$")
_ORGANISATION = re.compile(r"^organizations/[0-9]{1,20}$")

Activity = Dict[str, Optional[datetime]]


class NotOffered(Exception):
    """A search the reader may not make, or a service that is not switched on."""


class NoRecord(NotOffered):
    """A report that was read and holds nothing, as one does for some time
    after its service is switched on (seen live, 2026-12-19)."""


def _status(error: BaseException) -> Optional[int]:
    """The HTTP status a Google client error carries, where it carries one."""
    code: object = getattr(error, "code", None)
    return int(code) if isinstance(code, int) and not isinstance(code, bool) else None


def _plain(value: Any, depth: int) -> Any:
    """A protocol buffer struct as plain Python, cut off below ``depth``."""
    if depth <= 0:
        return None
    if is_mapping(value):
        return {str(key): _plain(item, depth - 1) for key, item in value.items()}
    if isinstance(value, (str, bytes)):
        return value
    if is_sequence(value):
        return [_plain(item, depth - 1) for item in value]
    return value


def _texts(value: object, limit: int) -> List[str]:
    """The texts of a repeated field: at most ``limit`` of them, each cut to a
    bound and without control characters."""
    items: List[object] = list(value) if is_sequence(value) else []
    texts = [facts.text(item, facts.MAX_MEMBER_LENGTH) for item in items[:limit]]
    return [item for item in texts if item]


def _longer(value: object, limit: int) -> bool:
    return is_sequence(value) and len(value) > limit


def _labels(value: object) -> Dict[str, str]:
    """The labels of a resource, bounded in number and in length."""
    if not is_mapping(value):
        return {}
    pairs = list(value.items())[:MAX_LABELS]
    return {facts.text(str(key)): facts.text(str(item)) for key, item in pairs}


def _document(result: Any) -> Dict[str, Any]:
    """The first versioned resource document of a search result."""
    for versioned in list(getattr(result, "versioned_resources", None) or [])[:1]:
        document = _plain(getattr(versioned, "resource", None), MAX_STRUCT_DEPTH)
        if is_json_object(document):
            return document
    return {}


def resource_record(result: Any, tags: bool, project_id: str) -> Dict[str, Any]:
    """What is kept of one result of the resource search. The resource's document
    is read here for the few values this source needs and is not kept."""
    asset_type = facts.text(getattr(result, "asset_type", None))
    project = facts.text(getattr(result, "project", None))
    document = _document(result)
    record: Dict[str, Any] = {
        "name": facts.text(getattr(result, "name", None)),
        "assetType": asset_type,
        "displayName": facts.text(getattr(result, "display_name", None)),
        "description": facts.text(getattr(result, "description", None)),
        "state": facts.text(getattr(result, "state", None)),
        "project": project,
        "parent": facts.text(getattr(result, "parent_full_resource_name", None)),
        "folders": _texts(getattr(result, "folders", None), MAX_ANCESTORS + 1),
        "organization": facts.text(getattr(result, "organization", None)),
        RUNNER_LABELS: _labels(getattr(result, "labels", None)),
        DOCUMENT_READ: bool(document),
        "document": (
            facts.kept_document(asset_type, document, facts.project_number(project), project_id)
            if document
            else {}
        ),
    }
    if tags:
        record[TAGS_RECORD] = gcp_tags.as_record(gcp_tags.resource_tags(result))
    return record


def _policy_record(result: Any) -> Dict[str, Any]:
    policy: object = getattr(result, "policy", None)
    bindings: List[Dict[str, Any]] = []
    cut = False
    for binding in list(getattr(policy, "bindings", None) or []):
        condition: object = getattr(binding, "condition", None)
        members: object = getattr(binding, "members", None)
        cut = cut or _longer(members, MAX_MEMBERS)
        bindings.append(
            {
                "role": facts.text(getattr(binding, "role", None)),
                "members": _texts(members, MAX_MEMBERS),
                "conditional": bool(facts.text(getattr(condition, "expression", None))),
            }
        )
    explanation: object = getattr(result, "explanation", None)
    matched: object = getattr(explanation, "matched_permissions", None)
    allowed = list(matched.items()) if is_mapping(matched) else []
    return {
        "resource": facts.text(getattr(result, "resource", None)),
        "assetType": facts.text(getattr(result, "asset_type", None)),
        "folders": _texts(getattr(result, "folders", None), MAX_ANCESTORS + 1),
        "organization": facts.text(getattr(result, "organization", None)),
        "bindings": bindings,
        "cut": cut,
        "matched": {
            facts.text(str(role)): _texts(getattr(permissions, "permissions", None), MAX_MEMBERS)
            for role, permissions in allowed
        },
        # The roles with more matching permissions than are read.
        "matchedCut": sorted(
            facts.text(str(role))
            for role, permissions in allowed
            if _longer(getattr(permissions, "permissions", None), MAX_MEMBERS)
        ),
    }


class GcpIdentityConnector(SourceConnector):
    """Connector for Google Cloud service accounts via Cloud Asset Inventory."""

    # Bounds each search, which pages itself, against a server that never ends it.
    MAX_RESULTS = 100_000

    def __init__(
        self,
        client: Any,
        project_id: str,
        flags: Any = None,
        settings: Optional[EngineSettings] = None,
        credentials: Any = None,
        session: Optional[Any] = None,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        super().__init__(source_name=SOURCE, flags=flags, session=session, settings=settings)
        self.client = client
        self.project_id = project_id
        self._credentials = credentials
        self._clock = clock

    @classmethod
    def create(
        cls, flags: Any, session: Optional[Any] = None, settings: Optional[EngineSettings] = None
    ) -> Optional["SourceConnector"]:
        active = settings or Config.current()
        if not flags.is_enabled(FF_CONNECTOR_GCP_IDENTITY, default=False):
            return None
        if not active.identity_ardoq_workspace_id:
            return None
        log = logging.getLogger(f"{__name__}.GcpIdentityConnector")
        if asset_v1 is None or gcp_service_account is None:
            log.warning(
                "The Google Cloud identity source is on but the Google Cloud SDK is "
                "not installed - skipping."
            )
            return None
        sa_json = active.get("GCP_SERVICE_ACCOUNT_JSON")
        if not sa_json:
            return None
        info = json.loads(sa_json)
        project_id = info.get("project_id") if is_json_object(info) else None
        if not isinstance(project_id, str) or not _PROJECT_ID.fullmatch(project_id):
            # Without it every search would read nothing and look like an empty project.
            log.error(
                "GCP_SERVICE_ACCOUNT_JSON names no project_id; the Google Cloud "
                "identity source is off."
            )
            return None
        try:
            role_rules()
        except RoleRulesError as e:
            # Without its rules no role can be classed: the source is off, and
            # nothing else is, since nothing else reads the file.
            log.error(
                "The Google Cloud identity source is off: its role classes cannot be used (%s).",
                sanitize_for_log(e),
            )
            return None
        credentials = gcp_service_account.Credentials.from_service_account_info(info)
        client = asset_v1.AssetServiceClient(credentials=credentials)
        return cls(client, project_id, flags, settings, credentials, session)

    def close(self) -> None:
        transport = getattr(self.client, "transport", None)
        close_transport = getattr(transport, "close", None)
        close_client = getattr(self.client, "close", None)
        try:
            if callable(close_transport):
                close_transport()
            elif callable(close_client):
                close_client()
        finally:
            super().close()

    def get_ardoq_workspace_id(self) -> str:
        # Never empty: create() builds no connector without it.
        return self.settings.identity_ardoq_workspace_id or ""

    def fetch_data(self) -> List[Dict[str, Any]]:
        """Google Cloud IAM is synced as a model tree; the flat catalog path is unused."""
        return []

    def _on(self, flag: str) -> bool:
        return self._flags is not None and bool(self._flags.is_enabled(flag, default=False))

    # --- Reading -----------------------------------------------------------

    def _paged(
        self, search: Callable[[], Any], what: str, record: Callable[[Any], Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """Every result of one search as ``record`` keeps it, read to its end or
        not at all. Each result is turned into its record as the pager yields
        it, so no page of whole documents is held. A refusal raises
        ``NotOffered``; any other failure fails the source."""
        records: List[Dict[str, Any]] = []
        try:
            for result in search():
                if len(records) >= self.MAX_RESULTS:
                    raise APIError(f"{SOURCE} Fetch Failed: more than {self.MAX_RESULTS} {what}.")
                records.append(record(result))
        except APIError:
            raise
        except Exception as e:
            status = _status(e)
            if status in NOT_OFFERED_STATUSES:
                # Without the error it came from, here and below: what the SDK
                # says must reach the log sanitized or not at all, and a chained
                # traceback would carry it as it was written.
                raise NotOffered(f"answered {status}") from None
            self._log.error("%s could not read %s: %s", SOURCE, what, sanitize_for_log(e))
            raise APIError(f"{SOURCE} Fetch Failed: {sanitize_for_log(e)}") from None
        return records

    def _required(
        self, search: Callable[[], Any], what: str, record: Callable[[Any], Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        try:
            return self._paged(search, what, record)
        except NotOffered as e:
            self._log.error("%s was refused %s: %s", SOURCE, what, sanitize_for_log(e))
            raise APIError(f"{SOURCE} Fetch Failed: {what} {sanitize_for_log(e)}") from None

    def _resources(self) -> List[Dict[str, Any]]:
        """The service accounts, their keys and the resources that run as one."""
        tags = self._on(FF_FEATURE_GCP_RESOURCE_MANAGER_TAGS)
        request: Dict[str, Any] = {
            "scope": f"projects/{self.project_id}",
            "asset_types": [facts.ACCOUNT_ASSET, facts.KEY_ASSET, *facts.RUNS_AS_ASSET_TYPES],
            "page_size": ASSET_PAGE_SIZE,
        }
        if field_mask_pb2 is not None:
            mask = (*RESOURCE_READ_MASK, *gcp_tags.SEARCH_FIELDS) if tags else RESOURCE_READ_MASK
            request["read_mask"] = field_mask_pb2.FieldMask(paths=list(mask))
        return self._required(
            lambda: self.client.search_all_resources(
                request=request, timeout=SEARCH_TIMEOUT_SECONDS
            ),
            "service accounts",
            lambda result: resource_record(result, tags, self.project_id),
        )

    def _policy_search(
        self, scope: str, asset_types: Sequence[str], query: str
    ) -> Callable[[], Any]:
        request: Dict[str, Any] = {"scope": scope, "page_size": ASSET_PAGE_SIZE}
        if asset_types:
            request["asset_types"] = list(asset_types)
        if query:
            request["query"] = query
        return lambda: self.client.search_all_iam_policies(
            request=request, timeout=SEARCH_TIMEOUT_SECONDS
        )

    def _optional_policies(
        self, scope: str, asset_types: Sequence[str], query: str, what: str
    ) -> Optional[List[Dict[str, Any]]]:
        """The policies of one search, or None, with one warning, when the reader
        may not make it."""
        try:
            return self._paged(self._policy_search(scope, asset_types, query), what, _policy_record)
        except NotOffered as e:
            self._log.warning(
                "%s may not read %s (%s); what depends on it says Not reported.",
                SOURCE,
                sanitize_for_log(what),
                sanitize_for_log(e),
            )
            return None

    def _ancestors(
        self, records: Sequence[Mapping[str, Any]]
    ) -> Tuple[List[Tuple[str, str]], bool]:
        """The folders and the organisation above the project, each with the asset
        type its policy is set on, as the search results name them, and whether
        that is all of them: beyond ``MAX_ANCESTORS`` the rest are not searched."""
        scopes: Dict[str, str] = {}
        for record in records:
            for folder in record.get("folders") or ():
                if isinstance(folder, str) and _FOLDER.fullmatch(folder):
                    scopes[folder] = facts.FOLDER_ASSET
            organisation: object = record.get("organization")
            if isinstance(organisation, str) and _ORGANISATION.fullmatch(organisation):
                scopes[organisation] = facts.ORGANISATION_ASSET
        found = sorted(scopes.items())
        if len(found) > MAX_ANCESTORS:
            self._log.warning(
                "%s: more than %d folders and organisations are above the project; the "
                "rest are not searched, and what is held above the project says Not reported.",
                SOURCE,
                MAX_ANCESTORS,
            )
        return found[:MAX_ANCESTORS], len(found) <= MAX_ANCESTORS

    def _activity(self, activity_type: str, what: str) -> Optional[Activity]:
        """When each account or key last authenticated, from Policy Analyzer's
        activity report; None, with one warning, when the report is not offered
        or cannot be read. It never fails the source."""
        try:
            return self._read_activity(activity_type)
        except NoRecord:
            # The reader has what it needs; naming a role here would send its
            # reader to fix a grant that is in place.
            self._log.warning(
                "%s read %s and Policy Analyzer's report holds no record, so it is not "
                "reported. A project whose Policy Analyzer API was enabled recently "
                "holds none until Google has observed it.",
                SOURCE,
                sanitize_for_log(what),
            )
            return None
        except NotOffered as e:
            self._log.warning(
                "%s could not read %s, which is not reported: %s. The report needs the "
                "Policy Analyzer API enabled in the project and the role "
                "roles/policyanalyzer.activityAnalysisViewer.",
                SOURCE,
                sanitize_for_log(what),
                sanitize_for_log(e),
            )
            return None

    def _token(self) -> str:
        if self._credentials is None or google_transport is None:
            raise NotOffered("no Google credential is available")
        if self.session is None:
            self.session = create_session_with_retries()
        try:
            scoped = self._credentials.with_scopes([ACTIVITY_SCOPE])
            scoped.refresh(google_transport.Request(session=self.session))
        except Exception as e:
            # Only the kind of failure: what a sign-in error says is not logged.
            raise NotOffered(f"no token was given ({type(e).__name__})") from None
        token: object = getattr(scoped, "token", None)
        if not isinstance(token, str) or not token:
            raise NotOffered("the Google credential gave no token")
        return token

    def _read_activity(self, activity_type: str) -> Optional[Activity]:
        token = self._token()
        url = validate_url(
            f"{ACTIVITY_HOST}/v1/projects/{self.project_id}/locations/global/"
            f"activityTypes/{activity_type}/activities:query",
            "Policy Analyzer URL",
            allow_query=False,
        )
        found: Activity = {}
        # No sign-in is said only of what Google watched for at least as long
        # as an identity must go unused to be called so.
        watched_since = self._clock() - timedelta(days=UNUSED_AFTER_DAYS)
        earliest: Optional[datetime] = None
        page_token = ""
        for _ in range(ACTIVITY_MAX_PAGES):
            try:
                response = self.session.get(
                    url,
                    params={"pageToken": page_token} if page_token else {},
                    headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
                    timeout=HTTP_TIMEOUT_SECONDS,
                    allow_redirects=False,
                )
            except Exception as e:
                # Only the kind of failure: the request carries the bearer token.
                raise NotOffered(f"the request failed ({type(e).__name__})") from None
            if response.status_code != HTTP_OK:
                raise NotOffered(f"Policy Analyzer answered {int(response.status_code)}")
            try:
                body: object = response.json()
            except ValueError:
                raise NotOffered("Policy Analyzer answered no JSON") from None
            activities: object = body.get("activities", []) if is_json_object(body) else None
            if not is_json_array(activities):
                raise NotOffered("Policy Analyzer returned no list of activities")
            for entry in activities:
                if not is_json_object(entry):
                    continue
                name = facts.text(entry.get("fullResourceName"))
                detail: object = entry.get("activity")
                last: object = (
                    detail.get("lastAuthenticatedTime") if is_json_object(detail) else None
                )
                moment = moment_of(facts.text(last))
                if last is not None and moment is None:
                    # A date that cannot be read is not an account never used.
                    continue
                period: object = entry.get("observationPeriod")
                since = moment_of(
                    facts.text(period.get("startTime") if is_json_object(period) else None)
                )
                if since is not None and (earliest is None or since < earliest):
                    earliest = since
                if moment is None and (since is None or since > watched_since):
                    # Google leaves the time out of an identity never used in
                    # the period it observed; one observed for less than the
                    # days that make an identity unused, or for a period that
                    # was not read, is not said to have never signed in.
                    continue
                if name.startswith(ACTIVITY_PREFIX):
                    found[name] = moment
            next_token: object = body.get("nextPageToken") if is_json_object(body) else None
            if not isinstance(next_token, str) or not next_token:
                # A report that names nothing says nothing of any account.
                if not found:
                    raise NoRecord("Policy Analyzer's report holds no record")
                self._log.info(
                    "%s: Policy Analyzer's %s report observes from %s at the earliest; no "
                    "sign-in and unused are said of that period alone.",
                    SOURCE,
                    activity_type,
                    earliest.date().isoformat() if earliest is not None else "a date not given",
                )
                return found
            page_token = next_token
        raise NotOffered(f"Policy Analyzer returned more than {ACTIVITY_MAX_PAGES} pages")

    # --- The tree ----------------------------------------------------------

    def _allowed(
        self, searches: Sequence[Tuple[str, Sequence[str], List[Dict[str, Any]]]]
    ) -> Tuple[Optional[Dict[str, List[str]]], List[str]]:
        """For each role in use, the permissions it holds that grant access or
        act as a service account, and the roles with more of them than are
        read; None when a search of them was refused."""
        allowed: Dict[str, List[str]] = {}
        cut: Set[str] = set()
        rules = role_rules()
        witnesses = rules.witness_roles
        for where, asset_types, policies in searches:
            classed = self._optional_policies(
                where, asset_types, rules.permission_query, f"what the roles of {where} allow"
            )
            if classed is None:
                # Without it no role in use is known by what it allows.
                return None, []
            explained: Set[str] = set()
            for policy in classed:
                cut.update(policy["matchedCut"])
                for role, permissions in policy["matched"].items():
                    explained.add(role)
                    allowed.setdefault(role, []).extend(permissions)
            bound = {str(binding["role"]) for policy in policies for binding in policy["bindings"]}
            if (bound & witnesses) - explained:
                # A role the rule file says holds such a permission is in use
                # here and the search explained none for it: it did not say
                # what the roles of this scope allow.
                self._log.warning(
                    "%s: the search of what the roles of %s allow left out a role that "
                    "grants access; privilege says Not reported.",
                    SOURCE,
                    sanitize_for_log(where),
                )
                return None, []
        return allowed, sorted(cut)

    def _custom_roles(
        self, searches: Sequence[Tuple[str, Sequence[str], List[Dict[str, Any]]]]
    ) -> Tuple[Dict[str, List[str]], List[str]]:
        """What each custom role in use allows, and those with more permissions
        than are read. A custom role the search returns nothing for is left
        out: Cloud Asset drops a role whose definition the reader may not get,
        so it was not read and is never taken for a role that allows nothing."""
        found: Dict[str, List[str]] = {}
        cut: Set[str] = set()
        for where, asset_types, policies in searches:
            roles = sorted(
                {
                    str(binding["role"])
                    for policy in policies
                    for binding in policy["bindings"]
                    if facts.is_custom_role(str(binding["role"]))
                }
            )
            query = facts.custom_role_query(roles)
            if not query:
                continue
            if len(roles) > facts.MAX_CUSTOM_ROLES:
                self._log.warning(
                    "%s: more than %d custom roles are in use in %s; the rest are not read.",
                    SOURCE,
                    facts.MAX_CUSTOM_ROLES,
                    sanitize_for_log(where),
                )
            classed = self._optional_policies(
                where, asset_types, query, f"what the custom roles of {where} allow"
            )
            for policy in classed or ():
                cut.update(policy["matchedCut"])
                for role, permissions in policy["matched"].items():
                    if role in roles:
                        found.setdefault(role, []).extend(permissions)
        return found, sorted(cut)

    def _unread_types(self, estate: Estate, ancestors_read: bool) -> FrozenSet[str]:
        """The kinds of component this read does not hold whole. A component of
        one of them that the tree lacks is not gone, so Ardoq keeps it."""
        unread: Set[str] = set()
        if estate.unread_accounts:
            # A key is found beneath its account, so neither kind is whole.
            self._log.warning(
                "%s: %d service accounts were returned without the document that names "
                "them; the accounts and keys Ardoq holds and this read lacks are kept.",
                SOURCE,
                estate.unread_accounts,
            )
            # One that holds a role would be shown as another project's account.
            unread.update((ACCOUNT_TYPE, KEY_TYPE, EXTERNAL_ACCOUNT_TYPE))
        if estate.unplaced_keys:
            unread.add(KEY_TYPE)
        if estate.unread_runners or not ancestors_read or not estate.roles_classed:
            # An account of another project is a component here for the
            # resources that run as it, and some did not say which they run as;
            # for a role it holds above the project, which was not read; or, one
            # of Google's, for a high privilege role, and no role was classed.
            unread.add(EXTERNAL_ACCOUNT_TYPE)
        return frozenset(unread)

    def fetch_resource_tree(self) -> List[ResourceNode]:
        """The project, its service accounts and each account's user-managed keys."""
        scope = f"projects/{self.project_id}"
        # Nothing is unread until this read says so; a read that fails builds no
        # tree, and a source without a tree changes nothing in Ardoq.
        self._state(unread_resource_types=frozenset())
        resources = self._resources()
        policies = self._required(
            self._policy_search(scope, (), ""), "IAM policies", _policy_record
        )
        # The policies each search of what the roles allow answers for.
        searches: List[Tuple[str, Sequence[str], List[Dict[str, Any]]]] = [
            (scope, (), list(policies))
        ]
        ancestors, ancestors_read = self._ancestors([*resources, *policies])
        for ancestor, asset_type in ancestors:
            # Only the policy set on the ancestor itself: the search would
            # otherwise return every policy beneath it.
            above = self._optional_policies(
                ancestor, (asset_type,), "", f"the policy of {ancestor}"
            )
            if above is None:
                ancestors_read = False
                continue
            wanted = f"//cloudresourcemanager.googleapis.com/{ancestor}"
            own = [policy for policy in above if policy["resource"] == wanted]
            if not own and asset_type == facts.ORGANISATION_ASSET:
                # Every organisation has a policy; a search that returns none
                # for it did not read it.
                self._log.warning(
                    "%s: the search of %s returned no policy for the organisation itself; "
                    "what is held above the project says Not reported.",
                    SOURCE,
                    sanitize_for_log(ancestor),
                )
                ancestors_read = False
                continue
            policies.extend(own)
            searches.append((ancestor, (asset_type,), own))
        matched, cut_roles = self._allowed(searches)
        custom, custom_cut = self._custom_roles(searches) if matched is not None else (None, [])
        if any(policy.get("cut") for policy in policies):
            ancestors_read = False
            self._log.warning(
                "%s: a binding names more than %d members and was not read whole; what "
                "depends on who holds a role says Not reported.",
                SOURCE,
                MAX_MEMBERS,
            )
        activity_on = self._on(FF_FEATURE_GCP_IDENTITY_ACTIVITY)
        estate = Estate(
            self.project_id,
            Reads(
                resources=resources,
                policies=policies,
                matched=matched,
                custom=custom,
                cut_roles=cut_roles,
                custom_cut=custom_cut,
                ancestors_read=ancestors_read,
                account_activity=(
                    self._activity(ACCOUNT_ACTIVITY, "service account activity")
                    if activity_on
                    else None
                ),
                key_activity=(
                    self._activity(KEY_ACTIVITY, "service account key activity")
                    if activity_on
                    else None
                ),
                names_hidden=names_hidden(self._flags),
            ),
            self._clock(),
        )
        self._state(unread_resource_types=self._unread_types(estate, ancestors_read))
        nodes = estate.nodes()
        if estate.unplaced_keys:
            self._log.warning(
                "%s: %d keys name no service account that was read; no account is said "
                "to hold no key, and the keys are not counted.",
                SOURCE,
                estate.unplaced_keys,
            )
        if not estate.runners_read:
            self._log.warning(
                "%s: %d resources returned no document and %d name no account and run "
                "as a default one that what was read does not tell; what runs as an "
                "account is not counted where it may be one of them.",
                SOURCE,
                estate.unread_runners,
                estate.defaulted_runners,
            )
        if estate.groups_hold_more:
            self._log.info(
                "%s: a group, or the holders of a basic role on a project, hold a role "
                "here or may act as a high privilege account, and their members are "
                "not read, so an account classed lower says Not reported.",
                SOURCE,
            )
        if estate.unread_custom_roles:
            self._log.warning(
                "%s: what %d custom roles in use allow was not returned (the reader "
                "needs iam.roles.get on them); an account that holds one says Not "
                "reported unless it is high privilege otherwise.",
                SOURCE,
                len(estate.unread_custom_roles),
            )
        self._log.info(
            "%s: read %d service accounts and %d keys; built %d nodes.",
            SOURCE,
            estate.account_count,
            estate.key_count,
            len(nodes),
        )
        return nodes
