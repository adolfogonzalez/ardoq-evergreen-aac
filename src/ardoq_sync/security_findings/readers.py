"""The one read each cloud's findings service is given (ADR 0048).

Each function takes the client its connector already holds, or one built beside
it from the same credential, asks for the open findings only and returns them
as plain records for ``model`` to read. Each bounds its pages, and tells two
answers apart. ``FindingsNotEnabled``: the cloud said, in an answer this module
knows, that the service is not there for the account (not enabled, not
activated, refused by policy, or holding nothing it ever assessed); the caller
says "Service not enabled". ``FindingsUnavailable``: the service did not answer
this run (a timeout, a server error, throttling, something that is no list of
findings, or any answer this module does not know); the caller says "Not
reported" and reports a failed read. Either way the run goes on. No function
here writes to a cloud.
"""

import re
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Sequence, Set, Tuple, cast

from ardoq_sync.security_findings.model import ProviderMapping, RegionsRead, mapped_part
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.optional_imports import optional
from ardoq_sync.utils.security import create_session_with_retries, sanitize_for_log, validate_url

QueryRequest = optional("azure.mgmt.resourcegraph.models", "QueryRequest")
QueryRequestOptions = optional("azure.mgmt.resourcegraph.models", "QueryRequestOptions")
google_transport = optional("google.auth.transport.requests")
oci_util = optional("oci.util")

MAX_PAGES = 200
AZURE_PAGE_SIZE = 1000
AWS_PAGE_SIZE = 100
# Security Hub gives at most 100 findings a page, so its bound is in pages what the
# other clouds' is in findings: 200,000 for each region.
AWS_MAX_PAGES = 2000
GCP_PAGE_SIZE = 1000
OCI_PAGE_SIZE = 1000
HTTP_TIMEOUT = 60
GCP_HOST = "https://securitycenter.googleapis.com"
GCP_SCOPE = "https://www.googleapis.com/auth/cloud-platform"
HTTP_OK = 200
# The Security Hub errors of an account or region the hub is not there for,
# each as its code and the HTTP status the service model gives it: refused by
# a policy (seen live under a service control policy), and the code of an
# account that is not subscribed to the hub. The code with any other status
# (a throttled request that carries it) is not that answer.
AWS_NOT_ENABLED: Mapping[str, int] = {"AccessDeniedException": 403, "InvalidAccessException": 401}
# Security Command Center's answers for a project it is not there for, each as
# the HTTP status and the ``error.status`` its body must carry with it: the API
# disabled or the identity refused, and the service not activated (both seen
# live). A 403 or 404 with any other body is not known and is no such answer.
GCP_NOT_ENABLED: Mapping[int, str] = {403: "PERMISSION_DENIED", 404: "NOT_FOUND"}
# Cloud Guard's answer for a tenancy it is disabled in, or whose identity it
# refuses (seen live): Oracle answers both with the one status.
OCI_NOT_ENABLED_STATUS = 404
# Whether a project holds a finding at all: one name, of any state.
GCP_EVIDENCE_PARAMS: Mapping[str, str] = {"pageSize": "1", "fieldMask": "name"}
# A subscription ID as Resource Graph gives it.
_AZURE_SUBSCRIPTION = re.compile(r"^[A-Za-z0-9-]{1,64}$")
# A project ID is one path segment: letters, digits and the marks a legacy ID holds.
_GCP_PROJECT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:_-]{0,62}$")
# The Security Hub filter of an open finding: active, and not resolved or suppressed.
AWS_FILTERS: Mapping[str, Sequence[Mapping[str, str]]] = {
    "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
    "WorkflowStatus": [
        {"Value": "NEW", "Comparison": "EQUALS"},
        {"Value": "NOTIFIED", "Comparison": "EQUALS"},
    ],
}


class FindingsUnavailable(Exception):
    """The findings service gave no list of findings this run."""


class FindingsNotEnabled(FindingsUnavailable):
    """The cloud answered that its findings service is not there for the
    account: not enabled, or not permitted. It is an answer, not a failed
    read, and the next run will hear the same until someone turns the service
    on or lifts the refusal. ``code`` is the error code it answered with."""

    def __init__(self, message: str, code: str = "") -> None:
        super().__init__(message)
        self.code = code


def _too_many(service: str) -> FindingsUnavailable:
    return FindingsUnavailable(f"{service} returned more than {MAX_PAGES} pages")


def _azure_rows(
    client: Any, subscription_id: Optional[str], query: str, service: str
) -> List[object]:
    """Every row of one Resource Graph query, page after page."""
    if client is None or QueryRequest is None or QueryRequestOptions is None or not query:
        raise FindingsUnavailable("the Resource Graph client is not available")
    records: List[object] = []
    skip_token: Optional[str] = None
    for _ in range(MAX_PAGES):
        request = QueryRequest(
            query=query,
            subscriptions=[subscription_id] if subscription_id else None,
            options=QueryRequestOptions(
                top=AZURE_PAGE_SIZE, skip_token=skip_token, result_format="objectArray"
            ),
        )
        try:
            response = client.resources(request)
        except Exception as e:
            raise FindingsUnavailable(sanitize_for_log(e)) from e
        page: object = response.data or []
        if not is_json_array(page):
            raise FindingsUnavailable("Resource Graph returned an unexpected result format")
        records.extend(page)
        skip_token = response.skip_token
        if not skip_token:
            return records
    raise _too_many(service)


def azure_records(
    client: Any, subscription_id: Optional[str], mapping: ProviderMapping
) -> List[object]:
    """The unhealthy Defender for Cloud assessments, through the Resource Graph
    client the connector reads its resources with. The query, in the mapping
    file, projects the few fields the model reads and nothing else. What the
    answer speaks for is ``azure_heard``'s to say."""
    return _azure_rows(client, subscription_id, mapping.query, mapping.service)


def azure_heard(
    client: Any, subscription_id: Optional[str], mapping: ProviderMapping
) -> FrozenSet[str]:
    """The subscriptions Defender for Cloud spoke for, each as the lower-cased
    prefix of its resources' IDs.

    Resource Graph answers an empty list both for a subscription with nothing
    unhealthy and for one Defender for Cloud has not assessed, or whose
    assessments the identity may not see; and with no subscription named it
    answers for every one the identity reads. So a subscription is heard only
    when it holds at least one assessment, healthy or not, and its resources
    alone say "Reported"."""
    heard: Set[str] = set()
    for row in _azure_rows(client, subscription_id, mapping.evidence_query, mapping.service):
        if not is_json_object(row):
            continue
        subscription: object = row.get("subscriptionId")
        total: object = row.get("total")
        if (
            isinstance(subscription, str)
            and _AZURE_SUBSCRIPTION.match(subscription)
            and isinstance(total, int)
            and not isinstance(total, bool)
            and total > 0
        ):
            heard.add(f"/subscriptions/{subscription.lower()}/")
    if not heard:
        raise FindingsNotEnabled(
            "Defender for Cloud holds no assessment the identity can see in any subscription read"
        )
    return frozenset(heard)


def azure_score(
    client: Any, subscription_id: Optional[str], mapping: ProviderMapping
) -> List[object]:
    """The subscription's secure score rows."""
    return _azure_rows(client, subscription_id, mapping.score_query, mapping.service)


def aws_records(clients: Optional[Mapping[str, Any]], mapping: ProviderMapping) -> List[object]:
    """The open Security Hub findings of each region ``clients`` holds a client for,
    each cut down as it is read to the parts the mapping file names: a finding is
    several kilobytes of text the model never reads."""
    return AwsHubs(clients).records(mapping)


class AwsHubs:
    """The Security Hub of each region the connector reads, asked once. A region
    whose hub is not there leaves the others' findings read, and the read a
    partial one; a region that does not answer makes the whole read a failed
    one."""

    def __init__(self, clients: Optional[Mapping[str, Any]]) -> None:
        self._clients = clients
        self.regions = RegionsRead(frozenset())

    def records(self, mapping: ProviderMapping) -> List[object]:
        """The open findings of every region whose hub answered. A finding two
        regions return (its own and one that aggregates it) is returned twice,
        with one ID; ``model`` keeps one."""
        if not self._clients:
            raise FindingsUnavailable("no Security Hub client is available")
        records: List[object] = []
        read: Set[str] = set()
        off: Dict[str, FindingsNotEnabled] = {}
        for region, client in self._clients.items():
            try:
                records.extend(_aws_region(client, mapping))
                read.add(region.lower())
            except FindingsNotEnabled as e:
                # The other regions are still asked: one that fails to answer
                # makes the read a failed one, whatever this region said.
                off[region.lower()] = e
        self.regions = RegionsRead(
            frozenset(read), {region: error.code for region, error in sorted(off.items())}
        )
        if not read:
            codes = sorted({error.code for error in off.values()})
            raise FindingsNotEnabled(
                f"no region read has a hub ({', '.join(sorted(off))}): {', '.join(codes)}",
                ", ".join(codes),
            )
        return records

    def heard(self, mapping: ProviderMapping) -> RegionsRead:
        """The regions the last read asked, and what each said."""
        return self.regions


def _aws_not_enabled(error: BaseException) -> str:
    """The error code of a botocore client error that says the hub is not there,
    read by its shape (the SDK is not imported here); "" for any other error.
    The code must come with the HTTP status the service gives it."""
    response: object = getattr(error, "response", None)
    detail: object = response.get("Error") if is_json_object(response) else None
    code: object = detail.get("Code") if is_json_object(detail) else None
    metadata: object = response.get("ResponseMetadata") if is_json_object(response) else None
    status: object = metadata.get("HTTPStatusCode") if is_json_object(metadata) else None
    if not isinstance(code, str) or isinstance(status, bool) or not isinstance(status, int):
        return ""
    return code if AWS_NOT_ENABLED.get(code) == status else ""


def _aws_region(client: Any, mapping: ProviderMapping) -> List[object]:
    """The open findings of one region's hub."""
    records: List[object] = []
    token: Optional[str] = None
    for _ in range(AWS_MAX_PAGES):
        request: Dict[str, Any] = {"Filters": AWS_FILTERS, "MaxResults": AWS_PAGE_SIZE}
        if token:
            request["NextToken"] = token
        try:
            response: Any = client.get_findings(**request)
        except Exception as e:
            code = _aws_not_enabled(e)
            if code:
                raise FindingsNotEnabled(sanitize_for_log(e), code) from e
            raise FindingsUnavailable(sanitize_for_log(e)) from e
        findings: object = response.get("Findings") if is_json_object(response) else None
        if not is_json_array(findings):
            raise FindingsUnavailable("Security Hub returned no list of findings")
        records.extend(mapped_part(finding, mapping) for finding in findings)
        next_token: object = response.get("NextToken") if is_json_object(response) else None
        token = next_token if isinstance(next_token, str) and next_token else None
        if token is None:
            return records
    raise FindingsUnavailable(
        f"AWS Security Hub returned more than {AWS_MAX_PAGES} pages in one region"
    )


def _google_token(credentials: Any) -> str:
    if credentials is None or google_transport is None:
        raise FindingsUnavailable("no Google credential is available")
    try:
        scoped = credentials.with_scopes([GCP_SCOPE])
        scoped.refresh(google_transport.Request())
    except Exception as e:
        raise FindingsUnavailable(sanitize_for_log(e)) from e
    token: object = getattr(scoped, "token", None)
    if not isinstance(token, str) or not token:
        raise FindingsUnavailable("the Google credential gave no token")
    return token


def _gcp_not_enabled(response: Any) -> bool:
    """Whether a refusal is one of the answers Security Command Center gives a
    project it is not there for: the status and the body's own word for it."""
    wanted = GCP_NOT_ENABLED.get(response.status_code)
    if wanted is None:
        return False
    try:
        body: object = response.json()
    except ValueError:
        return False
    error: object = body.get("error") if is_json_object(body) else None
    return is_json_object(error) and error.get("status") == wanted


def _gcp_page(
    http: Any, url: str, token: str, params: Mapping[str, str]
) -> Tuple[List[object], str]:
    """One page of findings and the token of the next page."""
    try:
        response = http.get(
            url,
            params=dict(params),
            headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
            timeout=HTTP_TIMEOUT,
            allow_redirects=False,
        )
    except Exception as e:
        raise FindingsUnavailable(sanitize_for_log(e)) from e
    if response.status_code != HTTP_OK:
        answered = f"Security Command Center answered {int(response.status_code)}"
        if _gcp_not_enabled(response):
            raise FindingsNotEnabled(answered, GCP_NOT_ENABLED[response.status_code])
        raise FindingsUnavailable(answered)
    try:
        body: object = response.json()
    except ValueError as e:
        raise FindingsUnavailable("Security Command Center answered no JSON") from e
    results: object = body.get("listFindingsResults", []) if is_json_object(body) else None
    if not is_json_array(results):
        raise FindingsUnavailable("Security Command Center returned no list of findings")
    findings = [
        result["finding"]
        for result in results
        if is_json_object(result) and is_json_object(result.get("finding"))
    ]
    next_token: object = body.get("nextPageToken") if is_json_object(body) else None
    return findings, next_token if isinstance(next_token, str) else ""


def gcp_records(
    credentials: Any,
    project_id: Optional[str],
    mapping: ProviderMapping,
    session: Any = None,
) -> List[object]:
    """The active Security Command Center findings of the project, with a field
    mask of the fields the model reads. The token goes to the Security Command
    Center host only.

    The documentation does not say what a service that is not producing
    findings answers, and an empty list is what a clean project answers too.
    So an empty answer is believed only when the project holds a finding of
    any state, read without the filter, one name and no more; a project that
    holds none is one the service is not there for."""
    if not project_id or not _GCP_PROJECT.match(project_id):
        raise FindingsUnavailable("no usable Google Cloud project is named")
    token = _google_token(credentials)
    try:
        url = validate_url(
            f"{GCP_HOST}/v2/projects/{project_id}/sources/-/findings",
            "Security Command Center URL",
            allow_query=False,
        )
    except ConfigurationError as e:
        raise FindingsUnavailable(sanitize_for_log(e)) from e
    own_session = session is None
    http = create_session_with_retries() if own_session else session
    records: List[object] = []
    page_token = ""
    try:
        for _ in range(MAX_PAGES):
            params: Dict[str, str] = {"pageSize": str(GCP_PAGE_SIZE)}
            if mapping.filter:
                params["filter"] = mapping.filter
            if mapping.fields:
                params["fieldMask"] = mapping.fields
            if page_token:
                params["pageToken"] = page_token
            page, next_token = _gcp_page(http, url, token, params)
            records.extend(page)
            if not next_token:
                break
            if next_token == page_token:
                raise FindingsUnavailable("Security Command Center repeated a page")
            page_token = next_token
        else:
            raise _too_many(mapping.service)
        if not records:
            any_state, _ = _gcp_page(http, url, token, GCP_EVIDENCE_PARAMS)
            if not any_state:
                raise FindingsNotEnabled(
                    "Security Command Center holds no finding of any state for the project"
                )
        return records
    finally:
        if own_session:
            http.close()


def oci_records(client: Any, tenancy_id: Optional[str]) -> List[object]:
    """The active Cloud Guard problems of the tenancy and the compartments under it."""
    if client is None or oci_util is None or not tenancy_id:
        raise FindingsUnavailable("no Cloud Guard client is available")
    records: List[object] = []
    page: Optional[str] = None
    for _ in range(MAX_PAGES):
        request: Dict[str, Any] = {
            "compartment_id_in_subtree": True,
            # RESTRICTED checks the permission on the whole subtree and gives no
            # partial result; ACCESSIBLE would silently leave compartments out.
            "access_level": "RESTRICTED",
            "lifecycle_state": "ACTIVE",
            "limit": OCI_PAGE_SIZE,
        }
        if page:
            request["page"] = page
        try:
            response = client.list_problems(tenancy_id, **request)
            items: object = oci_util.to_dict(response.data.items)
        except Exception as e:
            status: object = getattr(e, "status", None)
            if not isinstance(status, bool) and status == OCI_NOT_ENABLED_STATUS:
                raise FindingsNotEnabled(sanitize_for_log(e), str(OCI_NOT_ENABLED_STATUS)) from e
            raise FindingsUnavailable(sanitize_for_log(e)) from e
        if not is_json_array(items):
            raise FindingsUnavailable("Cloud Guard returned no list of problems")
        records.extend(items)
        next_page: object = getattr(response, "next_page", None)
        page = next_page if isinstance(next_page, str) and next_page else None
        if page is None:
            return records
    raise _too_many("Oracle Cloud Guard")


def close_client(client: Any) -> None:
    """Closes a findings client, or each client of a mapping of them."""
    clients: List[Any] = [client]
    if isinstance(client, Mapping):
        held = cast(Mapping[str, Any], client)
        clients = list(held.values())
    for one in clients:
        base_client = getattr(one, "base_client", None)
        target = getattr(base_client, "session", None) if base_client is not None else one
        close = getattr(target, "close", None)
        if callable(close):
            close()
