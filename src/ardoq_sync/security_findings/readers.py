"""The one read each cloud's findings service is given (ADR 0048).

Each function takes the client its connector already holds, or one built beside
it from the same credential, asks for the open findings only and returns them
as plain records for ``model`` to read. Each bounds its pages, and raises
``FindingsUnavailable`` when the service is off, refuses the identity or answers
something that is no list of findings: the caller then says "Not reported" and
the run goes on. No function here writes to a cloud.
"""

import re
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Sequence, Set, Tuple, cast

from ardoq_sync.security_findings.model import ProviderMapping, mapped_part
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
        raise FindingsUnavailable(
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
    if not clients:
        raise FindingsUnavailable("no Security Hub client is available")
    records: List[object] = []
    for client in clients.values():
        token: Optional[str] = None
        for _ in range(AWS_MAX_PAGES):
            request: Dict[str, Any] = {"Filters": AWS_FILTERS, "MaxResults": AWS_PAGE_SIZE}
            if token:
                request["NextToken"] = token
            try:
                response: Any = client.get_findings(**request)
            except Exception as e:
                raise FindingsUnavailable(sanitize_for_log(e)) from e
            findings: object = response.get("Findings") if is_json_object(response) else None
            if not is_json_array(findings):
                raise FindingsUnavailable("Security Hub returned no list of findings")
            records.extend(mapped_part(finding, mapping) for finding in findings)
            next_token: object = response.get("NextToken") if is_json_object(response) else None
            token = next_token if isinstance(next_token, str) and next_token else None
            if token is None:
                break
        else:
            raise FindingsUnavailable(
                f"AWS Security Hub returned more than {AWS_MAX_PAGES} pages in one region"
            )
    return records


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
        raise FindingsUnavailable(f"Security Command Center answered {int(response.status_code)}")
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
    any state, read without the filter, one name and no more."""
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
                raise FindingsUnavailable(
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
