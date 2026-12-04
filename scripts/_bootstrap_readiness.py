"""Ardoq discovery and the use-case readiness audit, for scripts/bootstrap_platform.py.

``--discover-ardoq`` reads each environment's workspaces, the context of each
workspace it matches and its reports, and prints a candidate block of the
parameter file: the workspace IDs whose names match a role's expected name, each
environment's own IDs where they differ, and the reference types whose names
match. A role or reference type with no match, or with more than one, is reported
as unmapped and left out: a wrong ID would send a source's tree to another
workspace. The block is checked against the parameter file's own validation
before it is printed (ADR 0031).

``--audit-ardoq-readiness`` reads the same, under each environment's own workspace
IDs, and judges it with the same functions the engine's readiness check uses: one
line per check, every gap listed, and a failure exit when a required check fails
or an environment could not be audited.

Both send GET requests only, through the opener of the connectivity check (which
refuses redirects), and read each environment's token from
``ARDOQ_API_TOKEN_<priority>``. No token, URL query or response body is printed.
"""

# One script split by responsibility: underscore names are private to the
# bootstrap package, not to each file.
# pyright: reportPrivateUsage=false

import copy
import http.client
import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import quote, urljoin, urlsplit

from _bootstrap_artefacts import (
    HTTP_TIMEOUT_SECONDS,
    MAX_RESPONSE_BYTES,
    TOKEN_ENV_TEMPLATE,
    Opener,
    threat_intel_configured,
)
from _bootstrap_blueprint import expected_reports, servicenow_products, workspace_names
from _bootstrap_schema import PlatformParameters, environment_workspace_routes
from _bootstrap_validators import (
    _CONTROL_CHARS,
    ENVIRONMENT_PRIORITIES,
    ConnectivityError,
    _has_traversal,
    _is_list,
    _is_mapping,
    printable,
)

from ardoq_sync.architecture.ardoq_blueprint import (
    REFERENCE_TYPE_KEYS,
    REFERENCE_TYPES,
    ROLES,
    ReferenceType,
    effective_reference_types,
    name_key,
    workspace_of,
    workspace_requirements,
)
from ardoq_sync.architecture.ardoq_judgement import (
    STATUS_PRESENT,
    STATUSES,
    ReadinessCheck,
    judge_reports,
    judge_workspace,
    summarise,
    unconfigured_workspace,
    unreachable_reports,
    unreachable_workspace,
)

# A list longer than this many pages is refused rather than read in part.
MAX_PAGES = 200
# As the engine's utils.security bounds a link it follows.
MAX_URL_LENGTH = 2048
WORKSPACES_PATH = "/api/v2/workspaces"
REPORTS_PATH = "/api/v2/reports"
PRODUCTION = "production"


def _same_host(base_url: str, url: object) -> bool:
    """Whether ``url`` is an https URL on ``base_url``'s host and port and under its
    path, so a next-page link may carry the token: it names no user, climbs no
    directory, holds no backslash, space or control character, its host is ASCII
    and it is at most MAX_URL_LENGTH long. The engine's utils.security.is_same_host
    holds the same rule; this one needs only the standard library, as the
    bootstrap runs before the package's dependencies are installed."""
    if not isinstance(url, str) or not url or len(url) > MAX_URL_LENGTH:
        return False
    if "\\" in url or _CONTROL_CHARS.search(url) or any(ch.isspace() for ch in url):
        return False
    try:
        target, base = urlsplit(url), urlsplit(base_url)
        target_port, base_port = target.port or 443, base.port or 443
    except ValueError:
        return False
    if target.scheme != "https" or not target.hostname or "@" in target.netloc:
        return False
    target_host = target.hostname.rstrip(".")
    base_host = (base.hostname or "").rstrip(".")
    if not target_host.isascii() or (target_host, target_port) != (base_host, base_port):
        return False
    if _has_traversal(target.path):
        return False
    prefix = base.path.rstrip("/")
    return not prefix or target.path == prefix or target.path.startswith(prefix + "/")


def _next_link(base_url: str, data: Mapping[Any, Any], what: str) -> Optional[str]:
    links = data.get("_links")
    link = links.get("next") if _is_mapping(links) else None
    href = link.get("href") if _is_mapping(link) else link
    if not isinstance(href, str) or not href:
        return None
    try:
        return urljoin(f"{base_url}/", href)
    except ValueError as error:
        # A link such as https://[bad is no URL: the list is refused, not cut short.
        raise ConnectivityError(f"{what}: the next page is not a URL") from error


class ArdoqReader:
    """GET requests to one Ardoq environment."""

    def __init__(self, base_url: str, token: str, org_label: Optional[str], opener: Opener) -> None:
        self._base_url = base_url.rstrip("/")
        self._headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        if org_label:
            self._headers["X-org"] = org_label
        self._opener = opener

    def get(self, url: str, what: str) -> Any:
        """The JSON body of a GET to ``url``; a ConnectivityError names only ``what``
        and the status."""
        # The base URL passed https_url() and a next link passed _same_host().
        request = urllib.request.Request(url, headers=self._headers, method="GET")  # noqa: S310
        try:
            with self._opener(request, HTTP_TIMEOUT_SECONDS) as response:
                body = response.read(MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as error:
            # The error holds the response; its body is never read or printed.
            error.close()
            raise ConnectivityError(f"{what}: HTTP {error.code}") from error
        except (urllib.error.URLError, OSError) as error:
            reason = getattr(error, "reason", error)
            raise ConnectivityError(f"{what}: {printable(reason)}") from error
        except http.client.HTTPException as error:
            # A connection cut mid-response; only the kind is printed, never the
            # partial body the exception may hold.
            raise ConnectivityError(f"{what}: {type(error).__name__}") from error
        if len(body) > MAX_RESPONSE_BYTES:
            raise ConnectivityError(f"{what}: response larger than expected")
        try:
            return json.loads(body)
        except ValueError as error:
            raise ConnectivityError(f"{what}: response is not JSON") from error

    def pages(self, path: str, what: str) -> List[Mapping[Any, Any]]:
        """Every object of a v2 list, following ``_links.next.href`` on this host.
        A page without a ``values`` list of objects fails the whole list, as the
        engine's report reader does: part of a list would make a present
        workspace or report look missing."""
        url = f"{self._base_url}{path}"
        items: List[Mapping[Any, Any]] = []
        seen = {url}
        for _ in range(MAX_PAGES):
            data = self.get(url, what)
            values = data.get("values") if _is_mapping(data) else None
            if not _is_list(values) or not all(_is_mapping(value) for value in values):
                raise ConnectivityError(f"{what}: response has no list of objects in 'values'")
            items.extend(values)
            next_url = _next_link(self._base_url, data, what)
            if next_url is None:
                return items
            if not _same_host(self._base_url, next_url):
                raise ConnectivityError(f"{what}: the next page is on another host")
            if next_url in seen:
                raise ConnectivityError(f"{what}: the pages do not advance")
            seen.add(next_url)
            url = next_url
        raise ConnectivityError(f"{what}: more than {MAX_PAGES} pages")

    def workspaces(self) -> List[Mapping[Any, Any]]:
        return self.pages(WORKSPACES_PATH, "workspace list")

    def context(self, workspace_id: str) -> Any:
        # An ID from Ardoq's own list may be anything: "." or ".." would climb the
        # path once quoted, as quoting leaves them as they are.
        if workspace_id in ("", ".", ".."):
            raise ConnectivityError("a workspace ID is not a path segment")
        segment = quote(workspace_id, safe="")
        return self.get(
            f"{self._base_url}{WORKSPACES_PATH}/{segment}/context", f"workspace {workspace_id}"
        )

    def report_names(self) -> List[str]:
        names: List[str] = []
        for report in self.pages(REPORTS_PATH, "report list"):
            name = report.get("name")
            if isinstance(name, str):
                names.append(name)
        return names


@dataclass
class EnvironmentAccess:
    name: str
    priority: int
    reader: Optional[ArdoqReader]
    token_variable: str


def environments(
    parameters: PlatformParameters, environ: Mapping[str, str], opener: Opener
) -> List[EnvironmentAccess]:
    """Each configured environment, highest priority first, with a reader when its
    token is exported."""
    found: List[EnvironmentAccess] = []
    for name, priority in sorted(ENVIRONMENT_PRIORITIES.items(), key=lambda item: -item[1]):
        if name not in parameters.sections:
            continue
        variable = TOKEN_ENV_TEMPLATE.format(priority=priority)
        token = environ.get(variable, "")
        reader = None
        if token:
            reader = ArdoqReader(
                parameters.get(("ardoq", "environments", name, "baseUrl")),
                token,
                parameters.get(("ardoq", "environments", name, "orgLabel")),
                opener,
            )
        found.append(EnvironmentAccess(name, priority, reader, variable))
    return found


def configured_workspaces(parameters: PlatformParameters) -> Dict[str, Optional[str]]:
    """Each role's ID in ``ardoq.workspaces``, or None."""
    return {role.role: parameters.get(("ardoq", "workspaces", role.role)) for role in ROLES}


# --- Discovery --------------------------------------------------------------


@dataclass
class Discovery:
    """The candidate parameter block, one line per finding, what is unmapped and
    how many environments were read."""

    block: Dict[str, Any] = field(default_factory=dict[str, Any])
    lines: List[str] = field(default_factory=list[str])
    unmapped: List[str] = field(default_factory=list[str])
    environments_read: int = 0


def _match_workspaces(
    environment: str, listed: Sequence[Mapping[Any, Any]], names: Mapping[str, str]
) -> Tuple[Dict[str, str], List[str], List[str]]:
    by_name: Dict[str, List[str]] = {}
    for workspace in listed:
        name, workspace_id = workspace.get("name"), workspace.get("_id")
        if isinstance(name, str) and isinstance(workspace_id, str) and workspace_id:
            by_name.setdefault(name_key(name), []).append(workspace_id)
    matched: Dict[str, str] = {}
    lines: List[str] = []
    unmapped: List[str] = []
    for role in ROLES:
        expected = names.get(role.role, role.expected_name)
        ids = by_name.get(name_key(expected), [])
        if len(ids) == 1:
            matched[role.role] = ids[0]
            lines.append(f"{environment}: {role.role} is workspace {ids[0]} ({expected})")
        elif ids:
            unmapped.append(
                f"{environment}: {role.role} ambiguous: {len(ids)} workspaces are named "
                f"'{expected}'; left unmapped"
            )
        else:
            unmapped.append(f"{environment}: {role.role} unmapped: no workspace named '{expected}'")
    return matched, lines, unmapped


def _home_role(entry: ReferenceType) -> str:
    """The role whose workspace a reference type is looked up in."""
    return "default" if "*" in entry.roles else entry.roles[0]


def _match_reference_type(entry: ReferenceType, context: Any) -> Tuple[Optional[object], int]:
    """The number (dedicated links) or name of the one type named as expected, and
    how many types have that name."""
    entries = context.get("referenceTypes") if _is_mapping(context) else None
    found = [
        item
        for item in (entries if _is_list(entries) else [])
        if _is_mapping(item)
        and isinstance(item.get("name"), str)
        and name_key(item["name"]) == name_key(entry.expected_name)
    ]
    if len(found) != 1:
        return None, len(found)
    if not entry.numeric:
        return str(found[0]["name"]), 1
    number = found[0].get("type")
    if isinstance(number, int) and not isinstance(number, bool) and number >= 0:
        return number, 1
    return None, 0


def _discover_reference_types(
    reader: ArdoqReader, own_ids: Mapping[str, Optional[str]]
) -> Tuple[Dict[str, object], List[str], List[str]]:
    """The reference types of production, each read in the workspace of its role
    under production's own ID."""
    contexts: Dict[str, Any] = {}
    found: Dict[str, object] = {}
    lines: List[str] = []
    unmapped: List[str] = []
    for entry in REFERENCE_TYPES:
        role = _home_role(entry)
        workspace = workspace_of(role, own_ids)
        if not workspace:
            unmapped.append(f"{PRODUCTION}: {entry.key} unmapped: no {role} workspace")
            continue
        if workspace not in contexts:
            try:
                contexts[workspace] = reader.context(workspace)
            except ConnectivityError as error:
                contexts[workspace] = None
                unmapped.append(f"{PRODUCTION}: {printable(error)}")
        value, count = _match_reference_type(entry, contexts[workspace])
        if value is not None:
            found[entry.key] = value
            lines.append(f"{PRODUCTION}: {entry.key} is {value}")
        elif count > 1:
            unmapped.append(
                f"{PRODUCTION}: {entry.key} ambiguous: {count} reference types are named "
                f"'{entry.expected_name}'; left unmapped"
            )
        else:
            unmapped.append(
                f"{PRODUCTION}: {entry.key} unmapped: no usable reference type named "
                f"'{entry.expected_name}'"
            )
    return found, lines, unmapped


def discover(
    parameters: PlatformParameters, environ: Mapping[str, str], opener: Opener
) -> Discovery:
    """Matches the workspace roles in every environment whose token is exported,
    and the reference types in production, whose types the parameter file holds."""
    names = workspace_names(parameters)
    configured = configured_workspaces(parameters)
    expected = expected_reports(parameters)
    products = servicenow_products(parameters)
    discovery = Discovery()
    per_environment: Dict[str, Dict[str, str]] = {}
    for access in environments(parameters, environ, opener):
        if access.reader is None:
            discovery.unmapped.append(
                f"{access.name}: not read; set {access.token_variable} to discover it"
            )
            continue
        try:
            listed = access.reader.workspaces()
        except ConnectivityError as error:
            discovery.unmapped.append(f"{access.name}: {printable(error)}")
            continue
        discovery.environments_read += 1
        matched, lines, unmapped = _match_workspaces(access.name, listed, names)
        per_environment[access.name] = matched
        discovery.lines += lines
        discovery.unmapped += unmapped
        if access.name == PRODUCTION:
            routes = environment_workspace_routes(parameters, PRODUCTION)
            own_ids = {
                role: matched.get(role) or (routes.get(wid, wid) if wid else None)
                for role, wid in configured.items()
            }
            found, lines, unmapped = _discover_reference_types(access.reader, own_ids)
            discovery.lines += lines
            discovery.unmapped += unmapped
            if found:
                discovery.block.setdefault("ardoq", {})["referenceTypes"] = found
        try:
            report_names = access.reader.report_names()
        except ConnectivityError as error:
            discovery.unmapped.append(f"{access.name}: {printable(error)}")
            continue
        for check in judge_reports(access.name, report_names, expected, products):
            if check.status != STATUS_PRESENT:
                discovery.unmapped.append(
                    f"{access.name}: report '{printable(check.name, 120)}' {check.status}"
                )
    _add_workspaces(discovery.block, per_environment, configured)
    return discovery


def _add_workspaces(
    block: Dict[str, Any],
    per_environment: Mapping[str, Mapping[str, str]],
    configured: Mapping[str, Optional[str]],
) -> None:
    """Production's IDs as ``ardoq.workspaces``; another environment's under its own
    ``workspaces`` only where they differ from the IDs production gives, and only
    for a role that production or the parameter file gives an ID."""
    ardoq: Dict[str, Any] = block.setdefault("ardoq", {})
    production = per_environment.get(PRODUCTION, {})
    if production:
        ardoq["workspaces"] = dict(production)
    baseline = {**{role: wid for role, wid in configured.items() if wid}, **production}
    for name, matched in per_environment.items():
        if name == PRODUCTION:
            continue
        own = {
            role: wid for role, wid in matched.items() if role in baseline and baseline[role] != wid
        }
        if own:
            ardoq.setdefault("environments", {})[name] = {"workspaces": own}
    if not ardoq:
        del block["ardoq"]


def merged(document: Mapping[str, Any], block: Mapping[str, Any]) -> Dict[str, Any]:
    """``document`` with ``block`` merged into it, objects key by key; the
    document itself is not changed."""
    result: Dict[str, Any] = copy.deepcopy(dict(document))

    def merge(target: Dict[Any, Any], source: Mapping[Any, Any]) -> None:
        for key, value in source.items():
            existing = target.get(key)
            if _is_mapping(value) and isinstance(existing, dict):
                merge(existing, value)  # pyright: ignore[reportUnknownArgumentType]
            else:
                target[key] = copy.deepcopy(value)

    merge(result, block)
    return result


def discovery_text(discovery: Discovery) -> str:
    """The block as the parameter file writes it."""
    return json.dumps(discovery.block, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


# --- Audit ------------------------------------------------------------------


@dataclass
class Audit:
    checks: List[ReadinessCheck] = field(default_factory=list[ReadinessCheck])
    not_verified: List[str] = field(default_factory=list[str])

    @property
    def failed(self) -> bool:
        return bool(self.not_verified) or any(check.is_gap for check in self.checks)


def _audit_environment(
    parameters: PlatformParameters, access: EnvironmentAccess, reader: ArdoqReader
) -> List[ReadinessCheck]:
    ids = configured_workspaces(parameters)
    reference_types = effective_reference_types(
        {key: parameters.get(("ardoq", "referenceTypes", key)) for key in REFERENCE_TYPE_KEYS}
    )
    routes = environment_workspace_routes(parameters, access.name)
    checks: List[ReadinessCheck] = []
    contexts: Dict[str, Tuple[Any, str]] = {}
    products = servicenow_products(parameters)
    for requirement in workspace_requirements(threat_intel_configured(parameters), products):
        configured = workspace_of(requirement.role, ids)
        if not configured:
            checks.append(unconfigured_workspace(access.name, requirement))
            continue
        own = routes.get(configured, configured)
        if own not in contexts:
            try:
                contexts[own] = (reader.context(own), "")
            except ConnectivityError as error:
                contexts[own] = (None, printable(error))
        context, reason = contexts[own]
        if reason:
            checks.append(unreachable_workspace(access.name, requirement, reason))
        else:
            checks += judge_workspace(access.name, requirement, context, reference_types)
    expected = expected_reports(parameters)
    try:
        checks += judge_reports(access.name, reader.report_names(), expected, products)
    except ConnectivityError as error:
        checks += unreachable_reports(access.name, printable(error), expected, products)
    return checks


def audit(parameters: PlatformParameters, environ: Mapping[str, str], opener: Opener) -> Audit:
    """Every check of every environment whose token is exported; an environment
    without one is not verified, and the others are still audited."""
    result = Audit()
    for access in environments(parameters, environ, opener):
        if access.reader is None:
            result.not_verified.append(
                f"{access.name}: not verified; set {access.token_variable} to audit it"
            )
            continue
        result.checks += _audit_environment(parameters, access, access.reader)
    return result


def audit_lines(result: Audit) -> List[str]:
    """One line per check, then the gaps, then the counts."""
    lines = [
        f"{check.environment:<11} {check.workspace_role or '-':<12} {check.kind:<14} "
        f"{check.status:<14} {printable(check.name, 120)}"
        for check in result.checks
    ]
    gaps = [check for check in result.checks if check.is_gap]
    lines.append("")
    if gaps or result.not_verified:
        lines.append(f"Gaps ({len(gaps) + len(result.not_verified)}):")
        lines += [f"- {printable(note)}" for note in result.not_verified]
        lines += [
            f"- {check.environment} {check.workspace_role or 'reports'} {check.kind} "
            f"{printable(check.name, 120)}: {check.status}. {printable(check.message)}"
            for check in gaps
        ]
    else:
        lines.append("No gaps.")
    summary = summarise(result.checks)
    lines.append("Checks: " + ", ".join(f"{summary[status]} {status}" for status in STATUSES))
    return lines
