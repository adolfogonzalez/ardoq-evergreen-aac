"""What HCP Terraform says of how a workspace is run (ADR 0043).

The listings of a mapping file give a workspace's settings. Three things an
architect asks of infrastructure as code are held elsewhere, and are read here:

- whether what a workspace manages has drifted from its code, and the modules and
  providers its last run used, each with its version, from the organisation's
  explorer listings;
- the versions the organisation's private registry holds of each module, so a
  workspace on an older one is said to be behind;
- which workspaces a workspace depends on: those whose runs trigger its own, and
  those whose state it may read.

Every listing is read whole or the source fails. Nothing is written to HCP
Terraform, no state is read, and the token goes to the source's own host only.
"""

import logging
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

import requests

from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.numbers import ascii_int
from ardoq_sync.utils.security import quote_path_segment, sanitize_for_log

HTTP_TIMEOUT = 60
PAGE_SIZE = 100
# Bounds each listing at twenty thousand rows; more fails the source.
MAX_PAGES = 200
# The modules, providers and workspaces one node names.
MAX_LIST_LENGTH = 50
MAX_TEXT_LENGTH = 256

ORGANIZATION_TYPE = "TerraformOrganization"
WORKSPACE_TYPE = "TerraformWorkspace"
MODULE_TYPE = "TerraformModule"
WORKSPACE_ID_FIELD = "workspace_id"

# On a workspace.
DRIFT_STATUS_FIELD = "terraform_drift_status"
RESOURCES_DRIFTED_FIELD = "terraform_resources_drifted"
CHECKS_FAILED_FIELD = "terraform_checks_failed"
LAST_RUN_STATUS_FIELD = "terraform_last_run_status"
LAST_APPLIED_FIELD = "terraform_last_applied"
MODULES_FIELD = "terraform_modules"
PROVIDERS_FIELD = "terraform_providers"
MODULE_STATUS_FIELD = "terraform_module_status"
TRIGGERED_BY_FIELD = "terraform_triggered_by"
STATE_READ_BY_FIELD = "terraform_state_read_by"
# On a module of the private registry.
LATEST_VERSION_FIELD = "terraform_latest_version"
VERSIONS_IN_USE_FIELD = "terraform_versions_in_use"
WORKSPACES_BEHIND_FIELD = "terraform_workspaces_behind"

DRIFTED = "Drifted"
IN_SYNC = "In sync"
# HCP Terraform assesses drift only where health assessments are on.
NOT_ASSESSED = "Not assessed"
CURRENT = "Current"
BEHIND = "Behind latest version"
NO_MODULES = "No modules"
# HCP Terraform knows the modules of a workspace only from a run of its own.
NOT_REPORTED = "Not reported"

Version = Tuple[int, ...]


def version_of(text: object) -> Optional[Version]:
    """``text`` as a released semantic version, or None: a pre-release is never the
    version a workspace is expected to be on."""
    if not isinstance(text, str) or not text or "-" in text or "+" in text:
        return None
    parts = text.strip().lstrip("v").split(".")
    if not 1 <= len(parts) <= 4:
        return None
    numbers: List[int] = []
    for part in parts:
        number = ascii_int(part)
        if number is None:
            return None
        numbers.append(number)
    return tuple(numbers)


def used(listed: object) -> List[Tuple[str, str]]:
    """The names and versions in an explorer list such as
    ``"cloudposse/label/null:0.25.0, acme/naming/random:1.0.0"``, in order of name."""
    if not isinstance(listed, str):
        return []
    found: Dict[Tuple[str, str], None] = {}
    for entry in listed.split(","):
        name, _, version = entry.strip().rpartition(":")
        if name and version:
            found[(name[:MAX_TEXT_LENGTH], version[:MAX_TEXT_LENGTH])] = None
    return sorted(found)[:MAX_LIST_LENGTH]


class TerraformGovernanceReader:
    """Reads the listings through ``session``, the source's own session, which
    sends its token to ``base_url`` only."""

    def __init__(self, session: Any, base_url: str, log: logging.Logger) -> None:
        self._session = session
        self._base_url = base_url.rstrip("/")
        self._log = log

    def listing(
        self, path: str, what: str, params: Optional[Mapping[str, str]] = None
    ) -> List[Dict[str, Any]]:
        """Every record of the listing at ``path``, page after page. Anything but a
        whole read raises APIError."""
        records: List[Dict[str, Any]] = []
        page = 1
        for _ in range(MAX_PAGES):
            query = {**(params or {}), "page[number]": str(page), "page[size]": str(PAGE_SIZE)}
            try:
                response = self._session.get(
                    f"{self._base_url}{path}",
                    params=query,
                    timeout=HTTP_TIMEOUT,
                    allow_redirects=False,
                )
            except requests.RequestException as e:
                self._log.error("TerraformCloud %s failed: %s", what, sanitize_for_log(e))
                raise APIError(f"TerraformCloud {what} failed: {sanitize_for_log(e)}") from e
            if response.status_code != 200:
                raise APIError(f"TerraformCloud {what} failed: status {response.status_code}.")
            try:
                payload: object = response.json()
            except ValueError as e:
                raise APIError(f"TerraformCloud returned a malformed {what}.") from e
            data: object = payload.get("data") if is_json_object(payload) else None
            if not is_json_array(data) or not all(is_json_object(row) for row in data):
                raise APIError(f"TerraformCloud returned a malformed {what}.")
            records.extend(row for row in data if is_json_object(row))
            meta: object = payload.get("meta") if is_json_object(payload) else None
            pagination: object = meta.get("pagination") if is_json_object(meta) else None
            following: object = pagination.get("next-page") if is_json_object(pagination) else None
            if following is None:
                return records
            if not isinstance(following, int) or isinstance(following, bool) or following <= page:
                raise APIError(f"TerraformCloud returned a {what} page that does not advance.")
            page = following
        raise APIError(f"TerraformCloud {what} is longer than {MAX_PAGES} pages.")


def _attributes(row: Mapping[str, Any]) -> Mapping[str, Any]:
    attributes: object = row.get("attributes")
    return attributes if is_json_object(attributes) else {}


def _related_id(row: Mapping[str, Any], name: str) -> Optional[str]:
    relationships: object = row.get("relationships")
    related: object = relationships.get(name) if is_json_object(relationships) else None
    data: object = related.get("data") if is_json_object(related) else None
    found: object = data.get("id") if is_json_object(data) else None
    return found if isinstance(found, str) and found else None


def latest_versions(modules: Sequence[Mapping[str, Any]]) -> Dict[str, str]:
    """The newest released version the private registry holds of each module that
    has one, by ``namespace/name/provider``."""
    latest: Dict[str, str] = {}
    for module in modules:
        attributes = _attributes(module)
        key = "/".join(
            str(attributes.get(part) or "") for part in ("namespace", "name", "provider")
        )
        statuses: object = attributes.get("version-statuses")
        best: Optional[Tuple[Version, str]] = None
        for entry in statuses if is_json_array(statuses) else ():
            text: object = entry.get("version") if is_json_object(entry) else None
            status: object = entry.get("status") if is_json_object(entry) else None
            version = version_of(text)
            if version is None or status != "ok" or not isinstance(text, str):
                continue
            if best is None or version > best[0]:
                best = (version, text)
        if best is not None:
            latest[key] = best[1]
    return latest


def module_status(
    modules: Sequence[Tuple[str, str]], latest: Mapping[str, str], has_run: bool
) -> str:
    """What the modules a workspace's last run used say of it."""
    if not modules:
        return NO_MODULES if has_run else NOT_REPORTED
    for name, version in modules:
        newest = version_of(latest.get(name))
        held = version_of(version)
        if newest is not None and held is not None and held < newest:
            return BEHIND
    return CURRENT


def _organization_of(node: ResourceNode, by_id: Mapping[str, ResourceNode]) -> Optional[str]:
    """The ID of the organisation node above ``node``."""
    held: Optional[ResourceNode] = node
    for _ in range(8):
        if held is None:
            return None
        if held.resource_type == ORGANIZATION_TYPE:
            return held.id
        held = by_id.get(held.parent_id) if held.parent_id is not None else None
    return None


def _names(ids: Sequence[str], workspaces: Mapping[str, ResourceNode]) -> List[str]:
    return sorted({workspaces[found].name for found in ids if found in workspaces})[
        :MAX_LIST_LENGTH
    ]


def _connect(source: ResourceNode, target: ResourceNode) -> None:
    if target.id != source.id and target.id not in source.connections:
        source.connections.append(target.id)


def _stamp_health(
    workspace: ResourceNode, row: Mapping[str, Any], latest: Mapping[str, str]
) -> List[Tuple[str, str]]:
    """Stamps what the explorer says of ``workspace``; returns the modules it uses."""
    fields = workspace.extra_fields
    drifted: object = row.get("drifted")
    fields[DRIFT_STATUS_FIELD] = (
        DRIFTED if drifted is True else IN_SYNC if drifted is False else NOT_ASSESSED
    )
    for name, key in (
        (RESOURCES_DRIFTED_FIELD, "resources-drifted"),
        (CHECKS_FAILED_FIELD, "checks-failed"),
    ):
        count: object = row.get(key)
        if isinstance(count, int) and not isinstance(count, bool):
            fields[name] = count
    for name, key in (
        (LAST_RUN_STATUS_FIELD, "current-run-status"),
        (LAST_APPLIED_FIELD, "current-run-applied-at"),
    ):
        text: object = row.get(key)
        if isinstance(text, str) and text.strip():
            fields[name] = text.strip()[:MAX_TEXT_LENGTH]
    modules = used(row.get("modules"))
    providers = used(row.get("providers"))
    if modules:
        fields[MODULES_FIELD] = [f"{name} {version}" for name, version in modules]
    if providers:
        fields[PROVIDERS_FIELD] = [f"{name} {version}" for name, version in providers]
    fields[MODULE_STATUS_FIELD] = module_status(modules, latest, LAST_RUN_STATUS_FIELD in fields)
    return modules


def _stamp_modules(
    modules: Sequence[ResourceNode],
    latest: Mapping[str, str],
    in_use: Mapping[str, List[Tuple[str, ResourceNode]]],
) -> None:
    """Stamps each registry module with its newest version, the versions in use and
    how many workspaces are behind, and joins each workspace that uses it to it."""
    for module in modules:
        fields = module.extra_fields
        key = f"{fields.get('namespace') or ''}/{module.name}/{fields.get('module_provider') or ''}"
        newest = latest.get(key)
        if newest is not None:
            fields[LATEST_VERSION_FIELD] = newest
        users = in_use.get(key, [])
        if users:
            fields[VERSIONS_IN_USE_FIELD] = sorted({version for version, _ in users})[
                :MAX_LIST_LENGTH
            ]
        behind = 0
        for version, workspace in users:
            _connect(workspace, module)
            held, target = version_of(version), version_of(newest)
            if held is not None and target is not None and held < target:
                behind += 1
        if newest is not None:
            fields[WORKSPACES_BEHIND_FIELD] = behind


def stamp_governance(
    nodes: Sequence[ResourceNode], reader: TerraformGovernanceReader, log: logging.Logger
) -> None:
    """Stamps each workspace of ``nodes`` with its drift, its last run, its modules
    and providers and the workspaces it depends on, and each registry module with
    its versions; joins a workspace to the modules it uses and to the workspaces
    that depend on it."""
    by_id = {node.id: node for node in nodes}
    workspaces: Dict[str, ResourceNode] = {}
    for node in nodes:
        workspace_id: object = node.extra_fields.get(WORKSPACE_ID_FIELD)
        if node.resource_type != WORKSPACE_TYPE:
            continue
        if not isinstance(workspace_id, str) or not workspace_id:
            raise APIError("A TerraformCloud workspace was read without its ID.")
        workspaces[workspace_id] = node
    reported = behind = 0
    for organization in (node for node in nodes if node.resource_type == ORGANIZATION_TYPE):
        segment = quote_path_segment(organization.name, "TerraformOrganization name")
        base = f"/api/v2/organizations/{segment}"
        latest = latest_versions(reader.listing(f"{base}/registry-modules", "registry modules"))
        rows = {
            str(_attributes(row).get("external-id")): _attributes(row)
            for row in reader.listing(
                f"{base}/explorer", "workspace explorer", {"type": "workspaces"}
            )
        }
        in_use: Dict[str, List[Tuple[str, ResourceNode]]] = {}
        for workspace_id, workspace in workspaces.items():
            if _organization_of(workspace, by_id) != organization.id:
                continue
            row = rows.get(workspace_id)
            if row is not None:
                # The explorer follows the organisation a little behind: a workspace
                # it does not list yet says nothing of its health this run.
                reported += 1
                for name, version in _stamp_health(workspace, row, latest):
                    in_use.setdefault(name, []).append((version, workspace))
                behind += workspace.extra_fields[MODULE_STATUS_FIELD] == BEHIND
            _stamp_dependencies(workspace, workspace_id, workspaces, reader)
        _stamp_modules(
            [
                node
                for node in nodes
                if node.resource_type == MODULE_TYPE and node.parent_id == organization.id
            ],
            latest,
            in_use,
        )
    log.info(
        "TerraformCloud: the explorer reported %d of %d workspaces; %d use a module "
        "version behind the registry's latest.",
        reported,
        len(workspaces),
        behind,
    )


def _stamp_dependencies(
    workspace: ResourceNode,
    workspace_id: str,
    workspaces: Mapping[str, ResourceNode],
    reader: TerraformGovernanceReader,
) -> None:
    """Stamps the workspaces whose runs trigger this one's and those that may read
    its state, and joins each upstream workspace to the one that depends on it."""
    segment = quote_path_segment(workspace_id, "TerraformWorkspace id")
    triggers = reader.listing(
        f"/api/v2/workspaces/{segment}/run-triggers",
        "run triggers",
        {"filter[run-trigger][type]": "inbound"},
    )
    # A workspace neither triggers itself nor is a reader of its own state.
    sources = [
        found
        for found in (_related_id(row, "sourceable") for row in triggers)
        if found and found != workspace_id
    ]
    consumers = [
        str(row.get("id"))
        for row in reader.listing(
            f"/api/v2/workspaces/{segment}/relationships/remote-state-consumers",
            "remote state consumers",
        )
        if row.get("id") != workspace_id
    ]
    triggered_by = _names(sources, workspaces)
    read_by = _names(consumers, workspaces)
    if triggered_by:
        workspace.extra_fields[TRIGGERED_BY_FIELD] = triggered_by
    if read_by:
        workspace.extra_fields[STATE_READ_BY_FIELD] = read_by
    for source in sorted(set(sources)):
        if source in workspaces:
            _connect(workspaces[source], workspace)
    for consumer in sorted(set(consumers)):
        if consumer in workspaces:
            _connect(workspace, workspaces[consumer])
