"""Which cloud resource each resource an HCP Terraform workspace manages is (ADR 0042).

The workspace resources listing gives a resource's address and type and nothing
of the resource itself. Its ID in the cloud is in the workspace's state, which
also holds every attribute of every resource, secrets among them. This module
reads a workspace's current state for one purpose and keeps one thing: for each
managed resource of a provider the sync discovers, the identifiers the provider
gave it (``arn``, ``id`` and ``self_link``). The document is parsed in memory and
dropped; it is never stored, logged, pushed or copied.

The state is downloaded as HCP Terraform serves it: a request with the token
that answers with a redirect to a signed address on its archive host. The
redirect is followed once, by hand, to an ``https`` address that passes
``validate_url``, and the token is not sent there.
"""

import json
import logging
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

import requests

from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.exceptions import APIError, ConfigurationError
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.security import quote_path_segment, sanitize_for_log, validate_url

HTTP_TIMEOUT = 60
# A state larger than this fails its source: it is parsed whole, in memory.
MAX_STATE_BYTES = 64 * 1024 * 1024
MAX_MODULE_DEPTH = 32
MAX_STATE_RESOURCES = 200_000
MAX_ID_LENGTH = 2048
# The IDs one node carries: a resource made with count or for_each is many.
MAX_NODE_IDS = 50
_REDIRECTS = frozenset({301, 302, 303, 307, 308})

# A resource type's prefix names its provider: only these are read, and each is a
# provider whose resources the sync discovers.
PROVIDER_PREFIXES: Mapping[str, str] = {
    "aws_": "aws",
    "azurerm_": "azure",
    "google_": "gcp",
    "oci_": "oci",
}
# Resource types of a provider not named above, read only where the reader is
# asked to (``extra_types``), each by its exact name. The vSphere provider's
# ``id`` of a virtual machine is its BIOS UUID, which names the same machine
# whichever vCenter holds it. Its ``id`` of a host, a cluster or a datastore is
# unique within one vCenter only, and state is read for workspaces that may
# target any, so those would match another vCenter's objects; and its ``id`` of
# a licence is the licence key itself. None of them is ever read (ADR 0053).
VSPHERE_TYPES: Mapping[str, str] = {
    "vsphere_virtual_machine": "vmware",
}
NO_EXTRA_TYPES: Mapping[str, str] = {}
_UUID = re.compile(r"^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")
# The only attributes of a resource that are read, in the order they are tried.
# Each is an identifier the provider gave the resource; none is a setting of it.
ID_ATTRIBUTES: Tuple[str, ...] = ("arn", "id", "self_link")
# Google Cloud's inventory knows a resource by the part of its address that
# starts here: ``https://sqladmin.googleapis.com/sql/v1beta4/projects/p/instances/i``
# is ``projects/p/instances/i``.
_GCP_PATH_START = "projects/"

WORKSPACE_TYPE = "TerraformWorkspace"
RESOURCE_TYPE = "TerraformResource"
WORKSPACE_ID_FIELD = "workspace_id"
ADDRESS_FIELD = "address"
STATE_READ_FIELD = "state_read"
CLOUD_PROVIDER_FIELD = "cloud_provider"
CLOUD_RESOURCE_IDS_FIELD = "cloud_resource_ids"


@dataclass(frozen=True)
class CloudIdentity:
    """The provider of a managed resource and the IDs the provider knows it by."""

    provider: str
    ids: Tuple[str, ...]


def provider_of(
    resource_type: str, extra_types: Mapping[str, str] = NO_EXTRA_TYPES
) -> Optional[str]:
    """The provider a Terraform resource type belongs to, or None when the sync
    discovers nothing of it, or its ID must not be read. ``extra_types`` names
    the types read beside the providers' own, each with its provider."""
    exact = extra_types.get(resource_type)
    if exact is not None:
        return exact
    for prefix, provider in PROVIDER_PREFIXES.items():
        if resource_type.startswith(prefix):
            return provider
    return None


def base_address(address: str) -> str:
    """``address`` without the index of a counted resource: ``aws_s3_bucket.b[0]``
    and ``aws_s3_bucket.b["x"]`` are both ``aws_s3_bucket.b``."""
    return address[: address.rindex("[")] if address.endswith("]") and "[" in address else address


_MODULE_WORD = re.compile(r"(^|\.)module\.")


def listed_address(address: str) -> str:
    """A state address as the workspace resources listing writes it: without the
    word ``module`` before each module's name. State says
    ``module.storage.azurerm_storage_account.this`` where the listing says
    ``storage.azurerm_storage_account.this``, as seen live."""
    return _MODULE_WORD.sub(r"\1", address)


def _as_inventory_knows(provider: str, attribute: str, value: str) -> str:
    """``value`` as the provider's inventory may know it; empty when it cannot. A
    ``self_link`` is a web address: only Google Cloud's holds the resource's path."""
    if attribute != "self_link":
        return value
    start = value.find(f"/{_GCP_PATH_START}")
    return value[start + 1 :] if provider == "gcp" and start != -1 else ""


def _identity(
    resource: Mapping[str, Any], extra_types: Mapping[str, str]
) -> Optional[Tuple[str, CloudIdentity]]:
    address: object = resource.get("address")
    resource_type: object = resource.get("type")
    values: object = resource.get("values")
    if (
        resource.get("mode") != "managed"
        or not isinstance(address, str)
        or not isinstance(resource_type, str)
        or not is_json_object(values)
    ):
        return None
    provider = provider_of(resource_type, extra_types)
    if provider is None:
        return None
    ids = [
        _as_inventory_knows(provider, name, value.strip())
        for name, value in ((name, values.get(name)) for name in ID_ATTRIBUTES)
        if isinstance(value, str) and value.strip() and len(value) <= MAX_ID_LENGTH
    ]
    ids = [value for value in ids if value]
    if resource_type in extra_types:
        # Of a type read on request only its ``id`` is kept, and only when it is
        # a UUID: anything else there names nothing the inventory is matched by.
        only: object = values.get("id")
        ids = [only.strip()] if isinstance(only, str) and _UUID.match(only.strip()) else []
    if not ids:
        return None
    return address, CloudIdentity(provider, tuple(dict.fromkeys(ids)))


def cloud_identities(
    document: object, extra_types: Mapping[str, str] = NO_EXTRA_TYPES
) -> Dict[str, CloudIdentity]:
    """The identity of each managed resource in a JSON state document, by address.

    Only a resource's address, mode, type and the attributes in ``ID_ATTRIBUTES``
    are looked at. A document that is not a state, or nests or holds more than the
    bounds allow, raises ``ValueError``."""
    if not is_json_object(document):
        raise ValueError("the state is not a JSON object")
    values: object = document.get("values")
    if values is None:
        # A state with no resources has no values.
        return {}
    root: object = values.get("root_module") if is_json_object(values) else None
    if not is_json_object(root):
        raise ValueError("the state holds no root module")
    found: Dict[str, CloudIdentity] = {}
    seen = 0
    pending: List[Tuple[Mapping[str, Any], int]] = [(root, 0)]
    while pending:
        module, depth = pending.pop()
        if depth > MAX_MODULE_DEPTH:
            raise ValueError(f"the state nests modules deeper than {MAX_MODULE_DEPTH}")
        resources: object = module.get("resources")
        for resource in resources if is_json_array(resources) else ():
            seen += 1
            if seen > MAX_STATE_RESOURCES:
                raise ValueError(f"the state holds more than {MAX_STATE_RESOURCES} resources")
            identity = _identity(resource, extra_types) if is_json_object(resource) else None
            if identity is not None:
                found.setdefault(identity[0], identity[1])
        children: object = module.get("child_modules")
        for child in children if is_json_array(children) else ():
            if is_json_object(child):
                pending.append((child, depth + 1))
    return found


def identity_of(address: str, identities: Mapping[str, CloudIdentity]) -> Optional[CloudIdentity]:
    """The identity of the resource the listing names ``address``: its own, or, for
    a resource listed once and made many times, every instance's IDs."""
    wanted = listed_address(address)
    instances = [
        identity
        for instance, identity in sorted(identities.items())
        if listed_address(instance) == wanted
    ] or [
        identity
        for instance, identity in sorted(identities.items())
        if base_address(listed_address(instance)) == wanted
    ]
    if not instances:
        return None
    ids = dict.fromkeys(value for identity in instances for value in identity.ids)
    return CloudIdentity(instances[0].provider, tuple(ids)[:MAX_NODE_IDS])


class TerraformStateReader:
    """Reads the identities in a workspace's current state through ``session``, the
    source's own session, which sends its token to ``base_url`` only."""

    def __init__(
        self,
        session: Any,
        base_url: str,
        log: logging.Logger,
        extra_types: Mapping[str, str] = NO_EXTRA_TYPES,
    ) -> None:
        self._extra_types = extra_types
        self._session = session
        self._base_url = base_url.rstrip("/")
        self._host = (urlsplit(self._base_url).hostname or "").lower()
        self._log = log

    def _request(self, url: str, what: str, with_token: bool) -> Any:
        """The answer to a GET that follows no redirect. The sync's session refuses a
        redirect by raising; the refused answer is returned, for its ``Location``."""
        # A header set to None is left out of the request: the token goes to the
        # source's own host and nowhere else.
        headers = None if with_token else {"Authorization": None}
        try:
            return self._session.get(
                url, headers=headers, timeout=HTTP_TIMEOUT, allow_redirects=False
            )
        except requests.TooManyRedirects as e:
            if e.response is not None:
                return e.response
            raise APIError(f"TerraformCloud {what} failed: a redirect with no answer.") from e
        except requests.RequestException as e:
            self._log.error("TerraformCloud %s failed: %s", what, sanitize_for_log(e))
            raise APIError(f"TerraformCloud {what} failed: {sanitize_for_log(e)}") from e

    def _checked(self, url: object, what: str) -> str:
        if not isinstance(url, str) or not url:
            raise APIError(f"TerraformCloud {what} names no address.")
        try:
            return validate_url(url, what)
        except ConfigurationError as e:
            raise APIError(f"TerraformCloud {what} is not an address the sync may call.") from e

    def _download_url(self, workspace_id: str) -> Optional[str]:
        """Where the workspace's current state is downloaded as JSON; None when it
        has no state, or one written before JSON states were kept."""
        segment = quote_path_segment(workspace_id, "TerraformWorkspace id")
        what = "current state version"
        response = self._request(
            f"{self._base_url}/api/v2/workspaces/{segment}/current-state-version", what, True
        )
        if response.status_code == 404:
            return None
        if response.status_code != 200:
            raise APIError(f"TerraformCloud {what} failed: status {response.status_code}.")
        try:
            payload: object = response.json()
        except ValueError as e:
            raise APIError(f"TerraformCloud returned a malformed {what}.") from e
        data: object = payload.get("data") if is_json_object(payload) else None
        attributes: object = data.get("attributes") if is_json_object(data) else None
        if not is_json_object(attributes):
            raise APIError(f"TerraformCloud returned a malformed {what}.")
        url: object = attributes.get("hosted-json-state-download-url")
        if url is None:
            return None
        checked = self._checked(url, "state download")
        if (urlsplit(checked).hostname or "").lower() != self._host:
            # The token is sent with this request, so only to the source's host.
            raise APIError("TerraformCloud names a state download on another host.")
        return checked

    def _document(self, url: str) -> object:
        response = self._request(url, "state download", True)
        if response.status_code in _REDIRECTS:
            location = self._checked(response.headers.get("Location"), "state archive")
            response = self._request(location, "state archive download", False)
        if response.status_code != 200:
            raise APIError(f"TerraformCloud state download failed: status {response.status_code}.")
        body: bytes = response.content
        if len(body) > MAX_STATE_BYTES:
            raise APIError(f"A TerraformCloud state is larger than {MAX_STATE_BYTES} bytes.")
        try:
            return json.loads(body)
        except ValueError as e:
            raise APIError("TerraformCloud returned a state that is not JSON.") from e

    def identities(self, workspace_id: str) -> Optional[Dict[str, CloudIdentity]]:
        """The identities in the workspace's current state; None when it has none to
        read. Anything else that stops the read fails the source."""
        url = self._download_url(workspace_id)
        if url is None:
            return None
        try:
            return cloud_identities(self._document(url), self._extra_types)
        except ValueError as e:
            raise APIError(f"TerraformCloud returned a malformed state: {e}.") from e


def stamp_cloud_identities(
    nodes: Sequence[ResourceNode], reader: TerraformStateReader, log: logging.Logger
) -> None:
    """Stamps each workspace of ``nodes`` with whether its state was read, and each
    of its resources that is a cloud resource with its provider and IDs."""
    resources: Dict[str, List[ResourceNode]] = {}
    for node in nodes:
        if node.resource_type == RESOURCE_TYPE and node.parent_id is not None:
            resources.setdefault(node.parent_id, []).append(node)
    read = stamped = 0
    for workspace in nodes:
        if workspace.resource_type != WORKSPACE_TYPE:
            continue
        workspace_id: object = workspace.extra_fields.get(WORKSPACE_ID_FIELD)
        if not isinstance(workspace_id, str) or not workspace_id:
            raise APIError("A TerraformCloud workspace was read without its ID.")
        identities = reader.identities(workspace_id)
        workspace.extra_fields[STATE_READ_FIELD] = identities is not None
        if identities is None:
            continue
        read += 1
        for resource in resources.get(workspace.id, ()):
            address: object = resource.extra_fields.get(ADDRESS_FIELD)
            identity = identity_of(address, identities) if isinstance(address, str) else None
            if identity is None:
                continue
            resource.extra_fields[CLOUD_PROVIDER_FIELD] = identity.provider
            resource.extra_fields[CLOUD_RESOURCE_IDS_FIELD] = list(identity.ids)
            stamped += 1
    log.info(
        "TerraformCloud: read the state of %d workspaces; %d resources name a cloud resource.",
        read,
        stamped,
    )
