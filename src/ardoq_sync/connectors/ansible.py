import logging
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin

import requests

from ardoq_sync.architecture.yaml_loader import StrictYamlError, load_yaml_document
from ardoq_sync.config import Config
from ardoq_sync.connectors import active_placement
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.estate_reads import PlacementReads
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.dog_tag import normalize_tags, stamp_dog_tag_fields
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.flag_keys import FF_CONNECTOR_ANSIBLE
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.security import (
    REDACTED,
    create_session_with_retries,
    is_same_host,
    redact_sensitive_fields,
    sanitize_for_log,
)
from ardoq_sync.utils.text import words_within

HTTP_TIMEOUT_LONG = 30
# Bounds the follow-the-`next`-link loop against a server that cycles pages.
MAX_PAGES = 1000
# AWX lists 25 records a page unless asked; 200 is its own maximum.
AWX_PAGE_SIZE = 200
# Bounds the name of an inventory, which the server supplies.
MAX_INVENTORY_NAME = 256

DEPTH_INVENTORY = 0
DEPTH_GROUP = 1
DEPTH_HOST = 2
# AWX answers these when the token may not read an endpoint.
_DENIED_STATUSES = frozenset({401, 403})
# A host's variables are text in AWX; longer text is not read.
MAX_VARIABLES_BYTES = 64 * 1024


def host_variables(raw: object) -> Dict[str, Any]:
    """A host's AWX variables as a mapping. AWX keeps them as JSON or YAML text; text
    that is not a mapping, that the strict loader refuses or that is too long gives
    none, and the host is kept without them."""
    if is_json_object(raw):
        return raw
    if (
        not isinstance(raw, str)
        or not raw.strip()
        or len(raw.encode("utf-8")) > MAX_VARIABLES_BYTES
    ):
        return {}
    try:
        document: object = load_yaml_document(raw)
    except StrictYamlError:
        return {}
    return document if is_json_object(document) else {}


MAX_SERIAL_LENGTH = 200


def host_fields(host: Dict[str, Any], host_id: str, placement: bool = False) -> Dict[str, Any]:
    """A host's extra fields: its ID, the address Ansible connects to and its FQDN
    when its variables or name give them, its hardware's serial number, its tags,
    and its dog-tag; with ``placement``, whether it is serving and where (ADR 0033)."""
    variables = host_variables(host.get("variables"))
    extra: Dict[str, Any] = {"host_id": host_id}
    name = host.get("name")
    address = variables.get("ansible_host")
    if isinstance(address, str) and address.strip():
        extra["ansible_host"] = address.strip()
    fqdn = variables.get("ansible_fqdn")
    if isinstance(fqdn, str) and fqdn.strip():
        extra["fqdn"] = fqdn.strip()
    elif isinstance(name, str) and "." in name:
        extra["fqdn"] = name
    # The hardware's serial number, where the host's facts were kept as variables:
    # a key a ServiceNow configuration item of the same machine shares (ADR 0032).
    serial = variables.get("ansible_product_serial")
    if isinstance(serial, str) and serial.strip():
        extra["serial_number"] = serial.strip()[:MAX_SERIAL_LENGTH]
    tags = normalize_tags(variables.get("tags"))
    if tags:
        extra["tags"] = tags
    stamp_dog_tag_fields(extra, variables, tags)
    if placement:
        extra.update(
            active_placement.ansible(host, variables, extra.get("fqdn"), extra.get("serial_number"))
        )
    return extra


class AWXAccessDenied(APIError):
    """AWX refused the token for an endpoint."""


def _inventory_line(record: Dict[str, Any]) -> str:
    """The name AWX gives a record's inventory in ``summary_fields``, as one
    line, or nothing; ``inventory`` itself is the inventory's number."""
    summary = record.get("summary_fields")
    inventory = summary.get("inventory") if is_json_object(summary) else None
    name = inventory.get("name") if is_json_object(inventory) else None
    return " ".join(name.split()) if isinstance(name, str) else ""


def inventory_name(record: Dict[str, Any]) -> str:
    """The name of a record's inventory, bounded: one longer than the bound
    ends between two words, never inside one (ADR 0068), and is nothing when
    its first word is longer. The group is then named by the inventory's
    number, as one AWX gave no name."""
    return words_within(_inventory_line(record), MAX_INVENTORY_NAME)


def inventory_name_cut_inside_a_word(record: Dict[str, Any]) -> str:
    """What releases before ADR 0068 named the same inventory: cut at the
    bound, whatever stood there. Only to find the component such a release
    pushed and rename it in place; nothing is written with it."""
    return _inventory_line(record)[:MAX_INVENTORY_NAME]


class AnsibleConnector(PlacementReads):
    """Connector for Ansible AWX inventory via its REST API."""

    def __init__(
        self,
        session: requests.Session,
        base_url: str,
        flags: Any = None,
        settings: Optional[EngineSettings] = None,
    ) -> None:
        super().__init__(source_name="Ansible", flags=flags, session=session, settings=settings)
        self.base_url = base_url.rstrip("/")

    @classmethod
    def create(
        cls, flags: Any, session: Optional[Any] = None, settings: Optional[EngineSettings] = None
    ) -> Optional["SourceConnector"]:
        active = settings or Config.current()
        if not flags.is_enabled(FF_CONNECTOR_ANSIBLE, default=False):
            return None
        if not active.ansible_awx_url or not active.ansible_ardoq_workspace_id:
            return None
        if not active.ansible_awx_token:
            logging.getLogger(f"{__name__}.AnsibleConnector").error(
                "ANSIBLE_AWX_TOKEN is not configured - the Ansible connector is off."
            )
            return None
        http_session = session or create_session_with_retries()
        http_session.headers.update(
            {
                "Authorization": f"Bearer {active.ansible_awx_token}",
                "Content-Type": "application/json",
            }
        )
        return cls(http_session, active.ansible_awx_url, flags=flags, settings=settings)

    def get_ardoq_workspace_id(self) -> str:
        # Never empty: create() builds no connector without it.
        return self.settings.ansible_ardoq_workspace_id or ""

    def _resolve_next_url(self, next_link: Any) -> Optional[str]:
        """
        Resolves AWX's paginated `next` link against the configured base URL.

        The link is server-controlled, so one to another host, or to this host over
        plain http, is rejected rather than followed with the token.
        """
        if not next_link or not isinstance(next_link, str):
            return None
        resolved = urljoin(f"{self.base_url}/", next_link)
        if not is_same_host(self.base_url, resolved):
            self._log.error("Refusing to follow AWX pagination link to a different host.")
            return None
        return resolved

    def _fetch_all(self, path: str, label: str) -> List[Dict[str, Any]]:
        """Every page of an AWX list. A page that cannot be read, a ``next`` link to
        another host or more than MAX_PAGES pages raises: the pages read are not the
        whole list, and syncing them would read the rest as deleted."""
        url: Optional[str] = f"{self.base_url}{path}"
        records: List[Dict[str, Any]] = []

        for _ in range(MAX_PAGES):
            if not url:
                break
            self._log.debug("Fetching AWX %s page.", label)
            try:
                response = self.session.get(url, timeout=HTTP_TIMEOUT_LONG)
                if response.status_code in _DENIED_STATUSES:
                    raise AWXAccessDenied(
                        f"Ansible Fetch Failed: AWX refused the token for {label} "
                        f"(status {response.status_code})."
                    )
                response.raise_for_status()
                data: object = response.json()
            except requests.RequestException as e:
                self._log.error("Ansible %s fetch failed: %s", label, sanitize_for_log(e))
                raise APIError(f"Ansible Fetch Failed: {sanitize_for_log(e)}") from e
            except ValueError as e:
                raise APIError(
                    f"AWX returned a malformed {label} response: {sanitize_for_log(e)}"
                ) from e

            results = data.get("results") if is_json_object(data) else None
            if not is_json_object(data) or not is_json_array(results):
                raise APIError(f"AWX returned a malformed {label} page.")
            records.extend(row for row in results if is_json_object(row))
            next_link = data.get("next")
            url = self._resolve_next_url(next_link)
            if next_link and url is None:
                raise APIError(f"Ansible Fetch Failed: the {label} list links to another host.")
        else:
            if url:
                raise APIError(f"Ansible Fetch Failed: more than {MAX_PAGES} pages of {label}.")

        self._log.info("Fetched %d Ansible %s.", len(records), label)
        return records

    def fetch_data(self) -> List[Dict[str, Any]]:
        hosts = self._fetch_all(f"/api/v2/hosts/?page_size={AWX_PAGE_SIZE}", "hosts")
        sanitized: List[Dict[str, Any]] = []
        for host in hosts:
            copy = dict(host)
            raw_vars = copy.get("variables")
            if raw_vars is not None:
                parsed = host_variables(raw_vars)
                if parsed:
                    copy["variables"] = redact_sensitive_fields(parsed)
                elif isinstance(raw_vars, str) and raw_vars.strip():
                    copy["variables"] = REDACTED
                else:
                    copy["variables"] = {}
            sanitized.append(redact_sensitive_fields(copy))
        return sanitized

    def fetch_job_templates(self) -> List[Dict[str, Any]]:
        """Job templates, or none if AWX refuses the token for them, so hosts still
        sync. Any other failure fails the source, as a host list would."""
        try:
            return self._fetch_all(
                f"/api/v2/job_templates/?page_size={AWX_PAGE_SIZE}", "job templates"
            )
        except AWXAccessDenied as e:
            self._log.warning("Continuing without AWX job templates: %s", sanitize_for_log(e))
            return []

    def fetch_resource_tree(self) -> List[ResourceNode]:
        return self.resource_tree_from(self.fetch_data())

    def resource_tree_from(self, data: List[Dict[str, Any]]) -> List[ResourceNode]:
        """Builds an AWX inventory -> inventory group -> host and job template tree from
        the hosts already read; job templates are a separate endpoint, read here."""
        self._state(former_names={})
        templates = self.fetch_job_templates()
        if not data and not templates:
            return []
        placement = self.placement_on()

        root_id = "ansible-awx-inventory"
        nodes: List[ResourceNode] = [
            ResourceNode(
                id=root_id,
                name="Ansible AWX Inventory",
                depth=DEPTH_INVENTORY,
                source=self.source_name,
                description="Root Ansible inventory",
                resource_type="AWXInventory",
            )
        ]
        seen_groups: Dict[str, str] = {}
        # By node ID, the name a release that cut inside a word gave an
        # inventory whose name differs now (ADR 0068).
        former: Dict[str, str] = {}

        def group_for(record: Dict[str, Any]) -> str:
            inventory = str(record.get("inventory") or "ungrouped")
            if inventory not in seen_groups:
                group_id = f"{root_id}#{inventory}"
                seen_groups[inventory] = group_id
                by_number = f"Inventory Group {inventory}"
                shown = inventory_name(record) or by_number
                before = inventory_name_cut_inside_a_word(record) or by_number
                if before != shown:
                    former[group_id] = before
                nodes.append(
                    ResourceNode(
                        id=group_id,
                        name=shown,
                        depth=DEPTH_GROUP,
                        source=self.source_name,
                        parent_id=root_id,
                        description=f"Ansible inventory group: {inventory}",
                        resource_type="AWXGroup",
                    )
                )
            return inventory

        skipped = 0
        for host in data:
            raw_id = host.get("id")
            if raw_id is None or isinstance(raw_id, bool) or str(raw_id) == "":
                skipped += 1
                continue
            inventory = group_for(host)

            host_id = str(raw_id)
            nodes.append(
                ResourceNode(
                    id=f"{root_id}#{inventory}#{host_id}",
                    name=host.get("name") or f"Host-{host_id}",
                    depth=DEPTH_HOST,
                    source=self.source_name,
                    parent_id=seen_groups[inventory],
                    description=host.get("description") or "Ansible managed host",
                    resource_type="AWXHost",
                    extra_fields=host_fields(host, host_id, placement),
                )
            )

        for template in templates:
            template_id = template.get("id")
            if not template_id:
                continue
            # Templates without an inventory prompt for one at launch.
            inventory = group_for(template)
            nodes.append(
                ResourceNode(
                    # The "template-" prefix keeps these apart from host IDs.
                    id=f"{root_id}#{inventory}#template-{template_id}",
                    name=template.get("name") or f"Job Template {template_id}",
                    depth=DEPTH_HOST,
                    source=self.source_name,
                    parent_id=seen_groups[inventory],
                    description=template.get("description") or "Ansible job template",
                    resource_type="AWXJobTemplate",
                    extra_fields={
                        "template_id": str(template_id),
                        "playbook": str(template.get("playbook") or ""),
                    },
                )
            )

        if skipped:
            self._log.warning("Skipped %d AWX hosts without an ID.", skipped)
        self._state(former_names=former)
        self._log.info("Built resource tree: %d nodes (%d groups).", len(nodes), len(seen_groups))
        return nodes
