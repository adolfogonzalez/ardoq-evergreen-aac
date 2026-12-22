"""What Azure Migrate's appliance discovered of a VMware estate, read from Azure
Resource Manager as the process's own Azure identity (ADR 0064).

Every request is a ``GET`` of the ``Microsoft.OffAzure`` resource provider at
its stable version: the VMware sites of a subscription or one resource group,
each site's machines, vCenters and hosts, and, under the master sites, the SQL
Server instances and databases and the IIS and Tomcat web applications. Nothing
is posted, so no export, no refresh and no dependency map is asked for, and the
run-as accounts of a site are never listed.

The sites, their machines and their vCenters are the inventory: they come back
whole or the read fails, and the caller decides what a failure costs. A
machine's vCenter is part of what names it and all it stands in, so a reading
without the vCenters would give the estate other names. Everything else
enriches a machine: a listing that is refused or cannot be read is logged once
and reported as not read, which is not the same as empty.

A listing's next page is read only within the subscription that was asked, and
within the resource group when one is configured: Resource Manager serves every
subscription from one host, and the identity's token would read another's.

Of a site only its name and ID are kept. The appliance's service principal, its
certificate and its key vault, which a site's properties hold, are not read
from the answer.
"""

import logging
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Mapping, Optional, Set, Tuple

from ardoq_sync.connectors.entra_graph import PagedReader
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.security import sanitize_for_log

SOURCE = "AzureMigrate"
ARM_BASE_URL = "https://management.azure.com"
# The newest version of Microsoft.OffAzure that is not a preview.
API_VERSION = "2023-06-06"
PROVIDER = "Microsoft.OffAzure"
IIS = "IIS"
TOMCAT = "Tomcat"
# A machine whose listing did not carry its software is asked for it alone, one
# request each, up to this many in a run.
MAX_SOFTWARE_READS = 2000

_SUBSCRIPTION = re.compile(r"^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")
_RESOURCE_GROUP = re.compile(r"^[-\w()][-\w.()]{0,89}$", re.ASCII)
# An ID of this provider, as it is joined to the host: segments of letters,
# digits, ".", "_", "-" and "()" only, none beginning with a dot, so it names
# no query, fragment or parent.
_RESOURCE_ID = re.compile(
    r"^/subscriptions/[0-9a-f-]{36}/resourcegroups/[-\w()][-\w.()]{0,89}"
    r"/providers/microsoft\.offazure(/[a-z]+/[-\w][-\w.]{0,259})+$",
    re.ASCII | re.IGNORECASE,
)

_CONTROL = re.compile(r"[\x00-\x1f\x7f]+")
# Why ``words_of`` leaves a value out: it cuts one only between two words.
LONGER_THAN_A_WORD = "each begins with a word longer than such a value is kept, and no word is cut"

if TYPE_CHECKING:
    from ardoq_sync.connectors.azure_migrate_dependencies import (
        DependencyExporter,
        SiteDependencies,
    )

Resource = Dict[str, Any]


def properties_of(resource: Mapping[str, Any]) -> Mapping[str, Any]:
    """A resource's ``properties``, or nothing when it has none."""
    found: object = resource.get("properties")
    return found if is_json_object(found) else {}


def words_of(value: object, limit: int) -> str:
    """``value`` as one line of text of at most ``limit`` characters. A longer
    one is cut between two words, never inside one, and is nothing when its
    first word is longer: masking replaces a host name or an address only
    whole, so a part of one must never be written."""
    if not isinstance(value, str):
        return ""
    text = _CONTROL.sub(" ", value).strip()
    if len(text) <= limit:
        return text
    head = text[: limit + 1]
    return head.rsplit(" ", 1)[0].rstrip() if " " in head else ""


def is_said(value: object) -> bool:
    """Whether ``value`` is text with something in it beside controls and spaces."""
    return isinstance(value, str) and bool(_CONTROL.sub(" ", value).strip())


class LeftOut:
    """How many values of each kind a run left out whole, as none could be
    written whole, and why. Logged once a run, each kind with its count and
    its reason; a value itself never is, nor kept here."""

    def __init__(self) -> None:
        self.counts: Dict[str, int] = {}
        self._why: Dict[str, str] = {}
        # The values counted once whoever names them, each by a key that is
        # not the value.
        self._seen: Set[Tuple[str, str]] = set()

    def add(self, kind: str, why: str, count: int = 1, key: Optional[str] = None) -> None:
        """Counts ``count`` values of ``kind`` left out for the reason ``why``;
        with ``key``, one that names the value but is not it, the value is
        counted once a run however many times it is met."""
        if count <= 0:
            return
        if key is not None:
            if (kind, key) in self._seen:
                return
            self._seen.add((kind, key))
        self._why.setdefault(kind, why)
        self.counts[kind] = self.counts.get(kind, 0) + count

    def words(self, kind: str, value: object, limit: int) -> str:
        """``words_of(value, limit)``, counting a value it leaves out whole."""
        kept = words_of(value, limit)
        if not kept and is_said(value):
            self.add(kind, LONGER_THAN_A_WORD)
        return kept

    def log(self, log: logging.Logger) -> None:
        for kind, count in sorted(self.counts.items()):
            log.warning(
                "Azure Migrate: %d %s value(s) were left out whole: %s.",
                count,
                kind,
                self._why[kind],
            )


def arm_key(value: object) -> str:
    """An Azure resource ID as a key: Resource Manager's IDs differ in case
    between the listings that name one resource."""
    return value.strip().lower() if isinstance(value, str) else ""


@dataclass
class Discovery:
    """One reading of Azure Migrate. A listing that could not be read is None."""

    machines: List[Resource] = field(default_factory=list[Resource])
    # Each vCenter's properties by the key of its ID.
    vcenters: Dict[str, Mapping[str, Any]] = field(default_factory=dict[str, Mapping[str, Any]])
    # Each datastore a host reports, with the key of its vCenter's ID.
    datastores: List[Tuple[str, Mapping[str, Any]]] = field(
        default_factory=list[Tuple[str, Mapping[str, Any]]]
    )
    # Whether every site's hosts, which name the datastores, were listed.
    hosts_read: bool = True
    sql_servers: Optional[List[Resource]] = None
    sql_databases: Optional[List[Resource]] = None
    # Each web application with the kind of server it runs on.
    web_apps: Optional[List[Tuple[str, Resource]]] = None
    # A machine's applications and roles, by the key of its ID, where the
    # machine's own listing did not carry them.
    software: Dict[str, Mapping[str, Any]] = field(default_factory=dict[str, Mapping[str, Any]])
    # Each site's dependencies between servers by the key of the site's ID, None
    # for a site whose export was not read; None altogether when they were not
    # asked for, which needs a flag and a permission of its own.
    dependencies: Optional[Dict[str, Optional["SiteDependencies"]]] = None


class AzureMigrateReader:
    """Reads the discovery of the Azure Migrate projects of one subscription, or
    of one resource group of it."""

    def __init__(
        self,
        arm: PagedReader,
        subscription_id: str,
        resource_group: Optional[str] = None,
        on_close: Optional[Callable[[], None]] = None,
    ) -> None:
        if not _SUBSCRIPTION.fullmatch(subscription_id):
            raise ValueError("AZURE_MIGRATE_SUBSCRIPTION_ID is not a subscription ID.")
        if resource_group and not _RESOURCE_GROUP.fullmatch(resource_group):
            raise ValueError("AZURE_MIGRATE_RESOURCE_GROUP is not a resource group name.")
        self._log = logging.getLogger(f"{__name__}.AzureMigrateReader")
        self._arm = arm
        self._subscription = f"/subscriptions/{subscription_id.lower()}"
        scope = f"/resourceGroups/{resource_group}" if resource_group else ""
        self._scope = f"{self._subscription}{scope}/providers/{PROVIDER}"
        # What every resource read and every next page must be under.
        self._within = f"{self._subscription}{scope}/".lower()
        arm.keep_next_pages_within(self._within)
        self._on_close = on_close
        # The one collaborator that does more than read; None unless its own
        # flag is on.
        self._dependencies: Optional["DependencyExporter"] = None
        self._params = {"api-version": API_VERSION}

    def export_dependencies_with(self, exporter: "DependencyExporter") -> None:
        """Has each site's dependencies between servers exported and read as
        well. Exporting is an action on the site, not a read of it."""
        self._dependencies = exporter

    @property
    def exports_dependencies(self) -> bool:
        return self._dependencies is not None

    def close(self) -> None:
        """Releases the credential the reader was built with."""
        try:
            if self._dependencies is not None:
                self._dependencies.close()
        finally:
            if self._on_close is not None:
                self._on_close()

    # --- Listings ----------------------------------------------------------

    def _child(self, resource: Mapping[str, Any], listing: str) -> Optional[str]:
        """The path of ``listing`` under ``resource``, or None when the resource's
        ID is not one of this provider in the subscription that was asked, or
        in the resource group when one is configured."""
        found: object = resource.get("id")
        if (
            not isinstance(found, str)
            or not _RESOURCE_ID.fullmatch(found)
            or not found.lower().startswith(self._within)
        ):
            # Not the ID: it holds a subscription ID, the one read or another's.
            self._log.warning(
                "Azure Migrate named a resource that is not one of its own in the "
                "subscription read; what is listed under it is not read."
            )
            return None
        return f"{found}/{listing}"

    def _required(self, path: str, what: str) -> List[Resource]:
        return self._arm.listing(path, what, self._params)

    def _optional(self, path: Optional[str], what: str) -> Optional[List[Resource]]:
        """The listing, or None when it was refused or could not be read."""
        if path is None:
            return None
        try:
            return self._arm.optional_listing(path, what, self._params)
        except APIError as e:
            self._log.warning(
                "Azure Migrate %s were not read: %s", sanitize_for_log(what), sanitize_for_log(e)
            )
            return None

    def _under(self, parents: List[Resource], listing: str, what: str) -> Optional[List[Resource]]:
        """``listing`` under each of ``parents``, or None when any was not read:
        part of a listing is not the listing."""
        found: List[Resource] = []
        for parent in parents:
            rows = self._optional(self._child(parent, listing), what)
            if rows is None:
                return None
            found.extend(rows)
        return found

    # --- The reading -------------------------------------------------------

    def read(self) -> Discovery:
        """The discovery of every VMware site in scope. Raises APIError when the
        sites, or a site's machines or vCenters, cannot be read whole."""
        discovery = Discovery()
        sites = self._required(f"{self._scope}/vmwareSites", "VMware sites")
        for site in sites:
            machines, vcenters = self._child(site, "machines"), self._child(site, "vcenters")
            if machines is None or vcenters is None:
                raise APIError("AzureMigrate named a VMware site that cannot be read.")
            discovery.machines.extend(self._required(machines, "discovered machines"))
            # Required as the machines are: a vCenter's instance UUID keys the
            # tree of its machines, and a run without it would key them anew.
            for vcenter in self._required(vcenters, "vCenters"):
                discovery.vcenters[arm_key(vcenter.get("id"))] = properties_of(vcenter)
            hosts = self._optional(self._child(site, "hosts"), "hosts")
            if hosts is None:
                discovery.hosts_read = False
            for host in hosts or []:
                self._keep_datastores(discovery, properties_of(host))
        self._read_workloads(discovery)
        self._read_software(discovery)
        if self._dependencies is not None:
            discovery.dependencies = {
                arm_key(site.get("id")): self._dependencies.export(str(site.get("id")))
                for site in sites
            }
        self._log.info(
            "Read %d machines of %d Azure Migrate VMware sites.",
            len(discovery.machines),
            len(sites),
        )
        return discovery

    @staticmethod
    def _keep_datastores(discovery: Discovery, host: Mapping[str, Any]) -> None:
        stores: object = host.get("datastores")
        if not is_json_array(stores):
            return
        vcenter = arm_key(host.get("vcenterId"))
        discovery.datastores.extend((vcenter, store) for store in stores if is_json_object(store))

    def _read_workloads(self, discovery: Discovery) -> None:
        """The SQL Server instances and databases and the web applications of
        every master site in scope; each stays None when it was not read."""
        masters = self._optional(f"{self._scope}/masterSites", "master sites")
        if masters is None:
            return
        sql_sites = self._under(masters, "sqlSites", "SQL sites")
        if sql_sites is not None:
            discovery.sql_servers = self._under(sql_sites, "sqlServers", "SQL Server instances")
            discovery.sql_databases = self._under(sql_sites, "sqlDatabases", "SQL databases")
        web_sites = self._under(masters, "webAppSites", "web application sites")
        if web_sites is None:
            return
        iis = self._under(web_sites, "iisWebApplications", "IIS web applications")
        tomcat = self._under(web_sites, "tomcatWebApplications", "Tomcat web applications")
        if iis is not None and tomcat is not None:
            discovery.web_apps = [(IIS, app) for app in iis] + [(TOMCAT, app) for app in tomcat]

    def _read_software(self, discovery: Discovery) -> None:
        """Asks for the software of each machine that says it has some and whose
        listing did not carry it. The first that cannot be read ends the asking."""
        asked = 0
        for machine in discovery.machines:
            held = properties_of(machine)
            count: object = held.get("numberOfApplications")
            if is_json_object(held.get("appsAndRoles")) or not isinstance(count, int) or count < 1:
                continue
            if asked >= MAX_SOFTWARE_READS:
                self._log.warning(
                    "Azure Migrate software was asked of %d machines; the rest say "
                    "only how many applications they hold.",
                    MAX_SOFTWARE_READS,
                )
                return
            asked += 1
            rows = self._optional(self._child(machine, "softwareinventories"), "software")
            if rows is None:
                return
            for row in rows:
                roles: object = properties_of(row).get("appsAndRoles")
                if is_json_object(roles):
                    discovery.software[arm_key(machine.get("id"))] = roles
