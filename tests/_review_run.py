"""One offline run of the sync for the review (ADR 0071): the real engine, the
Ardoq stand-in and the curated model on DuckDB.

``run_review`` builds a ``SyncManager`` through its own constructor and runs
it once. The run reads the sources of ``_review_sources``, pushes each tree to
the stateful Ardoq stand-in of ``_fake_ardoq`` through the real client, hands
its records to the canonical model's five tasks, and those build the Gold
views on the DuckDB model of a SQL warehouse in ``_fakewarehouse``.

Four things are put in place of what a deployment configures, and nothing
else of the engine is replaced:

- connector discovery, which reads credentials, answers the connectors of
  ``_review_sources``;
- the Ardoq client is handed a session whose only transport is the stand-in;
- the canonical model's warehouse is the DuckDB model, and its volume is held
  in memory;
- the two request classes of the Azure SDK, which the test environment does
  not install, are stood in for.

Every way to reach a network is refused while the run lasts, and an attempt
fails the run even where the code that made it caught the refusal
(``NetworkGuard`` of ``_calm_support``).

``run_review(publish_target="none")`` is the same run for a deployment that
publishes to no Ardoq environment (ADR 0072): its settings name no Ardoq
address and no token, and its workspaces are the names such a deployment is
given. The stand-in is still there, and so is the seam that builds the client,
so a request the run sent or a client it built would be seen
(``ReviewRun.requests``, ``ReviewRun.clients_built``).

Ardoq is a stand-in here. It encodes what the platform assumes of Ardoq and
confirms none of it, so a run says nothing about a live tenant; what it does
give is every request the engine sent, byte for byte (``ReviewRun.requests``).
"""

import contextlib
import dataclasses
import hashlib
import shutil
import tempfile
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple, cast
from unittest.mock import patch

import _review_sources as sources
import requests
from _calm_support import NetworkGuard
from _fake_ardoq import BASE_URL, FakeArdoq, FakeArdoqAdapter
from _fakewarehouse import StatefulWarehouse
from _fakewarehouse_state import FakeVolume, Row
from _testsupport import FakeFlags

from ardoq_sync.architecture.ardoq_blueprint import requirement_for
from ardoq_sync.canonical.layout import CanonicalSchemas
from ardoq_sync.canonical.orchestrator import canonical_orchestrator
from ardoq_sync.canonical.settings import CanonicalSettings
from ardoq_sync.canonical.statements import quoted
from ardoq_sync.canonical.survivorship import SurvivorshipPlan
from ardoq_sync.config import Config
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.publish_target import (
    NOT_UPDATED,
    TARGET_ARDOQ,
    TARGET_NONE,
    unpublished_workspace,
)
from ardoq_sync.registries import RegistryManager
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.sync.manager import SyncManager
from ardoq_sync.sync.multi_client import ArdoqMultiClient
from ardoq_sync.utils.flag_keys import FF_FEATURE_CANONICAL_DATA_MODEL

CATALOG = "arch"
# The flags of the run: the canonical data model, and every other flag as a
# deployment that switched nothing on has it.
FLAGS_ON: Tuple[str, ...] = (FF_FEATURE_CANONICAL_DATA_MODEL,)
# Each source's workspace in the stand-in, by the role the blueprint gives it.
WORKSPACE_ROLES: Tuple[str, ...] = (
    "architecture",
    "servicenow",
    "azure",
    "collibra",
    "github",
    "kubernetes",
)
# What the stand-in is told in place of an API token: it checks that a request
# carries one and never which.
NO_TOKEN = "stand-in"  # noqa: S105 - not a credential
STAND_IN_NOTICE = (
    "Ardoq was a stand-in: these answers are proven on the curated data alone, "
    "and nothing here is confirmed against a live Ardoq tenant."
)
# What the review says in its place where the run publishes to no Ardoq.
NOT_PUBLISHED_NOTICE = f"{NOT_UPDATED}. These answers are proven on the curated data alone."

Request = Tuple[str, str, bytes]


class NetworkUsed(AssertionError):
    """Something in the run tried to reach a network, whether or not the code
    that tried caught the refusal."""


class _RecordingAdapter(FakeArdoqAdapter):
    """The stand-in's transport, keeping each request as it was sent."""

    def __init__(self, server: FakeArdoq, kept: List[Request]) -> None:
        super().__init__(server)
        self._kept = kept

    def send(self, request: requests.PreparedRequest, *args: Any, **kwargs: Any) -> Any:
        body = request.body or b""
        sent = body if isinstance(body, bytes) else str(body).encode("utf-8")
        self._kept.append((str(request.method), str(request.url), sent))
        return super().send(request, *args, **kwargs)


class _Volume(FakeVolume):
    """The canonical model's volume in memory, with the evidence it was handed."""

    def __init__(self) -> None:
        super().__init__()
        self.evidence: List[Tuple[str, str, Dict[str, Any]]] = []

    def write_evidence(
        self,
        category: str,
        source: str,
        content: Dict[str, Any],
        signing_key: Optional[str] = None,
    ) -> str:
        self.evidence.append((category, source, content))
        return f"{self.dbfs_base_path}/evidence/{category}/{len(self.evidence)}.json"


@dataclasses.dataclass
class ReviewRun:
    """What one run left: the stand-in, every request it was sent, and the
    curated model."""

    server: FakeArdoq
    workspaces: Mapping[str, str]
    requests: Sequence[Request]
    warehouse: StatefulWarehouse
    schemas: CanonicalSchemas
    failed: Sequence[str]
    publish_target: str = TARGET_ARDOQ
    # How many times the run built an Ardoq client.
    clients_built: int = 0
    # The evidence the canonical model was handed: category, source, content.
    evidence: Sequence[Tuple[str, str, Dict[str, Any]]] = ()

    @property
    def notice(self) -> str:
        """What the review says of Ardoq for this run."""
        return NOT_PUBLISHED_NOTICE if self.publish_target == TARGET_NONE else STAND_IN_NOTICE

    def gold_views(self) -> List[str]:
        """The names of the Gold views the run built, in the order it built them."""
        prefix = quoted(CATALOG, self.schemas.gold, "x")[: -len("`x`")]
        return [name[len(prefix) :].strip("`") for name in self.warehouse.views if prefix in name]

    def gold(self, view: str) -> List[Row]:
        """The rows of one Gold view."""
        return self.warehouse.view_rows(quoted(CATALOG, self.schemas.gold, view))

    def request_digest(self) -> str:
        """One digest of every request the stand-in was sent, in order: the
        method, the address and the body, byte for byte."""
        digest = hashlib.sha256()
        for method, url, body in self.requests:
            for part in (method.encode("ascii"), url.encode("utf-8"), body):
                digest.update(len(part).to_bytes(8, "big"))
                digest.update(part)
        return digest.hexdigest()


def _type_ids() -> Dict[str, str]:
    """An ID for every component type the blueprint gives the review's
    workspaces, by its name: one model serves every workspace of the stand-in."""
    names = [name for role in WORKSPACE_ROLES for name in requirement_for(role).component_types]
    return {name: f"type-{number}" for number, name in enumerate(dict.fromkeys(names), 1)}


def _context(role: str, type_ids: Mapping[str, str]) -> Dict[str, Any]:
    """The field model of a workspace that holds everything ``role`` needs, as
    the blueprint states it."""
    requirement = requirement_for(role)
    keys = [field.name for field in requirement.fields] + list(requirement.survey_fields)
    return {
        "customFields": [
            {"apiKey": key, "calculated": False, "readOnly": False} for key in dict.fromkeys(keys)
        ],
        "componentTypes": [
            {"typeId": type_ids[name], "name": name, "customFields": keys}
            for name in dict.fromkeys(requirement.component_types)
        ],
    }


def _unpublished(workspaces: Mapping[str, str]) -> Dict[str, str]:
    """The workspace each role is given where nothing is published and none
    is set: the names the settings loader gives such a deployment."""
    named = {
        role: unpublished_workspace(f"{role.upper()}_ARDOQ_WORKSPACE_ID") for role in workspaces
    }
    # The architecture repository is read into the default workspace here.
    named["architecture"] = unpublished_workspace("ARDOQ_WORKSPACE_ID")
    return named


def _target_settings(target: str, workspaces: Mapping[str, str]) -> Dict[str, Any]:
    """What the settings say of Ardoq: one environment at the stand-in, or for
    a run with no target nothing at all, neither an address nor a token."""
    if target == TARGET_NONE:
        return {"publish_target": TARGET_NONE, "ardoq_environments": {}}
    return {
        "ardoq_environments": {1: {"url": BASE_URL, "token": NO_TOKEN, "org_label": None}},
        "ardoq_component_type_id": "ct-general",
        "ardoq_fallback_component_type_id": "ct-fallback",
    }


def _settings(
    base_path: str, workspaces: Mapping[str, str], target: str = TARGET_ARDOQ
) -> EngineSettings:
    attributes, defaulted = RegistryManager.merged_attributes({})
    if target == TARGET_NONE:
        workspaces = _unpublished(workspaces)
    return dataclasses.replace(
        EngineSettings(),
        **_target_settings(target, workspaces),
        ardoq_workspace_id=workspaces["architecture"],
        architecture_as_code_ardoq_workspace_id=workspaces["architecture"],
        architecture_as_code_manifest_path=str(sources.ARCHITECTURE),
        reference_patterns_path=str(sources.PATTERNS),
        servicenow_ardoq_workspace_id=workspaces["servicenow"],
        azure_ardoq_workspace_id=workspaces["azure"],
        collibra_ardoq_workspace_id=workspaces["collibra"],
        github_ardoq_workspace_id=workspaces["github"],
        kubernetes_ardoq_workspace_id=workspaces["kubernetes"],
        type_registry=RegistryManager.DEFAULT_TYPE_REGISTRY,
        attribute_registry=attributes,
        attribute_registry_defaults=defaulted,
        canonical_survivorship_registry={
            attribute: tuple(order)
            for attribute, order in RegistryManager.merged_survivorship({}).items()
        },
        canonical_match_registry=RegistryManager.merged_match({}),
        dbfs_base_path=base_path,
        state_file=f"{base_path}/sync_state.json",
        # Names only: the warehouse is the DuckDB model and nothing is asked of a host.
        databricks_host="https://adb-0000000000000000.0.azuredatabricks.net",
        databricks_sql_warehouse_id="0000000000000000",
        unity_catalog_catalog=CATALOG,
    )


class _SdkRequest:
    """In place of a request class of an SDK the test environment lacks: it
    keeps what the connector built."""

    def __init__(self, **given: Any) -> None:
        self.__dict__.update(given)


def run_review(
    flags_on: Sequence[str] = FLAGS_ON,
    before_run: Optional[Callable[[SyncManager], None]] = None,
    publish_target: str = TARGET_ARDOQ,
    configure: Optional[Callable[[EngineSettings], EngineSettings]] = None,
) -> ReviewRun:
    """One whole run of the sync, offline. ``flags_on`` are the feature flags
    switched on; ``before_run`` is handed the manager once it is built;
    ``publish_target`` is where the deployment publishes, Ardoq or nowhere;
    ``configure`` gives the settings of the run from the review's own."""
    server = FakeArdoq()
    workspaces = {role: server.create_workspace(role) for role in WORKSPACE_ROLES}
    type_ids = _type_ids()
    server.component_types += [{"_id": held, "name": name} for name, held in type_ids.items()]
    for role, workspace in workspaces.items():
        server.contexts[workspace] = _context(role, type_ids)
    kept: List[Request] = []
    session = requests.Session()
    session.mount(BASE_URL, _RecordingAdapter(server, kept))
    warehouse = StatefulWarehouse(
        SurvivorshipPlan(RegistryManager.DEFAULT_CANONICAL_SURVIVORSHIP_REGISTRY)
    )
    volume = _Volume()
    warehouse.volume = volume
    flags = FakeFlags(**dict.fromkeys(flags_on, True))
    base_path = tempfile.mkdtemp(prefix="offline-review-")
    settings = _settings(base_path, workspaces, publish_target)
    if configure is not None:
        settings = configure(settings)
    built: List[object] = []

    def discover(
        run_flags: Any, log: object, failures: object, configured: Optional[EngineSettings]
    ) -> List[Any]:
        return list(
            sources.connectors(run_flags, configured or settings, settings.ardoq_workspace_id)
        )

    def publisher(
        run_flags: Any,
        store: object,
        client_factory: object = None,
        configured: Optional[EngineSettings] = None,
    ) -> object:
        # As the builder it stands in for: nothing with the flag off.
        if not run_flags.is_enabled(FF_FEATURE_CANONICAL_DATA_MODEL, default=False):
            return None
        canonical = CanonicalSettings.from_config(configured or settings)
        assert canonical is not None, "the canonical model is not configured"
        return canonical_orchestrator(
            canonical, cast(DatabricksStore, volume), cast(SqlWarehouseClient, warehouse)
        )

    def clients(run_flags: Any, settings: Optional[EngineSettings] = None) -> ArdoqMultiClient:
        built.append(run_flags)
        return ArdoqMultiClient(run_flags, session=session, settings=settings)

    def no_sleep(seconds: float) -> None:
        """A retry of the client waits for nothing here."""

    seams: Dict[str, object] = {
        "ardoq_sync.sync.manager.discover_connectors": discover,
        "ardoq_sync.canonical.orchestrator.build_canonical_publisher": publisher,
        "ardoq_sync.sync.manager.ArdoqMultiClient": clients,
        "ardoq_sync.connectors.azure.QueryRequest": _SdkRequest,
        "ardoq_sync.connectors.azure.QueryRequestOptions": _SdkRequest,
        "ardoq_sync.sync.client.time.sleep": no_sleep,
    }
    before = Config.current()
    guard = NetworkGuard()
    try:
        with contextlib.ExitStack() as stack:
            stack.enter_context(guard.blocking())
            for name, seam in seams.items():
                stack.enter_context(patch(name, seam))
            manager = SyncManager(flags, settings=settings)
            if before_run is not None:
                before_run(manager)
            manager.run()
            with manager.state.results_lock:
                failed = sorted(
                    manager.state.failed_sources
                    | manager.state.failed_trees
                    | manager.state.push_failures
                    | manager.state.discovery_failures
                )
    finally:
        Config.bind(before)
        shutil.rmtree(base_path, ignore_errors=True)
    if guard.attempts:
        raise NetworkUsed(f"the offline review tried the network: {guard.attempts}")
    return ReviewRun(
        server,
        workspaces,
        kept,
        warehouse,
        CanonicalSchemas(),
        failed,
        publish_target,
        len(built),
        tuple(volume.evidence),
    )
