"""Checks every configured Ardoq environment against the use-case blueprint and
keeps the result as signed evidence (ADR 0031).

For each environment the check reads, with GET requests only, the context of
each workspace a role is configured with (under the ID that environment knows it
by) and the list of reports, and hands what it read to the pure judgement in
``ardoq_sync.architecture.ardoq_judgement``. Each environment is read by a worker
of its own. A workspace that cannot be read is recorded as unreachable and the
others are still checked; after an environment's first failed request, and once
the check's deadline has passed, nothing more is sent to it and what is left of
it is recorded as unreachable, so a dead environment cannot hold a run for every
workspace's retries.

The result is one ``ardoq_readiness`` envelope: the checks, their counts by
status and no credential, URL or response body. Nothing is written to Ardoq.
"""

import logging
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Mapping, Optional, Protocol, Sequence, Tuple

import requests

from ardoq_sync.architecture.ardoq_blueprint import (
    BLUEPRINT_VERSION,
    ROLES,
    WorkspaceRequirement,
    effective_reference_types,
    environment_name,
    products_on,
    workspace_of,
    workspace_requirements,
)
from ardoq_sync.architecture.ardoq_judgement import (
    EVIDENCE_CATEGORY,
    EVIDENCE_SOURCE,
    ReadinessCheck,
    judge_reports,
    judge_workspace,
    summarise,
    unconfigured_workspace,
    unreachable_reports,
    unreachable_workspace,
)
from ardoq_sync.architecture.cloud_network_catalogue import NETWORK_REFERENCE_KEY_SETTINGS
from ardoq_sync.aws_iam_attributes import PRODUCT_AWS_IDENTITY
from ardoq_sync.aws_iam_attributes import RESOURCE_LINK_KEY as AWS_IAM_LINK_KEY
from ardoq_sync.azure_migrate_fields import (
    DEPENDENCY_REFERENCE_KEY,
    DEPENDENCY_REFERENCE_SETTING,
    PRODUCT_AZURE_MIGRATE,
    PRODUCT_AZURE_MIGRATE_DEPENDENCIES,
)
from ardoq_sync.cmdb_first.attributes import (
    PRODUCT_CMDB,
)
from ardoq_sync.default_registries import (
    PRODUCT_BUSINESS,
    PRODUCT_DATA,
    PRODUCT_EXPOSURE,
    PRODUCT_FINDINGS,
    PRODUCT_HAM,
    PRODUCT_NETWORK,
    PRODUCT_ROTATION,
    PRODUCT_SAM,
    PRODUCT_SCORECARD,
    PRODUCT_VR,
)
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.entrio_attributes import PRODUCT_NAMES
from ardoq_sync.gcp_identity_attributes import PRODUCT_GCP_IDENTITY
from ardoq_sync.gcp_identity_attributes import RESOURCE_LINK_KEY as GCP_IDENTITY_LINK_KEY
from ardoq_sync.identity_attributes import PRODUCT_IDENTITY
from ardoq_sync.intel.enricher import threat_intel_configured
from ardoq_sync.kubernetes_attributes import PRODUCT_KUBERNETES
from ardoq_sync.lucid_design_attributes import PRODUCT_DESIGN
from ardoq_sync.lucid_design_attributes import RESOURCE_LINK_KEY as DESIGN_LINK_KEY
from ardoq_sync.messaging.model import MESSAGING_PRODUCT
from ardoq_sync.oci_identity_attributes import PRODUCT_OCI_IDENTITY, RESOURCE_LINK_KEY
from ardoq_sync.openshift_attributes import PRODUCT_CLUSTER_MANAGER, PRODUCT_OPENSHIFT
from ardoq_sync.sync.ardoq_reports import ArdoqReportError, ArdoqReports
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.feature_flags import (
    FF_CONNECTOR_ARCHITECTURE_SCORECARD,
    FF_CONNECTOR_AWS_IAM,
    FF_CONNECTOR_ENTRA_ID,
    FF_CONNECTOR_GCP_IDENTITY,
    FF_CONNECTOR_OCI_IDENTITY,
    FF_FEATURE_ARDOQ_READINESS_AUDIT,
    FF_FEATURE_CLOUD_NETWORK_MODEL,
    FF_FEATURE_CLOUD_SECURITY_FINDINGS,
    FF_FEATURE_CMDB_FIRST,
    FF_FEATURE_DATA_ARCHITECTURE,
    FF_FEATURE_ENTRIO_NAME_NORMALISATION,
    FF_FEATURE_KUBERNETES_CLOUD_LINKS,
    FF_FEATURE_KUBERNETES_OPENSHIFT,
    FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE,
    FF_FEATURE_MESSAGING_INTERNALS,
    FF_FEATURE_NETWORK_EXPOSURE,
    FF_FEATURE_OPENSHIFT_CLUSTER_MANAGER,
    FF_FEATURE_SERVICENOW_BUSINESS_ARCHITECTURE,
    FF_FEATURE_SERVICENOW_HAM,
    FF_FEATURE_SERVICENOW_SAM,
    FF_FEATURE_SERVICENOW_VR,
    FF_FEATURE_SITE_ROTATION_ATTESTATION,
    FF_FEATURE_VMWARE_AZURE_MIGRATE,
    FF_FEATURE_VMWARE_AZURE_MIGRATE_DEPENDENCIES,
    FF_FEATURE_VMWARE_PLATFORM_PROPERTIES,
    FeatureFlags,
    decided_or_read,
)
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import quote_path_segment, sanitize_for_log
from ardoq_sync.utils.timeutils import utc_now
from ardoq_sync.vmware_property_fields import PRODUCT_VMWARE_PLATFORM

CONTEXT_TIMEOUT_SECONDS = 30
# The whole check's time. Each environment sends at most the request it is in when
# the deadline passes, so a hanging environment holds the run for about this long.
CHECK_DEADLINE_SECONDS = 300
# The flag that switches each ServiceNow product on (ADR 0032), and the ones that
# switch on placement and rotation attestation (ADR 0033), the CMDB as the
# system of record (ADR 0045), network exposure (ADR 0049), the data store
# stamps (ADR 0051) and a cluster's flavour and cloud footing (ADR 0052).
PRODUCT_FLAGS: Tuple[Tuple[str, str], ...] = (
    (PRODUCT_HAM, FF_FEATURE_SERVICENOW_HAM),
    (PRODUCT_SAM, FF_FEATURE_SERVICENOW_SAM),
    (PRODUCT_VR, FF_FEATURE_SERVICENOW_VR),
    (PRODUCT_ROTATION, FF_FEATURE_SITE_ROTATION_ATTESTATION),
    (PRODUCT_CMDB, FF_FEATURE_CMDB_FIRST),
    (PRODUCT_BUSINESS, FF_FEATURE_SERVICENOW_BUSINESS_ARCHITECTURE),
    (PRODUCT_IDENTITY, FF_CONNECTOR_ENTRA_ID),
    # AWS IAM is an identity source of its own (ADR 0054).
    (PRODUCT_AWS_IDENTITY, FF_CONNECTOR_AWS_IAM),
    (PRODUCT_FINDINGS, FF_FEATURE_CLOUD_SECURITY_FINDINGS),
    (PRODUCT_EXPOSURE, FF_FEATURE_NETWORK_EXPOSURE),
    (PRODUCT_SCORECARD, FF_CONNECTOR_ARCHITECTURE_SCORECARD),
    (PRODUCT_DATA, FF_FEATURE_DATA_ARCHITECTURE),
    (PRODUCT_KUBERNETES, FF_FEATURE_KUBERNETES_CLOUD_LINKS),
    # vCenter's platform properties (ADR 0053).
    (PRODUCT_VMWARE_PLATFORM, FF_FEATURE_VMWARE_PLATFORM_PROPERTIES),
    # Google Cloud IAM, by its source's flag (ADR 0055).
    (PRODUCT_GCP_IDENTITY, FF_CONNECTOR_GCP_IDENTITY),
    # Oracle Cloud identity, by its source's flag (ADR 0056).
    (PRODUCT_OCI_IDENTITY, FF_CONNECTOR_OCI_IDENTITY),
    # The name normalisation and vendor profile (ADR 0059).
    (PRODUCT_NAMES, FF_FEATURE_ENTRIO_NAME_NORMALISATION),
    # The network model of the four clouds (ADR 0060).
    (PRODUCT_NETWORK, FF_FEATURE_CLOUD_NETWORK_MODEL),
    # The internals of cloud messaging (ADR 0062).
    (MESSAGING_PRODUCT, FF_FEATURE_MESSAGING_INTERNALS),
    # What OpenShift adds to a cluster (ADR 0063).
    (PRODUCT_OPENSHIFT, FF_FEATURE_KUBERNETES_OPENSHIFT),
    (PRODUCT_CLUSTER_MANAGER, FF_FEATURE_OPENSHIFT_CLUSTER_MANAGER),
    # Azure Migrate's discovery of a VMware estate (ADR 0064).
    (PRODUCT_AZURE_MIGRATE, FF_FEATURE_VMWARE_AZURE_MIGRATE),
    # And the dependencies between its servers, by their own flag.
    (PRODUCT_AZURE_MIGRATE_DEPENDENCIES, FF_FEATURE_VMWARE_AZURE_MIGRATE_DEPENDENCIES),
    # The architects' designs in Lucidchart (ADR 0065).
    (PRODUCT_DESIGN, FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE),
)
STOPPED_AFTER_FAILURE = "an earlier request to this environment failed"
STOPPED_AT_DEADLINE = "the readiness check ran out of time"
STOPPED_ON_ERROR = "the check of this environment failed"

# Each reference type key of the blueprint and the setting that holds it.
REFERENCE_TYPE_SETTINGS: Mapping[str, str] = {
    "contains": "ardoq_reference_type_contains",
    "connects": "ardoq_reference_type_connects",
    "conformsTo": "ardoq_reference_type_conforms_to",
    "affects": "threat_intel_reference_type_affects",
    "targets": "threat_intel_reference_type_targets",
    "uses": "threat_intel_reference_type_uses",
    "calmUses": "calm_reference_type_uses",
    "calmFlowsTo": "calm_reference_type_flows_to",
    "repositoryLink": "architecture_repository_reference_type",
    "threatLink": "architecture_threat_model_reference_type",
    "architectureRuntimeLink": "architecture_runtime_reference_type",
    "threatEngineLink": "threat_engine_reference_type",
    "servicenowDiscoveryRuntimeLink": "servicenow_discovery_runtime_reference_type",
    "servicenowDogTagAppLink": "servicenow_dog_tag_app_reference_type",
    "servicenowDogTagTechProductLink": "servicenow_dog_tag_tech_product_reference_type",
    "terraformManagedLink": "terraform_cloud_managed_reference_type",
    "kubernetesCloudLink": "kubernetes_cloud_reference_type",
    AWS_IAM_LINK_KEY: "aws_iam_resource_reference_type",
    GCP_IDENTITY_LINK_KEY: "gcp_identity_resource_reference_type",
    RESOURCE_LINK_KEY: "oci_identity_resource_reference_type",
    DESIGN_LINK_KEY: "lucidchart_design_reference_type",
    **NETWORK_REFERENCE_KEY_SETTINGS,
    DEPENDENCY_REFERENCE_KEY: DEPENDENCY_REFERENCE_SETTING,
}


class ReadinessTransport(Protocol):
    """What the check needs of one environment's Ardoq client."""

    @property
    def base_url(self) -> str: ...

    @property
    def headers(self) -> Dict[str, str]: ...

    @property
    def session(self) -> requests.Session: ...

    def resolve_workspace(self, workspace_id: str) -> str: ...


class EvidenceStore(Protocol):
    def write_evidence(
        self,
        category: str,
        source: str,
        content: Dict[str, Any],
        signing_key: Optional[str] = None,
    ) -> str: ...


class ReadinessEnvironment(Protocol):
    """One configured environment: its priority and its client."""

    @property
    def priority(self) -> int: ...

    @property
    def client(self) -> ReadinessTransport: ...


class EnvironmentSource(Protocol):
    """Anything that lists the configured environments with their clients."""

    def environments(self) -> Sequence[ReadinessEnvironment]: ...


@dataclass(frozen=True)
class ReadinessResult:
    checks: Tuple[ReadinessCheck, ...]
    summary: Mapping[str, int]
    evidence: Optional[str] = None
    environments: Tuple[str, ...] = field(default=())

    @property
    def gaps(self) -> int:
        return sum(1 for check in self.checks if check.is_gap)


class _EnvironmentReading:
    """One environment's reads in one check: none after its first failed request,
    and none once the check's deadline has passed."""

    def __init__(self, deadline: float, clock: Callable[[], float]) -> None:
        self._deadline = deadline
        self._clock = clock
        self.stopped = ""

    def stop_reason(self) -> str:
        """Why nothing more is sent to the environment; empty while it may be."""
        if not self.stopped and self._clock() >= self._deadline:
            self.stopped = STOPPED_AT_DEADLINE
        return self.stopped


def configured_workspaces(settings: EngineSettings) -> Dict[str, Optional[str]]:
    """Each role's configured workspace ID, as production knows it."""
    ids: Dict[str, Optional[str]] = {}
    for role in ROLES:
        value: object = getattr(settings, role.setting.lower(), None)
        ids[role.role] = value if isinstance(value, str) and value else None
    return ids


def configured_reference_types(settings: EngineSettings) -> Dict[str, object]:
    """Each reference type key the sync uses, with its number or name; a key with
    neither a setting nor a fallback is left out."""
    return effective_reference_types(
        {
            key: getattr(settings, attribute, None)
            for key, attribute in REFERENCE_TYPE_SETTINGS.items()
        }
    )


class ArdoqReadinessAuditor:
    """Runs the readiness check of the configured environments."""

    def __init__(
        self,
        settings: EngineSettings,
        clock: Callable[[], float] = time.monotonic,
        *,
        threat_intel: bool = True,
        products: Sequence[str] = (),
    ) -> None:
        """The report names looked for are those of ARDOQ_EXPECTED_REPORTS, else the
        blueprint's; ``clock`` measures the check's deadline. Without
        ``threat_intel`` nothing only the threat intelligence enrichment sends is
        required, and nothing a ServiceNow product not in ``products`` adds
        (``workspace_requirements``)."""
        self._settings = settings
        self._expected_reports = settings.ardoq_expected_reports or None
        self._clock = clock
        self._threat_intel = threat_intel
        self._products = products_on(products)
        self._log = logging.getLogger(f"{__name__}.ArdoqReadinessAuditor")
        self._audit = AuditLogger("ArdoqReadinessAuditor")

    def _context(
        self, client: ReadinessTransport, workspace_id: str, reading: _EnvironmentReading
    ) -> Tuple[object, str]:
        """The workspace context and, when it could not be read, why: in this
        module's own words, never the response's or an exception's."""
        stopped = reading.stop_reason()
        if stopped:
            return None, stopped
        try:
            segment = quote_path_segment(workspace_id, "workspace ID")
        except APIError:
            return None, "its ID is not a path segment"
        url = f"{client.base_url.rstrip('/')}/api/v2/workspaces/{segment}/context"
        try:
            response = client.session.get(
                url,
                headers=client.headers,
                timeout=CONTEXT_TIMEOUT_SECONDS,
                allow_redirects=False,
            )
        except requests.RequestException as error:
            # The exception's text is not logged: it may quote what was sent.
            self._log.warning(
                "The context of workspace '%s' could not be read (%s); nothing more is "
                "sent to this environment in this check.",
                sanitize_for_log(workspace_id, 64),
                type(error).__name__,
            )
            reading.stopped = STOPPED_AFTER_FAILURE
            return None, "the request failed"
        if response.status_code != 200:
            self._log.warning(
                "Reading the context of workspace '%s' answered status %s.",
                sanitize_for_log(workspace_id, 64),
                response.status_code,
            )
            return None, f"Ardoq answered status {response.status_code}"
        try:
            return response.json(), ""
        except ValueError:
            return None, "Ardoq answered a body that is not JSON"

    def _workspace_checks(
        self,
        environment: str,
        client: ReadinessTransport,
        requirements: Sequence[WorkspaceRequirement],
        reading: _EnvironmentReading,
    ) -> List[ReadinessCheck]:
        ids = configured_workspaces(self._settings)
        reference_types = configured_reference_types(self._settings)
        # A workspace that plays two roles is read once.
        read: Dict[str, Tuple[object, str]] = {}
        checks: List[ReadinessCheck] = []
        for requirement in requirements:
            configured = workspace_of(requirement.role, ids)
            if not configured:
                checks.append(unconfigured_workspace(environment, requirement))
                continue
            own = client.resolve_workspace(configured)
            if own not in read:
                read[own] = self._context(client, own, reading)
            context, reason = read[own]
            if reason:
                checks.append(unreachable_workspace(environment, requirement, reason))
            else:
                checks.extend(judge_workspace(environment, requirement, context, reference_types))
        return checks

    def _report_checks(
        self, environment: str, client: ReadinessTransport, reading: _EnvironmentReading
    ) -> List[ReadinessCheck]:
        stopped = reading.stop_reason()
        if stopped:
            return unreachable_reports(environment, stopped, self._expected_reports, self._products)
        try:
            reports = ArdoqReports(client, reading.stop_reason).list_reports()
        except ArdoqReportError as error:
            # The reader's own words: no URL, token or response body.
            self._log.warning(
                "The reports of %s could not be listed: %s", environment, sanitize_for_log(error)
            )
            reason = reading.stopped or "Ardoq did not answer the documented list"
            return unreachable_reports(environment, reason, self._expected_reports, self._products)
        names = [name for report in reports if isinstance(name := report.get("name"), str)]
        return judge_reports(environment, names, self._expected_reports, self._products)

    def _unreadable(
        self, environment: str, requirements: Sequence[WorkspaceRequirement], reason: str
    ) -> List[ReadinessCheck]:
        """Every check of an environment that could not be checked: unreachable,
        or not configured where no workspace is."""
        ids = configured_workspaces(self._settings)
        checks = [
            unreachable_workspace(environment, requirement, reason)
            if workspace_of(requirement.role, ids)
            else unconfigured_workspace(environment, requirement)
            for requirement in requirements
        ]
        return checks + unreachable_reports(
            environment, reason, self._expected_reports, self._products
        )

    def _environment_checks(
        self,
        priority: int,
        client: ReadinessTransport,
        requirements: Sequence[WorkspaceRequirement],
        deadline: float,
    ) -> List[ReadinessCheck]:
        environment = environment_name(priority)
        reading = _EnvironmentReading(deadline, self._clock)
        try:
            checks = self._workspace_checks(environment, client, requirements, reading)
            return checks + self._report_checks(environment, client, reading)
        except Exception as error:
            # Whatever one environment meets, the others are still checked and this
            # one is recorded as unreachable. Only the type is logged: the text may
            # quote what was sent.
            self._log.error(
                "The readiness check of %s failed (%s); it is recorded as unreachable.",
                environment,
                type(error).__name__,
            )
            return self._unreadable(environment, requirements, STOPPED_ON_ERROR)

    def check(self, environments: Sequence[Tuple[int, ReadinessTransport]]) -> ReadinessResult:
        """Every check of every environment, highest priority first. Each
        environment has a worker of its own, and all share one deadline."""
        ordered = sorted(environments, key=lambda entry: -entry[0])
        names = tuple(environment_name(priority) for priority, _ in ordered)
        if not ordered:
            return ReadinessResult((), summarise(()), environments=names)
        requirements = workspace_requirements(self._threat_intel, self._products)
        deadline = self._clock() + CHECK_DEADLINE_SECONDS
        # Each environment has its own client and session, so its worker shares
        # nothing with the others; results keep the priority order.
        with ThreadPoolExecutor(
            max_workers=len(ordered), thread_name_prefix="ardoq-readiness"
        ) as pool:
            futures = [
                pool.submit(self._environment_checks, priority, client, requirements, deadline)
                for priority, client in ordered
            ]
            found = [future.result() for future in futures]
        checks = tuple(check for environment in found for check in environment)
        return ReadinessResult(checks, summarise(checks), environments=names)

    def run(
        self,
        environments: Sequence[Tuple[int, ReadinessTransport]],
        store: EvidenceStore,
        run_id: Optional[str] = None,
    ) -> ReadinessResult:
        """Checks the environments and writes the signed envelope."""
        result = self.check(environments)
        content: Dict[str, Any] = {
            "runId": run_id or "",
            "generatedAt": utc_now().isoformat(timespec="seconds"),
            "blueprintVersion": BLUEPRINT_VERSION,
            "environments": list(result.environments),
            "summary": dict(result.summary),
            "checks": [check.as_dict() for check in result.checks],
        }
        evidence = store.write_evidence(
            EVIDENCE_CATEGORY,
            EVIDENCE_SOURCE,
            content,
            signing_key=self._settings.hmac_salt_key,
        )
        self._audit.log(
            "ardoq.readiness.completed",
            run_id=run_id or "",
            environments=",".join(result.environments),
            checks=len(result.checks),
            gaps=result.gaps,
            **{status: count for status, count in result.summary.items()},
        )
        return ReadinessResult(result.checks, result.summary, evidence, result.environments)


def products_switched_on(
    flags: FeatureFlags, decided: Optional[Mapping[str, bool]] = None
) -> Tuple[str, ...]:
    """The products whose flag is on, with the flag it needs, in their order. A
    flag the run decided on once, when it built the connector that reads it, is
    taken from ``decided`` and not read again."""
    return tuple(
        product for product, flag in PRODUCT_FLAGS if decided_or_read(flags, flag, decided)
    )


def auditor_for(
    flags: FeatureFlags,
    settings: EngineSettings,
    decided: Optional[Mapping[str, bool]] = None,
) -> ArdoqReadinessAuditor:
    """The auditor of a sync or of the operation: it requires what the threat
    intelligence enrichment sends only when a provider is enabled and configured,
    and what a product adds only when its flag is on, or, for a flag in
    ``decided``, when the run decided so."""
    return ArdoqReadinessAuditor(
        settings,
        threat_intel=threat_intel_configured(flags, settings),
        products=products_switched_on(flags, decided),
    )


def environment_clients(source: EnvironmentSource) -> List[Tuple[int, ReadinessTransport]]:
    """The priority and client of each environment a multi-environment client holds."""
    return [(entry.priority, entry.client) for entry in source.environments()]


def audit_after_sync(
    flags: FeatureFlags,
    settings: EngineSettings,
    source: EnvironmentSource,
    store: EvidenceStore,
    run_id: Optional[str],
    decided: Optional[Mapping[str, bool]] = None,
) -> Optional[ReadinessResult]:
    """The readiness check a sync runs after its pushes when the flag is on. It is
    advisory: whatever goes wrong, the flag's evaluation included, is logged and
    audited here and the sync goes on. ``decided`` holds the flags the run
    decided on once, so the check asks for what the run wrote."""
    log = logging.getLogger(__name__)
    try:
        if not flags.is_enabled(FF_FEATURE_ARDOQ_READINESS_AUDIT, default=False):
            return None
        return auditor_for(flags, settings, decided).run(environment_clients(source), store, run_id)
    except Exception as error:
        # An advisory check must not fail a sync, whatever it meets. Only the type
        # is logged: the text may quote what was sent.
        log.warning(
            "The Ardoq readiness check failed and the sync continues (%s).",
            type(error).__name__,
        )
        AuditLogger("ArdoqReadinessAuditor").log(
            "ardoq.readiness.failed", run_id=run_id or "", error=type(error).__name__
        )
        return None
