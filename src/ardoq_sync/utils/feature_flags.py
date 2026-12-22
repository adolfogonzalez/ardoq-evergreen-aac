import itertools
import logging
import threading
from typing import Any, Mapping, Optional, Protocol

from ld_openfeature import LaunchDarklyProvider
from ldclient.config import Config as LDConfig
from openfeature import api as openfeature_api
from openfeature.client import OpenFeatureClient

# openfeature is a namespace package whose py.typed marker does not cover this
# subpackage; pyright still reads its typed source.
from openfeature.evaluation_context import (  # pyright: ignore[reportMissingTypeStubs]
    EvaluationContext,
)
from openfeature.provider.no_op_provider import (  # pyright: ignore[reportMissingTypeStubs]
    NoOpProvider,
)

from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.security import sanitize_for_log

FEATURE_FLAG_CONTEXT_KEY: str = "ardoq-sync"

# How long close() waits for the provider to flush and stop.
PROVIDER_STOP_WAIT_SECONDS: float = 5.0
_DOMAIN_NUMBERS = itertools.count(1)
# Initial LaunchDarkly connection timeout.
PROVIDER_START_WAIT_SECONDS: float = 5.0

FF_CONNECTOR_ENTRIO = "connector.entrio.enabled"
FF_CONNECTOR_AZURE = "connector.azure.enabled"
FF_CONNECTOR_AWS = "connector.aws.enabled"
FF_CONNECTOR_GCP = "connector.gcp.enabled"
FF_CONNECTOR_OCI = "connector.oci.enabled"
FF_CONNECTOR_VMWARE = "connector.vmware.enabled"
FF_CONNECTOR_ANSIBLE = "connector.ansible.enabled"
FF_CONNECTOR_GITHUB = "connector.github.enabled"
FF_CONNECTOR_COLLIBRA = "connector.collibra.enabled"
FF_CONNECTOR_IBM_ACE = "connector.ibm_ace.enabled"
FF_CONNECTOR_B2BI = "connector.b2bi.enabled"
FF_CONNECTOR_IRIUSRISK = "connector.iriusrisk.enabled"
FF_CONNECTOR_ARCHITECTURE_AS_CODE = "connector.architecture_as_code.enabled"
FF_CONNECTOR_SERVICENOW = "connector.servicenow.enabled"
FF_CONNECTOR_LUCIDCHART = "connector.lucidchart.enabled"
FF_CONNECTOR_JIRA = "connector.jira.enabled"
FF_CONNECTOR_TERRAFORM_CLOUD = "connector.terraform_cloud.enabled"
FF_CONNECTOR_ENTRA_ID = "connector.entra_id.enabled"
FF_CONNECTOR_AWS_IAM = "connector.aws_iam.enabled"
FF_CONNECTOR_GCP_IDENTITY = "connector.gcp_identity.enabled"
FF_CONNECTOR_OCI_IDENTITY = "connector.oci_identity.enabled"
FF_CONNECTOR_DATABRICKS = "connector.databricks.enabled"
FF_CONNECTOR_KUBERNETES = "connector.kubernetes.enabled"
FF_CONNECTOR_PRODUCT_REFERENCE = "connector.product_reference.enabled"
FF_CONNECTOR_ARCHITECTURE_SCORECARD = "connector.architecture_scorecard.enabled"
FF_FEATURE_CLEANSING = "feature.entrio_cleansing.enabled"
FF_FEATURE_MODEL_ALIGNER = "feature.model_aligner.enabled"
FF_FEATURE_THREAT_INTEL_GTI = "feature.threat_intel_gti.enabled"
FF_FEATURE_THREAT_INTEL_SENTINEL = "feature.threat_intel_sentinel.enabled"
FF_FEATURE_UNITY_CATALOG_PUBLISH = "feature.unity_catalog_publish.enabled"
FF_FEATURE_GITHUB_DEPENDABOT_ALERTS = "feature.github_dependabot_alerts.enabled"
FF_FEATURE_ARCHITECTURE_REPOSITORY_LINKS = "feature.architecture_repository_links.enabled"
FF_FEATURE_ARCHITECTURE_THREAT_MODEL_LINKS = "feature.architecture_threat_model_links.enabled"
FF_FEATURE_ARCHITECTURE_RUNTIME_LINKS = "feature.architecture_runtime_links.enabled"
FF_FEATURE_THREAT_ENGINE_LINKS = "feature.threat_engine_links.enabled"
# Links from ServiceNow to the components its CIs, applications and products name (ADR 0022).
FF_FEATURE_SERVICENOW_RUNTIME_LINKS = "feature.servicenow_runtime_links.enabled"
FF_FEATURE_DOG_TAG_LINKS = "feature.dog_tag_links.enabled"
# Reads the IDs of managed resources from HCP Terraform state, and links each to the
# cloud resource it is (ADR 0042).
FF_FEATURE_TERRAFORM_STATE_LINKS = "feature.terraform_state_links.enabled"
# Reads each HCP Terraform workspace's drift, last run, module and provider versions
# and the workspaces it depends on (ADR 0043).
FF_FEATURE_TERRAFORM_GOVERNANCE = "feature.terraform_governance.enabled"
# Says on each data store how sensitive its data is, who owns it and where it is
# held, and reads Unity Catalog table lineage between lakehouse schemas (ADR 0051).
FF_FEATURE_DATA_ARCHITECTURE = "feature.data_architecture.enabled"
# The CMDB is the system of record: each configuration item and the resource
# discovered for it say whether the other holds them, and what they say
# differently (ADR 0045).
FF_FEATURE_CMDB_FIRST = "feature.cmdb_first.enabled"
# Reads when each Entra ID application last signed in, from a report Microsoft
# Graph offers as a preview only (ADR 0047).
FF_FEATURE_ENTRA_SIGN_IN_ACTIVITY = "feature.entra_sign_in_activity.enabled"
# Reads when each Google Cloud service account and key last authenticated, from
# Policy Analyzer's activity report, which a project offers only once its API is
# switched on (ADR 0055).
FF_FEATURE_GCP_IDENTITY_ACTIVITY = "feature.gcp_identity_activity.enabled"
# Reads each cloud's own open security posture findings and says them on the
# resources they name (ADR 0048).
FF_FEATURE_CLOUD_SECURITY_FINDINGS = "feature.cloud_security_findings.enabled"
# Says of each cloud resource whether the internet can reach it, and through what
# (ADR 0049).
FF_FEATURE_NETWORK_EXPOSURE = "feature.network_exposure.enabled"
# Reads each cloud's networks, subnets, routes, peerings, gateways, rule sets,
# private endpoints and DNS zones into one model, and says where each resource
# sits in it (ADR 0060).
FF_FEATURE_CLOUD_NETWORK_MODEL = "feature.cloud_network_model.enabled"
# Reads the Lucidchart documents as the architects' C4 designs, into an Ardoq
# workspace of their own, and compares them with what runs (ADR 0065).
FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE = "feature.lucidchart_design_workspace.enabled"
# Reads the machines each Kubernetes cluster runs on from its node listing, and
# links the cluster to them and to the managed cluster a cloud source lists (ADR 0052).
FF_FEATURE_KUBERNETES_CLOUD_LINKS = "feature.kubernetes_cloud_links.enabled"
# Every identity source names a person's component by a label that names nobody.
FF_FEATURE_IDENTITY_HIDE_NAMES = "feature.identity_hide_names.enabled"
# Leaves what runs inside each GKE cluster (the asset types of a ``k8s.io`` API
# group) out of the Google Cloud inventory, for an estate whose Kubernetes source
# reads those clusters (ADR 0052). Off, the inventory holds them as before.
FF_FEATURE_GKE_CLUSTER_CONTENTS_EXCLUDED = "feature.gke_cluster_contents_excluded.enabled"
# Sends pseudonyms for sensitive values to every Ardoq environment but UAT and
# production (ADR 0061). The two switches below send real values to DEV or QA
# while one is on; each change of state is audited.
FF_FEATURE_ENVIRONMENT_MASKING = "feature.environment_masking.enabled"
FF_FEATURE_ENVIRONMENT_MASKING_UNMASK_DEV = "feature.environment_masking_unmask_dev.enabled"
FF_FEATURE_ENVIRONMENT_MASKING_UNMASK_QA = "feature.environment_masking_unmask_qa.enabled"
# Reads what an OpenShift cluster adds to Kubernetes (its version and updates,
# operators, machine sets, routes and installed operators) from a cluster the
# Kubernetes source reads, and what Azure holds of an Azure Red Hat OpenShift
# cluster (ADR 0063).
FF_FEATURE_KUBERNETES_OPENSHIFT = "feature.kubernetes_openshift.enabled"
# Reads the Red Hat OpenShift Service on AWS clusters of an organisation from
# Red Hat's cluster manager, as a Red Hat service account, onto the clusters of
# the Kubernetes source. Read only with the flag above also on (ADR 0063).
FF_FEATURE_OPENSHIFT_CLUSTER_MANAGER = "feature.openshift_cluster_manager.enabled"
# Reads secure boot, virtual TPM, encryption, maintenance mode, host version and
# vSAN from vCenter's Virtual Infrastructure JSON API (ADR 0053).
FF_FEATURE_VMWARE_PLATFORM_PROPERTIES = "feature.vmware_platform_properties.enabled"
# Reads what is inside each cloud's messaging and streaming services: namespaces,
# streams, topics, queues, consumers and schemas, and what feeds and takes from
# them. Metadata of the control plane only (ADR 0062).
FF_FEATURE_MESSAGING_INTERNALS = "feature.messaging_internals.enabled"
# Reads the VMware estate from Azure Migrate's discovery, alone or beside
# vCenter: guests, software, SQL Server and web applications (ADR 0064).
FF_FEATURE_VMWARE_AZURE_MIGRATE = "feature.vmware_azure_migrate.enabled"
# With it, also asks Azure Migrate to export the dependencies between servers:
# the one action on a source, beyond reading, the engine's Azure identity holds.
FF_FEATURE_VMWARE_AZURE_MIGRATE_DEPENDENCIES = "feature.vmware_azure_migrate_dependencies.enabled"
# A flag that does nothing unless another is on too: what it switches on is
# read, written and wanted only with both.
FLAG_NEEDS: Mapping[str, str] = {
    FF_FEATURE_OPENSHIFT_CLUSTER_MANAGER: FF_FEATURE_KUBERNETES_OPENSHIFT,
    FF_FEATURE_VMWARE_AZURE_MIGRATE_DEPENDENCIES: FF_FEATURE_VMWARE_AZURE_MIGRATE,
    # The designs are the Lucidchart connector's reading: no connector, no designs.
    FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE: FF_CONNECTOR_LUCIDCHART,
}
# AI Control Tower tables and Bedrock types are read only when asked for: a table or
# type the tenant lacks fails its whole source (ADR 0030).
FF_FEATURE_SERVICENOW_AI_CONTROL_TOWER = "feature.servicenow_ai_control_tower.enabled"
FF_FEATURE_AWS_AI_DISCOVERY = "feature.aws_ai_discovery.enabled"
# ServiceNow Hardware Asset Management, Software Asset Management and Vulnerability
# Response are licensed separately, so each is read only with its own flag on (ADR 0032).
FF_FEATURE_SERVICENOW_HAM = "feature.servicenow_ham.enabled"
FF_FEATURE_SERVICENOW_SAM = "feature.servicenow_sam.enabled"
FF_FEATURE_SERVICENOW_VR = "feature.servicenow_vr.enabled"
# Business capabilities with their hierarchy and delivery model, value streams and
# their stages (ADR 0046). Off, no request differs; a table the instance lacks is
# reported and not read.
FF_FEATURE_SERVICENOW_BUSINESS_ARCHITECTURE = "feature.servicenow_business_architecture.enabled"
# Where each workload is active, and the placement and rotation ledgers built from it
# (ADR 0033). Off, no connector reads a state and no tree changes.
FF_FEATURE_SITE_ROTATION_ATTESTATION = "feature.site_rotation_attestation.enabled"
# Stamps the names Entrio and the override file give for each ServiceNow vendor,
# product and application, and how an application was sourced (ADR 0059). Off,
# no ServiceNow request differs, nothing is exported and Entrio is not asked.
FF_FEATURE_ENTRIO_NAME_NORMALISATION = "feature.entrio_name_normalisation.enabled"
# Reads each matched vendor's profile and events from Entrio and publishes
# vendors beside the applications and products they supply (ADR 0059).
FF_FEATURE_ENTRIO_VENDOR_PROFILE = "feature.entrio_vendor_profile.enabled"
# Plans, and with SERVICENOW_WRITE_BACK_MODE=apply sends, the corrected names to
# an import set staging table of ServiceNow (ADR 0059). Off, nothing is written.
FF_FEATURE_SERVICENOW_NAME_WRITE_BACK = "feature.servicenow_name_write_back.enabled"
# The Resource Manager tags of each GCP resource, inherited ones included, and a
# dog-tag read from them where a resource states none itself (ADR 0038).
FF_FEATURE_GCP_RESOURCE_MANAGER_TAGS = "feature.gcp_resource_manager_tags.enabled"
FF_FEATURE_ALIGNER_ORPHAN_DELETION = "feature.aligner_orphan_deletion.enabled"
# Empties the fields the sync owns that a source no longer supplies (ADR 0024).
FF_FEATURE_CLEAR_UNSOURCED_FIELDS = "feature.clear_unsourced_fields.enabled"
FF_FEATURE_CANONICAL_DATA_MODEL = "feature.canonical_data_model.enabled"
# Checks every Ardoq environment against the use-case blueprint after a sync's
# pushes and signs the result (ADR 0031). Off by default: it adds read requests.
FF_FEATURE_ARDOQ_READINESS_AUDIT = "feature.ardoq_readiness_audit.enabled"


class FeatureFlags(Protocol):
    """What the sync reads flags through; FeatureFlagClient is the production source."""

    def is_enabled(self, flag_key: str, default: bool = False) -> bool: ...

    def close(self) -> None: ...


def in_effect(flags: FeatureFlags, flag_key: str) -> bool:
    """Whether ``flag_key`` is on together with the flag it needs, if any."""
    needed = FLAG_NEEDS.get(flag_key)
    return flags.is_enabled(flag_key, default=False) and (
        needed is None or flags.is_enabled(needed, default=False)
    )


def decided_or_read(
    flags: FeatureFlags, flag: str, decided: Optional[Mapping[str, bool]] = None
) -> bool:
    """Whether ``flag`` is on: the decision ``decided`` holds for it, as for a flag
    a run read once when it built the connector that reads it, or else the flag
    read now, off by default and with the flag it needs (``in_effect``)."""
    if decided is not None and flag in decided:
        return decided[flag]
    return in_effect(flags, flag)


class FeatureFlagClient:
    """
    Vendor-neutral feature flag client using OpenFeature with the LaunchDarkly
    server provider (``launchdarkly-openfeature-server``).

    Fail-safe by design: if the SDK key is missing or the LaunchDarkly service
    cannot be reached, construction raises ConfigurationError so the sync aborts
    rather than running against unknown flag state.
    """

    def __init__(self, sdk_key: Optional[str]) -> None:
        self._log = logging.getLogger(f"{__name__}.FeatureFlagClient")
        self._client: Optional[OpenFeatureClient] = None
        self._provider: Optional[LaunchDarklyProvider] = None
        # A domain of its own: closing this client stops this client's provider and
        # no other that the process registered with OpenFeature.
        self._domain = f"{FEATURE_FLAG_CONTEXT_KEY}-{next(_DOMAIN_NUMBERS)}"
        self._registered = False
        self._stopped = threading.Event()

        if not sdk_key:
            msg = "LAUNCHDARKLY_SDK_KEY not configured - aborting sync (Fail-Safe)."
            self._log.critical(msg)
            raise ConfigurationError(msg)

        try:
            # The provider owns its LaunchDarkly client; set_provider_and_wait blocks
            # until initialisation settles so a flag read never races the connection.
            provider = LaunchDarklyProvider(
                LDConfig(sdk_key=sdk_key), start_wait=PROVIDER_START_WAIT_SECONDS
            )
            self._provider = provider
            self._signal_when_stopped(provider)
            self._registered = True
            openfeature_api.set_provider_and_wait(provider, self._domain)

            if not provider.client.is_initialized():
                raise ConfigurationError(
                    "LaunchDarkly client failed to initialize (timeout/unreachable)."
                )

            self._client = openfeature_api.get_client(self._domain)
            self._log.info("LaunchDarkly OpenFeature provider initialised.")
        except ConfigurationError:
            self.close()
            raise
        except Exception as e:
            self.close()
            # Several SDK errors stringify to "", which would hide the cause.
            detail = sanitize_for_log(e) or type(e).__name__
            self._log.critical(
                "LaunchDarkly initialisation failed: %s. Aborting sync (Fail-Safe).", detail
            )
            raise ConfigurationError(
                f"LaunchDarkly initialisation failed: {detail}. Aborting sync (Fail-Safe)."
            ) from e

    def is_enabled(self, flag_key: str, default: bool = False) -> bool:
        """
        Evaluates a boolean flag. An evaluation error or a closed client aborts the
        sync rather than silently falling back, so a degraded flag service cannot
        flip connectors or destructive features on.
        """
        if self._client is None:
            raise ConfigurationError("FeatureFlagClient is closed - aborting sync (Fail-Safe).")
        try:
            ctx = EvaluationContext(targeting_key=FEATURE_FLAG_CONTEXT_KEY)
            return bool(self._client.get_boolean_value(flag_key, default, ctx))
        except Exception as e:
            self._log.error(
                "Flag evaluation failed for '%s': %s. Aborting sync (Fail-Safe).",
                sanitize_for_log(flag_key, 120),
                sanitize_for_log(e),
            )
            raise ConfigurationError(
                f"Flag evaluation failed for '{sanitize_for_log(flag_key, 120)}': "
                f"{sanitize_for_log(e)}. Aborting sync (Fail-Safe)."
            ) from e

    def _signal_when_stopped(self, provider: Any) -> None:
        """Makes ``provider`` set ``_stopped`` once its own shutdown has run.
        OpenFeature shuts a replaced provider down on a thread of its own; this is
        how ``close`` knows the LaunchDarkly client has flushed and stopped."""
        shutdown = provider.shutdown
        stopped = self._stopped

        def shut_down() -> None:
            try:
                shutdown()
            finally:
                stopped.set()

        provider.shutdown = shut_down

    def close(self) -> None:
        """Shuts this client's provider down, and no other: its domain is given a
        provider that does nothing, which makes OpenFeature stop the one it
        replaces, and the stop is waited for. Safe to call more than once."""
        self._client = None
        self._provider = None
        if not self._registered:
            return
        self._registered = False
        try:
            openfeature_api.set_provider(NoOpProvider(), self._domain)
            if self._stopped.wait(PROVIDER_STOP_WAIT_SECONDS):
                self._log.debug("OpenFeature provider shut down.")
            else:
                self._log.debug("OpenFeature provider did not stop in time.")
        except Exception as e:
            self._log.debug("OpenFeature shutdown error (non-fatal): %s", sanitize_for_log(e))
