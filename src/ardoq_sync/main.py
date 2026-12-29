import json
import logging
import os
import signal
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from types import FrameType
from typing import Any, List, Optional, Tuple

from ardoq_sync.architecture.drift import (
    detect_drift,
    load_inventory,
    load_servicenow_tree,
    publish_metrics,
)
from ardoq_sync.architecture.policy_config import PolicyConfigError
from ardoq_sync.architecture.policy_engine import pattern_library
from ardoq_sync.canonical.orchestrator import (
    CANONICAL_TASKS,
    build_canonical_orchestrator,
    build_canonical_publisher,
    canonical_orchestrator,
)
from ardoq_sync.canonical.settings import CanonicalSettings, reads_environment
from ardoq_sync.cli_arguments import (
    EXIT_DRIFT,
    RESET_MASKING_NAMES_CONFIRMATION,
    build_parser,
    parse_providers,
    parse_sources,
    validate_operation_args,
)
from ardoq_sync.config import Config
from ardoq_sync.connectors.architecture_as_code import ArchitectureAsCodeConnector
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.masking.departed import EARLIER_STATE_KEY
from ardoq_sync.masking.policy import MASKING_STATE_KEY
from ardoq_sync.publish_target import (
    API_PUBLISH_TARGET_SETTING,
    PUBLISH_TARGET_SETTING,
    OtherTargetStateError,
    PublishingOffError,
    adopted_state,
    check_state,
    publishing_off,
    require_publishing,
    written_to,
)
from ardoq_sync.setting_parsers import STATE_FILENAME, load_schedule_owner
from ardoq_sync.settings_sources import EnvironmentSettings
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.sync.aligner import ModelAligner
from ardoq_sync.sync.ardoq_readiness import auditor_for, environment_clients
from ardoq_sync.sync.backup import BackupManager
from ardoq_sync.sync.manager import SyncManager
from ardoq_sync.sync.multi_client import ArdoqMultiClient
from ardoq_sync.sync.read_model import build_read_model_publisher
from ardoq_sync.sync.unity_catalog import new_run_id
from ardoq_sync.utils.cribl import attach_cribl_handler
from ardoq_sync.utils.feature_flags import FeatureFlagClient, FeatureFlags
from ardoq_sync.utils.logging import AuditLogger, setup_root_logger
from ardoq_sync.utils.security import mask_sensitive_value, sanitize_for_log
from ardoq_sync.utils.timeutils import utc_now

# Named explicitly: under `python -m ardoq_sync.main`, __name__ is "__main__".
logger = logging.getLogger("ardoq_sync.main")
_audit = AuditLogger("cli")

REGIONAL_SYNC_SCHEDULE_UTC = (0, 6, 12, 18)

EXIT_OK = 0
EXIT_FAILURE = 1
DRIFT_EVIDENCE_CATEGORY = "architecture_drift"


def _forward_logs(settings: EngineSettings) -> None:
    attach_cribl_handler(
        settings.cribl_ingest_url, settings.cribl_auth_token, settings.cribl_log_level
    )


def _load_config() -> EngineSettings:
    """Reads this run's settings, then starts Cribl log forwarding if it is
    configured. The settings are handed to everything the run builds; they are
    also bound to ``Config``, for code that is not handed any."""
    settings = Config.load()
    _forward_logs(settings)
    return settings


def _load_publishing_config(what: str) -> EngineSettings:
    """The settings of a command that needs Ardoq. A deployment that
    publishes to no Ardoq environment refuses ``what`` here, before a client,
    a store or a flag client is built (ADR 0072). The command then builds its
    store with ``_publishing_store``."""
    settings = _load_config()
    require_publishing(settings, what)
    return settings


def _build_flags(settings: EngineSettings) -> FeatureFlagClient:
    return FeatureFlagClient(settings.get("LAUNCHDARKLY_SDK_KEY", required=True))


def _new_store(settings: EngineSettings) -> DatabricksStore:
    return DatabricksStore(settings.dbfs_base_path, settings.state_file)


def _publishing_store(settings: EngineSettings) -> DatabricksStore:
    """The store of a command that needs Ardoq, once its sync state is
    known to be the Ardoq target's: one written with no target records
    nothing that was pushed, and is not this command's to read, add to or
    reset (ADR 0072). Raises ``PublishingOffError`` for such a state, before
    the command builds a client."""
    store = _new_store(settings)
    store.require_state_of(settings)
    return store


def run_once(
    sources: Optional[List[str]] = None,
    request_id: Optional[str] = None,
    full_resync: bool = False,
) -> None:
    """Loads configuration and runs one sync, of every enabled source or of ``sources``.

    ``full_resync`` re-reads native-delta ``sources`` from the start.
    """
    settings = _load_config()
    flags = _build_flags(settings)
    try:
        SyncManager(flags, sources, settings).run(request_id, full_resync=full_resync)
    finally:
        flags.close()


def run_intel_enrichment(providers: Optional[List[str]], request_id: Optional[str]) -> None:
    """Re-pushes the model trees with fresh intelligence from ``providers`` (all if None)."""
    settings = _load_config()
    flags = _build_flags(settings)
    try:
        SyncManager(flags, settings=settings).enrich_model_trees(providers, request_id)
    finally:
        flags.close()


def run_ardoq_readiness(request_id: Optional[str]) -> int:
    """Checks every Ardoq environment against the use-case blueprint and signs the
    result (ADR 0031). Gaps are the result, not a failure: the exit code is a
    failure only when the check itself could not run."""
    settings = _load_publishing_config("The Ardoq readiness check")
    flags = _build_flags(settings)
    ardoq: Optional[ArdoqMultiClient] = None
    try:
        store = _publishing_store(settings)
        ardoq = ArdoqMultiClient(flags, settings=settings)
        result = auditor_for(flags, settings).run(environment_clients(ardoq), store, request_id)
        _publish_read_model(store, flags=flags, settings=settings)
    finally:
        if ardoq is not None:
            ardoq.close()
        flags.close()
    print(
        json.dumps(
            {
                "environments": list(result.environments),
                "summary": dict(result.summary),
                "gaps": result.gaps,
                "evidence": result.evidence,
            },
            indent=2,
        )
    )
    return EXIT_OK


def _next_run_time(now_utc: datetime) -> datetime:
    """Returns the next scheduled UTC run time, rolling over to tomorrow if needed."""
    today_runs = sorted(
        now_utc.replace(hour=hour, minute=0, second=0, microsecond=0)
        for hour in REGIONAL_SYNC_SCHEDULE_UTC
    )
    for run_time in today_runs:
        if run_time > now_utc:
            return run_time

    tomorrow = now_utc + timedelta(days=1)
    return tomorrow.replace(hour=min(REGIONAL_SYNC_SCHEDULE_UTC), minute=0, second=0, microsecond=0)


def _publish_read_model(
    store: DatabricksStore,
    backups: Optional[BackupManager] = None,
    flags: Optional[FeatureFlags] = None,
    settings: Optional[EngineSettings] = None,
) -> None:
    """Publishes new evidence, and with ``backups`` the backup list, for the API (ADR 0011).

    A no-op unless Unity Catalog publishing is on; never fails the operation. ``flags``
    is reused when the caller already holds a client, and is then left open.
    """
    owned = flags is None
    flags = flags or _build_flags(settings or Config.current())
    try:
        publisher = build_read_model_publisher(flags, store, settings=settings)
        if publisher is None:
            return
        if backups is not None:
            publisher.publish_backups(backups.describe_backups)
        publisher.publish_evidence()
    finally:
        if owned:
            flags.close()


def _backup_managers(
    store: DatabricksStore, flags: FeatureFlags, settings: Optional[EngineSettings] = None
) -> List[BackupManager]:
    """One BackupManager per Ardoq environment, highest priority first (ADR 0014).

    The highest-priority environment keeps the store's ``backups/``; the others use
    ``backups/env-<priority>/``.
    """
    environments = ArdoqMultiClient(flags, settings=settings).environments()
    return [
        BackupManager(env.client, store, None if index == 0 else env.priority)
        for index, env in enumerate(environments)
    ]


def _has_workspace(manager: BackupManager, workspace_id: str) -> bool:
    target = manager.ardoq.resolve_workspace(workspace_id)
    return any(ws.get("_id") == target for ws in manager.ardoq.fetch_workspaces())


def run_backup() -> int:
    """Backs up every accessible workspace in every Ardoq environment.

    A failure in one environment is logged and does not stop the others; only the
    highest-priority environment's backups are published for the API. Fails when any
    workspace of any environment was not backed up.
    """
    settings = _load_publishing_config("A workspace backup")
    store = _publishing_store(settings)
    flags = _build_flags(settings)
    try:
        managers = _backup_managers(store, flags, settings)
        complete = True
        for manager in managers:
            try:
                complete = manager.backup_all() and complete
            except Exception as e:
                complete = False
                logger.error(
                    "Backup of environment %s failed: %s",
                    manager.priority or "primary",
                    sanitize_for_log(e),
                    exc_info=True,
                )
        _publish_read_model(store, managers[0], flags, settings)
    finally:
        flags.close()
    if not complete:
        logger.error("Not every workspace was backed up; see the errors above.")
    return EXIT_OK if complete else EXIT_FAILURE


def run_scheduled() -> None:
    """One follow-the-sun cycle: back up every workspace, then sync every source.

    A failed backup is logged and does not stop the sync, as in ``--continuous``.
    A deployment that publishes to no Ardoq environment has no workspace to back
    up: the cycle says so and goes on to the sync (ADR 0072).
    """
    logger.info("Running follow-the-sun backup...")
    try:
        run_backup()
    except PublishingOffError as e:
        logger.info("No backup was made: %s", sanitize_for_log(str(e)))
    except Exception as e:
        logger.error("Backup failed: %s", sanitize_for_log(str(e)), exc_info=True)
    run_once()


def run_workspace_migration(
    action: str, workspace_id: str, confirm: str, request_id: Optional[str]
) -> int:
    """Archives a workspace in every environment, then purges or deletes it there
    unless ``action`` is "archive". Archives are kept.

    Runs without prompting: purges and deletions are requested through the API,
    with ``confirm`` equal to the workspace ID.
    """
    from ardoq_sync.migration import MigrationManager

    settings = _load_publishing_config(f"A workspace {action}")
    flags = _build_flags(settings)
    ardoq: Optional[ArdoqMultiClient] = None
    try:
        logger.info(
            "Running %s of workspace %s for request %s.",
            action,
            sanitize_for_log(workspace_id, 128),
            request_id or "-",
        )
        store = _publishing_store(settings)
        ardoq = ArdoqMultiClient(flags, settings=settings)
        migration_mgr = MigrationManager(ardoq, store, settings=settings)
        if action == "archive":
            done = migration_mgr.archive_workspace(workspace_id)
        elif action == "delete":
            done = migration_mgr.delete_workspace(workspace_id, confirm)
        else:
            done = migration_mgr.purge_workspace(workspace_id, confirm)
        return EXIT_OK if done else EXIT_FAILURE
    finally:
        if ardoq is not None:
            ardoq.close()
        flags.close()


def run_backup_workspace(workspace_id: str, kind: str) -> int:
    """Backs up one workspace in every environment; ``kind`` "full" forces a full backup.

    A lower environment without the workspace is skipped. Fails if the
    highest-priority environment's backup, or any other attempted one, failed.
    """
    settings = _load_publishing_config("A workspace backup")
    store = _publishing_store(settings)
    flags = _build_flags(settings)
    try:
        managers = _backup_managers(store, flags, settings)
        results: List[bool] = []
        for index, manager in enumerate(managers):
            if index > 0:
                try:
                    present = _has_workspace(manager, workspace_id)
                except Exception as e:
                    logger.error(
                        "Could not list workspaces in environment %s: %s",
                        manager.priority,
                        sanitize_for_log(e),
                    )
                    results.append(False)
                    continue
                if not present:
                    logger.info(
                        "Workspace %s is not in environment %s; skipped.",
                        sanitize_for_log(workspace_id, 128),
                        manager.priority,
                    )
                    continue
            results.append(manager.backup_workspace(workspace_id, force_full=kind == "full"))
        _publish_read_model(store, managers[0], flags, settings)
        return EXIT_OK if all(results) else EXIT_FAILURE
    finally:
        flags.close()


def run_restore(
    workspace_id: str, confirm: str, target: str, environment: Optional[int] = None
) -> int:
    """Restores a workspace without prompting; ``confirm`` must equal the workspace ID."""
    if confirm != workspace_id:
        logger.error("The restore confirmation does not match the workspace ID.")
        _audit.log("restore.cancelled", workspace_id=sanitize_for_log(workspace_id, 128))
        return EXIT_FAILURE
    return restore(workspace_id, None if target == "latest" else target, environment)


def run_accept_orphans(workspace_id: str, source: str, confirm: str) -> int:
    """Accepts the removal a deletion breaker last held back for one workspace and
    source: the components the aligner withheld and the catalogue items the
    lifecycle breaker withheld start their grace period now and are deleted after
    it unless they return. ``confirm`` must equal the workspace ID."""
    from ardoq_sync.sync.aligner import accept_withheld_orphans
    from ardoq_sync.sync.lifecycle import accept_withheld_items
    from ardoq_sync.sync.unpublished_trees import set_unreadable_copy_aside

    if confirm != workspace_id:
        logger.error("The accept_orphans confirmation does not match the workspace ID.")
        _audit.log(
            "aligner.orphans.acceptance_cancelled",
            workspace_id=sanitize_for_log(workspace_id, 128),
            source=source,
        )
        return EXIT_FAILURE
    settings = _load_config()
    store = _new_store(settings)
    state = store.load_state()
    # What the other publishing target held back is not this one's to accept.
    if not check_state(settings, state):
        logger.error("The sync state holds nothing yet; nothing accepted.")
        return EXIT_FAILURE
    now = utc_now()
    if publishing_off(settings) and set_unreadable_copy_aside(state, store, workspace_id, source):
        # The last Bronze copy of the tree could not be read (ADR 0072): the
        # operator accepts that nothing says what it held, the copy is kept
        # under another name, and the next read is the source's first.
        store.save_state(state)
        _audit.log("tree.last_copy.set_aside", workspace_id=workspace_id, source=source)
        logger.warning(
            "The last Bronze copy of %s could not be read and was set aside: its next "
            "read is taken as its first.",
            sanitize_for_log(source, 64),
        )
        return EXIT_OK
    accepted = accept_withheld_orphans(state, workspace_id, source, now)
    accepted_items = accept_withheld_items(state, workspace_id, source, now)
    if not accepted and not accepted_items:
        logger.error(
            "Nothing withheld for source %s in workspace %s; nothing accepted.",
            sanitize_for_log(source, 64),
            sanitize_for_log(workspace_id, 128),
        )
        return EXIT_FAILURE
    store.save_state(state)
    _audit.log(
        "aligner.orphans.accepted",
        workspace_id=workspace_id,
        source=source,
        accepted=accepted,
        accepted_items=accepted_items,
        trigger="operator",
    )
    logger.info(
        "Accepted %d withheld %s orphan(s) and %d catalogue item(s) in workspace %s.",
        accepted,
        sanitize_for_log(source, 64),
        accepted_items,
        sanitize_for_log(workspace_id, 128),
    )
    return EXIT_OK


def _schedule_moved_to_databricks() -> bool:
    """True, logged and audited, once SYNC_SCHEDULE_OWNER hands the schedule to Databricks."""
    if load_schedule_owner() != "databricks":
        return False
    logger.error(
        "SYNC_SCHEDULE_OWNER is 'databricks': the Databricks sync job runs the schedule "
        "under its lock (ADR 0010). Stopping --continuous."
    )
    _audit.log("scheduler.continuous.refused")
    return True


def run_continuous() -> int:
    """Runs backup + sync on the follow-the-sun schedule until interrupted.

    Before each cycle it reads SYNC_SCHEDULE_OWNER, and stops with EXIT_FAILURE
    once the Databricks sync job owns the schedule.
    """
    logger.info(
        "Continuous scheduler started - regional sync at UTC hours: %s. Press Ctrl+C to stop.",
        list(REGIONAL_SYNC_SCHEDULE_UTC),
    )
    run_number = 0

    while True:
        if _schedule_moved_to_databricks():
            return EXIT_FAILURE
        run_number += 1
        logger.info(
            "=== Scheduled run #%d | %s ===",
            run_number,
            datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        )
        try:
            run_scheduled()
            logger.info("=== Run #%d complete. ===", run_number)
        except Exception as e:
            logger.error(
                "=== Run #%d FAILED: %s ===", run_number, sanitize_for_log(str(e)), exc_info=True
            )

        now_utc = datetime.now(timezone.utc)
        next_run = _next_run_time(now_utc)
        interval_seconds = max(0.0, (next_run - now_utc).total_seconds())

        logger.info(
            "=== Handover complete. Next sync at %s (in %dh %dm). ===",
            next_run.strftime("%Y-%m-%d %H:%M:%S UTC"),
            int(interval_seconds // 3600),
            int((interval_seconds % 3600) // 60),
        )
        time.sleep(interval_seconds)


def _verified_settings(settings: EngineSettings) -> List[Tuple[str, Optional[str]]]:
    """The settings ``--verify-secrets`` reports, under the names API Management
    holds them by: Entrio's pair, then the URL and token of each Ardoq
    environment. An environment read from ``ARDOQ_BASE_URL_<priority>`` is named
    with its priority; the one built from the unnumbered pair is not. A
    deployment that publishes to no Ardoq environment holds neither and is
    asked for neither (ADR 0072)."""
    rows: List[Tuple[str, Optional[str]]] = [
        ("ENTRIO_API_KEY", settings.entrio_api_key),
        ("ENTRIO_BASE_URL", settings.entrio_base_url),
    ]
    if publishing_off(settings):
        return rows
    unnumbered = (settings.ardoq_base_url or "").rstrip("/")
    environments = settings.ardoq_environments
    for priority in sorted(environments):
        environment = environments[priority]
        suffix = "" if unnumbered and environment.get("url") == unnumbered else f"_{priority}"
        rows.append((f"ARDOQ_API_TOKEN{suffix}", environment.get("token")))
        rows.append((f"ARDOQ_BASE_URL{suffix}", environment.get("url")))
    if not environments:
        rows.append(("ARDOQ_API_TOKEN", settings.ardoq_api_token))
        rows.append(("ARDOQ_BASE_URL", settings.ardoq_base_url))
    return rows


def verify_secrets() -> int:
    """Confirms secret connectivity without revealing secret values."""
    print("=" * 60)
    print("SECRETS VERIFICATION MODE")
    print("=" * 60)
    print("\nNote: this mode verifies secret connectivity. Values are masked.\n")

    _audit.log("secrets.verify.start")
    try:
        settings = _load_config()
    except Exception as e:
        print(f"\n[FAIL] Secrets Verification Failed: {sanitize_for_log(str(e))}")
        _audit.log("secrets.verify.failure", error=sanitize_for_log(str(e)))
        return EXIT_FAILURE

    provider = settings.describe_provider()
    # The API reads its own setting and must name the same target (ADR 0072).
    print(f"Publish target: {settings.publish_target} ({API_PUBLISH_TARGET_SETTING} must agree)")
    print(f"Provider:       {provider['provider']}")
    print(f"APIM Service:   {provider['apim_service']}")
    print(f"Resource Group: {provider['resource_group']}\n")

    print("Secret Retrieval Test:")
    print("-" * 60)
    for key_name, value in _verified_settings(settings):
        if value:
            print(
                f"[OK] {key_name:25} Length: {len(value):3}  Value: {mask_sensitive_value(value)}"
            )
        else:
            print(f"[FAIL] {key_name:25} NOT FOUND")

    _audit.log("secrets.verify.complete")
    print("\n" + "=" * 60)
    print("[OK] Secrets verification complete!")
    print("=" * 60)
    return EXIT_OK


def run_migration() -> None:
    """Runs the interactive workspace purge/delete wizard."""
    from ardoq_sync.migration import MigrationManager

    settings = _load_publishing_config("The workspace purge and delete wizard")
    flags = _build_flags(settings)
    ardoq: Optional[ArdoqMultiClient] = None
    try:
        store = _publishing_store(settings)
        ardoq = ArdoqMultiClient(flags, settings=settings)
        migration_mgr = MigrationManager(ardoq, store, settings=settings)
        migration_mgr.run_interactive_wizard()
    finally:
        if ardoq is not None:
            ardoq.close()
        flags.close()


def _open_masking_record(ardoq: ArdoqMultiClient, store: DatabricksStore) -> None:
    """Hands ``ardoq`` what a push outside a sync run needs of the sync state
    to push to an environment that may be masked (ADR 0061): the state each
    environment was left in, and the record of the names of the masked trees.
    A record the state itself held is moved to its store. A deployment
    without a masking key reads nothing."""
    if not ardoq.may_mask:
        return
    state = store.load_state()
    ardoq.masking_states(state.get(MASKING_STATE_KEY))
    earlier = EARLIER_STATE_KEY in state
    ardoq.open_departed_names(store, state)
    if earlier and EARLIER_STATE_KEY not in state:
        store.save_state(state)


def run_reset_masking_names(confirm: str) -> int:
    """Removes the record of the names of the masked trees, for an operator
    who accepts that the names that left their trees before are then known
    to nothing (Runbook 34): the way out where the record is lost or cannot
    be read. ``confirm`` must be ``RESET_MASKING_NAMES_CONFIRMATION``."""
    if confirm != RESET_MASKING_NAMES_CONFIRMATION:
        logger.error(
            "The confirmation of --reset-masking-names must be %s.",
            RESET_MASKING_NAMES_CONFIRMATION,
        )
        _audit.log("ardoq.masking.record_reset_cancelled")
        return EXIT_FAILURE
    settings = _load_config()
    # The record is of the names pushed to a masked Ardoq environment: a
    # deployment that publishes to none holds no such record (ADR 0072).
    require_publishing(settings, "A reset of the record of the names of the masked trees")
    generation = _new_store(settings).reset_masking_names()
    _audit.log("ardoq.masking.record_reset", generation=generation, trigger="operator")
    logger.warning(
        "The record of the names of the masked trees was reset: the next masked run "
        "starts a new one (Runbook 34)."
    )
    return EXIT_OK


def run_adopt_publish_target(confirm: str) -> int:
    """Starts the sync state over for the publishing target the deployment is
    now set to (ADR 0072, Runbook 36): every catalogue and every record of the
    other target is removed, so the next run finds everything new, and for the
    Ardoq target pushes everything. Only the record of the archives made is
    kept. ``confirm`` must name the target ``PUBLISH_TARGET`` is set to, so the
    setting is changed first and the operator says which way the move goes.

    A state the other target wrote is started over, and so is one that
    records nothing, whose catalogues may be what the other target left. A
    state in which this target has recorded anything is left as it is, with
    its catalogues: the command is no way to reset a deployment in use."""
    settings = _load_config()
    target = settings.publish_target
    if confirm != target:
        logger.error(
            "The confirmation of --adopt-publish-target must be the target %s is set to (%s).",
            PUBLISH_TARGET_SETTING,
            target,
        )
        _audit.log("sync.publish_target.adoption_cancelled", publish_target=target)
        return EXIT_FAILURE
    store = _new_store(settings)
    state = store.load_state()
    try:
        in_use = check_state(settings, state) and written_to(state)
    except OtherTargetStateError:
        in_use = False
    if in_use:
        logger.info(
            "The sync state already belongs to the publishing target %s and holds its "
            "records; nothing was changed.",
            target,
        )
        return EXIT_OK
    store.adopt_publish_target(adopted_state(target, store.kept_archives()))
    _audit.log("sync.publish_target.adopted", publish_target=target, trigger="operator")
    logger.warning(
        "The sync state was started over for the publishing target %s: the next run "
        "finds every item new (Runbook 36).",
        target,
    )
    return EXIT_OK


def migrate_iriusrisk() -> int:
    """Pushes the IriusRisk threat library into Ardoq as a knowledge base, writes its
    tree to Bronze beside the sync's trees, and stages it for the canonical data model
    when that is on."""
    from ardoq_sync.connectors.iriusrisk import LIBRARY_SOURCE_NAME, IriusRiskConnector

    settings = _load_publishing_config("The IriusRisk threat library migration")
    flags = _build_flags(settings)
    connector: Optional[IriusRiskConnector] = None
    ardoq: Optional[ArdoqMultiClient] = None
    try:
        logger.info("Extracting threat libraries from IriusRisk...")
        connector = IriusRiskConnector.create(settings=settings)
        if connector is None:
            logger.error("Failed to initialise IriusRiskConnector - check its configuration.")
            return EXIT_FAILURE

        nodes = connector.parse_libraries(connector.fetch_threat_libraries())
        if not nodes:
            logger.warning("No threat library content was returned; nothing to migrate.")
            return EXIT_OK

        workspace_id = connector.get_ardoq_workspace_id()
        store = _publishing_store(settings)
        store.write_source_raw(f"{LIBRARY_SOURCE_NAME}_tree", nodes)
        _audit.log("iriusrisk.migrate.start", workspace_id=workspace_id, nodes=len(nodes))
        ardoq = ArdoqMultiClient(flags, settings=settings)
        _open_masking_record(ardoq, store)
        # Through the aligner, so that no component of another owner is taken over
        # (ADR 0088). Without marks it deletes nothing.
        aligner = ModelAligner(ardoq)
        aligner.align_workspace(workspace_id, nodes, LIBRARY_SOURCE_NAME)
        if not aligner.last_push_succeeded:
            logger.error("The IriusRisk threat library was not pushed; the errors above say why.")
            return EXIT_FAILURE
        _stage_for_canonical(flags, store, LIBRARY_SOURCE_NAME, nodes, settings)
        logger.info("IriusRisk threat library migration complete.")
        _audit.log("iriusrisk.migrate.complete", workspace_id=workspace_id)
        return EXIT_OK
    finally:
        if ardoq is not None:
            ardoq.close()
        if connector is not None:
            connector.close()
        flags.close()


def _stage_for_canonical(
    flags: FeatureFlags,
    store: DatabricksStore,
    source: str,
    records: List[Any],
    settings: Optional[EngineSettings] = None,
) -> None:
    """Hands ``records`` to the canonical data model under a run ID of their own, as a
    sync hands its sources'. It never fails the caller; the publisher audits its own
    failures."""
    try:
        publisher = build_canonical_publisher(flags, store, settings=settings)
        if publisher is None:
            return
        publisher.publish(new_run_id(utc_now()), {source: records})
    except Exception as e:
        logger.error(
            "Staging %s for the canonical data model failed: %s",
            sanitize_for_log(source, 64),
            sanitize_for_log(e),
        )


def archive_iriusrisk() -> int:
    """Archives every IriusRisk project before decommissioning."""
    from ardoq_sync.migration import MigrationManager

    settings = _load_publishing_config("The IriusRisk archive")
    flags = _build_flags(settings)
    ardoq: Optional[ArdoqMultiClient] = None
    try:
        store = _publishing_store(settings)
        ardoq = ArdoqMultiClient(flags, settings=settings)
        migration_mgr = MigrationManager(ardoq, store, settings=settings)
        path = migration_mgr.archive_iriusrisk()
        if not path:
            logger.error("IriusRisk archive failed - see logs for details.")
            return EXIT_FAILURE
        logger.info("IriusRisk archive complete. Path: %s", path)
        return EXIT_OK
    finally:
        if ardoq is not None:
            ardoq.close()
        flags.close()


def restore(
    workspace_id: str, target_timestamp: Optional[str], environment: Optional[int] = None
) -> int:
    """Restores a workspace to a point in time (or to the latest backup).

    ``environment`` is the priority of the Ardoq environment to restore, from its own
    backups; ``None`` means the highest priority. An unconfigured priority fails.
    """
    settings = _load_publishing_config("A workspace restore")
    flags = _build_flags(settings)
    try:
        # Before a client is built: the state a restore resets must be this
        # target's own (ADR 0072).
        store = _publishing_store(settings)
        environments = ArdoqMultiClient(flags, settings=settings).environments()
        index = next(
            (
                i
                for i, env in enumerate(environments)
                if environment is None or env.priority == environment
            ),
            None,
        )
        if index is None:
            logger.error("Ardoq environment %s is not configured.", environment)
            _audit.log(
                "restore.failure",
                workspace_id=sanitize_for_log(workspace_id, 128),
                error=f"environment {environment} is not configured",
            )
            return EXIT_FAILURE
        selected = environments[index]
        manager = BackupManager(selected.client, store, None if index == 0 else selected.priority)
        restored = manager.restore_workspace(workspace_id, target_timestamp)
        if restored and index == 0:
            # The catalogs remember what the sources pushed after the backup, so an
            # incremental run would leave the restored primary components as they were.
            # Restoring a lower environment leaves the primary sync state untouched.
            # Only the sources of the restored workspace are reset; a workspace no
            # configured source pushes to resets them all, as before.
            sources = settings.sources_in_workspace(workspace_id, selected.priority)
            if sources:
                # The record of what a push named is kept by the configured
                # ID, whichever of its IDs the workspace was restored by.
                store.reset_sources(
                    sources,
                    forget_alert_window="Entrio" in sources,
                    workspace_ids=settings.workspace_known_as(workspace_id, selected.priority),
                )
                logger.info(
                    "Sync state reset for %s: their next run pushes everything again.",
                    ", ".join(sorted(sources)),
                )
            else:
                store.reset_state()
                logger.info("Sync state reset: the next run pushes every source again.")
        return EXIT_OK if restored else EXIT_FAILURE
    finally:
        flags.close()


def run_canonical_task(task: str) -> int:
    """Runs one task of the canonical data model, as one step of its Lakeflow job.

    The job's cluster says to read the settings from its environment, as its own
    identity, which has no APIM access (ADR 0015). Otherwise the task loads them
    from APIM and reads the feature flag, as the sync does.
    """
    if reads_environment(os.environ):
        return _run_canonical_task_from_environment(task)
    settings = _load_config()
    flags = _build_flags(settings)
    try:
        orchestrator = build_canonical_orchestrator(
            flags, _new_store(settings), engine_settings=settings
        )
        if orchestrator is None:
            logger.error(
                "The canonical data model is disabled or not configured; %s did not run.", task
            )
            return EXIT_FAILURE
        return EXIT_OK if orchestrator.run_task(task).ok else EXIT_FAILURE
    finally:
        flags.close()


def _run_canonical_task_from_environment(task: str) -> int:
    _forward_logs(EngineSettings.load_log_forwarding(EnvironmentSettings(os.environ)))
    settings = CanonicalSettings.from_environment(os.environ)
    store = DatabricksStore(
        settings.dbfs_base_path, os.path.join(settings.dbfs_base_path, STATE_FILENAME)
    )
    logger.info("Canonical task %s runs on the settings of its environment.", task)
    return EXIT_OK if canonical_orchestrator(settings, store).run_task(task).ok else EXIT_FAILURE


def run_drift(fail_on_drift: bool) -> int:
    """Compares the configured architecture with the cloud inventory in Bronze."""
    settings = _load_config()
    manifest_path = settings.architecture_as_code_manifest_path
    if not manifest_path:
        logger.error("ARCHITECTURE_AS_CODE_MANIFEST_PATH is not configured - nothing to compare.")
        return EXIT_FAILURE
    # Drift compares runtime with inventory; a risk breach is recorded, not enforced.
    connector = ArchitectureAsCodeConnector(manifest_path, "drift", enforce_risk_policy=False)
    parsed = connector.load_manifest()
    # The sync writes each cloud source's tree to Bronze as <source>_tree_raw.json.
    inventory = load_inventory(settings.dbfs_base_path)
    try:
        patterns = pattern_library(parsed, settings.reference_patterns_path)
    except PolicyConfigError as error:
        # Drift without the library would silently drop the pattern baselines.
        logger.error("Cannot run drift: %s", sanitize_for_log(error))
        return EXIT_FAILURE
    # With it, a bound resource is checked against what the CMDB holds for it too.
    servicenow = load_servicenow_tree(settings.dbfs_base_path)
    report = detect_drift(parsed, inventory, utc_now(), patterns, servicenow=servicenow)
    publish_metrics(report, "ArchitectureAsCode")
    store = _new_store(settings)
    evidence = store.write_evidence(
        DRIFT_EVIDENCE_CATEGORY,
        "ArchitectureAsCode",
        {**report.to_dict(), "riskPolicyViolations": connector.last_risk_violations},
        signing_key=settings.hmac_salt_key,
    )
    _publish_read_model(store, settings=settings)
    summary = report.to_dict()
    print(
        json.dumps(
            {
                "providersEvaluated": summary["providersEvaluated"],
                "summary": summary["summary"],
                "notEvaluated": len(summary["notEvaluated"]),
                "evidence": evidence,
            },
            indent=2,
        )
    )
    return EXIT_DRIFT if fail_on_drift and report.has_drift else EXIT_OK


def main(argv: Optional[List[str]] = None) -> int:
    setup_root_logger()
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.fail_on_drift and not args.drift:
        parser.error("--fail-on-drift requires --drift.")
    validate_operation_args(parser, args)
    sources = parse_sources(parser, args.sources)
    providers = parse_providers(parser, args.providers)
    request_id = args.request_id or None
    operation = args.operation
    environment = int(args.environment) if args.environment else None

    # A pod or job cancellation sends SIGTERM: unwinding as an interrupt closes the
    # connectors and flushes the log handlers instead of being killed mid-run.
    previous = _install_termination_handler()
    try:
        if args.verify_secrets:
            return verify_secrets()
        if args.reset_masking_names is not None:
            return run_reset_masking_names(args.reset_masking_names)
        if args.adopt_publish_target is not None:
            return run_adopt_publish_target(args.adopt_publish_target)
        if args.migrate:
            run_migration()
        elif args.migrate_iriusrisk:
            return migrate_iriusrisk()
        elif args.archive_iriusrisk:
            return archive_iriusrisk()
        elif args.continuous:
            return run_continuous()
        elif args.backup:
            return run_backup()
        elif args.restore:
            workspace_id, timestamp = args.restore
            return restore(
                workspace_id, None if timestamp.lower() == "latest" else timestamp, environment
            )
        elif args.drift:
            return run_drift(args.fail_on_drift)
        elif operation == "scheduled":
            run_scheduled()
        elif operation in ("purge", "delete", "archive"):
            return run_workspace_migration(operation, args.workspace_id, args.confirm, request_id)
        elif operation == "backup":
            return run_backup_workspace(args.workspace_id, args.backup_kind or "auto")
        elif operation == "restore":
            return run_restore(
                args.workspace_id, args.confirm, args.target or "latest", environment
            )
        elif operation == "iriusrisk_migrate":
            return migrate_iriusrisk()
        elif operation == "intel_enrich":
            run_intel_enrichment(providers, request_id)
        elif operation == "accept_orphans":
            return run_accept_orphans(
                args.workspace_id, sources[0] if sources else "", args.confirm
            )
        elif operation == "resync":
            run_once(sources, request_id, full_resync=True)
        elif operation == "ardoq_readiness":
            return run_ardoq_readiness(request_id)
        elif operation in CANONICAL_TASKS:
            return run_canonical_task(operation)
        else:
            run_once(sources, request_id)
    except KeyboardInterrupt:
        logger.info("Interrupted - shutting down.")
        return EXIT_FAILURE
    except PublishingOffError as e:
        logger.error("Run failed: %s", sanitize_for_log(str(e)), exc_info=True)
        if request_id and operation in _DONE_IN_ARDOQ and not isinstance(e, OtherTargetStateError):
            _api_disagrees(operation, request_id)
        return EXIT_FAILURE
    except Exception as e:
        logger.error("Run failed: %s", sanitize_for_log(str(e)), exc_info=True)
        return EXIT_FAILURE
    finally:
        _restore_termination_handler(previous)

    return EXIT_OK


# The operations the API refuses itself where it is told the deployment
# publishes to no Ardoq environment.
_DONE_IN_ARDOQ = frozenset(
    {"purge", "delete", "archive", "backup", "restore", "iriusrisk_migrate", "ardoq_readiness"}
)


def _api_disagrees(operation: Optional[str], request_id: str) -> None:
    """Says that the API and the sync name two publishing targets (ADR 0072).
    The API refuses what is done in Ardoq itself where it is told the
    deployment publishes to none; a request for it that reached the sync and
    was refused here shows the API was not told."""
    logger.error(
        "The API asked for this (request %s) and the sync publishes to no Ardoq "
        "environment: the two are set differently. Set %s to none for the API "
        "(Terraform publish_target), or %s to ardoq for the sync (Runbook 36).",
        sanitize_for_log(request_id, 64),
        API_PUBLISH_TARGET_SETTING,
        PUBLISH_TARGET_SETTING,
    )
    _audit.log(
        "sync.publish_target.disagreement",
        operation=operation or "",
        request_id=sanitize_for_log(request_id, 64),
    )


def _on_termination(signum: int, frame: Optional[FrameType]) -> None:
    raise KeyboardInterrupt(f"signal {signum}")


def _install_termination_handler() -> Any:
    """Turns SIGTERM into an interrupt for this call; returns the handler it replaced,
    or None off the main thread, where no handler can be set."""
    if threading.current_thread() is not threading.main_thread():
        return None
    return signal.signal(signal.SIGTERM, _on_termination)


def _restore_termination_handler(previous: Any) -> None:
    if previous is not None:
        signal.signal(signal.SIGTERM, previous)


def cli() -> None:
    """The ``ardoq-sync`` command and the Databricks wheel task's entry point.

    A wheel task calls its entry point and ignores what it returns, so a run
    that failed must leave through its exit status or the task reads as passed.
    """
    code = main()
    if code != EXIT_OK:
        sys.exit(code)


if __name__ == "__main__":
    cli()
