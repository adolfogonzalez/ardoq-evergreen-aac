import concurrent.futures
import html
import logging
import time
from string import Template
from typing import Any, Callable, Dict, List, Optional, Tuple, TypeVar

from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.sync.multi_client import (
    SECONDARY_SYNC_ATTEMPTS,
    ArdoqEnvironment,
    ArdoqMultiClient,
)
from ardoq_sync.utils.exceptions import ValidationError
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import redact_sensitive_fields, sanitize_for_log, validate_id
from ardoq_sync.utils.timeutils import utc_now

# Storage key for archives that do not belong to an Ardoq environment.
IRIUSRISK_ARCHIVE_ENVIRONMENT = "iriusrisk"
IRIUSRISK_ARCHIVE_ID = "iriusrisk_legacy"

T = TypeVar("T")

_GERUNDS = {"purge": "purging", "delete": "deleting"}

_LEDGER_TEMPLATE = Template("""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <title>Legacy Architecture Ledger - ${workspace_id}</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; }
        table { border-collapse: collapse; width: 100%; }
        th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }
        th { background-color: #f2f2f2; }
        .header { margin-bottom: 20px; }
        #searchInput { margin-bottom: 10px; padding: 5px; width: 300px; }
    </style>
</head>
<body>
    <div class="header">
        <h1>Legacy Architecture Ledger</h1>
        <p><strong>Workspace ID:</strong> ${workspace_id}</p>
        <p><strong>Archived At:</strong> ${archived_at}</p>
    </div>
    <input type="text" id="searchInput" placeholder="Search components...">
    <table id="ledgerTable">
        <tr><th>Name</th><th>Type ID</th><th>Description</th></tr>
${table_rows}
    </table>
    <script>
    document.getElementById("searchInput").addEventListener("keyup", function () {
        var filter = this.value.toUpperCase();
        var rows = document.getElementById("ledgerTable").getElementsByTagName("tr");
        for (var i = 1; i < rows.length; i++) {
            var cells = rows[i].getElementsByTagName("td");
            var match = false;
            for (var j = 0; j < cells.length; j++) {
                if ((cells[j].textContent || "").toUpperCase().indexOf(filter) > -1) {
                    match = true;
                    break;
                }
            }
            rows[i].style.display = match ? "" : "none";
        }
    });
    </script>
</body>
</html>
""")


class MigrationManager:
    """Archives, renders and decommissions Ardoq workspaces in every environment.

    A purge or deletion follows strict promotion ordering: the highest-priority
    environment is archived and changed first and alone, and its failure stops the
    operation; the other environments are then archived and changed concurrently,
    each step retried with backoff. Archives are kept.
    """

    def __init__(
        self,
        ardoq: ArdoqMultiClient,
        store: DatabricksStore,
        sleep: Callable[[float], None] = time.sleep,
        settings: Optional[EngineSettings] = None,
    ) -> None:
        self._log = logging.getLogger(f"{__name__}.MigrationManager")
        self._settings = settings
        self._audit = AuditLogger("MigrationManager")
        self.ardoq = ardoq
        self.store = store
        self._sleep = sleep

    def render_ledger(self, workspace_id: str, archive: Dict[str, Any]) -> str:
        """A standalone searchable HTML ledger; every interpolated value is escaped."""
        components = archive.get("components") or ()
        rows = "\n".join(
            "        <tr><td>{}</td><td>{}</td><td>{}</td></tr>".format(
                html.escape(str(component.get("name", "Unknown"))),
                html.escape(str(component.get("typeId", "Unknown"))),
                html.escape(str(component.get("description", ""))),
            )
            for component in components
            if is_json_object(component)
        )
        return _LEDGER_TEMPLATE.substitute(
            workspace_id=html.escape(str(workspace_id)),
            archived_at=html.escape(str(archive.get("archived_at", "Unknown"))),
            table_rows=rows,
        )

    def create_legacy_archive(
        self, workspace_id: str, environment: ArdoqEnvironment
    ) -> Optional[str]:
        """Archives one workspace of one environment; None when nothing was written."""
        label = environment.label
        try:
            archive = {
                "workspace_id": workspace_id,
                "environment": {
                    "priority": environment.priority,
                    "label": label,
                    "host": environment.host,
                },
                "archived_at": utc_now().isoformat(),
                "components": environment.client.fetch_components(workspace_id),
                "references": environment.client.fetch_references(workspace_id),
            }
            # Before the ledger is rendered from it: neither file holds a credential.
            archive = redact_sensitive_fields(archive)
            path = self.store.save_archive(
                workspace_id,
                str(environment.priority),
                archive,
                self.render_ledger(workspace_id, archive),
            )
        except Exception as e:
            self._log.error(
                "Failed to archive workspace '%s' in %s: %s",
                workspace_id,
                label,
                sanitize_for_log(e),
            )
            self._audit.log(
                "migration.archive.failure",
                workspace_id=workspace_id,
                environment=label,
                error=sanitize_for_log(str(e)),
            )
            return None
        self._log.info("Archived workspace '%s' in %s to %s", workspace_id, label, path)
        self._audit.log("migration.archive.complete", workspace_id=workspace_id, environment=label)
        return path

    def archive_iriusrisk(self) -> Optional[str]:
        """Archives every IriusRisk project before decommissioning."""
        from ardoq_sync.connectors.iriusrisk import IriusRiskConnector

        self._log.info("Creating an archive of every IriusRisk project...")
        connector: Optional[IriusRiskConnector] = None
        try:
            connector = IriusRiskConnector.create(settings=self._settings)
            if connector is None:
                self._log.error("IriusRiskConnector could not be created. Missing config.")
                return None
            archive = {
                "workspace_id": IRIUSRISK_ARCHIVE_ID,
                "archived_at": utc_now().isoformat(),
                # Raw IriusRisk projects stand in for components in the ledger.
                "components": connector.fetch_data(),
                "references": [],
            }
            archive = redact_sensitive_fields(archive)
            path = self.store.save_archive(
                IRIUSRISK_ARCHIVE_ID,
                IRIUSRISK_ARCHIVE_ENVIRONMENT,
                archive,
                self.render_ledger(IRIUSRISK_ARCHIVE_ID, archive),
            )
        except Exception as e:
            self._log.error("Failed to archive IriusRisk: %s", sanitize_for_log(e))
            self._audit.log(
                "migration.archive.failure",
                workspace_id=IRIUSRISK_ARCHIVE_ID,
                error=sanitize_for_log(str(e)),
            )
            return None
        finally:
            if connector is not None:
                connector.close()
        self._log.info("IriusRisk archive saved to %s", path)
        self._audit.log("migration.archive.complete", workspace_id=IRIUSRISK_ARCHIVE_ID)
        return path

    @staticmethod
    def _parse_workspace_ids(raw: str) -> List[str]:
        return [part.strip() for part in raw.split(",") if part.strip()]

    @staticmethod
    def _confirm(action: str, workspace_ids: List[str]) -> bool:
        """Requires an explicit typed confirmation before an irreversible operation."""
        print(f"\nAbout to {action} {len(workspace_ids)} workspace(s) in every environment:")
        for workspace_id in workspace_ids:
            print(f"  - {workspace_id}")
        answer = input(f"This cannot be undone. Type '{action}' to confirm: ").strip()
        return answer == action

    def _apply_to_workspaces(self, action: str, workspace_ids: List[str]) -> None:
        """Archives, then applies the destructive action to each workspace."""
        if not workspace_ids or not self._confirm(action, workspace_ids):
            if workspace_ids:
                print(f"[FAIL] {action} cancelled.")
                self._audit.log(f"migration.{action}.cancelled", count=len(workspace_ids))
            return
        for workspace_id in workspace_ids:
            try:
                validate_id(workspace_id, "Workspace ID")
            except Exception as e:
                self._log.error("Skipping invalid workspace id: %s", sanitize_for_log(e))
                continue
            if self._apply(action, workspace_id):
                print(f"[OK] {action.capitalize()}d workspace {workspace_id}")
            else:
                print(f"[FAIL] Failed to {action} workspace {workspace_id}")

    def _attempt(self, step: Callable[[], T], attempts: int) -> T:
        """Runs ``step`` up to ``attempts`` times with 1 s, 2 s, ... backoff."""
        for attempt in range(attempts):
            try:
                return step()
            except Exception:
                if attempt == attempts - 1:
                    raise
                self._sleep(2**attempt)
        raise AssertionError("unreachable")

    def _archive_step(self, workspace_id: str, environment: ArdoqEnvironment) -> str:
        path = self.create_legacy_archive(workspace_id, environment)
        if path is None:
            raise RuntimeError(f"archive failed in {environment.label}")
        return path

    def _has_workspace(self, workspace_id: str, environment: ArdoqEnvironment) -> bool:
        target = environment.client.resolve_workspace(workspace_id)
        return any(
            workspace.get("_id") == target for workspace in environment.client.fetch_workspaces()
        )

    def _apply_in(
        self,
        action: str,
        workspace_id: str,
        environment: ArdoqEnvironment,
        attempts: int,
        required: bool,
        on_archived: Optional[Callable[[str], None]] = None,
    ) -> Tuple[str, Optional[str]]:
        """Archives, then changes one environment: (outcome, archive path).

        The outcome is ``done``, ``skipped`` (an optional environment without the
        workspace) or ``failed``; a failed archive leaves the environment unchanged.
        """
        label = environment.label
        client = environment.client
        doing = _GERUNDS[action]
        operation = client.purge_workspace if action == "purge" else client.delete_workspace
        try:
            present = self._attempt(
                lambda: self._has_workspace(workspace_id, environment), attempts
            )
        except Exception as e:
            self._log.error("Could not list workspaces in %s: %s", label, sanitize_for_log(e))
            present = None
        if present is False and not required:
            self._log.info("Workspace '%s' is not in %s; skipped.", workspace_id, label)
            self._audit.log(
                f"migration.{action}.skipped", workspace_id=workspace_id, environment=label
            )
            return "skipped", None
        if not present:
            reason = "workspace not found" if present is False else "workspace list failed"
            self._audit.log(
                f"migration.{action}.failure",
                workspace_id=workspace_id,
                environment=label,
                error=f"{reason}; environment left unchanged",
            )
            return "failed", None
        try:
            path = self._attempt(lambda: self._archive_step(workspace_id, environment), attempts)
        except Exception:
            self._log.error(
                "Not %s workspace '%s' in %s: it could not be archived first.",
                doing,
                workspace_id,
                label,
            )
            self._audit.log(
                f"migration.{action}.failure",
                workspace_id=workspace_id,
                environment=label,
                error="archive failed; environment left unchanged",
            )
            return "failed", None
        if on_archived is not None:
            on_archived(path)
        self._log.info("%s workspace '%s' in %s...", doing.capitalize(), workspace_id, label)
        self._audit.log(f"migration.{action}.start", workspace_id=workspace_id, environment=label)
        try:
            self._attempt(lambda: operation(workspace_id), attempts)
        except Exception as e:
            safe_error = sanitize_for_log(str(e))
            self._log.error(
                "Failed to %s workspace '%s' in %s: %s", action, workspace_id, label, safe_error
            )
            self._audit.log(
                f"migration.{action}.failure",
                workspace_id=workspace_id,
                environment=label,
                error=safe_error,
            )
            return "failed", path
        self._audit.log(f"migration.{action}.success", workspace_id=workspace_id, environment=label)
        return "done", path

    def _apply(self, action: str, workspace_id: str) -> bool:
        """Purges or deletes one workspace in every environment; False if any failed."""
        environments = self.ardoq.environments()
        primary, lower = environments[0], environments[1:]
        archives: Dict[str, str] = {}
        # A deletion that failed in a lower environment is finished by rerunning it. By
        # then the workspace is gone from the primary, which may be skipped only when
        # its archive proves the workspace existed there.
        resumable = action == "delete" and self.store.has_archive(
            workspace_id, str(primary.priority), str(primary.priority)
        )
        primary_key = str(primary.priority)

        def record_primary(path: str) -> None:
            # Before the primary changes: a run stopped while a lower environment was
            # retried can then be resumed, the archive proving the workspace existed.
            self.store.record_archives(workspace_id, {primary_key: path}, primary_key)

        outcome, path = self._apply_in(
            action, workspace_id, primary, 1, required=not resumable, on_archived=record_primary
        )
        self._last_primary_changed = outcome == "done"
        if path:
            archives[str(primary.priority)] = path
        failed = [primary.label] if outcome == "failed" else []
        if not failed and lower:
            with concurrent.futures.ThreadPoolExecutor(max_workers=len(lower)) as executor:
                futures = {
                    executor.submit(
                        self._apply_in,
                        action,
                        workspace_id,
                        environment,
                        SECONDARY_SYNC_ATTEMPTS,
                        False,
                    ): environment
                    for environment in lower
                }
                for future in concurrent.futures.as_completed(futures):
                    environment = futures[future]
                    outcome, path = future.result()
                    if path:
                        archives[str(environment.priority)] = path
                    if outcome == "failed":
                        failed.append(environment.label)
        self.store.record_archives(workspace_id, archives, str(primary.priority))
        if failed:
            self._log.error(
                "%s of workspace '%s' failed in: %s.",
                action.capitalize(),
                workspace_id,
                ", ".join(sorted(failed)),
            )
            return False
        return True

    def purge_workspace(self, workspace_id: str, confirm: str) -> bool:
        """Archives and purges one workspace in every environment (API-requested purges)."""
        return self._destroy("purge", workspace_id, confirm)

    def delete_workspace(self, workspace_id: str, confirm: str) -> bool:
        """Archives and deletes one workspace in every environment (API-requested deletions)."""
        return self._destroy("delete", workspace_id, confirm)

    def archive_workspace(self, workspace_id: str) -> bool:
        """Archives one workspace in every environment that holds it; changes nothing.

        False when the highest-priority environment lacks it or any archive failed.
        """
        if not workspace_id:
            raise ValidationError("A workspace ID is required to archive.")
        validate_id(workspace_id, "Workspace ID")
        environments = self.ardoq.environments()
        archives: Dict[str, str] = {}
        succeeded = True
        for index, environment in enumerate(environments):
            try:
                present = self._has_workspace(workspace_id, environment)
            except Exception as e:
                self._log.error(
                    "Could not list workspaces in %s: %s", environment.label, sanitize_for_log(e)
                )
                succeeded = False
                continue
            if not present:
                if index == 0:
                    self._log.error("Workspace '%s' is not in %s.", workspace_id, environment.label)
                    succeeded = False
                continue
            path = self.create_legacy_archive(workspace_id, environment)
            if path is None:
                succeeded = False
            else:
                archives[str(environment.priority)] = path
        self.store.record_archives(workspace_id, archives, str(environments[0].priority))
        return succeeded

    def _destroy(self, action: str, workspace_id: str, confirm: str) -> bool:
        """``confirm`` must equal the workspace ID, the same typed confirmation the API
        checks. Sync state is reset afterwards so the next run is a full sync, as the
        interactive wizard does.
        """
        if not workspace_id:
            raise ValidationError(f"A workspace ID is required to {action}.")
        validate_id(workspace_id, "Workspace ID")
        if confirm != workspace_id:
            self._audit.log(f"migration.{action}.cancelled", count=1)
            raise ValidationError(f"The {action} confirmation does not match the workspace ID.")
        self._last_primary_changed = False
        succeeded = self._apply(action, workspace_id)
        if succeeded or self._last_primary_changed:
            self.store.reset_state()
        return succeeded

    def run_interactive_wizard(self) -> None:
        """CLI loop to archive and then purge or delete workspaces."""
        print("\n" + "=" * 60)
        print("ARDOQ MIGRATION & AUDIT WIZARD")
        print("=" * 60)
        print("Fetching workspaces...\n")

        try:
            workspaces = self.ardoq.fetch_workspaces()
        except Exception as e:
            self._log.error("Failed to fetch workspaces: %s", sanitize_for_log(str(e)))
            return

        if not workspaces:
            print("No workspaces found.")
            return

        print(f"{'ID':<30} | Name")
        print("-" * 60)
        for workspace in workspaces:
            print(
                f"{str(workspace.get('_id', 'Unknown')):<30} | {workspace.get('name', 'Unknown')}"
            )

        print("\n" + "-" * 60)
        purge_ids = self._parse_workspace_ids(
            input("Enter Workspace IDs to PURGE (comma-separated, Enter to skip): ").strip()
        )
        delete_ids = self._parse_workspace_ids(
            input("Enter Workspace IDs to DELETE (comma-separated, Enter to skip): ").strip()
        )

        self._apply_to_workspaces("purge", purge_ids)
        self._apply_to_workspaces("delete", delete_ids)

        print("\nResetting sync state to enforce a full sync on the next run...")
        self.store.reset_state()
        print("[OK] Migration complete.")
