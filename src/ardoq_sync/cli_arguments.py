"""The sync's command line: its options, the operations the Databricks job runs,
and the checks an operation's arguments must pass before anything is loaded."""

import argparse
import re
from typing import List, Optional

from ardoq_sync.canonical.orchestrator import CANONICAL_TASKS
from ardoq_sync.intel.models import PROVIDER_GTI, PROVIDER_SENTINEL
from ardoq_sync.utils.security import JOB_ID_PATTERN

# The exit code of --drift --fail-on-drift when drift is found: distinct from a
# failure, so a scheduler can tell "drift found" from "run broke".
EXIT_DRIFT = 3

# Run by the Databricks sync job (ADR 0009): "scheduled" is one follow-the-sun cycle;
# the others are requested through the control-plane API (ADR 0011). ardoq_readiness
# checks every Ardoq environment against the use-case blueprint (ADR 0031). The
# canonical_ operations are the tasks of the canonical data model's job (ADR 0015).
OPERATIONS = (
    "scheduled",
    "sync",
    "resync",
    "purge",
    "delete",
    "archive",
    "backup",
    "restore",
    "iriusrisk_migrate",
    "intel_enrich",
    "accept_orphans",
    "ardoq_readiness",
    *CANONICAL_TASKS,
)
WORKSPACE_OPERATIONS = frozenset(
    {"purge", "delete", "archive", "backup", "restore", "accept_orphans"}
)
CONFIRMED_OPERATIONS = frozenset({"purge", "delete", "restore", "accept_orphans"})
BACKUP_KINDS = ("auto", "full")
# The API's provider names, mapped to the enricher's.
INTEL_PROVIDERS = {"gti": PROVIDER_GTI, "sentinel": PROVIDER_SENTINEL}
MAX_SOURCES = 20
_SOURCE_NAME = re.compile(r"^[A-Za-z0-9_]{1,64}$")
_REQUEST_ID = re.compile(JOB_ID_PATTERN)
_WORKSPACE_ID = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_RESTORE_TARGET = re.compile(r"^([0-9]{8}T[0-9]{6}Z|latest)$")
_ENVIRONMENT = re.compile(r"^([1-9]|10)$")
# What --reset-masking-names must be given: the operator says what is lost.
RESET_MASKING_NAMES_CONFIRMATION = "forget-departed-names"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m ardoq_sync.main",
        description="Ardoq architecture synchronisation.",
    )
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument(
        "--verify-secrets",
        action="store_true",
        help="Verify secret connectivity; values are masked.",
    )
    modes.add_argument(
        "--migrate",
        action="store_true",
        help="Run the interactive workspace purge/delete wizard.",
    )
    modes.add_argument(
        "--migrate-iriusrisk",
        action="store_true",
        help="Push the IriusRisk threat library into Ardoq.",
    )
    modes.add_argument(
        "--archive-iriusrisk",
        action="store_true",
        help="Archive all IriusRisk projects before decommissioning.",
    )
    modes.add_argument(
        "--continuous",
        action="store_true",
        help="Run backup and sync on the follow-the-sun schedule.",
    )
    modes.add_argument("--backup", action="store_true", help="Back up all Ardoq workspaces.")
    modes.add_argument(
        "--restore",
        nargs=2,
        metavar=("WORKSPACE_ID", "TIMESTAMP"),
        help="Restore a workspace to YYYYMMDDThhmmssZ, or to 'latest'.",
    )
    modes.add_argument(
        "--drift",
        action="store_true",
        help="Compare the declared architecture with the last synced cloud inventory.",
    )
    modes.add_argument(
        "--reset-masking-names",
        default=None,
        metavar="CONFIRM",
        help="Remove the record of the names of the masked trees and start a new one "
        f"(ADR 0061); CONFIRM must be {RESET_MASKING_NAMES_CONFIRMATION}.",
    )
    modes.add_argument(
        "--adopt-publish-target",
        default=None,
        metavar="TARGET",
        help="Start the sync state over after PUBLISH_TARGET was changed (ADR 0072); "
        "TARGET must be the target the setting now names.",
    )
    modes.add_argument(
        "--operation",
        choices=OPERATIONS,
        help="Run one operation for the Databricks sync job: a scheduled cycle, or an "
        "operation requested through the control-plane API.",
    )
    parser.add_argument(
        "--fail-on-drift",
        action="store_true",
        help=f"With --drift, exit {EXIT_DRIFT} when any drift is found.",
    )
    parser.add_argument(
        "--sources",
        default="",
        help="Comma-separated source names (for example Azure,AWS) to limit a sync to; "
        "empty syncs every enabled source.",
    )
    parser.add_argument(
        "--workspace-id",
        default="",
        help="With --operation purge, delete, archive, backup, restore or accept_orphans.",
    )
    parser.add_argument(
        "--confirm",
        default="",
        help="With --operation purge, delete, restore or accept_orphans; must equal "
        "--workspace-id.",
    )
    parser.add_argument(
        "--backup-kind",
        default="",
        help="With --operation backup: auto (default) or full.",
    )
    parser.add_argument(
        "--target",
        default="",
        help="With --operation restore: YYYYMMDDThhmmssZ or latest (default).",
    )
    parser.add_argument(
        "--providers",
        default="",
        help="With --operation intel_enrich: comma-separated gti, sentinel; empty uses all.",
    )
    parser.add_argument(
        "--environment",
        default="",
        help="With --restore or --operation restore: the priority (1-10) of the Ardoq "
        "environment to restore; empty restores the highest priority.",
    )
    parser.add_argument(
        "--request-id", default="", help="The API job that requested this operation."
    )
    return parser


def parse_sources(parser: argparse.ArgumentParser, raw: str) -> Optional[List[str]]:
    names = [part.strip() for part in raw.split(",") if part.strip()]
    if len(names) > MAX_SOURCES or not all(_SOURCE_NAME.fullmatch(n) for n in names):
        parser.error(f"--sources takes at most {MAX_SOURCES} source names (letters, digits, _).")
    return names or None


def parse_providers(parser: argparse.ArgumentParser, raw: str) -> Optional[List[str]]:
    names = [part.strip().lower() for part in raw.split(",") if part.strip()]
    unknown = sorted(set(names) - set(INTEL_PROVIDERS))
    if unknown:
        parser.error(f"--providers takes {', '.join(INTEL_PROVIDERS)}.")
    return [INTEL_PROVIDERS[name] for name in dict.fromkeys(names)] or None


def _require(parser: argparse.ArgumentParser, given: bool, allowed: bool, message: str) -> None:
    if given and not allowed:
        parser.error(message)


def validate_operation_args(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    """Empty values count as unset: the Databricks job always passes every parameter."""
    operation = args.operation
    plain_sync = not any(
        (
            args.verify_secrets,
            args.migrate,
            args.migrate_iriusrisk,
            args.archive_iriusrisk,
            args.continuous,
            args.backup,
            args.restore,
            args.drift,
            # Given at all, even empty, it is the reset's mode: an empty
            # confirmation is refused there, never taken for a sync.
            args.reset_masking_names is not None,
            args.adopt_publish_target is not None,
            operation,
        )
    )
    _require(
        parser,
        bool(args.sources),
        plain_sync or operation in ("sync", "resync", "accept_orphans"),
        "--sources applies only to a sync, a resync or accept_orphans.",
    )
    if operation == "resync" and not args.sources:
        parser.error("--operation resync needs --sources.")
    if operation == "accept_orphans" and (not args.sources or "," in args.sources):
        parser.error("--operation accept_orphans needs exactly one source in --sources.")

    if operation in WORKSPACE_OPERATIONS and not args.workspace_id:
        parser.error(f"--operation {operation} needs --workspace-id.")
    _require(
        parser,
        bool(args.workspace_id),
        operation in WORKSPACE_OPERATIONS,
        "--workspace-id applies only to a workspace operation.",
    )
    if args.workspace_id and not _WORKSPACE_ID.fullmatch(args.workspace_id):
        parser.error("--workspace-id takes 1-128 letters, digits, '-' or '_'.")

    if operation in CONFIRMED_OPERATIONS and not args.confirm:
        parser.error(f"--operation {operation} needs --confirm.")
    _require(
        parser,
        bool(args.confirm),
        operation in CONFIRMED_OPERATIONS,
        "--confirm applies only to --operation purge, delete, restore or accept_orphans.",
    )

    _require(
        parser,
        bool(args.backup_kind),
        operation == "backup",
        "--backup-kind applies only to --operation backup.",
    )
    if args.backup_kind and args.backup_kind not in BACKUP_KINDS:
        parser.error(f"--backup-kind takes {' or '.join(BACKUP_KINDS)}.")
    _require(
        parser,
        bool(args.target),
        operation == "restore",
        "--target applies only to --operation restore.",
    )
    if args.target and not _RESTORE_TARGET.fullmatch(args.target):
        parser.error("--target takes YYYYMMDDThhmmssZ or latest.")
    _require(
        parser,
        bool(args.providers),
        operation == "intel_enrich",
        "--providers applies only to --operation intel_enrich.",
    )

    _require(
        parser,
        bool(args.environment),
        bool(args.restore) or operation == "restore",
        "--environment applies only to a restore.",
    )
    if args.environment and not _ENVIRONMENT.fullmatch(args.environment):
        parser.error("--environment takes an Ardoq environment priority from 1 to 10.")

    if args.request_id and not _REQUEST_ID.fullmatch(args.request_id):
        parser.error("--request-id must be an API job ID (job_ and 32 hex digits).")
    _require(
        parser,
        bool(args.request_id),
        operation not in (None, "scheduled", *CANONICAL_TASKS),
        "--request-id applies only to an operation requested through the API.",
    )
