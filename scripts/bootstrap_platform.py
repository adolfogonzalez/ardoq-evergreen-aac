#!/usr/bin/env python3
"""Bootstraps an ardoq-sync environment from a parameter file or an interactive wizard.

Usage:
    python scripts/bootstrap_platform.py                      # interactive wizard
    python scripts/bootstrap_platform.py --config params.json # unattended
    python scripts/bootstrap_platform.py --config params.json --dry-run
    python scripts/bootstrap_platform.py --config params.json --verify-connectivity
    python scripts/bootstrap_platform.py --config params.json --export-ardoq-blueprint
    python scripts/bootstrap_platform.py --config params.json --discover-ardoq [--out FILE]
    python scripts/bootstrap_platform.py --config params.json --audit-ardoq-readiness
    python scripts/bootstrap_platform.py --config params.json --ensure-masking-key
    python scripts/bootstrap_platform.py --config params.json --rotate-masking-key
    python scripts/bootstrap_platform.py --config params.json --repair-masking-key

Under the target directory (default: the current directory) it writes:

- the repository's directory skeleton, and a baseline modular C4 architecture
  repository when the configured directory is absent or empty;
- ``.bootstrap/apim-named-values.json``: an ARM template of the API Management
  named values that ``ardoq_sync.config.Config.load`` reads. Every secret is a
  Key Vault reference, so the template holds no secret value;
- ``.bootstrap/ardoq-sync.env``: the three variables ``SecretsManager`` needs to
  reach API Management;
- ``.bootstrap/platform_parameters.json`` (wizard only): the answers, so the
  run can be repeated with ``--config``;
- ``infra/terraform/terraform.tfvars``.

Secret values are never requested, read from the parameter file or written.
The parameter file names each secret by its Key Vault secret identifier, and
``--verify-connectivity`` reads each Ardoq token from the environment variable
``ARDOQ_API_TOKEN_<priority>`` for the duration of the check only.

Existing files are never replaced without ``--overwrite``, and ``--dry-run``
validates everything without writing to disk. Standard library only; Python 3.12+.

The three Ardoq use-case commands (ADR 0031) write none of the files above.
``--export-ardoq-blueprint`` writes ``.bootstrap/ardoq-use-case-blueprint.json``
and ``.bootstrap/ardoq-use-case-setup-guide.md``; ``--discover-ardoq`` prints a
candidate block of workspace IDs and reference types for the parameter file, and
writes it to ``--out`` when given; ``--audit-ardoq-readiness`` checks every
environment against the blueprint and exits 1 on a gap. They need ``--config``,
send GET requests only, and read the use-case catalogue from the ardoq_sync
package: the checkout's ``src`` when the script runs from a checkout.

The three masking key commands (ADR 0061) write none of those files either, and
are the only ones that write a secret: ``--ensure-masking-key`` makes the
masking key of a DEV or QA deployment where it is missing, in Key Vault and in
the Databricks secret scope, ``--rotate-masking-key`` replaces it, and
``--repair-masking-key`` writes the scope again from the Key Vault. They
need ``--config`` and two bearer tokens from the environment, and never print
the key.

Beside this script, ``_bootstrap_validators.py`` holds the platform constants and
the validators, ``_bootstrap_fields.py``, ``_bootstrap_runtime_fields.py`` and
``_bootstrap_servicenow_fields.py`` the field catalogue, ``_bootstrap_schema.py``
loading and validation, ``_bootstrap_artefacts.py`` the generated artefacts and
connectivity checks, ``_bootstrap_blueprint.py`` the use-case blueprint export,
``_bootstrap_readiness.py`` Ardoq discovery and the readiness audit and
``_bootstrap_masking.py`` the masking key of a DEV or QA deployment. This module
holds the wizard, the report and the command line, and imports from the others
only what it uses.
"""

# This module and its siblings are one script split by responsibility; their
# underscore names are private to the bootstrap package, not to each file.
# pyright: reportPrivateUsage=false

import argparse
import dataclasses
import os
import sys
import textwrap
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, MutableMapping, Optional, Sequence, TextIO

# The sibling modules sit beside this script; it also runs before the package is
# installed and when loaded by path, so their directory is added here.
_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from _bootstrap_artefacts import (
    ENV_FILE,
    NAMED_VALUES_FILE,
    SAVED_PARAMETERS_FILE,
    TFVARS_FILE,
    Opener,
    Writer,
    _json,
    arm_template,
    contained_path,
    default_opener,
    env_file,
    named_values,
    scaffold,
    tfvars,
    verify_connectivity,
)
from _bootstrap_fields import (
    REQUIRED_TO_PUBLISH,
    SECTIONS,
    Field,
    KeyPath,
)
from _bootstrap_masking import ensure_masking_key
from _bootstrap_schema import (
    FIELDS,
    PlatformParameters,
    _lookup,
    is_environment_section,
    load_parameter_file,
    parse_json_object,
    publishes_nowhere,
    read_bounded_file,
    validate_parameters,
)
from _bootstrap_validators import (
    BATCH_PUSH_DELAY_SECONDS,
    BATCH_SIZE,
    DEFAULT_ARCHITECTURE_REPOSITORY,
    DELETION_CIRCUIT_BREAKER_PERCENT,
    ENVIRONMENT_PRIORITIES,
    MAX_REGISTRY_FILE_BYTES,
    PARAMETERS_SCHEMA_VERSION,
    SECONDARY_SYNC_ATTEMPTS,
    SOFT_DELETE_RETENTION_DAYS,
    SYNC_SCHEDULE_UTC_HOURS,
    ConnectivityError,
    ParameterError,
    ascii_int,
    printable,
)

WIZARD_ATTEMPTS = 3
ROW_WIDTH = 96


# --- Interactive wizard -----------------------------------------------------

InputFn = Callable[[str], str]


def _assign(document: MutableMapping[str, Any], path: KeyPath, value: Any) -> None:
    current = document
    for key in path[:-1]:
        current = current.setdefault(key, {})
    current[path[-1]] = value


def _parse_answer(item: Field, text: str, root: Path) -> Any:
    if item.kind == "int":
        try:
            return int(text)
        except ValueError as error:
            raise ParameterError(f"{'.'.join(item.path)} must be an integer.") from error
    if item.kind == "reftype":
        # A reference type is given by its number or by its name.
        number = ascii_int(text)
        return text if number is None else number
    if item.kind == "bool":
        if text.lower() not in ("y", "yes", "n", "no"):
            raise ParameterError("Answer y or n.")
        return text.lower() in ("y", "yes")
    if item.kind == "list":
        return [part.strip() for part in text.split(",") if part.strip()]
    if item.kind == "secret":
        return {"keyVaultSecretId": text}
    if item.kind == "tags":
        pairs = [part.split("=", 1) for part in text.split(",") if part.strip()]
        if any(len(pair) != 2 for pair in pairs):
            raise ParameterError("Give tags as key=value pairs separated by commas.")
        return {key.strip(): value.strip() for key, value in pairs}
    if item.kind == "registry":
        path = Path(text).expanduser()
        if not path.is_absolute():
            path = root / path
        return parse_json_object(
            read_bounded_file(path, MAX_REGISTRY_FILE_BYTES, "Registry file"), "Registry file"
        )
    return text


def _ask(prompt: str, input_fn: InputFn) -> str:
    try:
        return input_fn(prompt).strip()
    except EOFError as error:
        raise ParameterError(
            "Input ended before the wizard finished; use --config for unattended runs."
        ) from error


def _ask_yes_no(question: str, input_fn: InputFn, out: TextIO) -> bool:
    for _ in range(WIZARD_ATTEMPTS):
        answer = _ask(f"{question} [y/N]: ", input_fn).lower()
        if answer in ("", "n", "no"):
            return False
        if answer in ("y", "yes"):
            return True
        out.write("  Answer y or n.\n")
    raise ParameterError(f"No valid answer to: {question}")


def run_wizard(input_fn: InputFn, out: TextIO, root: Path) -> Dict[str, Any]:
    """Asks for every parameter, section by section, and returns a parameter document."""
    out.write(
        "ardoq-sync platform bootstrap\n"
        "=============================\n"
        "Press Enter to accept the value in brackets. Secrets are never typed here:\n"
        "give the Key Vault secret identifier of each one instead.\n"
    )
    document: Dict[str, Any] = {"schemaVersion": PARAMETERS_SCHEMA_VERSION}
    for section in SECTIONS:
        unpublished = publishes_nowhere(document)
        if unpublished and is_environment_section(section):
            # No Ardoq environment exists (ADR 0072): none is asked for.
            continue
        out.write(f"\n[{section.title}]\n")
        if section.optional and not _ask_yes_no(f"Configure {section.title}?", input_fn, out):
            continue
        for item in (f for f in FIELDS if f.section == section.key):
            if item.kind == "fixed":
                out.write(f"  {item.prompt}: {item.default} (fixed by the platform)\n")
                continue
            if unpublished and item.path in REQUIRED_TO_PUBLISH:
                item = dataclasses.replace(item, required=False)
            value = _ask_field(item, input_fn, out, root)
            if value is not None:
                _assign(document, item.path, value)
        if section.optional:
            _assign(document, section.path, _lookup(document, section.path)[1] or {})
    return document


def _ask_field(item: Field, input_fn: InputFn, out: TextIO, root: Path) -> Any:
    default = item.default
    suffix = f" [{default}]" if default is not None else ("" if item.required else " [skip]")
    where = ".".join(item.path)
    for _ in range(WIZARD_ATTEMPTS):
        text = _ask(f"  {item.prompt}{suffix}: ", input_fn)
        if not text:
            if default is not None:
                return default
            if not item.required:
                return None
            out.write("  A value is required.\n")
            continue
        try:
            return item.check(_parse_answer(item, text, root), where)
        except ParameterError as error:
            out.write(f"  {printable(error)}\n")
    raise ParameterError(f"No valid value for {where} after {WIZARD_ATTEMPTS} attempts.")


# --- Report -----------------------------------------------------------------


def report(
    out: TextIO,
    parameters: PlatformParameters,
    writer: Writer,
    seed_note: Optional[str],
    connectivity: Optional[List[str]],
) -> None:
    entries = named_values(parameters)
    secrets = sum(1 for _, _, from_key_vault in entries if from_key_vault)
    rule = "+" + "-" * (ROW_WIDTH + 2) + "+"

    def row(text: str = "") -> None:
        lines = textwrap.wrap(
            printable(text, 2000), ROW_WIDTH, subsequent_indent="      ", break_on_hyphens=False
        ) or [""]
        for line in lines:
            out.write(f"| {line.ljust(ROW_WIDTH)} |\n")

    out.write(rule + "\n")
    row("ardoq-sync bootstrap " + ("(dry run: nothing written)" if writer.dry_run else ""))
    out.write(rule + "\n")
    row(f"Environment         {parameters.get(('environment',))}")
    row(
        "Ardoq environments  "
        + (
            ", ".join(
                f"{n.upper()} (priority {p})"
                for n, p in ENVIRONMENT_PRIORITIES.items()
                if n in parameters.sections
            )
            or "none: nothing is published to Ardoq (PUBLISH_TARGET none)"
        )
    )
    row(
        f"Named values        {len(entries)} ({len(entries) - secrets} plain, "
        f"{secrets} Key Vault references)"
    )
    out.write(rule + "\n")
    row("Generated components")
    for result in writer.results:
        if not result.path.endswith("/"):
            row(f"  {result.action:<14} {result.path}")
    directories = [r for r in writer.results if r.path.endswith("/")]
    created = sum(1 for r in directories if r.action != "exists")
    row(f"  directories    {created} to create, {len(directories) - created} already present")
    if seed_note:
        row(f"  note           {seed_note}")
    out.write(rule + "\n")
    row("Active circuit breakers (platform constants)")
    row(
        f"  Deletion circuit breaker   > {DELETION_CIRCUIT_BREAKER_PERCENT}% of a catalogue "
        "aborts its deletions"
    )
    row(f"  Soft deletion              hard delete after {SOFT_DELETE_RETENTION_DAYS} days stale")
    row(
        f"  Batch API                  {BATCH_SIZE} operations per call, "
        f"{BATCH_PUSH_DELAY_SECONDS:.1f} s apart (defaults; overridable in APIM)"
    )
    row(f"  Secondary environments     {SECONDARY_SYNC_ATTEMPTS} attempts with backoff")
    row("  Schedule (UTC)             " + ", ".join(f"{h:02d}:00" for h in SYNC_SCHEDULE_UTC_HOURS))
    if connectivity is not None:
        out.write(rule + "\n")
        row("Connectivity")
        for line in connectivity:
            row(f"  {line}")
    out.write(rule + "\n")
    apim_rg = parameters.get(("azure", "apimResourceGroupName"))
    repository = parameters.get(
        ("scaffold", "architectureRepositoryPath"), DEFAULT_ARCHITECTURE_REPOSITORY
    )
    out.write("\nNext commands:\n")
    for number, command in enumerate(
        (
            f"az deployment group create --resource-group {apim_rg} "
            f"--template-file {NAMED_VALUES_FILE}",
            "pip install -e '.[dev]'",
            "pytest --cov=ardoq_sync --cov-fail-under=90",
            "ruff check . && mypy",
            f"python -m ardoq_sync.architecture.policy_engine {repository}",
            f"set -a; . ./{ENV_FILE}; set +a",
            "ardoq-sync --verify-secrets",
            "terraform -chdir=infra/terraform init",
            "terraform -chdir=infra/terraform plan -out=bootstrap.tfplan",
        ),
        1,
    ):
        out.write(f"  {number}. {printable(command, 1000)}\n")


# --- Entry point ------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Bootstrap an ardoq-sync environment: scaffolding, APIM named values, "
        "Terraform variables and pre-flight checks.",
    )
    parser.add_argument(
        "--config",
        type=Path,
        help="Parameter file (scripts/platform_parameters.example.json); "
        "without it the interactive wizard runs.",
    )
    parser.add_argument(
        "--target-dir",
        type=Path,
        default=Path("."),
        help="Directory to scaffold into (default: the current directory).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate and report without writing anything to disk.",
    )
    parser.add_argument(
        "--overwrite", action="store_true", help="Replace generated files that already exist."
    )
    command = parser.add_mutually_exclusive_group()
    command.add_argument(
        "--verify-connectivity",
        action="store_true",
        help="Call each Ardoq environment and check the configured reference "
        "types; tokens come from ARDOQ_API_TOKEN_<priority>.",
    )
    command.add_argument(
        "--export-ardoq-blueprint",
        action="store_true",
        help="Write only the Ardoq use-case blueprint and its setup guide to .bootstrap/.",
    )
    command.add_argument(
        "--discover-ardoq",
        action="store_true",
        help="Read each Ardoq environment whose token is exported and print a candidate "
        "block of workspace IDs and reference types for the parameter file.",
    )
    command.add_argument(
        "--audit-ardoq-readiness",
        action="store_true",
        help="Check each Ardoq environment against the use-case blueprint; exit 1 on a gap.",
    )
    command.add_argument(
        "--ensure-masking-key",
        action="store_true",
        help="Make the masking key of a DEV or QA deployment where it is missing: in the "
        "Key Vault secret governance.maskingKey names and in the secret scope "
        "databricks.readModelMasking names. Tokens come from AZURE_KEY_VAULT_TOKEN and "
        "DATABRICKS_TOKEN; the key is never printed.",
    )
    command.add_argument(
        "--rotate-masking-key",
        action="store_true",
        help="Write a new masking key to both, whatever they hold. Every pseudonym "
        "changes: switch environment masking off and let a whole run rename back first.",
    )
    command.add_argument(
        "--repair-masking-key",
        action="store_true",
        help="Write the secret scope again from the masking key the Key Vault holds, "
        "whatever the scope holds, and make no key: for the two stores that disagree.",
    )
    parser.add_argument(
        "--out",
        help="With --discover-ardoq: also write the candidate block to this file, "
        "relative to the target directory.",
    )
    return parser


def _masking_command(args: argparse.Namespace) -> bool:
    return bool(args.ensure_masking_key or args.rotate_masking_key or args.repair_masking_key)


def _ardoq_command(args: argparse.Namespace) -> bool:
    return bool(args.export_ardoq_blueprint or args.discover_ardoq or args.audit_ardoq_readiness)


def _write_results(out: TextIO, writer: Writer) -> None:
    for result in writer.results:
        out.write(f"  {result.action:<14} {printable(result.path)}\n")


def run_ardoq_command(
    args: argparse.Namespace,
    document: Mapping[str, Any],
    parameters: PlatformParameters,
    writer: Writer,
    out: TextIO,
    err: TextIO,
    environ: Mapping[str, str],
    opener: Opener,
) -> int:
    """The three Ardoq use-case commands. They read the use-case catalogue from
    the ardoq_sync package, so they are imported here: the other commands stay
    standard library only and run without it."""
    try:
        import _bootstrap_blueprint as blueprint
        import _bootstrap_readiness as readiness
    except ImportError:
        err.write(
            "The Ardoq use-case commands need the ardoq_sync package: run the script "
            "from a checkout, or install the package.\n"
        )
        return 1
    if args.export_ardoq_blueprint:
        blueprint.export_blueprint(writer, parameters)
        _write_results(out, writer)
        return 0
    if args.discover_ardoq:
        discovery = readiness.discover(parameters, environ, opener)
        for line in discovery.lines:
            out.write(f"{printable(line)}\n")
        if discovery.unmapped:
            out.write(f"\nUnmapped ({len(discovery.unmapped)}):\n")
            for line in discovery.unmapped:
                out.write(f"- {printable(line)}\n")
        if not discovery.environments_read:
            err.write("No Ardoq environment could be read, so nothing was discovered.\n")
            return 1
        try:
            validate_parameters(readiness.merged(document, discovery.block))
        except ParameterError as error:
            err.write(
                "The discovered block does not validate as part of the parameter file:\n"
                f"{printable(error, 4000)}\n"
            )
            return 1
        text = readiness.discovery_text(discovery)
        out.write("\nCandidate block for the parameter file:\n" + text)
        if args.out:
            writer.file(args.out, text)
            _write_results(out, writer)
        return 0
    result = readiness.audit(parameters, environ, opener)
    for line in readiness.audit_lines(result):
        out.write(f"{line}\n")
    return 1 if result.failed else 0


def run(
    argv: Optional[Sequence[str]] = None,
    input_fn: InputFn = input,
    out: TextIO = sys.stdout,
    err: TextIO = sys.stderr,
    environ: Optional[Mapping[str, str]] = None,
    opener: Optional[Opener] = None,
) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.out is not None and not args.discover_ardoq:
        parser.error("--out goes with --discover-ardoq only")
    if _ardoq_command(args) and args.config is None:
        parser.error("the Ardoq use-case commands need --config")
    if _masking_command(args) and args.config is None:
        parser.error("the masking key commands need --config")
    root = Path(os.path.realpath(args.target_dir))
    try:
        if not root.is_dir():
            raise ParameterError(f"Target directory {printable(root)} does not exist.")
        wizard = args.config is None
        document = run_wizard(input_fn, out, root) if wizard else load_parameter_file(args.config)
        parameters = validate_parameters(document)
        repository = parameters.get(
            ("scaffold", "architectureRepositoryPath"), DEFAULT_ARCHITECTURE_REPOSITORY
        )
        contained_path(root, repository)
        if _masking_command(args):
            if args.dry_run:
                out.write("Dry run: the masking key is neither read nor written.\n")
                return 0
            try:
                made = ensure_masking_key(
                    parameters,
                    os.environ if environ is None else environ,
                    opener or default_opener(),
                    rotate=bool(args.rotate_masking_key),
                    repair=bool(args.repair_masking_key),
                )
            except ConnectivityError as error:
                err.write(f"The masking key was not made:\n{printable(error, 4000)}\n")
                return 1
            for line in made.lines:
                out.write(f"{printable(line)}\n")
            return 0
        if _ardoq_command(args):
            return run_ardoq_command(
                args,
                document,
                parameters,
                Writer(root, args.dry_run, args.overwrite),
                out,
                err,
                os.environ if environ is None else environ,
                opener or default_opener(),
            )
        connectivity = None
        if args.verify_connectivity:
            connectivity = verify_connectivity(
                parameters,
                os.environ if environ is None else environ,
                opener or default_opener(),
            )
        writer = Writer(root, args.dry_run, args.overwrite)
        seed_note = scaffold(writer, parameters)
        writer.file(NAMED_VALUES_FILE, arm_template(parameters))
        writer.file(ENV_FILE, env_file(parameters))
        writer.file(TFVARS_FILE, tfvars(parameters))
        if wizard:
            writer.file(SAVED_PARAMETERS_FILE, _json(document))
    except ParameterError as error:
        err.write(f"Invalid parameters:\n{printable(error, 4000)}\n")
        return 1
    except ConnectivityError as error:
        err.write(f"Connectivity check failed:\n{printable(error, 4000)}\n")
        return 1
    except ValueError as error:
        err.write(f"Unsafe path: {printable(error)}\n")
        return 1
    except OSError as error:
        err.write(f"Cannot write: {printable(error)}\n")
        return 1
    report(out, parameters, writer, seed_note, connectivity)
    return 0


if __name__ == "__main__":
    sys.exit(run())
