"""Policy-as-code quality gates for an architecture model.

``evaluate`` runs each enabled rule (policy_rules.py) with the configuration
policy_config.py resolves from the repository's ``policies/`` folder. Violations
covered by an unexpired policy exception are reported as waived; an expired
exception is itself an error. Disabling ``nfr-resiliency`` does not stop its
check of pattern-bound critical elements. Rules are pure; ``evaluate`` audits
each pattern evaluation.
"""

import argparse
import json
import sys
from datetime import date
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Mapping, Optional, Sequence

from ardoq_sync.architecture.aigf_controls import sorted_mitigations
from ardoq_sync.architecture.c4 import PolicyException
from ardoq_sync.architecture.patterns import PatternError, ReferencePattern, load_pattern_library
from ardoq_sync.architecture.policy_config import (
    RULE_EXCEPTIONS,
    RULE_KINDS,
    RULE_PATTERN,
    RULE_RESILIENCY,
    SEVERITY_ERROR,
    PolicyConfigError,
    PolicyReport,
    RuleConfig,
    RuleOutcome,
    Violation,
    resolve_rules,
)
from ardoq_sync.architecture.policy_rules import RULES, RuleModel, protected_elements
from ardoq_sync.utils.github_actions import workflow_command
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import sanitize_for_log

if TYPE_CHECKING:
    from ardoq_sync.architecture.manifest_parser import ParsedManifest

_audit = AuditLogger("PolicyEngine")


def _apply_exceptions(
    report: PolicyReport, exceptions: Sequence[PolicyException], today: date
) -> None:
    active: Dict[str, List[PolicyException]] = {}
    for exception in exceptions:
        target = f" for {exception.element_id!r}" if exception.element_id else ""
        if exception.rule not in RULE_KINDS:
            report.violations.append(
                Violation(
                    RULE_EXCEPTIONS,
                    SEVERITY_ERROR,
                    f"Policy exception{target} names unknown rule {exception.rule!r}.",
                    exception.element_id,
                )
            )
        elif exception.expires < today:
            report.violations.append(
                Violation(
                    RULE_EXCEPTIONS,
                    SEVERITY_ERROR,
                    f"Policy exception for {exception.rule}{target} expired on "
                    f"{exception.expires.isoformat()}.",
                    exception.element_id,
                )
            )
        else:
            # By rule, in the order declared: a violation is weighed against the
            # exceptions to its own rule, not against every exception there is.
            active.setdefault(exception.rule, []).append(exception)
    kept: List[Violation] = []
    for violation in report.violations:
        waiver = next(
            (
                e
                for e in active.get(violation.rule, ())
                if e.element_id == violation.element_id
                or (e.element_id is None and not violation.element_waiver_only)
            ),
            None,
        )
        if waiver is None:
            kept.append(violation)
        else:
            report.waived.append((violation, waiver))
    report.violations = kept


def evaluate(
    parsed: "ParsedManifest",
    today: date,
    rules: Optional[Dict[str, RuleConfig]] = None,
    patterns: Optional[Mapping[str, ReferencePattern]] = None,
) -> PolicyReport:
    """Runs every enabled rule. Raises PolicyConfigError if ``policies/`` is invalid.

    ``patterns`` is the reference pattern library; without it, every solution that
    declares ``implementsPattern`` fails ``pattern-conformance``.
    """
    if rules is None:
        rules = _rules_for(parsed)
    if patterns is None:
        patterns = _policy_patterns(rules[RULE_PATTERN], _repository_root(parsed))
    model = RuleModel(parsed, patterns)
    report = PolicyReport()
    for kind in sorted(RULES):
        config = rules[kind]
        if not config.enabled:
            note = "disabled"
            # Disabling the rule must not waive pattern-bound critical elements.
            if kind == RULE_RESILIENCY and protected_elements(model):
                violations, _ = RULES[RULE_RESILIENCY](model, config)
                report.violations.extend(violations)
                note = "disabled; pattern-bound critical elements still checked"
            report.outcomes.append(RuleOutcome(kind, config.policy_id, False, note))
            continue
        violations, skipped = RULES[kind](model, config)
        report.violations.extend(violations)
        report.outcomes.append(RuleOutcome(kind, config.policy_id, True, skipped))
    # What the rules compared, whether it passed; a failure is a comparison too.
    report.ccc_control_ids = tuple(
        sorted({*model.ccc_checked, *(c for v in report.violations for c in v.ccc_control_ids)})
    )
    report.aigf_control_ids = sorted_mitigations(
        (*model.aigf_checked, *(c for v in report.violations for c in v.aigf_control_ids))
    )
    if parsed.calm is not None:
        report.declared_ccc_control_ids = parsed.calm.ccc_control_ids
        report.declared_aigf_control_ids = parsed.calm.aigf_control_ids
    _apply_exceptions(report, parsed.policy_exceptions, today)
    report.violations.sort(key=lambda v: (v.rule, v.element_id or "", v.message))
    report.pattern_conformance = _pattern_outcomes(model, report)
    return report


def _pattern_outcomes(model: RuleModel, report: PolicyReport) -> List[Dict[str, Any]]:
    """Each solution's status after exceptions, audited once per solution."""
    remaining = {id(v) for v in report.violations if v.severity == SEVERITY_ERROR}
    outcomes: List[Dict[str, Any]] = []
    for result, produced in model.pattern_results:
        errors = [v for v in produced if v.severity == SEVERITY_ERROR]
        open_errors = [v for v in errors if id(v) in remaining]
        if not errors:
            status = "Compliant"
        elif not open_errors:
            status = "Exempt"
        else:
            status = "Non-Compliant"
        outcome = {**result.to_dict(), "status": status}
        outcomes.append(outcome)
        _audit.log(
            "policy.pattern_conformance.evaluated",
            solution=sanitize_for_log(result.solution_id),
            pattern=sanitize_for_log(result.pattern_id),
            status=status,
            violations=len(produced),
            waived=len(errors) - len(open_errors),
        )
    return outcomes


def _rules_for(parsed: "ParsedManifest") -> Dict[str, RuleConfig]:
    return resolve_rules(parsed.repository.policies if parsed.repository else [])


def _repository_root(parsed: "ParsedManifest") -> Optional[str]:
    return parsed.repository.root if parsed.repository else None


def _policy_patterns(
    config: RuleConfig, repository_root: Optional[str]
) -> Optional[Dict[str, ReferencePattern]]:
    """The library a pattern-conformance policy names inside its own repository."""
    directory = config.params.get("patternsDir")
    if not config.enabled or not directory:
        return None
    if repository_root is None:
        raise PolicyConfigError(
            f"patternsDir {directory!r} is relative to an architecture repository; this "
            "model is not one."
        )
    return load_patterns(str(_inside_repository(Path(repository_root), directory)))


def _inside_repository(root: Path, directory: str) -> Path:
    """``directory`` under ``root``, refused if it passes through a symlink or leaves ``root``.

    Each part is checked before anything is resolved: resolving first would hide
    a symlinked directory from the loader's own symlink check, and a policy file
    could then name whatever the link reaches. The working directory plays no
    part, so the answer is the same wherever the engine runs.
    """
    base = root.resolve()
    target = base
    for part in directory.split("/"):
        target = target / part
        if target.is_symlink():
            raise PolicyConfigError(f"patternsDir {directory!r} passes through a symlink.")
    # Catches a link the check above cannot see, such as a Windows junction.
    if not target.resolve().is_relative_to(base):
        raise PolicyConfigError(f"patternsDir {directory!r} resolves outside the repository.")
    return target


def pattern_library(
    parsed: "ParsedManifest", directory: Optional[str]
) -> Optional[Dict[str, ReferencePattern]]:
    """The reference pattern library for ``parsed``: ``directory`` when given (the
    --patterns option or REFERENCE_PATTERNS_PATH), otherwise the ``patternsDir`` of
    the model's pattern-conformance policy, otherwise None."""
    if directory:
        return load_patterns(directory)
    return _policy_patterns(_rules_for(parsed)[RULE_PATTERN], _repository_root(parsed))


def load_patterns(directory: Optional[str]) -> Optional[Dict[str, ReferencePattern]]:
    """The pattern library in ``directory``, or None when no directory is configured."""
    if not directory:
        return None
    try:
        return load_pattern_library(Path(directory))
    except PatternError as error:
        raise PolicyConfigError(f"Reference pattern library: {error}") from error


def annotation(violation: Violation, file: str) -> str:
    """The violation as a GitHub workflow command on ``file``."""
    level = "error" if violation.severity == SEVERITY_ERROR else "warning"
    return workflow_command(level, violation.message, title=violation.rule, file=file)


def main(argv: Optional[Sequence[str]] = None) -> int:
    from ardoq_sync.architecture.manifest_parser import (
        ArchitectureManifestError,
        load_manifest_path,
    )
    from ardoq_sync.utils.timeutils import utc_now

    parser = argparse.ArgumentParser(
        description="Evaluate architecture manifests or repositories against policy-as-code."
    )
    parser.add_argument("paths", nargs="+", help="Manifest files or repository directories")
    parser.add_argument("--json", action="store_true", help="Print the reports as JSON")
    parser.add_argument("--github", action="store_true", help="Emit GitHub workflow annotations")
    parser.add_argument(
        "--patterns", help="Reference pattern library directory for pattern-conformance"
    )
    args = parser.parse_args(argv)

    try:
        patterns = load_patterns(args.patterns)
    except PolicyConfigError as error:
        parser.error(str(error))
    today = utc_now().date()
    failed = False
    reports: Dict[str, Any] = {}
    for path in args.paths:
        try:
            parsed = load_manifest_path(path)
            report = evaluate(parsed, today, patterns=patterns)
        except (ArchitectureManifestError, PolicyConfigError) as error:
            failed = True
            reports[path] = {"passed": False, "error": str(error)}
            if args.github:
                print(workflow_command("error", f"{path}: {error}", title="Architecture policy"))
            elif not args.json:
                print(f"{path}: FAILED TO LOAD - {error}")
            continue
        failed = failed or not report.passed
        reports[path] = report.to_dict()
        if args.json:
            continue
        for violation in report.violations:
            if args.github:
                print(annotation(violation, violation.location or path))
            else:
                where = violation.location or path
                print(
                    f"{violation.severity.upper()} [{violation.rule}] {where}: {violation.message}"
                )
        evaluated = sum(1 for o in report.outcomes if o.evaluated and o.note is None)
        print(
            f"{path}: {'passed' if report.passed else 'FAILED'} - "
            f"{len(report.errors)} error(s), {len(report.warnings)} warning(s), "
            f"{len(report.waived)} waived, {evaluated} rule(s) applied."
        )
    if args.json:
        print(json.dumps(reports, indent=2, sort_keys=True))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
