"""Pull-request gate for architecture changes.

A pull request that changes a manifest, or any file inside an architecture
repository, fails if:

a) its description cites no risk ID declared in the changed sources and gives no
   "No risk impact:" justification;
b) a changed source breaks a policy-engine rule at error severity;
c) a risk or policy exception in a changed source has expired;
d) it changes a repository's ``policies/``, which it is then evaluated with, or a
   FINOS CALM bundle's ``ardoq-sync/security`` decorator, which carries risks and
   policy exceptions, or deletes a decorator, and its description gives no
   "Policy change:" reason.

A change inside the reference pattern library (``--patterns``) re-checks every
source, since any solution may implement the changed pattern; the risk-link
check still applies only to changed sources.

Changed paths come from stdin, relative to the working directory as
``git diff --name-only`` prints them from the root of a checkout, including a path
git prints quoted because of a character in its name; the PR description comes
from an environment variable. Paths, globs and directories
are compared in one normal form, so "./arch" and "arch/" name the same root.
"""

import argparse
import fnmatch
import glob
import os
import posixpath
import re
import stat
import subprocess
import sys
from datetime import date
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from ardoq_sync.architecture.c4 import (
    DECLARATION_SUFFIXES,
    SECTION_SECURITY,
    C4Error,
    is_yaml_path,
    parse_document,
    refuse_symlink_path,
)
from ardoq_sync.architecture.calm_decorators import (
    GOVERNANCE,
    GOVERNANCE_NODE_KEYS,
    GOVERNANCE_RELATIONSHIP_KEYS,
    PATTERN_BINDING,
    PATTERN_BINDING_KEYS,
    RUNTIME,
    RUNTIME_KEYS,
)
from ardoq_sync.architecture.calm_loader import DECORATORS
from ardoq_sync.architecture.manifest_parser import (
    ArchitectureManifestError,
    ParsedManifest,
    load_manifest_path,
)
from ardoq_sync.architecture.patterns import ReferencePattern
from ardoq_sync.architecture.policy_config import PolicyConfigError, PolicyReport, Violation
from ardoq_sync.architecture.policy_engine import annotation, load_patterns
from ardoq_sync.architecture.policy_engine import evaluate as evaluate_policies
from ardoq_sync.architecture.repository import MAX_FILE_BYTES
from ardoq_sync.utils.github_actions import workflow_command
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.timeutils import utc_now

DEFAULT_MANIFEST_PATTERNS = (
    "examples/architecture-as-code/*.json",
    "examples/architecture-as-code/*.yaml",
    "examples/architecture-as-code/*.yml",
)
DEFAULT_REPOSITORY_ROOTS = ("examples/architecture-repository", "examples/calm-architecture")
NO_RISK_PATTERN = re.compile(r"^\s*No risk impact:\s*\S.{9,}", re.IGNORECASE | re.MULTILINE)
# A pull request is checked against the policies its own head holds, so one that
# changes them says why, in a line a reviewer approves with the change.
POLICY_CHANGE_PATTERN = re.compile(r"^\s*Policy change:\s*\S.{9,}", re.IGNORECASE | re.MULTILINE)
POLICIES_SECTION = "policies"
_RISK_REFERENCE_PATTERN = re.compile(r"\b[A-Z][A-Z0-9]{0,15}-[0-9]{1,6}\b")
MAX_BODY_LENGTH = 65536
MAX_REPORTED_PATHS = 5
WHOLE_TREE = "."

_audit = AuditLogger("pr_policy")


def tree_path(path: str) -> Optional[str]:
    """``path`` relative to the working tree in normal form, or None if it leaves the tree.

    "./a/b", "a//b", "x/../a/b" and "a\\b" all become "a/b", the form git reports
    and the one a root or a glob is compared with. Without it, a root written
    "./arch" matched no changed path and the gate passed without checking.
    """
    normal = posixpath.normpath(path.strip().replace("\\", "/"))
    if normal.startswith("/") or normal == ".." or normal.startswith("../"):
        return None
    return normal


def tree_root(directory: str) -> Optional[str]:
    """A directory option relative to the working tree, or None if it is outside it
    or traverses a symlink."""
    stripped = directory.strip()
    if not stripped:
        return None
    if os.path.isabs(stripped):
        try:
            refuse_symlink_path(stripped, stripped)
        except C4Error:
            return None
        rel = tree_path(os.path.relpath(os.path.realpath(stripped), os.path.realpath(os.curdir)))
    else:
        rel = tree_path(stripped)
    if rel is None:
        return None
    if rel != WHOLE_TREE:
        current = os.curdir
        for part in rel.split("/"):
            current = os.path.join(current, part)
            if os.path.islink(current):
                return None
    return rel


def repository_roots(roots: Sequence[str]) -> List[str]:
    """``roots`` in normal form. Raises ValueError for one outside the working tree.

    Changed paths are relative to the working directory, so a root outside it can
    never contain one: the gate would pass without looking.
    """
    normal = {root: tree_root(root) for root in roots}
    outside = sorted(root for root, value in normal.items() if value is None)
    if outside:
        raise ValueError(f"--repository must be inside the working directory: {outside}")
    return sorted({value for value in normal.values() if value is not None})


def _normal_glob(pattern: str) -> str:
    return posixpath.normpath(pattern.replace("\\", "/"))


_GIT_ESCAPE = re.compile(rb"\\([0-7]{1,3}|.)", re.DOTALL)
_GIT_ESCAPED_BYTES = {
    b"a": b"\a",
    b"b": b"\b",
    b"f": b"\f",
    b"n": b"\n",
    b"r": b"\r",
    b"t": b"\t",
    b"v": b"\v",
}


def unquoted_git_path(line: str) -> str:
    """A path as ``git diff --name-only`` names it. Git prints a path with a quote, a
    backslash or a control character in it, and by default one with a character
    outside ASCII, inside double quotes with C escapes ("06-security/w\\303\\251.json").
    Read as written, such a path matched no root and no glob, so a file named that
    way passed every check of this gate unseen."""
    text = line.strip()
    if len(text) < 2 or not (text.startswith('"') and text.endswith('"')):
        return text

    def byte(match: "re.Match[bytes]") -> bytes:
        escape = match.group(1)
        if escape.isdigit():
            return bytes([int(escape, 8) & 0xFF])
        return _GIT_ESCAPED_BYTES.get(escape, escape)

    raw = _GIT_ESCAPE.sub(byte, text[1:-1].encode("utf-8"))
    return raw.decode("utf-8", errors="replace")


def split_changed_paths(lines: Iterable[str]) -> Tuple[List[str], List[str]]:
    """(changed paths in normal form, lines that point outside the working tree)."""
    inside: List[str] = []
    outside: List[str] = []
    for line in lines:
        if not line.strip():
            continue
        path = tree_path(unquoted_git_path(line))
        if path is None:
            outside.append(line.strip())
        else:
            inside.append(path)
    return inside, outside


def changed_manifests(paths: Iterable[str], patterns: Sequence[str]) -> List[str]:
    """Changed paths that match a manifest glob."""
    globs = [_normal_glob(pattern) for pattern in patterns]
    changed, _ = split_changed_paths(paths)
    return sorted({path for path in changed if any(fnmatch.fnmatch(path, g) for g in globs)})


def changed_repositories(paths: Iterable[str], roots: Sequence[str]) -> List[str]:
    """Repository roots, in normal form, that contain at least one changed path."""
    inside_tree = {root for root in map(tree_root, roots) if root is not None}
    changed, _ = split_changed_paths(paths)
    return sorted(
        {
            root
            for root in inside_tree
            for path in changed
            if root == WHOLE_TREE or path.startswith(root + "/")
        }
    )


def all_sources(manifest_patterns: Sequence[str], roots: Sequence[str]) -> List[str]:
    """Every manifest matching the globs and every repository root that exists."""
    manifests = {path for pattern in manifest_patterns for path in glob.glob(pattern)}
    return sorted(manifests) + sorted(root for root in roots if os.path.isdir(root))


def load_sources(paths: Iterable[str]) -> Tuple[Dict[str, ParsedManifest], Dict[str, str]]:
    """Loads each existing source once: (parsed by path, load error by path).

    A load error includes an expired risk exception, which the loader rejects.
    """
    parsed: Dict[str, ParsedManifest] = {}
    errors: Dict[str, str] = {}
    for path in paths:
        if not os.path.lexists(path):
            continue  # Deleted in this change; nothing to check.
        try:
            parsed[path] = load_manifest_path(path)
        except ArchitectureManifestError as error:
            errors[path] = str(error)
    return parsed, errors


def policy_reports(
    sources: Dict[str, ParsedManifest],
    today: date,
    patterns: Optional[Mapping[str, ReferencePattern]] = None,
) -> Tuple[Dict[str, PolicyReport], Dict[str, str]]:
    reports: Dict[str, PolicyReport] = {}
    errors: Dict[str, str] = {}
    for path, parsed in sources.items():
        try:
            reports[path] = evaluate_policies(parsed, today, patterns=patterns)
        except PolicyConfigError as error:
            errors[path] = str(error)
    return reports, errors


def _violation_annotation(path: str, violation: Violation) -> str:
    location = violation.location
    return annotation(violation, f"{path}/{location}" if location and os.path.isdir(path) else path)


def evaluate(body: str, manifests: Sequence[str], risk_ids: Set[str]) -> Optional[str]:
    """Returns why the pull request breaks the policy, or None if it complies."""
    if not manifests:
        return None
    if NO_RISK_PATTERN.search(body):
        return None
    cited = set(_RISK_REFERENCE_PATTERN.findall(body))
    if cited & risk_ids:
        return None
    if cited:
        return (
            f"The description cites {sorted(cited)}, but none of them is declared in the "
            f"changed manifests ({sorted(risk_ids) or 'no risks declared'})."
        )
    return (
        "This pull request changes architecture manifests but its description cites no "
        "risk ID. Add the affected risk IDs, or a line starting 'No risk impact:' with "
        "the reason."
    )


_SAFE_GIT_REF = re.compile(r"^[A-Za-z0-9._/-]{1,200}$")
_NON_SECURITY_DECORATOR_KEYS: Mapping[str, frozenset[str]] = {
    GOVERNANCE: GOVERNANCE_NODE_KEYS | GOVERNANCE_RELATIONSHIP_KEYS,
    RUNTIME: RUNTIME_KEYS,
    PATTERN_BINDING: PATTERN_BINDING_KEYS,
}


def _read_checked_any_document(path: str) -> Tuple[bool, Any]:
    """Reads ``path`` without following symlinks and within ``MAX_FILE_BYTES``."""
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            return False, None
        with open(path, "rb") as handle:
            content = handle.read(MAX_FILE_BYTES + 1)
        if len(content) > MAX_FILE_BYTES:
            return False, None
        doc = parse_document(content.decode("utf-8"), path, is_yaml_path(path))
    except (OSError, UnicodeDecodeError, C4Error):
        return False, None
    return True, doc


def _read_checked_document(path: str) -> Tuple[bool, Optional[Dict[str, Any]]]:
    """Reads ``path`` without following symlinks and within ``MAX_FILE_BYTES``.
    Returns ``(True, doc)`` for a valid JSON/YAML object, or ``(False, None)``."""
    ok, doc = _read_checked_any_document(path)
    return (True, doc) if ok and is_json_object(doc) else (False, None)


def _git_base_any_document(path: str) -> Tuple[bool, Any]:
    """Reads ``path`` from the pull request's base commit (or HEAD) when inside a git
    worktree; returns ``(found_in_git, parsed_or_None)``."""
    if not os.path.exists(".git"):
        return False, None
    normal = tree_path(path)
    if normal is None:
        return False, None
    base_ref = os.environ.get("BASE_REF", "").strip()
    candidates: List[str] = []
    if base_ref and _SAFE_GIT_REF.fullmatch(base_ref) and not base_ref.startswith("-"):
        candidates.append(f"origin/{base_ref}")
    candidates.append("HEAD")
    for ref in candidates:
        try:
            result = subprocess.run(  # noqa: S603
                ["git", "cat-file", "-p", f"{ref}:{normal}"],  # noqa: S607
                capture_output=True,
                check=False,
                timeout=5,
            )
        except (OSError, subprocess.SubprocessError):
            return False, None
        if result.returncode != 0:
            continue
        if len(result.stdout) > MAX_FILE_BYTES:
            return True, None
        try:
            doc = parse_document(result.stdout.decode("utf-8"), normal, is_yaml_path(normal))
        except (UnicodeDecodeError, C4Error):
            return True, None
        return True, doc
    return False, None


def _git_base_document(path: str) -> Optional[Dict[str, Any]]:
    found, doc = _git_base_any_document(path)
    return doc if found and is_json_object(doc) else None


def _declares_policy_exceptions(path: str) -> bool:
    """True when a declaration file sets policyExceptions, or is unreadable/symlinked."""
    if not path.endswith(DECLARATION_SUFFIXES) or not os.path.lexists(path):
        return False
    ok, doc = _read_checked_document(path)
    if not ok or doc is None:
        return True
    if bool(doc.get("policyExceptions")):
        return True
    base_doc = _git_base_document(path)
    return bool(base_doc and base_doc.get("policyExceptions"))


def _security_policy_changed(path: str) -> bool:
    if not path.endswith(DECLARATION_SUFFIXES):
        return False
    if not os.path.lexists(path):
        return True
    return _declares_policy_exceptions(path)


def _is_clean_non_security_decorator(doc: Mapping[str, Any]) -> bool:
    decorator_type = doc.get("type")
    if not isinstance(decorator_type, str) or decorator_type not in _NON_SECURITY_DECORATOR_KEYS:
        return False
    data = doc.get("data")
    if not is_json_object(data) or not data:
        return False
    return set(data) <= _NON_SECURITY_DECORATOR_KEYS[decorator_type]


def _is_clean_non_security_decorator_doc(doc: Any) -> bool:
    if is_json_object(doc):
        return _is_clean_non_security_decorator(doc)
    if is_json_array(doc) and 1 <= len(doc) <= 1000:
        return all(is_json_object(item) and _is_clean_non_security_decorator(item) for item in doc)
    return False


def _decorator_changed(path: str) -> bool:
    """A changed CALM decorator needs a reason when it is gone, unreadable, a security
    decorator, a foreign/unread decorator type (such as re-typing a security decorator
    to archive it), or when git shows its base version was not a clean non-security
    ardoq-sync decorator."""
    if not path.endswith(DECLARATION_SUFFIXES):
        return False
    ok, doc = _read_checked_any_document(path)
    if not ok or not _is_clean_non_security_decorator_doc(doc):
        return True
    found_base, base_doc = _git_base_any_document(path)
    if found_base and not _is_clean_non_security_decorator_doc(base_doc):
        return True
    return False


def changed_policies(
    paths: Iterable[str], roots: Sequence[str], manifests: Sequence[str] = ()
) -> List[str]:
    """Changed paths inside ``policies/``, inside ``06-security/`` when they declare or
    remove ``policyExceptions``, CALM decorators ``_decorator_changed`` names, or
    single-file manifests declaring ``policyExceptions``."""
    inside_tree = {root for root in map(tree_root, roots) if root is not None}
    changed, _ = split_changed_paths(paths)
    found: Set[str] = set()
    for root in inside_tree:
        policies_prefix = (
            f"{POLICIES_SECTION}/" if root == WHOLE_TREE else f"{root}/{POLICIES_SECTION}/"
        )
        security_prefix = (
            f"{SECTION_SECURITY}/" if root == WHOLE_TREE else f"{root}/{SECTION_SECURITY}/"
        )
        decorators_prefix = f"{DECORATORS}/" if root == WHOLE_TREE else f"{root}/{DECORATORS}/"
        for path in changed:
            if path.startswith(policies_prefix):
                found.add(path)
            elif path.startswith(security_prefix) and _security_policy_changed(path):
                found.add(path)
            elif path.startswith(decorators_prefix) and _decorator_changed(path):
                found.add(path)
    for manifest in manifests:
        if _declares_policy_exceptions(manifest):
            found.add(manifest)
    return sorted(found)


def policy_change_problem(body: str, policies: Sequence[str]) -> Optional[str]:
    """Why a change to ``policies`` needs a reason first, or None."""
    if not policies or POLICY_CHANGE_PATTERN.search(body):
        return None
    return (
        f"This pull request changes {len(policies)} policy file(s), which the gate then "
        "evaluates it with. Add a line starting 'Policy change:' with the reason, for "
        "the reviewers who approve it."
    )


def _report_paths_outside_the_tree(outside: Sequence[str]) -> bool:
    """Fails the gate for changed paths it cannot match to a source. True if there are any."""
    if not outside:
        return False
    shown = ", ".join(outside[:MAX_REPORTED_PATHS])
    message = (
        f"{len(outside)} changed path(s) point outside the working directory and cannot be "
        f"matched to an architecture source: {shown}."
    )
    _audit.log("policy.violation", policy="changed-paths", reason=message)
    print(workflow_command("error", message, title="Changed paths"))
    return True


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Pull-request gate for architecture changes.")
    parser.add_argument("--body-env", required=True, help="Env var holding the PR description")
    parser.add_argument(
        "--manifest-pattern",
        action="append",
        default=None,
        help="Glob for manifest paths (repeatable)",
    )
    parser.add_argument(
        "--repository",
        action="append",
        default=None,
        help="Architecture repository root; a change to any file in it counts (repeatable)",
    )
    parser.add_argument(
        "--patterns", help="Reference pattern library directory for pattern-conformance"
    )
    args = parser.parse_args(argv)
    try:
        patterns = load_patterns(args.patterns)
    except PolicyConfigError as error:
        _audit.log("policy.violation", policy="pattern-library", reason=str(error))
        print(workflow_command("error", str(error), title="Reference patterns"))
        return 1

    body = os.environ.get(args.body_env, "")[:MAX_BODY_LENGTH]
    changed, outside = split_changed_paths(sys.stdin.read().splitlines())
    manifest_patterns = [
        _normal_glob(pattern) for pattern in args.manifest_pattern or DEFAULT_MANIFEST_PATTERNS
    ]
    try:
        roots = repository_roots(args.repository or DEFAULT_REPOSITORY_ROOTS)
    except ValueError as error:
        parser.error(str(error))
    manifest_changes = changed_manifests(changed, manifest_patterns)
    sources = list(manifest_changes)
    sources += changed_repositories(changed, roots)
    checked = sources
    if args.patterns and changed_repositories(changed, [args.patterns]):
        checked = all_sources(manifest_patterns, roots)
    failed = _report_paths_outside_the_tree(outside)

    parsed, load_errors = load_sources(checked)
    for path, message in sorted(load_errors.items()):
        failed = True
        _audit.log("policy.violation", policy="architecture-load", source=path, reason=message)
        print(workflow_command("error", message, title="Architecture source", file=path))

    policy_problem = policy_change_problem(
        body, changed_policies(changed, roots, manifests=manifest_changes)
    )
    if policy_problem:
        failed = True
        _audit.log("policy.violation", policy="pr-policy-change", reason=policy_problem)
        print(workflow_command("error", policy_problem, title="Policy change"))

    risk_ids = {risk.id for path in sources if path in parsed for risk in parsed[path].risks}
    problem = evaluate(body, sources, risk_ids)
    if problem:
        failed = True
        _audit.log(
            "policy.violation", policy="pr-risk-link", manifests=len(sources), reason=problem
        )
        print(workflow_command("error", problem, title="Risk links"))

    reports, config_errors = policy_reports(parsed, utc_now().date(), patterns)
    for path, message in sorted(config_errors.items()):
        failed = True
        _audit.log("policy.violation", policy="policy-config", source=path, reason=message)
        print(workflow_command("error", message, title="Policy configuration", file=path))
    for path in sorted(reports):
        for violation in reports[path].violations:
            print(_violation_annotation(path, violation))
        for violation in reports[path].errors:
            failed = True
            _audit.log(
                "policy.violation",
                policy=violation.rule,
                source=path,
                element_id=violation.element_id or "",
                reason=violation.message,
            )

    if failed:
        return 1
    print(
        f"Architecture gate satisfied ({len(sources)} changed source(s), "
        f"{sum(len(r.warnings) for r in reports.values())} warning(s))."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
