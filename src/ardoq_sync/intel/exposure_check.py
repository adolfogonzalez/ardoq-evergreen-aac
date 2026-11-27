"""Check a manifest against the latest threat-intel evidence snapshot.

The manifest is any architecture source the connector reads: a schema version 1 or
2 manifest, a modular repository, or a FINOS CALM document or bundle, whose
technologies come from its ardoq-sync/security decorators. Makes no provider calls.
The digest is always verified; the HMAC only when --signing-key-env is given, which
should happen in trusted jobs only.

Exit codes: 0 no blocking findings, 1 blocking findings, 2 invalid input.
"""

import argparse
import json
import os
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from ardoq_sync.architecture.manifest_parser import (
    ArchitectureManifestError,
    ParsedManifest,
    load_manifest_path,
)
from ardoq_sync.architecture.technology import (
    MATCH_CPE,
    MATCH_DECLARED_CVE,
    MATCH_NAME,
    Technology,
    cpe_product_key,
)
from ardoq_sync.intel.gti import EXPLOITED_STATES, exploitation_rank
from ardoq_sync.intel.models import KIND_VULNERABILITY, THREAT_INTEL_CATEGORY
from ardoq_sync.store.evidence import EvidenceError, verify_envelope
from ardoq_sync.utils.github_actions import workflow_command
from ardoq_sync.utils.json_types import EMPTY_OBJECT, is_json_object

MAX_SNAPSHOT_BYTES = 20 * 1024 * 1024
DEFAULT_MAX_AGE_DAYS = 7
FAIL_ON_CHOICES = ("none", "exploited")


@dataclass(frozen=True)
class Finding:
    component: str
    vulnerability: str
    match: str
    matched_on: str
    exploitation_state: str

    @property
    def exploited(self) -> bool:
        return self.exploitation_state in EXPLOITED_STATES

    def message(self) -> str:
        state = self.exploitation_state or "unknown exploitation state"
        return (
            f"{self.component} is exposed to {self.vulnerability} via {self.matched_on} "
            f"({self.match} match; {state})."
        )


def load_snapshot(path: str, signing_key: Optional[str]) -> Dict[str, Any]:
    with open(path, "rb") as handle:
        raw = handle.read(MAX_SNAPSHOT_BYTES + 1)
    if len(raw) > MAX_SNAPSHOT_BYTES:
        raise EvidenceError(f"Snapshot exceeds the {MAX_SNAPSHOT_BYTES}-byte limit.")
    try:
        envelope = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise EvidenceError(f"Snapshot is not valid JSON: {error}") from error
    # The category and creation time are signed too, so another category's
    # envelope or an old one passed off as new fails here.
    content = verify_envelope(envelope, signing_key, expected_category=THREAT_INTEL_CATEGORY)
    content["_createdAt"] = envelope.get("createdAt")
    return content


# (component name, its technologies, its declared CVE IDs)
Component = Tuple[str, Sequence[Technology], Sequence[str]]


def find_exposures(manifest_path: str, snapshot: Dict[str, Any]) -> List[Finding]:
    return find_manifest_exposures(load_manifest_path(manifest_path), snapshot)


def find_manifest_exposures(parsed: ParsedManifest, snapshot: Dict[str, Any]) -> List[Finding]:
    """The same check over an already-parsed manifest (the API's exposure checks)."""
    return match_exposures(
        (
            (
                record["name"],
                parsed.technologies.get(record["id"], []),
                parsed.known_vulnerabilities.get(record["id"], []),
            )
            for record in parsed.records
        ),
        snapshot,
    )


def match_exposures(components: Iterable[Component], snapshot: Dict[str, Any]) -> List[Finding]:
    vulnerabilities = [
        obj
        for obj in snapshot.get("objects", [])
        if is_json_object(obj) and obj.get("kind") == KIND_VULNERABILITY
    ]
    name_matches = {
        (str(e.get("matchedOn", "")).lower(), e.get("intel"))
        for e in snapshot.get("exposures", [])
        if is_json_object(e) and e.get("match") == MATCH_NAME
    }

    # Indexed once, so each component looks up only the vulnerabilities that can
    # match it instead of scanning them all.
    by_product: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = {}
    by_key: Dict[Any, List[Dict[str, Any]]] = {}
    by_cve: Dict[Any, List[Dict[str, Any]]] = {}
    for vulnerability in vulnerabilities:
        cpes = [c for c in vulnerability.get("cpes", []) if isinstance(c, str)]
        for product in {key for key in map(cpe_product_key, cpes) if key is not None}:
            by_product.setdefault(product, []).append(vulnerability)
        by_key.setdefault(vulnerability.get("key"), []).append(vulnerability)
        if vulnerability.get("cveId"):
            by_cve.setdefault(vulnerability.get("cveId"), []).append(vulnerability)
    named: Dict[str, List[Dict[str, Any]]] = {}
    for technology_name, key in name_matches:
        named.setdefault(technology_name, []).extend(by_key.get(key, []))

    def found_as(name: str, vulnerability: Dict[str, Any], match: str, on: str) -> Finding:
        label = str(vulnerability.get("cveId") or vulnerability.get("name") or "")
        state = str(
            (vulnerability.get("attributes") or EMPTY_OBJECT).get("exploitation_state") or ""
        )
        return Finding(name, label, match, label if match == MATCH_DECLARED_CVE else on, state)

    findings: Set[Finding] = set()
    for name, technologies, known_vulnerabilities in components:
        for technology in technologies:
            if technology.cpe:
                wanted = technology.cpe_product_key
                cpe_matched: Set[int] = set()
                for vulnerability in by_product.get(wanted, []) if wanted else []:
                    cpe_matched.add(id(vulnerability))
                    findings.add(found_as(name, vulnerability, MATCH_CPE, technology.name))
                for vulnerability in named.get(technology.name.lower(), []):
                    if id(vulnerability) not in cpe_matched:
                        findings.add(found_as(name, vulnerability, MATCH_NAME, technology.name))
            else:
                for vulnerability in named.get(technology.name.lower(), []):
                    findings.add(found_as(name, vulnerability, MATCH_NAME, technology.name))
        for cve in set(known_vulnerabilities):
            for vulnerability in by_cve.get(cve, []):
                findings.add(found_as(name, vulnerability, MATCH_DECLARED_CVE, cve))
    # GTI and Sentinel can both name a CVE; one finding per match, the most severe state.
    strongest: Dict[Tuple[str, str, str, str], Finding] = {}
    for finding in findings:
        key = (finding.component, finding.vulnerability, finding.match, finding.matched_on)
        kept = strongest.get(key)
        if kept is None or (
            exploitation_rank(finding.exploitation_state),
            finding.exploitation_state,
        ) > (exploitation_rank(kept.exploitation_state), kept.exploitation_state):
            strongest[key] = finding
    return sorted(strongest.values(), key=lambda f: (f.component, f.vulnerability, f.match))


def snapshot_age_days(snapshot: Dict[str, Any]) -> Optional[float]:
    created = snapshot.get("_createdAt")
    try:
        created_at = datetime.fromisoformat(str(created))
    except ValueError:
        return None
    if created_at.tzinfo is None:
        created_at = created_at.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - created_at).total_seconds() / 86400


def _emit(level: str, message: str, in_github: bool) -> None:
    if in_github:
        print(workflow_command(level, message, title="Threat intel exposure"))
    else:
        print(f"{level.upper()}: {message}")


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check a manifest against the latest threat-intel evidence snapshot."
    )
    parser.add_argument(
        "manifest",
        help="Architecture manifest, repository directory, or FINOS CALM document or bundle",
    )
    parser.add_argument("--snapshot", required=True, help="Threat-intel evidence envelope")
    parser.add_argument(
        "--signing-key-env",
        help="Name of an environment variable holding the HMAC key (trusted jobs only)",
    )
    parser.add_argument("--fail-on", choices=FAIL_ON_CHOICES, default="none")
    parser.add_argument("--max-age-days", type=int, default=DEFAULT_MAX_AGE_DAYS)
    args = parser.parse_args(argv)

    signing_key = os.environ.get(args.signing_key_env) if args.signing_key_env else None
    if args.signing_key_env and not signing_key:
        parser.error(f"Environment variable {args.signing_key_env} is empty or unset.")

    in_github = os.environ.get("GITHUB_ACTIONS") == "true"
    try:
        snapshot = load_snapshot(args.snapshot, signing_key)
        findings = find_exposures(args.manifest, snapshot)
    except (OSError, EvidenceError, ArchitectureManifestError) as error:
        parser.error(str(error))

    age = snapshot_age_days(snapshot)
    if age is None or age > args.max_age_days:
        _emit(
            "warning",
            f"Threat-intel snapshot is older than {args.max_age_days} days "
            "or undated; results may be stale.",
            in_github,
        )
    for finding in findings:
        level = "error" if args.fail_on == "exploited" and finding.exploited else "warning"
        _emit(level, finding.message(), in_github)

    blocking = args.fail_on == "exploited" and any(f.exploited for f in findings)
    print(f"Exposure check: {len(findings)} finding(s) in {args.manifest}.")
    return 1 if blocking else 0


if __name__ == "__main__":
    sys.exit(main())
