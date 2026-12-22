"""Threat-intelligence enrichment of an architecture model tree (see ADR 0002).

Adds a Threat Intelligence branch to the same workspace: Vulnerability -> Component
(affects), Actor/Campaign/Malware -> Vulnerability (targets), Vulnerability ->
Technique (uses). Records for the same CVE or named actor are merged across
providers. Provider failures are recorded and never fail the sync.
"""

import hashlib
import logging
from dataclasses import dataclass, field
from datetime import datetime
from typing import (
    Any,
    Callable,
    Dict,
    FrozenSet,
    Iterable,
    List,
    Optional,
    Sequence,
    Set,
    Tuple,
    Union,
)

from ardoq_sync.architecture.technology import (
    MATCH_CPE,
    MATCH_DECLARED_CVE,
    MATCH_NAME,
    Technology,
    matches_cpe,
    technologies_from_node_payload,
)
from ardoq_sync.config import Config
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.intel.gti import GTIClient, RequestBudgetExhausted
from ardoq_sync.intel.models import (
    KIND_ATTACK_PATTERN,
    KIND_CAMPAIGN,
    KIND_INTRUSION_SET,
    KIND_MALWARE,
    KIND_THREAT_ACTOR,
    KIND_VULNERABILITY,
    PROVIDER_GTI,
    PROVIDER_SENTINEL,
    RELATION_USES,
    Exposure,
    IntelBundle,
    IntelLink,
    IntelObject,
)
from ardoq_sync.intel.sentinel import SentinelClient
from ardoq_sync.models import ResourceNode
from ardoq_sync.source_descriptors import THREAT_INTEL_SOURCE as THREAT_INTEL_SOURCE
from ardoq_sync.utils.exceptions import ConfigurationError, IntegrationError
from ardoq_sync.utils.feature_flags import (
    FF_FEATURE_THREAT_INTEL_GTI,
    FF_FEATURE_THREAT_INTEL_SENTINEL,
)
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import sanitize_for_log
from ardoq_sync.utils.timeutils import utc_now

THREAT_INTEL_ROOT_ID = "threat-intel-root"
THREAT_INTEL_ROOT_NAME = "Threat Intelligence"
THREAT_INTEL_ROOT_TYPE = "Threat Intelligence"
DEFAULT_MAX_TECHNOLOGIES = 50
DEFAULT_MAX_CVES = 200
# One tree's exposures are held in memory and staged as one batch.
DEFAULT_MAX_EXPOSURES = 100_000
NODE_ID_DIGEST_LENGTH = 24

_KIND_TYPE = {
    KIND_VULNERABILITY: "Vulnerability",
    KIND_THREAT_ACTOR: "Threat Actor",
    KIND_INTRUSION_SET: "Intrusion Set",
    KIND_CAMPAIGN: "Campaign",
    KIND_MALWARE: "Malware",
    KIND_ATTACK_PATTERN: "Attack Technique",
}
_ATTRIBUTE_FIELDS = {
    "exploitation_state": "Exploitation State",
    "risk_rating": "Risk Rating",
    "predicted_risk_rating": "Predicted Risk Rating",
    "exploit_availability": "Exploit Availability",
    "tlp": "TLP",
}

ReferenceType = Union[int, str]

logger = logging.getLogger(__name__)


@dataclass
class ThreatIntelReport:
    """Everything one enrichment run found; serialised as evidence."""

    generated_at: datetime
    providers: List[str]
    objects: Dict[str, IntelObject] = field(default_factory=dict[str, IntelObject])
    links: Set[IntelLink] = field(default_factory=set[IntelLink])
    exposures: Set[Exposure] = field(default_factory=set[Exposure])
    errors: List[str] = field(default_factory=list[str])
    # What a limit left out. A limit is the same from run to run, so what it kept
    # is the whole of what this platform holds: not an error, and not partial.
    capped: List[str] = field(default_factory=list[str])
    exposures_left_out: int = 0
    components_considered: int = 0

    @property
    def is_empty(self) -> bool:
        """True when nothing was checked. A clean check is still evidence and is recorded."""
        return self.components_considered == 0

    def add(self, bundle: IntelBundle) -> None:
        for obj in bundle.objects:
            self.objects.setdefault(obj.key, obj)
        self.links.update(bundle.links)

    def to_evidence(self) -> Dict[str, Any]:
        return {
            "generatedAt": self.generated_at.isoformat(),
            "providers": sorted(self.providers),
            "componentsConsidered": self.components_considered,
            "objects": [self.objects[key].to_dict() for key in sorted(self.objects)],
            "links": sorted(
                (link.to_dict() for link in self.links),
                key=lambda d: (d["source"], d["target"], d["relation"]),
            ),
            "exposures": sorted(
                (exposure.to_dict() for exposure in self.exposures),
                key=lambda d: (d["component"], d["intel"]),
            ),
            "errors": list(self.errors),
            "capped": list(self.capped),
        }


def merge_identity(obj: IntelObject) -> str:
    """Records with the same identity from different providers become one Ardoq node."""
    if obj.kind == KIND_VULNERABILITY and obj.cve_id:
        return f"cve:{obj.cve_id}"
    return f"{obj.kind}:{obj.name.strip().lower()}"


def node_id_for(identity: str) -> str:
    digest = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:NODE_ID_DIGEST_LENGTH]
    return f"threat-intel-{digest}"


def display_name(obj: IntelObject) -> str:
    # Upserts match on name; the type suffix avoids collisions with components.
    if obj.kind == KIND_VULNERABILITY:
        return obj.cve_id or obj.name
    return f"{obj.name} ({_KIND_TYPE[obj.kind]})"


class ThreatIntelEnricher:
    def __init__(
        self,
        gti: Optional[GTIClient] = None,
        sentinel: Optional[SentinelClient] = None,
        threat_profile_id: Optional[str] = None,
        max_technologies: int = DEFAULT_MAX_TECHNOLOGIES,
        clock: Callable[[], datetime] = utc_now,
        settings: Optional[EngineSettings] = None,
        max_cves: int = DEFAULT_MAX_CVES,
        max_exposures: int = DEFAULT_MAX_EXPOSURES,
    ) -> None:
        self._log = logging.getLogger(f"{__name__}.ThreatIntelEnricher")
        self._audit = AuditLogger("ThreatIntelEnricher")
        self._settings = settings
        self.gti = gti
        self.sentinel = sentinel
        self.threat_profile_id = threat_profile_id
        self.max_technologies = max_technologies
        self.max_cves = max_cves
        self.max_exposures = max_exposures
        self._clock = clock

    @property
    def settings(self) -> EngineSettings:
        """The settings this object was built with, or the ones in force when it
        was built with none."""
        return self._settings if self._settings is not None else Config.current()

    @property
    def providers(self) -> List[str]:
        return [
            name
            for name, client in ((PROVIDER_GTI, self.gti), (PROVIDER_SENTINEL, self.sentinel))
            if client is not None
        ]

    def close(self) -> None:
        """Releases the connections of every provider's client."""
        for client in (self.gti, self.sentinel):
            if client is not None:
                client.close()

    def limited_to(self, providers: Iterable[str]) -> "ThreatIntelEnricher":
        """This enricher with only ``providers``; each must be enabled and configured."""
        requested = set(providers)
        missing = sorted(requested - set(self.providers))
        if missing:
            raise ConfigurationError(
                f"Threat-intel providers not enabled or configured: {', '.join(missing)}."
            )
        return ThreatIntelEnricher(
            gti=self.gti if PROVIDER_GTI in requested else None,
            sentinel=self.sentinel if PROVIDER_SENTINEL in requested else None,
            threat_profile_id=self.threat_profile_id,
            max_technologies=self.max_technologies,
            clock=self._clock,
            max_cves=self.max_cves,
            max_exposures=self.max_exposures,
        )

    def enrich(self, nodes: List[ResourceNode]) -> Tuple[List[ResourceNode], ThreatIntelReport]:
        report = ThreatIntelReport(generated_at=self._clock(), providers=self.providers)
        components = [n for n in nodes if n.technologies or n.known_vulnerabilities]
        report.components_considered = len(components)
        if not components:
            return [], report

        self._log.info(
            "Enriching %d component(s) with threat intelligence from %s.",
            len(components),
            ", ".join(self.providers) or "no providers",
        )
        gti, sentinel = self.gti, self.sentinel
        cves = self._cves_within_limit(components, report)
        if gti is not None:
            self._run_provider(
                PROVIDER_GTI, report, lambda: self._enrich_from_gti(gti, components, report, cves)
            )
        if sentinel is not None:
            self._run_provider(
                PROVIDER_SENTINEL,
                report,
                lambda: self._enrich_from_sentinel(sentinel, components, report, cves),
            )

        if report.exposures_left_out:
            self._cap(
                report,
                f"{report.exposures_left_out} exposure(s) left out at the limit of "
                f"{self.max_exposures}",
            )
        intel_nodes = self._build_nodes(report)
        self._log.info(
            "Threat intelligence: %d object(s), %d exposure(s), %d error(s), %d limit(s) met.",
            len(report.objects),
            len(report.exposures),
            len(report.errors),
            len(report.capped),
        )
        self._audit.log(
            "threat_intel.enrich.complete",
            providers=",".join(self.providers),
            components=len(components),
            objects=len(report.objects),
            exposures=len(report.exposures),
            errors=len(report.errors),
            capped=len(report.capped),
        )
        return intel_nodes, report

    def _cap(self, report: ThreatIntelReport, note: str) -> None:
        report.capped.append(note)
        self._log.warning("Threat intelligence limit met: %s.", note)

    def _expose(self, report: ThreatIntelReport, exposure: Exposure) -> None:
        """Adds an exposure while the tree is within its limit, and counts it
        otherwise."""
        if exposure in report.exposures:
            return
        if len(report.exposures) < self.max_exposures:
            report.exposures.add(exposure)
        else:
            report.exposures_left_out += 1

    def _cves_within_limit(
        self, components: Sequence[ResourceNode], report: ThreatIntelReport
    ) -> FrozenSet[str]:
        """The declared CVE IDs this enrichment looks up: ``max_cves`` distinct
        ones, every component's first before any component's second. A component
        lists its worst first, so no one component spends the limit and the same
        tree gives the same IDs. The rest are counted on the report as left out
        by a limit, which is no error."""
        taken: Dict[str, None] = {}
        declared = [component.known_vulnerabilities for component in components]
        for rank in range(max((len(cves) for cves in declared), default=0)):
            for cves in declared:
                if rank < len(cves) and len(taken) < self.max_cves:
                    taken.setdefault(cves[rank])
            if len(taken) >= self.max_cves:
                break
        skipped = {cve_id for cves in declared for cve_id in cves} - taken.keys()
        if skipped:
            self._cap(
                report, f"{len(skipped)} CVE lookup(s) left out at the limit of {self.max_cves}"
            )
        return frozenset(taken)

    def _run_provider(
        self, provider: str, report: ThreatIntelReport, step: Callable[[], None]
    ) -> None:
        try:
            step()
        except RequestBudgetExhausted as error:
            self._record_error(
                report, provider, error, "request budget exhausted; intel is partial"
            )
        except (IntegrationError, ValueError) as error:
            self._record_error(report, provider, error, "lookup failed; intel is partial")

    def _record_error(
        self, report: ThreatIntelReport, provider: str, error: Exception, summary: str
    ) -> None:
        message = f"{provider}: {summary} ({sanitize_for_log(error, 160)})"
        report.errors.append(message)
        self._log.error(
            "Threat-intel provider %s %s: %s", provider, summary, sanitize_for_log(error)
        )
        self._audit.log("threat_intel.provider.error", provider=provider, error=summary)

    def _enrich_from_gti(
        self,
        gti: GTIClient,
        components: List[ResourceNode],
        report: ThreatIntelReport,
        cves: FrozenSet[str],
    ) -> None:
        by_technology: Dict[Technology, List[IntelObject]] = {}
        exposed: Dict[str, IntelObject] = {}
        skipped: Set[Technology] = set()

        for component in components:
            for technology in technologies_from_node_payload(component.technologies):
                if technology not in by_technology:
                    if len(by_technology) >= self.max_technologies:
                        skipped.add(technology)
                        continue
                    by_technology[technology] = gti.search_vulnerabilities(technology)
                for vulnerability in by_technology[technology]:
                    match = self._technology_match(technology, vulnerability)
                    if match is None:
                        continue
                    # The object goes in with its exposure, so a lookup that fails
                    # later leaves no exposure naming an object the report lacks.
                    report.add(IntelBundle(objects=[vulnerability]))
                    self._expose(
                        report, Exposure(component.id, vulnerability.key, match, technology.name)
                    )
                    exposed[vulnerability.key] = vulnerability

            for cve_id in component.known_vulnerabilities:
                if cve_id not in cves:
                    continue
                declared = gti.lookup_cve(cve_id)
                if declared is None:
                    continue
                report.add(IntelBundle(objects=[declared]))
                self._expose(
                    report, Exposure(component.id, declared.key, MATCH_DECLARED_CVE, cve_id)
                )
                exposed[declared.key] = declared

        if skipped:
            self._cap(
                report,
                f"{PROVIDER_GTI}: {len(skipped)} technology lookup(s) left out at the limit "
                f"of {self.max_technologies}",
            )

        for vulnerability in exposed.values():
            if gti.is_exploited(vulnerability):
                try:
                    report.add(gti.related(vulnerability))
                except RequestBudgetExhausted as error:
                    report.add(error.partial)
                    raise

        if self.threat_profile_id:
            report.add(
                IntelBundle(objects=gti.threat_profile_recommendations(self.threat_profile_id))
            )

    @staticmethod
    def _technology_match(technology: Technology, vulnerability: IntelObject) -> Optional[str]:
        if technology.cpe:
            if matches_cpe(technology, vulnerability.cpes):
                return MATCH_CPE
            return MATCH_NAME if not vulnerability.cpes else None
        return MATCH_NAME

    def _enrich_from_sentinel(
        self,
        sentinel: SentinelClient,
        components: List[ResourceNode],
        report: ThreatIntelReport,
        cves: FrozenSet[str],
    ) -> None:
        # CVE -> {(component id, match basis)} from declarations and GTI matches.
        cve_exposures: Dict[str, Set[Tuple[str, str]]] = {}
        for component in components:
            for cve_id in component.known_vulnerabilities:
                if cve_id not in cves:
                    continue
                cve_exposures.setdefault(cve_id, set()).add((component.id, MATCH_DECLARED_CVE))
        for exposure in list(report.exposures):
            obj = report.objects.get(exposure.intel_key)
            if obj is not None and obj.cve_id:
                cve_exposures.setdefault(obj.cve_id, set()).add(
                    (exposure.component_node_id, exposure.match)
                )
        if not cve_exposures:
            return

        vulnerabilities = sentinel.vulnerabilities(cve_exposures)
        report.add(IntelBundle(objects=vulnerabilities))
        for vulnerability in vulnerabilities:
            for component_id, match in sorted(cve_exposures.get(vulnerability.cve_id or "", ())):
                self._expose(
                    report,
                    Exposure(component_id, vulnerability.key, match, vulnerability.cve_id or ""),
                )
        report.add(sentinel.related(vulnerabilities))

    def _build_nodes(self, report: ThreatIntelReport) -> List[ResourceNode]:
        if not report.objects:
            return []

        groups: Dict[str, List[IntelObject]] = {}
        for obj in report.objects.values():
            groups.setdefault(merge_identity(obj), []).append(obj)
        key_to_node = {
            obj.key: node_id_for(identity)
            for identity, members in groups.items()
            for obj in members
        }

        relationships: Dict[str, Set[Tuple[str, ReferenceType]]] = {}
        for exposure in report.exposures:
            node_id = key_to_node.get(exposure.intel_key)
            if node_id:
                relationships.setdefault(node_id, set()).add(
                    (exposure.component_node_id, self.settings.threat_intel_reference_type_affects)
                )
        for link in report.links:
            source, target = key_to_node.get(link.source_key), key_to_node.get(link.target_key)
            if source and target and source != target:
                reference_type = (
                    self.settings.threat_intel_reference_type_uses
                    if link.relation == RELATION_USES
                    else self.settings.threat_intel_reference_type_targets
                )
                relationships.setdefault(source, set()).add((target, reference_type))

        nodes = [
            ResourceNode(
                id=THREAT_INTEL_ROOT_ID,
                name=THREAT_INTEL_ROOT_NAME,
                depth=0,
                source=THREAT_INTEL_SOURCE,
                resource_type=THREAT_INTEL_ROOT_TYPE,
                description="Threat intelligence linked to the components in this workspace.",
            )
        ]
        for identity in sorted(groups):
            members = sorted(groups[identity], key=lambda o: o.provider)
            node_id = node_id_for(identity)
            nodes.append(
                ResourceNode(
                    id=node_id,
                    name=display_name(members[0]),
                    depth=1,
                    source=THREAT_INTEL_SOURCE,
                    parent_id=THREAT_INTEL_ROOT_ID,
                    description=next((m.description for m in members if m.description), ""),
                    resource_type=_KIND_TYPE[members[0].kind],
                    extra_fields=self._fields(members),
                    relationships=sorted(relationships.get(node_id, set()), key=str),
                )
            )
        return nodes

    @staticmethod
    def _fields(members: Iterable[IntelObject]) -> Dict[str, Any]:
        fields: Dict[str, Any] = {}
        sources: List[str] = []
        for member in members:
            sources.append(member.provider)
            fields[f"{member.provider} ID"] = member.provider_id
            for attribute, label in _ATTRIBUTE_FIELDS.items():
                value = member.attribute(attribute)
                if value and label not in fields:
                    fields[label] = value
        fields["Intel Sources"] = ", ".join(sorted(set(sources)))
        return fields


def threat_intel_configured(flags: Any, settings: Optional[EngineSettings] = None) -> bool:
    """Whether a threat intelligence provider is enabled and configured: whether
    ``build_enricher`` builds an enricher, decided without building one."""
    active = settings or Config.current()
    gti = flags.is_enabled(FF_FEATURE_THREAT_INTEL_GTI, default=False) and bool(active.gti_api_key)
    sentinel = flags.is_enabled(FF_FEATURE_THREAT_INTEL_SENTINEL, default=False) and bool(
        active.sentinel_log_analytics_workspace_id
    )
    return gti or sentinel


def build_enricher(
    flags: Any, settings: Optional[EngineSettings] = None
) -> Optional[ThreatIntelEnricher]:
    """The enricher for the enabled and configured providers, or None if there are none."""
    active = settings or Config.current()
    gti: Optional[GTIClient] = None
    sentinel: Optional[SentinelClient] = None

    if flags.is_enabled(FF_FEATURE_THREAT_INTEL_GTI, default=False):
        if active.gti_api_key:
            gti = GTIClient(active.gti_api_key, request_budget=active.gti_request_budget)
        else:
            logger.warning(
                "GTI threat intel is enabled but GTI_API_KEY is not configured - skipping."
            )

    if flags.is_enabled(FF_FEATURE_THREAT_INTEL_SENTINEL, default=False):
        workspace_id = active.sentinel_log_analytics_workspace_id
        if workspace_id:
            from azure.identity import DefaultAzureCredential

            sentinel = SentinelClient(
                workspace_id,
                DefaultAzureCredential(),
                lookback_days=active.sentinel_lookback_days,
            )
        else:
            logger.warning(
                "Sentinel threat intel is enabled but SENTINEL_LOG_ANALYTICS_WORKSPACE_ID "
                "is not configured - skipping."
            )

    if gti is None and sentinel is None:
        return None
    lookups = active.threat_intel_max_technologies + active.threat_intel_max_cves
    if gti is not None and lookups > active.gti_request_budget:
        logger.warning(
            "One tree may ask GTI for %d technologies and CVE IDs, and a run may make %d "
            "requests: such a tree would leave the run's intelligence partial.",
            lookups,
            active.gti_request_budget,
        )
    return ThreatIntelEnricher(
        gti=gti,
        sentinel=sentinel,
        threat_profile_id=active.gti_threat_profile_id,
        max_technologies=active.threat_intel_max_technologies,
        settings=settings,
        max_cves=active.threat_intel_max_cves,
    )
