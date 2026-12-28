"""The threats of a tree (ADR 0066): which threat rules a discovered resource
matches, what ServiceNow says is installed on and open against it (ADR 0032),
and the threat intelligence added to the tree before it is pushed.

``TreeSyncRunner`` (``ardoq_sync.sync.manager_trees``) owns one ``TreeThreats``
and asks it at each of these points of a tree's turn.
"""

from typing import List, Optional, Sequence, Tuple

from ardoq_sync.models import ResourceNode
from ardoq_sync.source_descriptors import THREAT_INTEL_SOURCE
from ardoq_sync.sync.manager_handoff import (
    THREAT_INTEL_EVIDENCE_CATEGORY,
    THREAT_INTEL_PARTIAL_EVIDENCE_CATEGORY,
    SyncRunState,
)
from ardoq_sync.sync.posture import SERVICENOW_SOURCE
from ardoq_sync.sync.runtime_resources import (
    RuntimeLink,
    hydrate_software_inputs,
    takes_software_inputs,
)
from ardoq_sync.sync.threat_engine import CLOUD_SOURCES, ThreatMatch
from ardoq_sync.utils.flag_keys import (
    FF_CONNECTOR_SERVICENOW,
    FF_FEATURE_SERVICENOW_SAM,
    FF_FEATURE_SERVICENOW_VR,
)
from ardoq_sync.utils.security import sanitize_for_log


class TreeThreats:
    """Matches a tree to threat rules and adds threat intelligence to it."""

    def __init__(self, state: SyncRunState) -> None:
        self._state = state

    def take_software_inputs(
        self, source: str, nodes: Sequence[ResourceNode], links: Sequence[RuntimeLink]
    ) -> None:
        """Gives the nodes what the ServiceNow items pushed this run say is
        installed on, and open against, the resources they are: an input of
        threat intelligence, so after the Bronze copy and before the
        enrichment."""
        hydrated = hydrate_software_inputs(source, nodes, self._state.runtime_index, links)
        if hydrated:
            self._state.log.info(
                "[%s] %d nodes took the technologies and CVE IDs ServiceNow holds for "
                "their resources.",
                source,
                hydrated,
            )

    @staticmethod
    def owners(whole: bool) -> Tuple[str, ...]:
        """The owner of the threat intelligence added to a tree, for a tree
        that holds all there is of it (``whole``), so what the tree lacks is
        gone; otherwise none."""
        return (THREAT_INTEL_SOURCE,) if whole else ()

    def match(self, source: str, nodes: List[ResourceNode]) -> Optional[List[ThreatMatch]]:
        """The threat-rule matches of a cloud source's tree, an empty list when it has
        none; None for other sources and when the engine failed, which leaves the
        source's links as they are."""
        if source not in CLOUD_SOURCES:
            return None
        try:
            return self._state.threat_engine.process(nodes)
        except Exception as e:
            self._state.log.error(
                "[%s] ThreatEngine plugin failed: %s", source, sanitize_for_log(e), exc_info=True
            )
            return None

    def inputs_missing(self, source: str, links: Sequence[RuntimeLink]) -> bool:
        """Says so in the log, and returns whether, this tree lacks what
        ServiceNow holds for its resources (``_inputs_missing``)."""
        missing = self._inputs_missing(source, links)
        if missing:
            self._state.log.warning(
                "[%s] ServiceNow's installed software and open vulnerabilities were not "
                "read, or not all, this run; the tree's threat intelligence is partial and the "
                "exposures the canonical model holds for it are kept.",
                source,
            )
        return missing

    def _inputs_missing(self, source: str, links: Sequence[RuntimeLink]) -> bool:
        """Whether this tree would have taken ServiceNow's technologies and CVE IDs
        and no ServiceNow tree of this run gave any: the source failed, was held
        back by a breaker or was left out of the run, while Software Asset
        Management or Vulnerability Response is read (ADR 0032). So too when
        ServiceNow held back rows of either (ADR 0085), for its own tree as for
        one that takes them. The exposures of such a tree are fewer than the
        estate's, so they replace nothing."""
        flags = self._state.flags
        sources = self._state.connectors + self._state.excluded
        if source == SERVICENOW_SOURCE or takes_software_inputs(source, links):
            for connector in self._state.connectors:
                if connector.source_name == SERVICENOW_SOURCE:
                    if connector.read_report().software_held_back:
                        return True
        return (
            not self._state.runtime_index.has_inventory
            # With no instance to read there is no connector, and nothing to miss.
            and any(c.source_name == SERVICENOW_SOURCE for c in sources)
            and takes_software_inputs(source, links)
            and bool(flags.is_enabled(FF_CONNECTOR_SERVICENOW, default=False))
            and any(
                flags.is_enabled(flag, default=False)
                for flag in (FF_FEATURE_SERVICENOW_SAM, FF_FEATURE_SERVICENOW_VR)
            )
        )

    def apply(
        self, source_name: str, nodes: List[ResourceNode], inputs_missing: bool = False
    ) -> Tuple[List[ResourceNode], bool]:
        """Adds threat-intel nodes and records signed evidence; never fails the tree push.

        Also returns whether the nodes added are everything the enabled providers
        have for this tree: every provider was asked and none reported an error.
        A lookup a limit left out is no error: the limit keeps the same lookups
        from run to run, so what it kept is all this platform holds for the tree.
        Only then does a threat-intel component missing from the tree mean it is
        no longer needed. With ``inputs_missing`` the tree lacks what ServiceNow
        holds for its resources, and the enrichment is partial as it is when a
        provider is left out. So it is for a source the run holds back.

        What the run keeps of kinds the source could not list whole is looked up
        with the tree: a component that stays keeps its threat intelligence.
        """
        if self._state.intel_enricher is None:
            return nodes, False
        held_back = source_name in self._state.withheld_this_run
        partial = self._state.intel_limited or inputs_missing or held_back
        kept = self._state.kept_nodes.get(source_name, [])
        try:
            intel_nodes, report = self._state.intel_enricher.enrich([*nodes, *kept])
            # A kept component is not in the tree, so nothing can be tied to it
            # there; what Ardoq holds between the two is left as it is.
            absent = {node.id for node in kept}
            for node in intel_nodes:
                node.relationships = [r for r in node.relationships if r[0] not in absent]
            # Exposures from only some providers, or from a provider that failed part
            # of the way, would replace the complete ones the canonical model holds.
            if self._state.canonical is not None and not partial and not report.errors:
                self._state.canonical_exposures[source_name] = self._state.exposure_rows(report)
            if report.is_empty:
                return nodes, not partial
            # Audited by the store as evidence.written.
            self._state.store.write_evidence(
                THREAT_INTEL_PARTIAL_EVIDENCE_CATEGORY
                if partial
                else THREAT_INTEL_EVIDENCE_CATEGORY,
                source_name,
                self._state.said_of_ardoq({"runId": self._state.run_id, **report.to_evidence()}),
                signing_key=self._state.settings.hmac_salt_key,
            )
            return nodes + intel_nodes, not (partial or report.errors)
        except Exception as e:
            self._state.log.error(
                "[%s] Threat-intel enrichment failed: %s",
                source_name,
                sanitize_for_log(e),
                exc_info=True,
            )
            return nodes, False
