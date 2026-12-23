"""Gives a cloud's tree its findings, when the flag is on (ADR 0048).

A cloud connector calls ``with_findings`` on the tree it built, with the one
read its findings service is given. With the flag off nothing is read and the
tree is returned as it was. With it on, every resource says what its cloud
reported. When the cloud answers that the service is not there for the account,
every resource says "Service not enabled"; when the service does not answer or
cannot be read whole, every resource says "Not reported" and the connector
reports a failed read. Either way the run goes on, and a tree never holds half
a cloud's findings.
"""

import logging
from datetime import date, datetime, timezone
from typing import Any, Callable, Collection, Dict, List, Mapping, Optional, Sequence, Tuple

from ardoq_sync.models import ResourceNode
from ardoq_sync.security_findings import catalog
from ardoq_sync.security_findings.model import (
    MappingError,
    Mappings,
    ProviderMapping,
    RegionsRead,
    load_mappings,
    stamp_findings,
    stamp_not_reported,
    stamp_score,
)
from ardoq_sync.security_findings.readers import FindingsNotEnabled, FindingsUnavailable
from ardoq_sync.utils.flag_keys import FF_FEATURE_CLOUD_SECURITY_FINDINGS
from ardoq_sync.utils.security import sanitize_for_log

Read = Callable[[ProviderMapping], Sequence[object]]
# The parts of a cloud its service spoke for, as lower-cased ID prefixes.
ReadHeard = Callable[[ProviderMapping], Collection[str]]
# The AWS regions the read asked, and what each said.
ReadRegions = Callable[[ProviderMapping], RegionsRead]
# Told, by node ID, the name an earlier release gave a finding (ADR 0068).
StateFormerNames = Callable[[Mapping[str, str]], None]


class FindingsReader:
    """What a cloud connector says of its last findings read, for the run and
    not on a node: whether it failed. A read that failed leaves "Not reported"
    on every resource; a cloud that answered "the service is not enabled
    here" did not fail, and neither did a read the flag switched off."""

    findings_read_failed: bool = False

    def unloaded_inputs(self) -> Tuple[str, ...]:
        """The fields the last read was asked for and could not load: those the
        findings give a resource, when the findings are on and their service
        gave no list this run. What is derived from them waits for a run that
        reads them (ADR 0050)."""
        return catalog.RESOURCE_ATTRIBUTES if self.findings_read_failed else ()


def findings_on(flags: Any) -> bool:
    """Whether this run reads each cloud's security findings."""
    return flags is not None and bool(
        flags.is_enabled(FF_FEATURE_CLOUD_SECURITY_FINDINGS, default=False)
    )


def findings_read_whole(nodes: Sequence[ResourceNode]) -> bool:
    """Whether the tree holds findings read whole this run for some of its
    resources. A finding component the tree lacks is then one the cloud closed,
    when the resource it is under was pushed and says "Reported"; one under a
    resource that is missing, or says anything but "Reported", is left for
    another run. No AWS resource says "Reported" while a region read has no
    hub, so such a run closes nothing."""
    return any(node.extra_fields.get(catalog.STATUS_FIELD) == catalog.REPORTED for node in nodes)


def with_findings(
    provider: str,
    nodes: List[ResourceNode],
    flags: Any,
    log: logging.Logger,
    read: Read,
    today: Optional[date] = None,
    mappings: Optional[Mappings] = None,
    read_score: Optional[Read] = None,
    read_heard: Optional[ReadHeard] = None,
    reader: Optional[FindingsReader] = None,
    read_regions: Optional[ReadRegions] = None,
    state_former_names: Optional[StateFormerNames] = None,
    resources_before: Optional[Mapping[str, str]] = None,
) -> List[ResourceNode]:
    """``nodes`` with what ``provider``'s findings service says of them, and the
    nodes of its findings after them. ``read_heard`` gives the parts of the cloud
    the service spoke for, where one answer covers several (Azure subscriptions).
    ``read_regions`` gives the AWS regions read and those without a hub.
    ``reader`` is told whether the read failed. ``state_former_names`` is told
    the name a release that cut a name inside a word gave each finding whose
    name differs now, so its component is renamed in place (ADR 0068);
    ``resources_before`` holds the same for the resources of ``nodes``, by
    node ID, as the read stated them so far."""
    if reader is not None:
        reader.findings_read_failed = False
    if not nodes or not findings_on(flags):
        return nodes
    try:
        active = mappings if mappings is not None else load_mappings()
    except MappingError as e:
        log.error("The security findings mapping file is unusable: %s", sanitize_for_log(e))
        if reader is not None:
            reader.findings_read_failed = True
        return nodes
    mapping = active.providers[provider]
    try:
        records = read(mapping)
        heard = read_heard(mapping) if read_heard is not None else None
        regions = read_regions(mapping) if read_regions is not None else None
    except FindingsNotEnabled as e:
        # Every run: a permission that was lost reads the same as a service
        # that was never on, and what was derived from the findings goes.
        log.warning(
            "%s is not enabled or not permitted for this account (%s); its resources "
            "say so and nothing is known of their findings: %s",
            sanitize_for_log(mapping.service),
            sanitize_for_log(e.code, 64) or "no error code",
            sanitize_for_log(e),
        )
        stamp_not_reported(nodes, provider, mapping.service, catalog.NOT_ENABLED)
        return nodes
    except FindingsUnavailable as e:
        log.warning(
            "%s reported no findings this run; its resources say so: %s",
            sanitize_for_log(mapping.service),
            sanitize_for_log(e),
        )
        stamp_not_reported(nodes, provider, mapping.service)
        if reader is not None:
            reader.findings_read_failed = True
        return nodes
    if read_score is not None and mapping.score_query:
        try:
            stamp_score(nodes, read_score(mapping))
        except FindingsUnavailable as e:
            log.warning(
                "%s reported no secure score this run: %s",
                sanitize_for_log(mapping.service),
                sanitize_for_log(e),
            )
    day = today if today is not None else datetime.now(timezone.utc).date()
    former: Dict[str, str] = {}
    added = stamp_findings(
        nodes, provider, records, active, day, log, heard, regions, former, resources_before
    )
    if state_former_names is not None:
        state_former_names(former)
    if regions is not None and regions.off:
        log.warning(
            "%s is not enabled or not permitted in %d of the %d regions read (%s); "
            "no resource of the account is reported whole until each region is.",
            sanitize_for_log(mapping.service),
            len(regions.off),
            len(regions.off) + len(regions.read),
            ", ".join(
                f"{sanitize_for_log(region, 64)}: {sanitize_for_log(code, 64)}"
                for region, code in sorted(regions.off.items())
            ),
        )
    return [*nodes, *added]
