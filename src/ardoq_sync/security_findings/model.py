"""A cloud's finding as the model keeps it, and what its resource is told (ADR 0048).

Each cloud words a finding its own way. ``mappings.json`` says, for each, where
a finding's ID, resource, title, severity, status, standard, control and dates
are, and which of its words mean open; nothing else of a finding is read, so no
description, remediation text or evidence is kept. To read another field of a
finding, or another severity word, change that file.

Every resource of a cloud whose findings were asked for says whether they were
reported, how many are open at each severity, the worst of them and the age of
the oldest. An open finding of a severity the file names becomes a node under
its resource, so a view can walk from an application through its resource to
the finding. The open findings that name no resource of the inventory are
counted on the tree's root. Nothing here does I/O.
"""

import hashlib
import json
import logging
import re
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path
from typing import (
    Any,
    Collection,
    Dict,
    FrozenSet,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
    Union,
)

from ardoq_sync.architecture.drift import resource_keys
from ardoq_sync.models import ResourceNode, with_digest
from ardoq_sync.security_findings import catalog
from ardoq_sync.source_descriptors import SOURCES_BY_NAME
from ardoq_sync.utils.dog_tag import DOG_TAG_APM_FIELD, DOG_TAG_TRMP_FIELD
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.resource_ids import arn_tail, gcp_alias_keys
from ardoq_sync.utils.security import sanitize_for_log
from ardoq_sync.utils.text import one_line, words_within

MAPPINGS_FILE = Path(__file__).with_name("mappings.json")
# The provider token of each cloud a findings service speaks of. The mapping
# file names exactly these, so a new cloud is refused until it has an entry.
PROVIDERS: Tuple[str, ...] = tuple(SOURCES_BY_NAME[name].provider for name in catalog.SOURCES)
MAX_TITLE_LENGTH = 200
MAX_TEXT_LENGTH = 256
MAX_PATHS = 8
MAX_PATH_DEPTH = 8
MAX_RESOURCES_PER_FINDING = 50
MAX_NODES_LIMIT = 200
MAX_RESOURCE_NAME_IN_TITLE = 100
MAX_LOGGED_WORDS = 5
FINDING_ID_DIGEST = 12
EVERY = "*"
_DATE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}")
_CONTROL = re.compile(r"\x1b\[[0-9;]*[A-Za-z]|[\x00-\x1f\x7f-\x9f]")
_SPACES = re.compile(r"\s+")
_AWS_ARN_PARTS = 6
# An AWS type as Cloud Control names it, and as the tree does: AWS::S3::Bucket, AWS-S3-Bucket.
_TYPE_PARTS = re.compile(r"::|-")

PathStep = Union[str, int]
Path_ = Tuple[PathStep, ...]


class MappingError(ValueError):
    """The mapping file is not what this module can read."""


@dataclass(frozen=True)
class ProviderMapping:
    """Where one cloud keeps each part of a finding, and its words for open."""

    provider: str
    service: str
    id: Tuple[Path_, ...]
    resources: Tuple[Path_, ...]
    title: Tuple[Path_, ...]
    severity: Tuple[Path_, ...]
    severities: Mapping[str, str]
    status: Tuple[Path_, ...]
    open: Tuple[str, ...]
    standard: Tuple[Path_, ...]
    control: Tuple[Path_, ...]
    first_seen: Tuple[Path_, ...]
    last_seen: Tuple[Path_, ...]
    state: Tuple[Path_, ...] = ()
    active: Tuple[str, ...] = ()
    excluded: Tuple[Path_, ...] = ()
    excluded_values: Tuple[str, ...] = ()
    standard_default: str = ""
    resource_before: str = ""
    query: str = ""
    score_query: str = ""
    evidence_query: str = ""
    fields: str = ""
    filter: str = ""


@dataclass(frozen=True)
class Mappings:
    node_severities: Tuple[str, ...]
    max_nodes_per_resource: int
    providers: Mapping[str, ProviderMapping]


@dataclass(frozen=True)
class Finding:
    """One open finding, in the model's own words."""

    id: str
    resources: Tuple[str, ...]
    title: str
    severity: str
    standard: str
    control: str
    first_seen: str
    last_seen: str
    # The cloud's own severity word, when the mapping file names none for it.
    unmapped: str = ""
    # When the cloud last changed or saw it, as a UTC time that sorts as text;
    # empty when it gives none. Of two copies of one finding the later is kept.
    changed: str = ""
    # The title a release that cut inside a word gave it, where it differs
    # from its title now: only to rename its component in place (ADR 0068).
    former_title: str = ""


def _paths(raw: object, name: str) -> Tuple[Path_, ...]:
    if not is_json_array(raw) or len(raw) > MAX_PATHS:
        raise MappingError(f"{name} must be a list of at most {MAX_PATHS} paths")
    paths: List[Path_] = []
    for path in raw:
        if not is_json_array(path) or not 1 <= len(path) <= MAX_PATH_DEPTH:
            raise MappingError(f"{name} holds a path that is not 1 to {MAX_PATH_DEPTH} steps")
        steps: List[PathStep] = []
        for step in path:
            if isinstance(step, bool) or not isinstance(step, (str, int)):
                raise MappingError(f"{name} holds a step that is neither a name nor an index")
            steps.append(step)
        paths.append(tuple(steps))
    return tuple(paths)


def _words(raw: object, name: str) -> Tuple[str, ...]:
    if not is_json_array(raw) or not all(isinstance(word, str) and word for word in raw):
        raise MappingError(f"{name} must be a list of words")
    return tuple(str(word) for word in raw)


def _text(raw: Mapping[str, Any], name: str, required: bool = False) -> str:
    value = raw.get(name, "")
    if not isinstance(value, str) or (required and not value):
        raise MappingError(f"{name} must be text")
    return value


def _provider(provider: str, raw: object) -> ProviderMapping:
    if not is_json_object(raw):
        raise MappingError(f"{provider} must be an object")
    severities = raw.get("severities")
    if not is_json_object(severities) or not severities:
        raise MappingError(f"{provider}.severities must name the cloud's severity words")
    for word, severity in severities.items():
        if severity not in catalog.SEVERITIES:
            raise MappingError(f"{provider}.severities maps {word!r} to no known severity")
    return ProviderMapping(
        provider=provider,
        service=_text(raw, "service", required=True),
        id=_paths(raw.get("id"), f"{provider}.id"),
        resources=_paths(raw.get("resources"), f"{provider}.resources"),
        title=_paths(raw.get("title"), f"{provider}.title"),
        severity=_paths(raw.get("severity"), f"{provider}.severity"),
        severities={str(word).lower(): str(severity) for word, severity in severities.items()},
        status=_paths(raw.get("status"), f"{provider}.status"),
        open=_words(raw.get("open"), f"{provider}.open"),
        standard=_paths(raw.get("standard", []), f"{provider}.standard"),
        control=_paths(raw.get("control", []), f"{provider}.control"),
        first_seen=_paths(raw.get("first_seen", []), f"{provider}.first_seen"),
        last_seen=_paths(raw.get("last_seen", []), f"{provider}.last_seen"),
        state=_paths(raw.get("state", []), f"{provider}.state"),
        active=_words(raw.get("active", []), f"{provider}.active"),
        excluded=_paths(raw.get("excluded", []), f"{provider}.excluded"),
        excluded_values=_words(raw.get("excluded_values", []), f"{provider}.excluded_values"),
        standard_default=_text(raw, "standard_default"),
        resource_before=_text(raw, "resource_before").lower(),
        query=_text(raw, "query"),
        score_query=_text(raw, "score_query"),
        evidence_query=_text(raw, "evidence_query"),
        fields=_text(raw, "fields"),
        filter=_text(raw, "filter"),
    )


def parse_mappings(document: object) -> Mappings:
    """The mappings ``document`` holds; raises MappingError on anything else."""
    if not is_json_object(document):
        raise MappingError("the mapping file must hold an object")
    providers = document.get("providers")
    if not is_json_object(providers) or set(providers) != set(PROVIDERS):
        raise MappingError(f"providers must be exactly {', '.join(PROVIDERS)}")
    node_severities = _words(document.get("node_severities"), "node_severities")
    if any(severity not in catalog.SEVERITIES for severity in node_severities):
        raise MappingError("node_severities names no known severity")
    limit = document.get("max_nodes_per_resource")
    if isinstance(limit, bool) or not isinstance(limit, int) or not 0 <= limit <= MAX_NODES_LIMIT:
        raise MappingError(f"max_nodes_per_resource must be 0 to {MAX_NODES_LIMIT}")
    return Mappings(
        node_severities,
        limit,
        {name: _provider(name, providers[name]) for name in PROVIDERS},
    )


def load_mappings(path: Path = MAPPINGS_FILE) -> Mappings:
    """The packaged mappings, read once per call."""
    try:
        document: object = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise MappingError(f"the mapping file cannot be read: {sanitize_for_log(e)}") from e
    return parse_mappings(document)


def values_at(record: object, path: Sequence[PathStep]) -> List[object]:
    """Every value ``path`` reaches in ``record``; a step of ``*`` takes each item
    of a list."""
    found: List[object] = [record]
    for step in path:
        reached: List[object] = []
        for value in found:
            if step == EVERY and is_json_array(value):
                reached.extend(value)
            elif isinstance(step, int) and not isinstance(step, bool) and is_json_array(value):
                if 0 <= step < len(value):
                    reached.append(value[step])
            elif isinstance(step, str) and is_json_object(value) and step in value:
                reached.append(value[step])
        found = reached
    return found


def _along(value: object, path: Sequence[PathStep]) -> object:
    """The part of ``value`` that ``path`` reads, in its own shape; a leaf is kept
    only when it is a text."""
    if not path:
        return value if isinstance(value, str) else None
    step, rest = path[0], path[1:]
    if is_json_array(value):
        if step == EVERY:
            return [_along(item, rest) for item in value]
        if isinstance(step, int) and not isinstance(step, bool) and 0 <= step < len(value):
            return [*([None] * step), _along(value[step], rest)]
        return None
    if isinstance(step, str) and is_json_object(value) and step in value:
        return {step: _along(value[step], rest)}
    return None


def _merged(first: object, second: object) -> object:
    if is_json_object(first) and is_json_object(second):
        return {key: _merged(first.get(key), second.get(key)) for key in (*first, *second)}
    if is_json_array(first) and is_json_array(second):
        longer, shorter = (first, second) if len(first) >= len(second) else (second, first)
        return [
            _merged(item, shorter[index] if index < len(shorter) else None)
            for index, item in enumerate(longer)
        ]
    return second if first is None else first


def mapped_part(record: object, mapping: ProviderMapping) -> object:
    """``record`` cut down to the texts the mapping's paths read, so a long read
    holds no description, remediation or evidence in memory."""
    kept: object = None
    for paths in (
        mapping.id,
        mapping.resources,
        mapping.title,
        mapping.severity,
        mapping.status,
        mapping.standard,
        mapping.control,
        mapping.first_seen,
        mapping.last_seen,
        mapping.state,
        mapping.excluded,
    ):
        for path in paths:
            kept = _merged(kept, _along(record, path))
    return kept if kept is not None else {}


def _first_text(record: object, paths: Sequence[Path_]) -> str:
    for path in paths:
        for value in values_at(record, path):
            if isinstance(value, str) and value.strip():
                return value.strip()
    return ""


def single_spaced_line(text: str) -> str:
    """``text`` without control characters or terminal escapes, its whitespace
    collapsed: a finding's words come from outside and become a component's name."""
    return _SPACES.sub(" ", one_line(text, _CONTROL))


def _day(record: object, paths: Sequence[Path_]) -> str:
    """The UTC day of the timestamp at ``paths``; a time with an offset is
    converted first, and one without is taken as UTC. A text that is no time,
    or one whose UTC day no calendar holds, is no day: the finding is kept
    without it."""
    text = _first_text(record, paths)
    if not _DATE.match(text):
        return ""
    try:
        moment = datetime.fromisoformat(text)
        if moment.tzinfo is not None:
            # The first and last days of the calendar overflow when an offset
            # moves them past its ends.
            moment = moment.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return ""
    return moment.date().isoformat()


def _changed(record: object, paths: Sequence[Path_]) -> str:
    """The latest time at ``paths``, in UTC, as text that sorts by time."""
    latest: Optional[datetime] = None
    for path in paths:
        for value in values_at(record, path):
            if not isinstance(value, str) or not _DATE.match(value.strip()):
                continue
            try:
                moment = datetime.fromisoformat(value.strip())
                moment = (
                    moment.replace(tzinfo=timezone.utc)
                    if moment.tzinfo is None
                    else moment.astimezone(timezone.utc)
                )
            except (ValueError, OverflowError):
                continue
            if latest is None or moment > latest:
                latest = moment
    return latest.isoformat(timespec="microseconds") if latest is not None else ""


def _one_copy(copies: Sequence[Finding]) -> Finding:
    """The one finding several copies with one ID stand for (its own region's
    and an aggregator's). When every copy says when it last changed, the one
    changed last, and of those changed at the same time the most severe. When
    any copy gives no usable time there is no telling which is current: the
    most severe of them all. In this choice a severity the mapping does not
    name comes after critical and high and before medium: a copy that fails
    the resource stands, and the resource is never passed on a copy that may
    be the lesser. Whatever order the copies were read in, the same one is
    kept."""

    def severity(finding: Finding) -> float:
        if finding.severity == catalog.UNKNOWN:
            return _rank(catalog.HIGH) + 0.5
        return _rank(finding.severity)

    def order(finding: Finding) -> Tuple[float, Tuple[str, ...]]:
        # By the title as it was cut before ADR 0068, so the copy kept is the
        # one a release before it kept, and the former name is one it pushed.
        title = finding.former_title or finding.title
        rest = (title, finding.standard, finding.control, finding.first_seen)
        return severity(finding), (*rest, finding.changed, *finding.resources)

    if all(finding.changed for finding in copies):
        latest = max(finding.changed for finding in copies)
        copies = [finding for finding in copies if finding.changed == latest]
    return min(copies, key=order)


def _resources(record: object, finding_id: str, mapping: ProviderMapping) -> Tuple[str, ...]:
    named: List[str] = []
    for path in mapping.resources:
        for value in values_at(record, path):
            if isinstance(value, str) and value.strip():
                named.append(value.strip())
    marker = mapping.resource_before
    if not named and marker and marker in finding_id.lower():
        # The finding's own ID starts with the ID of the resource it is about.
        named.append(finding_id[: finding_id.lower().index(marker)])
    return tuple(dict.fromkeys(named))[:MAX_RESOURCES_PER_FINDING]


def finding_of(record: object, mapping: ProviderMapping) -> Optional[Finding]:
    """The open finding ``record`` is, or None when it is closed, muted or names no
    ID. One whose severity word the mapping file does not name is still open, at
    severity ``Unknown``."""
    finding_id = _first_text(record, mapping.id)
    if not finding_id:
        return None
    word = _first_text(record, mapping.severity)
    severity = mapping.severities.get(word.lower())
    if _first_text(record, mapping.status) not in mapping.open:
        return None
    if mapping.state and _first_text(record, mapping.state) not in mapping.active:
        return None
    if mapping.excluded and _first_text(record, mapping.excluded) in mapping.excluded_values:
        return None
    shown, identifier = (
        single_spaced_line(_first_text(record, mapping.title)),
        single_spaced_line(finding_id),
    )
    # Between two words (ADR 0068). A title of one word longer than the limit
    # is no title: the finding is called by its ID, as one without a title.
    title = words_within(shown, MAX_TITLE_LENGTH) or identifier[:MAX_TITLE_LENGTH]
    former = title_cut_inside_a_word(shown)
    return Finding(
        id=finding_id,
        resources=_resources(record, finding_id, mapping),
        title=title,
        severity=severity or catalog.UNKNOWN,
        standard=words_within(
            single_spaced_line(_first_text(record, mapping.standard) or mapping.standard_default),
            MAX_TEXT_LENGTH,
        ),
        control=words_within(
            single_spaced_line(_first_text(record, mapping.control)), MAX_TEXT_LENGTH
        ),
        first_seen=_day(record, mapping.first_seen),
        last_seen=_day(record, mapping.last_seen),
        unmapped="" if severity else single_spaced_line(word)[:MAX_TEXT_LENGTH] or "(none)",
        changed=_changed(record, mapping.last_seen),
        former_title="" if former == title else former,
    )


def title_cut_inside_a_word(title: str) -> str:
    """The title releases before ADR 0068 gave a finding: cut at the limit,
    whatever stood there. Only to find the component such a release pushed
    and rename it in place; nothing is written with it."""
    return title[:MAX_TITLE_LENGTH]


def resource_cut_inside_a_word(name: str) -> str:
    """The same for the name of its resource, which ends a finding's name."""
    return name[:MAX_RESOURCE_NAME_IN_TITLE]


def finding_names(
    finding: Finding, resource: str, node_id: str, resource_before: Optional[str] = None
) -> Tuple[str, str]:
    """What the finding ``node_id`` of ``finding`` on a resource called
    ``resource`` is named, and what a release before ADR 0068 named it:
    after ``resource_before``, the name that release gave the resource, where
    its own name changed too.

    A control fails on many resources; the resource's name keeps each
    finding's own, so a second one never renames the first. That name is
    cut between two words. One word longer than the limit is left out: the
    title is then told apart by a digest of the node's ID, as two nodes of
    one name are, so the name is never another finding's."""
    shown = single_spaced_line(resource)
    on = words_within(shown, MAX_RESOURCE_NAME_IN_TITLE)
    name = with_digest(finding.title, node_id) if shown and not on else f"{finding.title} on {on}"
    before = shown if resource_before is None else single_spaced_line(resource_before)
    return name, f"{finding.former_title or finding.title} on {resource_cut_inside_a_word(before)}"


def finding_keys(provider: str, resource: str) -> Tuple[str, ...]:
    """The lower-cased IDs the inventory may hold ``resource`` under. An AWS ARN is
    its own only key: its last part is a name, which many resources share."""
    keys = [resource.lower()]
    if provider == "gcp":
        keys += gcp_alias_keys(resource)
    return tuple(dict.fromkeys(keys))


def _arn_parts(arn: str) -> Optional[Tuple[str, str, str, str]]:
    """An ARN's service, region, account and resource part; None for any other text."""
    parts = arn.split(":", _AWS_ARN_PARTS - 1)
    if len(parts) != _AWS_ARN_PARTS or parts[0].lower() != "arn":
        return None
    return parts[2].lower(), parts[3].lower(), parts[4], parts[5]


def _node_arn(node: ResourceNode) -> str:
    properties: object = node.extra_fields.get("properties")
    arn = properties.get("Arn") if is_json_object(properties) else None
    identifier = node.extra_fields.get("identifier")
    for value in (arn, identifier):
        if isinstance(value, str) and value.lower().startswith("arn:"):
            return value
    return ""


# The services whose resources no region owns: their ARNs name none.
AWS_GLOBAL_SERVICES: FrozenSet[str] = frozenset({"cloudfront", "iam", "s3"})


@dataclass(frozen=True)
class RegionsRead:
    """The AWS regions one findings read asked: those whose hub gave its
    findings whole, and those that answered that the hub is not there, each
    with the error code it answered."""

    read: FrozenSet[str]
    off: Mapping[str, str] = field(default_factory=dict[str, str])

    @property
    def whole(self) -> bool:
        """Whether every region asked gave its findings whole. Any region's hub
        can hold a finding on any resource (an aggregation region, a product
        that reports across regions), so only then is a resource with no
        finding clean, and a finding the read lacks closed."""
        return bool(self.read) and not self.off


def _aws_home(node: ResourceNode) -> Optional[str]:
    """The region that owns an AWS resource; "" for one no region owns (its ARN
    names none, or its service is global), None when nothing says."""
    parts = _arn_parts(_node_arn(node))
    if parts is not None:
        return parts[1]
    kinds = _TYPE_PARTS.split(node.resource_type) if node.resource_type else []
    if len(kinds) > 1 and kinds[1].lower() in AWS_GLOBAL_SERVICES:
        return ""
    region: object = node.extra_fields.get("region")
    return region.lower() if isinstance(region, str) and region else None


def region_heard(node: ResourceNode, regions: RegionsRead) -> bool:
    """Whether the regions read speak for ``node`` at all: its own region gave
    its findings whole, or, for a resource no region owns, every region did."""
    home = _aws_home(node)
    return regions.whole if home == "" else home in regions.read


def arn_names(arn: str, node: ResourceNode, accounts: Set[str]) -> bool:
    """Whether ``arn`` can be the resource ``node`` is, when the inventory holds the
    node by name only: the ARN's service and kind of resource are the node's type,
    and its account and region are the node's. A bucket's ARN names neither, and
    a bucket's name is its own in all of AWS."""
    parts = _arn_parts(arn)
    kinds = _TYPE_PARTS.split(node.resource_type) if node.resource_type else []
    if parts is None or len(kinds) < 3:  # noqa: PLR2004 - AWS-<service>-<kind>
        return False
    service, region, account, resource = parts
    if service != kinds[1].lower():
        return False
    kind = ""
    for mark in ("/", ":"):
        if mark in resource:
            kind = resource.split(mark, 1)[0]
            break
    if kind and kind.lower() != kinds[2].lower():
        return False
    if service == "s3":
        return True
    return account in accounts and region == str(node.extra_fields.get("region") or "").lower()


def _age(finding: Finding, today: date) -> Optional[int]:
    if not finding.first_seen:
        return None
    return max((today - date.fromisoformat(finding.first_seen)).days, 0)


def _rank(severity: str) -> int:
    return catalog.SEVERITIES.index(severity)


def _finding_node(
    resource: ResourceNode,
    finding: Finding,
    service: str,
    today: date,
    former_names: Optional[Dict[str, str]] = None,
    resources_before: Optional[Mapping[str, str]] = None,
) -> ResourceNode:
    digest = hashlib.sha256(finding.id.encode("utf-8")).hexdigest()[:FINDING_ID_DIGEST]
    node_id = f"{resource.id}#finding-{digest}"
    called, former = finding_names(
        finding, resource.name, node_id, (resources_before or {}).get(resource.id)
    )
    if former_names is not None and former != called:
        former_names[node_id] = former
    fields: Dict[str, Any] = {
        catalog.SEVERITY_FIELD: finding.severity,
        catalog.FINDING_STATUS_FIELD: catalog.OPEN,
        catalog.SERVICE_FIELD: service,
    }
    for name, value in (
        (catalog.STANDARD_FIELD, finding.standard),
        (catalog.CONTROL_FIELD, finding.control),
        (catalog.FIRST_SEEN_FIELD, finding.first_seen),
        (catalog.LAST_SEEN_FIELD, finding.last_seen),
    ):
        if value:
            fields[name] = value
    age = _age(finding, today)
    if age is not None:
        fields[catalog.AGE_FIELD] = age
    # The application its resource belongs to, so a finding can be grouped by it.
    for name in (DOG_TAG_APM_FIELD, DOG_TAG_TRMP_FIELD):
        if name in resource.extra_fields:
            fields[name] = resource.extra_fields[name]
    return ResourceNode(
        id=node_id,
        name=called,
        depth=resource.depth + 1,
        source=resource.source,
        parent_id=resource.id,
        description=f"{service} finding - severity: {finding.severity}",
        resource_type=catalog.FINDING_TYPE,
        extra_fields=fields,
    )


def _stamp_resource(
    node: ResourceNode, findings: Sequence[Finding], service: str, today: date
) -> None:
    fields = node.extra_fields
    fields[catalog.STATUS_FIELD] = catalog.REPORTED
    fields[catalog.SERVICE_FIELD] = service
    fields[catalog.OPEN_FIELD] = len(findings)
    for name, severity in (
        (catalog.CRITICAL_FIELD, catalog.CRITICAL),
        (catalog.HIGH_FIELD, catalog.HIGH),
        (catalog.MEDIUM_FIELD, catalog.MEDIUM),
        (catalog.LOW_FIELD, catalog.LOW),
        (catalog.UNKNOWN_FIELD, catalog.UNKNOWN),
    ):
        fields[name] = sum(1 for finding in findings if finding.severity == severity)
    fields[catalog.HIGHEST_FIELD] = (
        min((finding.severity for finding in findings), key=_rank)
        if findings
        else catalog.NO_FINDINGS
    )
    ages = [age for age in (_age(finding, today) for finding in findings) if age is not None]
    if ages:
        fields[catalog.OLDEST_FIELD] = max(ages)


def stamp_not_reported(
    nodes: Sequence[ResourceNode],
    provider: str,
    service: str,
    status: str = catalog.NOT_REPORTED,
) -> None:
    """Says on every resource of ``nodes`` that its cloud reported no findings this
    run, which is not the same as saying it has none. ``status`` says why: the
    service did not answer, or it is not there for the account."""
    for node in nodes:
        if resource_keys(provider, node):
            node.extra_fields[catalog.STATUS_FIELD] = status
            node.extra_fields[catalog.SERVICE_FIELD] = service


def stamp_score(nodes: Sequence[ResourceNode], records: Sequence[object]) -> None:
    """Writes the secure score ``records`` hold, a ratio of 0 to 1, on the tree's
    root as a percentage; a record that holds none writes nothing."""
    roots = [node for node in nodes if node.parent_id is None]
    for record in records:
        ratio = record.get("percentage") if is_json_object(record) else None
        if isinstance(ratio, bool) or not isinstance(ratio, (int, float)) or not 0 <= ratio <= 1:
            continue
        if roots:
            roots[0].extra_fields[catalog.SCORE_FIELD] = round(ratio * 100, 1)
        return


def _lookups(provider: str, node: ResourceNode, keys: Sequence[str]) -> Sequence[str]:
    """The keys a finding may name ``node`` by. An AWS node is named by its whole
    ARN only: its identifier and its ARN's last part are names, which a finding
    on another resource can carry too."""
    if provider != "aws":
        return keys
    arn = _node_arn(node).lower()
    return (arn,) if arn else ()


def stamp_findings(
    nodes: Sequence[ResourceNode],
    provider: str,
    records: Sequence[object],
    mappings: Mappings,
    today: date,
    log: logging.Logger,
    heard: Optional[Collection[str]] = None,
    regions: Optional[RegionsRead] = None,
    former_names: Optional[Dict[str, str]] = None,
    resources_before: Optional[Mapping[str, str]] = None,
) -> List[ResourceNode]:
    """Stamps each resource of ``nodes`` with its open findings among ``records`` and
    returns the nodes of the findings the mapping file gives a node.

    ``former_names`` is given, by node ID, the name a release that cut inside
    a word gave each finding node whose name differs now (ADR 0068).
    ``resources_before`` holds, by node ID, the name such a release gave each
    resource whose own name differs now: a finding was named after that one.

    ``heard`` names, as lower-cased ID prefixes, the parts of the cloud the
    service spoke for (the Azure subscriptions that hold an assessment); a
    resource under none of them says "Service not enabled": the service
    answered, and holds nothing for its part. None: the whole cloud.

    ``regions`` names the AWS regions read. A finding is matched to its
    resource by ARN wherever it was read, and one two regions return is kept
    once. With every region read whole a resource says "Reported". With a
    region's hub missing no resource does: one that a region read speaks for,
    or that a finding names, says "Partly reported" and carries what was
    read, or no count at all when nothing was; any other says "Service not
    enabled"."""
    mapping = mappings.providers[provider]
    by_key: Dict[str, List[Finding]] = {}
    # AWS only: the findings whose ARN ends in a name, for a node held by name.
    by_name: Dict[str, List[Tuple[str, Finding]]] = {}
    copies: Dict[str, List[Finding]] = {}
    for record in records:
        finding = finding_of(record, mapping)
        if finding is not None:
            copies.setdefault(finding.id, []).append(finding)
    findings: Dict[str, Finding] = {
        finding_id: _one_copy(held) for finding_id, held in copies.items()
    }
    for finding in findings.values():
        for resource in finding.resources:
            for key in finding_keys(provider, resource):
                by_key.setdefault(key, []).append(finding)
            if provider == "aws" and _arn_parts(resource) is not None:
                by_name.setdefault(arn_tail(resource).lower(), []).append((resource, finding))
    accounts: Set[str] = set()
    if provider == "aws":
        for node in nodes:
            parts = _arn_parts(_node_arn(node))
            if parts is not None and parts[2]:
                accounts.add(parts[2])

    matched: Dict[str, None] = {}
    added: List[ResourceNode] = []
    resources = 0
    for node in nodes:
        keys = resource_keys(provider, node)
        if not keys:
            continue
        if heard is not None and not any(keys[0].startswith(prefix) for prefix in heard):
            node.extra_fields[catalog.STATUS_FIELD] = catalog.NOT_ENABLED
            node.extra_fields[catalog.SERVICE_FIELD] = mapping.service
            continue
        own: Dict[str, Finding] = {}
        for key in _lookups(provider, node, keys):
            for finding in by_key.get(key, ()):
                own.setdefault(finding.id, finding)
        if provider == "aws" and not _node_arn(node):
            for arn, finding in by_name.get(keys[0], ()):
                if arn_names(arn, node, accounts):
                    own.setdefault(finding.id, finding)
        if regions is not None and not own and not region_heard(node, regions):
            node.extra_fields[catalog.STATUS_FIELD] = catalog.NOT_ENABLED
            node.extra_fields[catalog.SERVICE_FIELD] = mapping.service
            continue
        resources += 1
        ordered = sorted(own.values(), key=lambda f: (_rank(f.severity), f.id))
        if regions is not None and not regions.whole:
            # What was read is written; where nothing was, nothing is: a count
            # of 0 or a highest severity of "None" would read as a clean bill
            # to whatever does not look at the status.
            if ordered:
                _stamp_resource(node, ordered, mapping.service, today)
            node.extra_fields[catalog.STATUS_FIELD] = catalog.PARTLY_REPORTED
            node.extra_fields[catalog.SERVICE_FIELD] = mapping.service
        else:
            _stamp_resource(node, ordered, mapping.service, today)
        matched.update(dict.fromkeys(own))
        shown = [f for f in ordered if f.severity in mappings.node_severities]
        added.extend(
            _finding_node(node, finding, mapping.service, today, former_names, resources_before)
            for finding in shown[: mappings.max_nodes_per_resource]
        )
    unmatched = len(findings) - len(matched)
    roots = [node for node in nodes if node.parent_id is None]
    if roots:
        roots[0].extra_fields[catalog.UNMATCHED_FIELD] = unmatched
    words = sorted({finding.unmapped for finding in findings.values() if finding.unmapped})
    if words:
        log.warning(
            "%s: %d open findings carry a severity the mapping file does not name and "
            "are counted as Unknown: %s",
            sanitize_for_log(mapping.service),
            sum(1 for finding in findings.values() if finding.unmapped),
            [sanitize_for_log(word, 64) for word in words[:MAX_LOGGED_WORDS]],
        )
    log.info(
        "%s reported %d open findings: %d on %d resources of the inventory, "
        "%d on none of them; %d finding nodes added.",
        sanitize_for_log(mapping.service),
        len(findings),
        len(matched),
        resources,
        unmatched,
        len(added),
    )
    return added
