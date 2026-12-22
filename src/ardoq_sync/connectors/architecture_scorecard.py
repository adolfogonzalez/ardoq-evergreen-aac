"""Each application's scorecard against the Azure Well-Architected Framework and
NIST SP 800-160 Vol. 2 Rev. 1 (ADR 0050).

This source reads no system of its own. The sync hands it the trees it pushed
this run, and its own tree, built after them, is one scorecard for each
application those trees are tagged with and, under it, one finding for each rule
the application fails. A scorecard carries the application's tag, so the
application's record links to it as it does to any other tagged component.

A scorecard built from part of the inventory would read as failures that were
fixed, so the sync builds the tree only in a run that pushed every other source
that has one; in any other run what Ardoq holds is left as it is.
"""

from typing import Any, Collection, Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple, cast

from ardoq_sync.architecture.network_exposure_catalogue import INTERNET_RESOURCE_TYPE
from ardoq_sync.architecture.product_capabilities import CapabilityLibrary
from ardoq_sync.architecture.scorecard import (
    Defined,
    RuleBook,
    RuleResult,
    Scorecard,
    Vocabulary,
    applications_of,
    packaged_rule_book,
    scorecards,
)
from ardoq_sync.architecture.scorecard_fields import (
    APPLICATION,
    ASSESSED_PERCENT,
    ASSESSED_RESOURCES,
    FAILED_RULES,
    FAILING_RESOURCES,
    FAILING_SAMPLE,
    FINDING_ATTRIBUTES,
    FINDING_TYPE,
    NIST_NOT_ASSESSED,
    NIST_OVERALL,
    NIST_TECHNIQUES_EVIDENCED,
    OBJECTIVE_FIELDS,
    PILLAR_FIELDS,
    REMEDIATION,
    RESOURCES,
    ROOT_TYPE,
    RULE_ID,
    RULE_OBJECTIVES,
    RULE_PILLAR,
    RULE_TECHNIQUE,
    RULE_WEIGHT,
    RULES_FAILED,
    RULES_NOT_ASSESSED,
    RULES_PASSED,
    SCORECARD_ATTRIBUTES,
    SCORECARD_TYPE,
    SCORED_AT,
    SOURCE_NAME,
    WAF_NOT_ASSESSED,
    WAF_OVERALL,
)
from ardoq_sync.config import Config
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.contract import TreesSoFar
from ardoq_sync.connectors.estate_reads import CapabilityReads
from ardoq_sync.csdm import BUSINESS_APPLICATION_TYPE
from ardoq_sync.default_registries import ROTATION_POSTURE, UNSETTLED_POSTURE_FIELDS
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.security_findings.catalog import FINDING_TYPE as CLOUD_FINDING_TYPE
from ardoq_sync.source_descriptors import SERVICENOW_SOURCE
from ardoq_sync.utils.dog_tag import DOG_TAG_APM_FIELD, DogTag, stamp_tag
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.feature_flags import FF_CONNECTOR_ARCHITECTURE_SCORECARD
from ardoq_sync.utils.security import sanitize_for_log

# Sources whose trees are built from the others', and so are not scored again.
DERIVED_SOURCES = frozenset({SOURCE_NAME, "ProductReference"})
# Nodes of a scored tree that are not resources of an application: a cloud's
# finding hangs beneath the resource it is about and carries that resource's
# dog-tag (ADR 0048), and the node that stands for the internet is no part of
# the estate (ADR 0049). Scored, each would count as a resource of its own.
NOT_RESOURCES = frozenset({CLOUD_FINDING_TYPE, INTERNET_RESOURCE_TYPE})


def resources_of(
    trees: Mapping[str, Sequence[ResourceNode]],
) -> Dict[str, List[ResourceNode]]:
    """The nodes of ``trees`` a rule may be judged on, by source."""
    return {
        source: [node for node in nodes if node.resource_type not in NOT_RESOURCES]
        for source, nodes in trees.items()
        if source not in DERIVED_SOURCES
    }


ROOT_ID = "scorecard-set"
ROOT_NAME = "Architecture Scorecards"

MAX_APPLICATIONS = 5000

# The read model's rows of a scorecard tree: the scorecards, and the findings.
ScorecardRows = Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]


def described_by(library: CapabilityLibrary) -> Defined:
    """Says which capabilities ``library`` describes for a node's product, so a
    rule on a capability the library leaves out is not assessed. Asked once for
    each kind of resource."""
    known: Dict[Tuple[str, str, Optional[str]], Optional[FrozenSet[str]]] = {}

    def defined(node: ResourceNode) -> Optional[FrozenSet[str]]:
        kind: object = node.extra_fields.get("kind")
        key = (node.source, node.resource_type, kind if isinstance(kind, str) else None)
        if key not in known:
            known[key] = library.defined(*key)
        return known[key]

    return defined


def scorecard_fields(card: Scorecard, scored_at: str = "") -> Dict[str, Any]:
    """The fields of an application's scorecard. A pillar or an objective nothing
    could be judged for has no score, and is named among those not assessed.
    ``scored_at`` is when the run that scored it started."""
    fields: Dict[str, Any] = {}
    # The tag ServiceNow links the application to its scorecard by.
    stamp_tag(fields, DogTag(apm=(card.application,), raw=(card.application,)))
    scores = {
        **{name: card.pillar_score(pillar) for pillar, name in PILLAR_FIELDS.items()},
        WAF_OVERALL: card.waf_score,
        **{name: card.objective_score(o) for o, name in OBJECTIVE_FIELDS.items()},
        NIST_OVERALL: card.nist_score,
    }
    fields.update({name: score for name, score in scores.items() if score is not None})
    fields[WAF_NOT_ASSESSED] = list(card.pillars_not_assessed())
    fields[NIST_NOT_ASSESSED] = list(card.objectives_not_assessed())
    fields[NIST_TECHNIQUES_EVIDENCED] = list(card.techniques_evidenced())
    fields[RULES_PASSED] = len(card.passed)
    fields[RULES_FAILED] = len(card.failed)
    fields[RULES_NOT_ASSESSED] = len(card.not_assessed)
    fields[ASSESSED_PERCENT] = card.assessed_percent
    fields[RESOURCES] = card.resources
    fields[FAILED_RULES] = [f"{r.rule.id} {r.rule.title}" for r in card.failed]
    if scored_at:
        fields[SCORED_AT] = scored_at
    return fields


def finding_fields(result: RuleResult) -> Dict[str, Any]:
    """The fields of one rule an application fails."""
    rule = result.rule
    return {
        RULE_ID: rule.id,
        RULE_PILLAR: rule.pillar,
        RULE_TECHNIQUE: rule.technique,
        RULE_OBJECTIVES: list(rule.objectives),
        RULE_WEIGHT: rule.weight,
        FAILING_RESOURCES: result.assessed - result.passed,
        ASSESSED_RESOURCES: result.assessed,
        FAILING_SAMPLE: list(result.failing),
        REMEDIATION: rule.remediation,
    }


def application_names(trees: Mapping[str, Sequence[ResourceNode]]) -> Dict[str, str]:
    """The name ServiceNow gives each application, by its tag."""
    names: Dict[str, str] = {}
    for node in trees.get(SERVICENOW_SOURCE, ()):
        tag: object = node.extra_fields.get(DOG_TAG_APM_FIELD)
        if node.resource_type == BUSINESS_APPLICATION_TYPE and isinstance(tag, str) and tag:
            names.setdefault(tag, node.name)
    return names


def scorecard_tree(
    book: RuleBook,
    trees: Mapping[str, Sequence[ResourceNode]],
    defined: Optional[Defined] = None,
    scored_at: str = "",
) -> List[ResourceNode]:
    """The scorecard tree of ``trees``: the set, each application's scorecard and
    each rule it fails. ``defined`` says which capabilities the product reference
    library describes; without it no capability rule is assessed. ``scored_at``
    is when the run started, and is stamped on every scorecard."""
    scored = resources_of(trees)
    names = application_names(trees)
    nodes = [
        ResourceNode(
            id=ROOT_ID,
            name=ROOT_NAME,
            depth=0,
            source=SOURCE_NAME,
            resource_type=ROOT_TYPE,
            description="Each application's score against the Azure Well-Architected "
            "Framework and NIST SP 800-160 Vol. 2, from what the sync read this run.",
        )
    ]
    for card in scorecards(book, scored, defined):
        card_id = f"scorecard-{card.application.lower()}"
        named = names.get(card.application)
        nodes.append(
            ResourceNode(
                id=card_id,
                name=f"{card.application} {named}" if named else card.application,
                depth=1,
                source=SOURCE_NAME,
                parent_id=ROOT_ID,
                resource_type=SCORECARD_TYPE,
                extra_fields=scorecard_fields(card, scored_at),
            )
        )
        for result in card.failed:
            nodes.append(
                ResourceNode(
                    id=f"{card_id}-{result.rule.id.lower()}",
                    name=f"{result.rule.id} {result.rule.title}",
                    depth=2,
                    source=SOURCE_NAME,
                    parent_id=card_id,
                    resource_type=FINDING_TYPE,
                    description=result.rule.remediation,
                    extra_fields=finding_fields(result),
                )
            )
    return nodes


def unsettled_inputs(
    book: RuleBook,
    trees: Mapping[str, Sequence[ResourceNode]],
    unloaded: Mapping[str, Sequence[str]],
    answered: Collection[str] = (),
) -> List[str]:
    """The fields a rule reads that this run could not settle, each as
    ``<source>: <field>``: one a posture step left as it was on a scored
    resource because its own input could not be read, and one a source says it
    was asked for and did not load. Such a field is absent, which the rules read
    as not assessed: a scorecard built now would drop a finding nothing fixed.
    ``answered`` names the fields whose reader says in ``unloaded`` whether it
    loaded them; a mark on a resource says nothing more of those (the rotation
    step also marks an application its view holds no row of)."""
    read = book.fields_read
    found = {
        f"{source}: {name}" for source, names in unloaded.items() for name in names if name in read
    }
    for source, nodes in resources_of(trees).items():
        for node in nodes:
            held: object = node.extra_fields.get(UNSETTLED_POSTURE_FIELDS)
            if not isinstance(held, list) or not applications_of(node):
                continue
            found.update(
                f"{source}: {name}"
                for name in cast(List[object], held)
                if name in read and name not in answered
            )
    return sorted(found)


class ArchitectureScorecardConnector(CapabilityReads):
    """Builds the scorecard tree from the trees one run pushed."""

    def __init__(
        self,
        book: RuleBook,
        flags: Any = None,
        settings: Optional[EngineSettings] = None,
    ) -> None:
        super().__init__(source_name=SOURCE_NAME, flags=flags, settings=settings)
        self._book = book
        self._trees: Mapping[str, Sequence[ResourceNode]] = {}
        self._scored_at = ""

    @classmethod
    def create(
        cls, flags: Any, session: Optional[Any] = None, settings: Optional[EngineSettings] = None
    ) -> Optional["SourceConnector"]:
        active = settings or Config.current()
        if not flags.is_enabled(FF_CONNECTOR_ARCHITECTURE_SCORECARD, default=False):
            return None
        if not active.architecture_scorecard_ardoq_workspace_id:
            return None
        # A rule file that cannot be read stops the run, as any setting that does
        # not parse does.
        vocabulary = Vocabulary.of(active.attribute_registry, active.type_registry)
        return cls(packaged_rule_book(vocabulary), flags=flags, settings=settings)

    def get_ardoq_workspace_id(self) -> str:
        # Never empty: create() builds no connector without it.
        return self.settings.architecture_scorecard_ardoq_workspace_id or ""

    def fetch_data(self) -> List[Dict[str, Any]]:
        """Scorecards are synced as a model tree; the flat catalog path is unused."""
        return []

    def take_trees(self, trees: Mapping[str, Sequence[ResourceNode]], scored_at: str = "") -> None:
        """Takes the trees this run pushed, as they stand once every posture and
        link field has been stamped on them, and when the run started."""
        self._trees = dict(trees)
        self._scored_at = scored_at

    def unsettled(
        self, unloaded: Mapping[str, Sequence[str]], answered: Collection[str] = ()
    ) -> List[str]:
        """The fields the rules read that the trees handed over could not be
        given this run; ``unloaded`` is what each source says it did not load,
        and ``answered`` the fields only that report speaks for."""
        return unsettled_inputs(self._book, self._trees, unloaded, answered)

    def unscored(self, sources: Sequence[str]) -> List[str]:
        """Those of ``sources`` whose tree this run did not hand over."""
        return sorted(set(sources) - set(self._trees) - DERIVED_SOURCES)

    def withhold_reason(self, run: TreesSoFar) -> Optional[str]:
        """Takes the trees this run pushed, and names the sources with a tree,
        in this run or left out of it, that are not among them, or the fields a
        rule reads that could not be read. A scorecard read from part of the
        inventory would show failures as fixed, so Ardoq keeps the scorecards
        it had."""
        self.take_trees(run.pushed_trees(), run.started_at())
        missing = self.unscored(run.tree_sources())
        # A field a rule reads that could not be given this run is absent, which
        # reads as not assessed: the finding it held would go and the score rise.
        unsettled = [] if missing else self.unsettled(run.unloaded_inputs(), ROTATION_POSTURE)
        if not missing and not unsettled:
            return None
        # Nothing is built from them this run, so they are not held on to.
        self.release_run_data()
        if missing:
            return f"the tree of {sanitize_for_log(', '.join(missing))} was not pushed whole"
        return f"{sanitize_for_log(', '.join(unsettled))} could not be read, and a rule reads it"

    def fetch_resource_tree(self) -> List[ResourceNode]:
        # The trees are read once: they are let go here, not kept until the
        # run ends, whether or not the scorecards could be built from them.
        trees, self._trees = self._trees, {}
        nodes = scorecard_tree(
            self._book, trees, described_by(self.capability_library()), self._scored_at
        )
        applications = sum(1 for node in nodes if node.resource_type == SCORECARD_TYPE)
        if applications > MAX_APPLICATIONS:
            raise APIError(
                f"Architecture scorecards failed: {applications} applications is more "
                f"than {MAX_APPLICATIONS}"
            )
        self._log.info(
            "Built %d application scorecards with %d findings from %d sources.",
            applications,
            len(nodes) - applications - 1,
            len(trees),
        )
        return nodes

    def release_run_data(self) -> None:
        self._trees = {}


def _column(value: object) -> object:
    """A field as a read-model column holds it: a list as its values joined."""
    if isinstance(value, list):
        return ", ".join(str(item) for item in cast(List[object], value))
    return value


def read_model_rows(nodes: Sequence[ResourceNode]) -> ScorecardRows:
    """The rows of a pushed scorecard tree for the Unity Catalog read model: one
    for each application's scorecard, and one for each rule an application fails."""
    scorecards: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []
    application_of: Dict[str, str] = {}
    for node in nodes:
        if node.resource_type == SCORECARD_TYPE:
            application = str(node.extra_fields.get(DOG_TAG_APM_FIELD, ""))
            application_of[node.id] = application
            row = {name: _column(node.extra_fields.get(name)) for name in SCORECARD_ATTRIBUTES}
            scorecards.append({APPLICATION: application, "name": node.name, **row})
    for node in nodes:
        if node.resource_type == FINDING_TYPE and node.parent_id in application_of:
            row = {name: _column(node.extra_fields.get(name)) for name in FINDING_ATTRIBUTES}
            findings.append({APPLICATION: application_of[node.parent_id], "name": node.name, **row})
    return scorecards, findings
