import hashlib
import logging
import re
from typing import (
    Any,
    Callable,
    Dict,
    FrozenSet,
    Iterable,
    List,
    Mapping,
    NamedTuple,
    Optional,
    Sequence,
    Set,
    Tuple,
)

from ardoq_sync.architecture.ardoq_blueprint import field_sources
from ardoq_sync.config import Config
from ardoq_sync.default_registries import (
    DEFAULT_TYPE_REGISTRY,
    KEPT_WHILE_UNREAD,
    KIND_TYPE_KEYS,
    MERGED_GIVEN,
    MERGED_UNREAD,
    PATH_ONLY_FIELDS,
    POSTURE_STEP_ATTRIBUTES,
    STRUCTURED_PATH_PREFIXES,
    UNSETTLED_POSTURE_FIELDS,
)
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.field_model import WorkspaceFields
from ardoq_sync.models import (
    CRITICALITY_KEYS,
    OWNER_EMAIL_KEYS,
    SENSITIVITY_KEYS,
    ResourceNode,
    pattern_node_id,
)
from ardoq_sync.setting_parsers import ReferenceType
from ardoq_sync.sync.node_quality import NodeQuality, node_quality
from ardoq_sync.sync.tree_references import (
    OWNED_REFERENCE_SETTINGS,
    owned_description,
    owned_types,
)
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.numbers import ascii_int
from ardoq_sync.utils.security import redact_sensitive_fields, sanitize_for_log
from ardoq_sync.utils.text import words_within

MAX_BATCH_ID_LENGTH = 128
_BATCH_ID_DIGEST_HEX = 12
# The shape of a digested batchId; an ID that already has it is digested too, so it
# can never equal another ID's digested form.
_DIGESTED_BATCH_ID = re.compile(rf"_[0-9a-f]{{{_BATCH_ID_DIGEST_HEX}}}$")
# Where a component type's ID is found: "_id" in a model document, "typeId" in the
# workspace context Ardoq's API v2 documents.
_TYPE_ID_KEYS = ("_id", "typeId", "id")

# Keys Ardoq's component body owns. Fields travel in customFields, so a registry
# entry naming one of these cannot retarget the upsert, but it is still a mistake in
# the registry and is dropped with a warning.
RESERVED_PAYLOAD_KEYS = frozenset({"rootWorkspace", "typeId", "name", "description", "parent"})

# Ardoq Survey answer fields. People answer them in Ardoq, so no registry entry may
# map a source attribute onto one: a sync would overwrite the answer on every run.
SURVEY_ANSWER_FIELDS = frozenset(
    {"Business_Criticality", "Data_Classification", "DR_Plan_Verified", "Architecture_Notes"}
)
# The fields the mapper derives itself, beside those ATTRIBUTE_REGISTRY maps.
OWNER_EMAIL_FIELD = "Survey_Owner_Email"
MAPPER_FIELDS = (OWNER_EMAIL_FIELD, "Inherent_Risk_Score", "Residual_Risk_Score")

# An architecture element's own declared NFRs offered as registry sources:
# nfr key -> source attribute.
NFR_FIELD_SOURCES = (
    ("tier", "nfr_tier"),
    ("rtoMinutes", "nfr_rto_minutes"),
    ("rpoMinutes", "nfr_rpo_minutes"),
    ("multiZone", "nfr_multi_zone"),
)
# policy_violations joins an element's findings; past this length it is cut short.
MAX_POLICY_VIOLATIONS_TEXT = 2000

# Pragmatic RFC 5322 subset: sufficient to reject free-text in an owner field
# before it is published to an Ardoq Survey.
_EMAIL_PATTERN = re.compile(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$")


CONFORMS_TO_DESCRIPTION = "ConformsTo"

_RISK_HIGH = 3
_RISK_MEDIUM = 2
_RISK_LOW = 1
# Matched against the lower-cased value. "high" and "medium" match anywhere, as they
# always have; a tier matches only as a whole number ("tier 1", "tier_1", "Tier 1
# (Mission Critical)", never "tier 10"), and a classification only as a word not
# negated by a prefix, so "unrestricted" and "non-confidential" do not count.
_HIGH_RISK_TERMS = re.compile(r"high|\btier[ _-]?1(?!\d)|(?<![\w-])restricted\b")
_MEDIUM_RISK_TERMS = re.compile(r"medium|\btier[ _-]?2(?!\d)|(?<![\w-])confidential\b")


def _interleaved(
    component_ops: List[Dict[str, Any]], reference_ops: List[Dict[str, Any]]
) -> List[Dict[str, Any]]:
    """``component_ops`` with each reference op placed right after the later of its
    endpoints; a reference to a component outside the ops goes after its other end."""
    position = {op["batchId"]: index for index, op in enumerate(component_ops)}
    after: Dict[int, List[Dict[str, Any]]] = {}
    for op in reference_ops:
        data: Dict[str, Any] = op.get("data") or {}
        ends = [
            position[end] for end in (data.get("source"), data.get("target")) if end in position
        ]
        after.setdefault(max(ends, default=len(component_ops) - 1), []).append(op)
    ops: List[Dict[str, Any]] = []
    for index, op in enumerate(component_ops):
        ops.append(op)
        ops.extend(after.pop(index, []))
    for remaining in after.values():
        ops.extend(remaining)
    return ops


def parents_first(nodes: List[ResourceNode]) -> List[ResourceNode]:
    """``nodes`` with every parent before its children, otherwise in their order.

    A child names its parent's batchId, which must be defined earlier in the
    request. A node held twice keeps both places; a parent cycle is cut where it
    closes.
    """
    parent_of: Dict[str, Optional[str]] = {}
    for node in nodes:
        parent_of.setdefault(node.id, node.parent_id)
    depth: Dict[str, int] = {}
    for node in nodes:
        chain: List[str] = []
        current: Optional[str] = node.id
        while current is not None and current not in depth and current not in chain:
            chain.append(current)
            parent = parent_of.get(current)
            current = parent if parent in parent_of else None
        base = depth.get(current, -1) if current is not None and current not in chain else -1
        for offset, node_id in enumerate(reversed(chain), 1):
            depth[node_id] = base + offset
    return sorted(nodes, key=lambda node: depth[node.id])


class _NodeReference(NamedTuple):
    """One reference a node declares. ``inbound`` references (the parent's Contains)
    run from ``other_id`` to the node; the others run from the node."""

    other_id: str
    reference_type: Optional[ReferenceType]
    description: str
    inbound: bool


_REFERENCE_TYPE_ID_KEYS = ("id", "type")


def reference_type_ids(reference_types: object) -> Dict[str, int]:
    """Name to ID for each reference type of a model: an object keyed by ID or a
    list, of entries that name themselves and state their ID as ``id`` or
    ``type``. A name two types answer to names neither."""
    entries: List[Tuple[object, object]]
    if is_json_object(reference_types):
        entries = list(reference_types.items())
    elif is_json_array(reference_types):
        entries = [(None, entry) for entry in reference_types]
    else:
        return {}
    found: Dict[str, Optional[int]] = {}
    for key, entry in entries:
        if not is_json_object(entry):
            continue
        name = entry.get("name")
        type_id: object = next(
            (entry[k] for k in _REFERENCE_TYPE_ID_KEYS if _is_type_id(entry.get(k))), key
        )
        if isinstance(type_id, str):
            # Ardoq keys a model's reference types by their number, in ASCII digits.
            type_id = ascii_int(type_id)
        if not isinstance(name, str) or not name or not _is_type_id(type_id):
            continue
        found[name] = None if name in found and found[name] != type_id else int(str(type_id))
    return {name: type_id for name, type_id in found.items() if type_id is not None}


def _is_type_id(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


class ArdoqModelMapper:
    """
    Converts ResourceNode objects into Ardoq Batch API operations
    (component upserts plus containment/connection reference upserts).

    A component's fields go in its ``customFields``. Given the workspace's fields
    (``set_workspace_fields``), a field is sent only where the component's type has
    it and the API may write it, and every field the sync owns that the source no
    longer supplies is sent empty, so a stale value or a hand edit does not
    outlive its source. Without them, fields are sent unchecked except the built-in
    default mappings, which wait until a workspace model confirms them (ADR 0024).
    """

    def __init__(self, settings: Optional[EngineSettings] = None) -> None:
        self._log = logging.getLogger(f"{__name__}.ArdoqModelMapper")
        self._settings = settings
        self._metamodel: Dict[str, Any] = {}
        self._valid_component_types: Set[str] = set()
        self._name_to_id: Dict[str, str] = {}
        # The workspace model's reference types by name (ADR 0060).
        self._reference_type_ids: Dict[str, int] = {}
        # Network references left out of the current build, by the type's name.
        self._network_references_skipped: Dict[str, int] = {}
        self._fields: Optional[WorkspaceFields] = None
        self._clear_unsourced = True
        # Pattern attributes set on nodes in the current build with no registry entry.
        self._unmapped_pattern_fields: Set[str] = set()
        # Survey answer fields a registry entry named in the current build.
        self._survey_fields_dropped: Set[str] = set()
        # Fields a node carried that its type's model does not hold, in the current build.
        self._fields_outside_model: Set[str] = set()
        # Default-mapped fields held back because the workspace's fields were unknown.
        self._defaults_withheld: Set[str] = set()
        # Built-in type names left unresolved because no workspace model listed types.
        self._default_types_unresolved: Set[str] = set()
        self._types_passed_over: Set[str] = set()
        # The sync's own fields each component type holds for a source's nodes, in
        # order, for the settings and the workspace fields they were worked out from.
        self._owned_for: Optional[Tuple[EngineSettings, WorkspaceFields]] = None
        self._owned_by_type: Dict[Tuple[str, str], Tuple[str, ...]] = {}

    @property
    def settings(self) -> EngineSettings:
        """The settings this object was built with, or the ones in force when it
        was built with none."""
        return self._settings if self._settings is not None else Config.current()

    def set_metamodel(self, metamodel: Dict[str, Any]) -> None:
        """Stores the metamodel for pre-flight validation and name-to-id discovery.

        ``componentTypes`` may be a list of type objects or an object keyed by type
        ID, whose values are type objects or plain type names. Names are indexed in
        both forms: a registry that maps to a type name can only be resolved, and
        validated, through that index.
        """
        self._metamodel = metamodel or {}
        self._valid_component_types = set()
        self._name_to_id = {}

        for type_id, name in self._component_types(self._metamodel.get("componentTypes")):
            self._valid_component_types.add(type_id)
            if name:
                self._name_to_id[name] = type_id
        self._reference_type_ids = reference_type_ids(self._metamodel.get("referenceTypes"))

    def set_workspace_fields(
        self, fields: Optional[WorkspaceFields], clear_unsourced: bool = True
    ) -> None:
        """The target workspace's custom fields per component type, or None when they
        could not be read. ``clear_unsourced`` sends the sync's own fields a source no
        longer supplies as empty; it applies only when the fields are known."""
        self._fields = fields
        self._clear_unsourced = clear_unsourced

    @staticmethod
    def _component_types(component_types: Any) -> Iterable[Tuple[str, Optional[str]]]:
        """``(type ID, name)`` for each usable entry of a ``componentTypes`` value."""
        entries: List[Tuple[Optional[str], Any]]
        if is_json_object(component_types):
            entries = list(component_types.items())
        elif is_json_array(component_types):
            entries = [(None, entry) for entry in component_types]
        else:
            return
        for key, entry in entries:
            name: Any = entry
            type_id = key
            if is_json_object(entry):
                name = entry.get("name")
                type_id = next((entry[k] for k in _TYPE_ID_KEYS if entry.get(k)), key)
            if type_id:
                yield str(type_id), name if isinstance(name, str) and name else None

    def type_id_for(self, node: ResourceNode) -> str:
        """The component type id ``node`` is pushed with, under the current metamodel."""
        return self._get_type_id(node)

    @staticmethod
    def type_registry_keys(node: ResourceNode) -> List[str]:
        """TYPE_REGISTRY keys tried for ``node``, most specific first: for a node
        of the network model its kind there, then its type at its
        depth, then for a C4 element its level at its depth and its level alone, then
        its depth, then its type at any depth. A C4 key lets a workspace give each C4
        level its own type; the last key types a source whose nodes nest to no fixed
        depth, such as a drawing's shapes."""
        keys = [f"{node.source}_{node.resource_type}_{node.depth}"]
        for kind_field, type_key in KIND_TYPE_KEYS:
            kind = node.extra_fields.get(kind_field)
            if isinstance(kind, str) and kind:
                # What a model says a resource is comes before what its source
                # calls it, so one type holds every source's (ADR 0060).
                keys.insert(0, type_key(node.source, kind))
        if node.c4_level:
            keys += [
                f"{node.source}_{node.c4_level}_{node.depth}",
                f"{node.source}_{node.c4_level}",
            ]
        keys.append(f"{node.source}_{node.depth}")
        if node.resource_type:
            keys.append(f"{node.source}_{node.resource_type}")
        return keys

    def _registry_entry(self, node: ResourceNode) -> Tuple[str, Optional[str]]:
        """The TYPE_REGISTRY key that types ``node`` and the type it holds: the
        first of the node's keys with a type. Where the workspace model lists
        its types, a key whose type the model holds comes before a more specific
        one whose type it lacks, so a type the workspace has yet to be given
        leaves a component the type it had. Each type passed over that way is
        kept for the build's warning: the model lacks it, and nothing else says so."""
        registry = self.settings.type_registry
        held = [(key, registry[key]) for key in self.type_registry_keys(node) if registry.get(key)]
        if self._valid_component_types:
            for place, (key, value) in enumerate(held):
                if self._name_to_id.get(value, value) in self._valid_component_types:
                    self._types_passed_over.update(str(missing) for _, missing in held[:place])
                    return key, value
        return held[0] if held else ("", None)

    def _get_type_id(self, node: ResourceNode) -> str:
        """Resolves a component type id via TYPE_REGISTRY, then the live metamodel."""
        key, registry_value = self._registry_entry(node)
        if (
            registry_value
            and not self._valid_component_types
            and DEFAULT_TYPE_REGISTRY.get(key) == registry_value
        ):
            # A built-in default is a type's name, never an ID, and only a workspace
            # model that lists its types turns it into one: sent as is, it fails the
            # batch. A published entry is sent as is, as it may be an ID.
            self._default_types_unresolved.add(str(registry_value))
            registry_value = None

        type_id = self._name_to_id.get(registry_value, registry_value) if registry_value else None

        if not type_id:
            type_id = self.settings.ardoq_component_type_id
            self._log.debug(
                "Type ID not found in registry for source '%s' depth %d. Using general fallback.",
                node.source,
                node.depth,
            )

        if self._valid_component_types and type_id not in self._valid_component_types:
            self._log.warning(
                "Component Type ID '%s' not in target workspace metamodel. "
                "Falling back to ARDOQ_FALLBACK_COMPONENT_TYPE_ID.",
                type_id,
            )
            type_id = self.settings.ardoq_fallback_component_type_id

        return type_id

    @staticmethod
    def _safe_batch_id(node_id: str) -> str:
        """The batchId for a node ID: the ID itself when it fits, otherwise a prefix
        of it and a digest of all of it.

        Node IDs put what they share (tenancy, server, flow) first and what tells
        them apart last, so cutting an ID at the limit gave siblings one batchId
        and their parents and references went to the wrong component.
        """
        if (
            len(node_id) <= MAX_BATCH_ID_LENGTH
            and " " not in node_id
            and (not _DIGESTED_BATCH_ID.search(node_id))
        ):
            return node_id
        digest = hashlib.sha256(node_id.encode("utf-8")).hexdigest()[:_BATCH_ID_DIGEST_HEX]
        room = MAX_BATCH_ID_LENGTH - _BATCH_ID_DIGEST_HEX - 1
        return f"{node_id[:room].replace(' ', '_')}_{digest}"

    @staticmethod
    def _flatten_extra_fields(extra_fields: Dict[str, Any]) -> Dict[str, Any]:
        """
        Flattens one level of nesting so a registry can address either the nested
        path ('tags.Owner') or the bare leaf key ('Owner'). A leaf named as the
        path of a structured field is not taken as that path: only the field
        itself supplies it, never a tag or a label of that name. What OpenShift
        says is addressed by its path alone, so that none of its leaves is taken
        for another attribute of the same name.
        """
        flat: Dict[str, Any] = {}
        for key, value in extra_fields.items():
            if is_json_object(value):
                for sub_key, sub_value in value.items():
                    flat[f"{key}.{sub_key}"] = sub_value
                    if key not in PATH_ONLY_FIELDS and not sub_key.startswith(
                        STRUCTURED_PATH_PREFIXES
                    ):
                        flat.setdefault(sub_key, sub_value)
            flat[key] = value
        return flat

    @staticmethod
    def _resolve_owner_email(flat_extras: Dict[str, Any]) -> Optional[str]:
        """Returns the first candidate owner value that is a syntactically valid email."""
        for candidate in OWNER_EMAIL_KEYS:
            value = flat_extras.get(candidate)
            if isinstance(value, str) and _EMAIL_PATTERN.match(value):
                return value
        return None

    @staticmethod
    def _risk_attribute(
        mapped_fields: Dict[str, Any],
        flat_extras: Dict[str, Any],
        field: str,
        keys: Sequence[str],
        default: str = "Low",
    ) -> str:
        """
        Reads a risk attribute, preferring the registry-mapped value but falling
        back to the node's own attribute under the canonical field name or any of
        ``keys``, the spellings the sources and the data quality score read. A source
        that has no registry entry for it would otherwise score as Low.
        """
        if field in mapped_fields:
            return str(mapped_fields[field]).lower()
        for key in (field, *keys):
            value = flat_extras.get(key)
            if isinstance(value, (str, int)) and not isinstance(value, bool) and str(value).strip():
                return str(value).lower()
        return default.lower()

    @classmethod
    def _inherent_risk_score(
        cls,
        mapped_fields: Dict[str, Any],
        flat_extras: Dict[str, Any],
        tier: Optional[object] = None,
    ) -> int:
        """Scores inherent risk from the criticality and sensitivity attributes: 3 for
        high, tier 1 or restricted, 2 for medium, tier 2 or confidential, else 1. An
        element that declares no criticality is scored by its ``tier``, as its data
        quality is."""
        declared_tier = f"Tier {tier}" if tier is not None else "Low"
        criticality = cls._risk_attribute(
            mapped_fields, flat_extras, "Application_Criticality", CRITICALITY_KEYS, declared_tier
        )
        sensitivity = cls._risk_attribute(
            mapped_fields, flat_extras, "Data_Sensitivity", SENSITIVITY_KEYS
        )

        if _HIGH_RISK_TERMS.search(criticality) or _HIGH_RISK_TERMS.search(sensitivity):
            return _RISK_HIGH
        if _MEDIUM_RISK_TERMS.search(criticality) or _MEDIUM_RISK_TERMS.search(sensitivity):
            return _RISK_MEDIUM
        return _RISK_LOW

    @staticmethod
    def _c4_fields(node: ResourceNode) -> Dict[str, str]:
        """``c4_level`` and ``technologies`` (declared names, sorted and joined) for a
        C4 element, as registry sources; an extra field of the same name wins."""
        fields: Dict[str, str] = {}
        if node.c4_level:
            fields["c4_level"] = node.c4_level
        names = sorted(
            {
                name
                for technology in node.technologies
                if isinstance(name := technology.get("name"), str) and name
            }
        )
        if names:
            fields["technologies"] = ", ".join(names)
        return fields

    @staticmethod
    def _architecture_fields(node: ResourceNode) -> Dict[str, Any]:
        """An architecture element's other registry sources: its own declared
        ``nfr_tier``, ``nfr_rto_minutes``, ``nfr_rpo_minutes`` and ``nfr_multi_zone``,
        its ``technology_catalog_status``, and, once its policies were evaluated,
        ``policy_violation_count`` and ``policy_violations`` (0 and empty when it has
        none, so a resolved finding is cleared). An extra field of the same name wins.
        """
        fields: Dict[str, Any] = {
            name: node.nfr_requirements[key]
            for key, name in NFR_FIELD_SOURCES
            if key in node.nfr_requirements
        }
        if node.technology_catalog_status is not None:
            fields["technology_catalog_status"] = node.technology_catalog_status
        if node.policy_violations is not None:
            text = "; ".join(node.policy_violations)
            if len(text) > MAX_POLICY_VIOLATIONS_TEXT:
                # Cut between words: the text is masked as text (ADR 0061).
                text = f"{words_within(text, MAX_POLICY_VIOLATIONS_TEXT - 4)} ...".lstrip()
            fields["policy_violation_count"] = len(node.policy_violations)
            fields["policy_violations"] = text
        return fields

    @classmethod
    def _flat_extras(cls, node: ResourceNode) -> Dict[str, Any]:
        """A node's extra fields, flattened, with its C4 and architecture registry
        sources behind any extra field of the same name."""
        flat_extras = cls._flatten_extra_fields(node.extra_fields) if node.extra_fields else {}
        # The posture step's note to the mapper, never a field of the component.
        flat_extras.pop(UNSETTLED_POSTURE_FIELDS, None)
        for mark in (*KEPT_WHILE_UNREAD, MERGED_GIVEN, MERGED_UNREAD):
            flat_extras.pop(mark, None)
        for name, value in {**cls._c4_fields(node), **cls._architecture_fields(node)}.items():
            flat_extras.setdefault(name, value)
        return flat_extras

    @classmethod
    def node_quality(cls, node: ResourceNode) -> Optional[NodeQuality]:
        """How complete the node is, as its data quality registry sources say."""
        if node.extra_fields.get(MERGED_UNREAD):
            # Judged without the merged values it would be called incomplete.
            return None
        flat_extras = cls._flat_extras(node)
        return node_quality(node, flat_extras, cls._resolve_owner_email(flat_extras))

    def _build_mapped_fields(self, node: ResourceNode) -> Dict[str, Any]:
        """Applies ATTRIBUTE_REGISTRY mapping plus the derived risk/owner fields.

        A node's pattern attributes (pattern_id, pattern_role, pattern_conformance)
        are registry sources like extra_fields, and win over an extra field of the
        same name; without a registry entry they are not published. So are a C4
        element's ``c4_level`` and ``technologies``, and a scored node's
        ``data_quality_score``, ``data_quality_status`` and
        ``missing_required_fields``, except that an extra field of the same name
        wins over them.
        """
        mapped_fields: Dict[str, Any] = {}
        flat_extras = self._flat_extras(node)
        # The home's own value of an attribute the merged record decides is not
        # the merged one: while that is not known, neither it nor what is worked
        # out from it is pushed, and Ardoq keeps what it holds (ADR 0086).
        not_known = node.extra_fields.get(MERGED_UNREAD)
        for name in not_known or ():
            flat_extras.pop(name, None)
        owner_email = None if not_known else self._resolve_owner_email(flat_extras)
        quality = None if not_known else node_quality(node, flat_extras, owner_email)
        if quality is not None:
            for name, value in quality.fields().items():
                flat_extras.setdefault(name, value)
        pattern_fields = node.pattern_fields()
        flat_extras.update(pattern_fields)
        for name in pattern_fields:
            if name not in self.settings.attribute_registry:
                self._unmapped_pattern_fields.add(name)

        # A built-in default mapping is published only where a workspace model
        # confirms its field, so without the model it waits.
        withheld: FrozenSet[str] = (
            self.settings.attribute_registry_defaults if self._fields is None else frozenset()
        )
        if flat_extras:
            for src_key, ardoq_field in self.settings.attribute_registry.items():
                if src_key not in flat_extras:
                    continue
                if src_key in withheld:
                    self._defaults_withheld.add(ardoq_field)
                    continue
                # A value under a credential's name is never published to Ardoq.
                mapped_fields[ardoq_field] = redact_sensitive_fields(
                    {src_key: flat_extras[src_key]}
                )[src_key]

            if owner_email:
                mapped_fields[OWNER_EMAIL_FIELD] = owner_email

        if not_known:
            return mapped_fields
        risk_score = self._inherent_risk_score(
            mapped_fields, flat_extras, node.nfr_requirements.get("tier")
        )
        mapped_fields["Inherent_Risk_Score"] = risk_score
        # Baseline only: Ardoq computed fields override this where configured.
        mapped_fields["Residual_Risk_Score"] = risk_score

        return mapped_fields

    def _build_component_op(
        self, node: ResourceNode, workspace_id: str, batch_id: str, parent_known: bool = True
    ) -> Dict[str, Any]:
        mapped_fields = self._build_mapped_fields(node)

        overlapping = RESERVED_PAYLOAD_KEYS.intersection(mapped_fields)
        if overlapping:
            self._log.warning(
                "Ignoring registry-mapped field(s) %s for node '%s': they collide with "
                "reserved Ardoq payload keys.",
                sorted(overlapping),
                sanitize_for_log(node.id, 128),
            )
            for key in overlapping:
                mapped_fields.pop(key, None)
        surveyed = SURVEY_ANSWER_FIELDS.intersection(mapped_fields)
        for key in surveyed:
            mapped_fields.pop(key)
        self._survey_fields_dropped.update(surveyed)

        description = (
            f"{node.description}\n\nSource: {node.source} | Type: {node.resource_type}"
        ).strip()

        type_id = self._get_type_id(node)
        data_payload: Dict[str, Any] = {
            "rootWorkspace": workspace_id,
            "typeId": type_id,
            "name": node.name,
            "description": description,
        }
        custom_fields = self._custom_fields(
            mapped_fields,
            type_id,
            node.source,
            # None: a part of what the component holds was not read this run.
            None if MERGED_UNREAD in node.extra_fields else self._unsettled_fields(node),
            node.extra_fields.get(MERGED_GIVEN, ()),
        )
        if custom_fields:
            data_payload["customFields"] = custom_fields

        if node.parent_id and parent_known:
            data_payload["parent"] = self._safe_batch_id(node.parent_id)

        return {
            "op": "upsert",
            "type": "component",
            "batchId": batch_id,
            "match": {
                "type": "component",
                "where": {"rootWorkspace": workspace_id, "name": node.name},
            },
            "data": data_payload,
        }

    @staticmethod
    def owned_fields(settings: Optional[EngineSettings] = None) -> Set[str]:
        """The fields the sync owns on every component: each target a published
        ATTRIBUTE_REGISTRY entry maps to and the mapper's own, never a survey answer
        or a key Ardoq itself owns. A target only a built-in default maps to is
        owned only on the nodes of a source that carries it (``default_owned_fields``)."""
        active = settings or Config.current()
        published = {
            target
            for key, target in active.attribute_registry.items()
            if key not in active.attribute_registry_defaults
        }
        return (published | set(MAPPER_FIELDS)) - SURVEY_ANSWER_FIELDS - RESERVED_PAYLOAD_KEYS

    @staticmethod
    def default_owned_fields(source: str, settings: Optional[EngineSettings] = None) -> Set[str]:
        """The targets only a built-in default maps to that ``source``'s nodes carry.
        The sync owns them on that source's components only: on another source's, a
        field of the same common name (Location, Vendor) may be kept by hand, and
        the sync never empties it there (ADR 0031). Nor does it where the source
        writes the attribute only with a flag that is off this run."""
        active = settings or Config.current()
        carried = field_sources()
        return {
            target
            for key, target in active.attribute_registry.items()
            if key in active.attribute_registry_defaults
            and source in carried.get(target, ())
            and (source, key) not in active.attribute_carriers_withheld
        } - (SURVEY_ANSWER_FIELDS | RESERVED_PAYLOAD_KEYS)

    def _unsettled_fields(self, node: ResourceNode) -> FrozenSet[str]:
        """The Ardoq fields of the posture attributes the node's posture step could
        not work out this run: the sync has no value for them, not an empty one. A
        name that is no posture attribute is ignored, so no mark keeps another field.
        So are the fields of a record the source marks as one it could not read
        this run (``KEPT_WHILE_UNREAD``)."""
        held: object = node.extra_fields.get(UNSETTLED_POSTURE_FIELDS)
        named = [
            name
            for name in (held if is_json_array(held) else ())
            if isinstance(name, str) and name in POSTURE_STEP_ATTRIBUTES
        ]
        for mark, kept in KEPT_WHILE_UNREAD.items():
            if node.extra_fields.get(mark) is True:
                named.extend(kept)
        registry = self.settings.attribute_registry
        return frozenset(registry[name] for name in named if registry.get(name))

    def _custom_fields(
        self,
        mapped_fields: Dict[str, Any],
        type_id: str,
        source: str,
        unsettled: Optional[FrozenSet[str]] = frozenset(),
        given: Sequence[str] = (),
    ) -> Dict[str, Any]:
        """The ``customFields`` of a component of ``type_id`` from ``source``: with
        the workspace's fields known, those its type holds, and the sync's own fields
        the node no longer supplies set to None so Ardoq empties them, except those
        ``unsettled`` names, whose value is unknown this run, and none where it is
        None; otherwise all of them. ``given`` names fields the sync gave it of
        another source's record, which are its own to empty too."""
        if self._fields is None:
            return dict(mapped_fields)
        allowed = self._fields.writable(type_id)
        published = {name: value for name, value in mapped_fields.items() if name in allowed}
        self._fields_outside_model.update(set(mapped_fields) - allowed)
        if self._clear_unsourced and unsettled is not None:
            for name in (*self._owned_in(type_id, source, self._fields), *given):
                if name in allowed and name not in mapped_fields and name not in unsettled:
                    published[name] = None
        return published

    def _owned_in(self, type_id: str, source: str, fields: WorkspaceFields) -> Tuple[str, ...]:
        """The sync's own fields a component of ``type_id`` from ``source`` holds,
        sorted. Worked out once for each type and source: the set was built again
        from the whole registry for every node. Settings and workspace fields are
        replaced, never changed in place, so another of either starts it again."""
        active = self.settings
        known = self._owned_for
        if known is None or known[0] is not active or known[1] is not fields:
            self._owned_for = (active, fields)
            self._owned_by_type = {}
        owned = self._owned_by_type.get((type_id, source))
        if owned is None:
            sync_owned = self.owned_fields(active) | self.default_owned_fields(source, active)
            owned = tuple(sorted(sync_owned & fields.writable(type_id)))
            self._owned_by_type[(type_id, source)] = owned
        return owned

    @staticmethod
    def _build_reference_op(
        workspace_id: str,
        source_batch_id: str,
        target_batch_id: str,
        reference_type: Any,
        description: str,
    ) -> Dict[str, Any]:
        where = {
            "source": source_batch_id,
            "target": target_batch_id,
            "type": reference_type,
        }
        return {
            "op": "upsert",
            "type": "reference",
            "match": {"uniqueBy": ["source", "target", "type"], "where": dict(where)},
            "data": {"rootWorkspace": workspace_id, **where, "description": description},
        }

    @staticmethod
    def _conformance_target(node: ResourceNode) -> Optional[str]:
        """A bound element conforms to its role's building block; a solution (a pattern
        and no role) to the pattern itself."""
        if node.pattern_id is None:
            return None
        target = pattern_node_id(node.pattern_id, node.pattern_role)
        return None if target == node.id else target

    def build_ops(self, nodes: List[ResourceNode], workspace_id: str) -> List[Dict[str, Any]]:
        """
        Builds the batch operations for a node tree.

        A parent comes before its children, and a reference right after the later
        of its two endpoints: a reference identifies them by batchId, so it can
        never come before either. Kept next to its endpoints, a reference lands in
        their chunk, and the chunker need not send them again with it.

        Each batchId is defined once and each (source, target, type) reference sent
        once: a node a tree holds twice adds only the references it declares that
        the first did not, and a node never references itself.
        """
        component_ops: List[Dict[str, Any]] = []
        reference_ops: List[Dict[str, Any]] = []
        seen_component_batch_ids: Set[str] = set()
        seen_reference_keys: Set[Tuple[str, str, Any]] = set()
        duplicate_nodes = 0
        # A batch is one transaction: a parent or reference naming a node outside this
        # tree has no batchId to resolve to and would fail every operation with it.
        node_ids = {node.id for node in nodes}
        dangling: List[str] = []
        conforms_skipped = 0
        self._unmapped_pattern_fields = set()
        self._network_references_skipped = {}
        self._survey_fields_dropped = set()
        self._fields_outside_model = set()
        self._defaults_withheld = set()
        self._default_types_unresolved = set()
        self._types_passed_over = set()

        for node in parents_first(nodes):
            batch_id = self._safe_batch_id(node.id)
            parent_known = bool(node.parent_id) and node.parent_id in node_ids
            if node.parent_id and not parent_known:
                dangling.append(f"{node.id} -> parent {node.parent_id}")
            if batch_id in seen_component_batch_ids:
                duplicate_nodes += 1
            else:
                seen_component_batch_ids.add(batch_id)
                component_ops.append(
                    self._build_component_op(node, workspace_id, batch_id, parent_known)
                )
            for reference in self._node_references(node, parent_known):
                if reference.reference_type is None:
                    conforms_skipped += 1
                    continue
                if reference.other_id not in node_ids:
                    dangling.append(f"{node.id} -> {reference.other_id}")
                    continue
                other = self._safe_batch_id(reference.other_id)
                source, target = (other, batch_id) if reference.inbound else (batch_id, other)
                ref_key = (source, target, reference.reference_type)
                if source == target or ref_key in seen_reference_keys:
                    continue
                seen_reference_keys.add(ref_key)
                reference_ops.append(
                    self._build_reference_op(
                        workspace_id,
                        source,
                        target,
                        reference.reference_type,
                        reference.description,
                    )
                )

        self._warn_build_issues(workspace_id, conforms_skipped, dangling)
        if duplicate_nodes:
            self._log.warning(
                "Skipped %d node(s) that repeat a batchId already in workspace '%s'.",
                duplicate_nodes,
                sanitize_for_log(workspace_id, 64),
            )
        ops = _interleaved(component_ops, reference_ops)
        self._log.info(
            "Built %d Ardoq ops (%d components, %d references) from %d nodes for workspace '%s'.",
            len(ops),
            len(component_ops),
            len(reference_ops),
            len(nodes),
            sanitize_for_log(workspace_id, 64),
        )
        return ops

    @classmethod
    def fill_fields(
        cls, into: Dict[str, Any], node: ResourceNode, registry: Mapping[str, str]
    ) -> List[str]:
        """Gives the extra fields ``into`` each attribute ``registry`` publishes that
        they lack and ``node`` holds, and returns their names."""
        held = cls._flatten_extra_fields(into)
        given: List[str] = []
        for name, value in cls._flat_extras(node).items():
            if name in registry and held.get(name) in (None, "") and value not in (None, ""):
                into[name] = value
                given.append(name)
        return given

    def stated_references(self, nodes: Sequence[ResourceNode]) -> Set[Tuple[str, str, str]]:
        """Every reference ``build_ops`` pushes for ``nodes``, as ``(source node
        id, target node id, type)``: parents, connections, conformance and
        relationships alike, under the current metamodel. Nothing is counted
        or logged, so a caller that only compares may ask."""
        node_ids = {node.id for node in nodes}
        stated: Set[Tuple[str, str, str]] = set()
        for node in nodes:
            parent_known = bool(node.parent_id) and node.parent_id in node_ids
            for reference in self._node_references(node, parent_known, self.reference_type_for):
                if reference.reference_type is None or reference.other_id not in node_ids:
                    continue
                ends = (
                    (reference.other_id, node.id)
                    if reference.inbound
                    else (node.id, reference.other_id)
                )
                if ends[0] != ends[1]:
                    stated.add((*ends, str(reference.reference_type)))
        return stated

    def _node_references(
        self,
        node: ResourceNode,
        parent_known: bool,
        resolve: Optional[Callable[[ReferenceType], Optional[ReferenceType]]] = None,
    ) -> List[_NodeReference]:
        """Every reference a node declares. A ConformsTo whose type is not configured
        has ``reference_type`` None, so the caller can report it. ``resolve``
        gives the type a declared relationship is pushed with; left out, the
        one that counts what it leaves out.

        A relationship of a type the node's source may own inside its own
        tree says so in its description (sync/tree_references.py): only a
        reference that says so is ever removed because a tree stopped stating
        it. The same type stated by any other source is written as it always
        was."""
        resolve = resolve or self._relationship_type
        owned = owned_types(self.settings, node.source) if node.relationships else ()
        references: List[_NodeReference] = []
        if parent_known:
            references.append(
                _NodeReference(
                    str(node.parent_id),
                    self.settings.ardoq_reference_type_contains,
                    "Contains",
                    True,
                )
            )
        references.extend(
            _NodeReference(peer_id, self.settings.ardoq_reference_type_connects, "Connects", False)
            for peer_id in node.connections
        )
        for peer_id, reference_type in node.relationships:
            resolved = resolve(reference_type)
            if resolved is not None:
                said = str(reference_type)
                if reference_type in owned:
                    said = owned_description(said, node.source)
                references.append(_NodeReference(peer_id, resolved, said, False))
        target = self._conformance_target(node)
        if target is not None:
            references.append(
                _NodeReference(
                    target,
                    self.settings.ardoq_reference_type_conforms_to,
                    CONFORMS_TO_DESCRIPTION,
                    False,
                )
            )
        return references

    def _relationship_type(self, reference_type: ReferenceType) -> Optional[ReferenceType]:
        """The type a declared relationship is pushed with. A reference of a type
        some source owns inside its own tree, the network model's (ADR 0060) or
        a VMware server's dependencies (ADR 0064), whose setting holds a label
        is pushed with the ID the workspace's model gives that label, and where
        the model lists its reference types and holds none of that name the
        reference is left out and counted, so one missing type does not fail a
        batch. With no model to ask, the label is sent as it is, as any
        labelled setting is. Any other relationship is pushed as it was
        declared."""
        found = self.reference_type_for(reference_type)
        if found is None and isinstance(reference_type, str):
            skipped = self._network_references_skipped
            skipped[reference_type] = skipped.get(reference_type, 0) + 1
        return found

    def reference_type_for(self, reference_type: ReferenceType) -> Optional[ReferenceType]:
        """The type a relationship declared as ``reference_type`` is pushed with
        under the current metamodel, or None where it is left out; nothing is
        counted, so a caller that only compares may ask."""
        if not isinstance(reference_type, str) or not self._reference_type_ids:
            return reference_type
        if reference_type not in self._owned_reference_labels():
            return reference_type
        return self._reference_type_ids.get(reference_type)

    def _owned_reference_labels(self) -> FrozenSet[str]:
        settings = self.settings
        return frozenset(
            value
            for value in (getattr(settings, setting) for setting in OWNED_REFERENCE_SETTINGS)
            if isinstance(value, str)
        )

    def _warn_build_issues(
        self, workspace_id: str, conforms_skipped: int, dangling: List[str]
    ) -> None:
        if conforms_skipped:
            self._log.warning(
                "ARDOQ_REFERENCE_TYPE_CONFORMS_TO is not configured; skipped %d ConformsTo "
                "reference(s) for workspace '%s'.",
                conforms_skipped,
                workspace_id,
            )
        if self._network_references_skipped:
            self._log.warning(
                "The model of workspace '%s' holds no reference type named %s; "
                "%d reference(s) of the cloud network model or of VMware server "
                "dependencies were not published.",
                sanitize_for_log(workspace_id, 64),
                sanitize_for_log(", ".join(sorted(self._network_references_skipped))),
                sum(self._network_references_skipped.values()),
            )
        if self._survey_fields_dropped:
            self._log.warning(
                "ATTRIBUTE_REGISTRY maps onto the Ardoq survey answer field(s) %s; they were "
                "not published for workspace '%s', so the answers people gave stay.",
                sorted(self._survey_fields_dropped),
                workspace_id,
            )
        if self._unmapped_pattern_fields:
            self._log.warning(
                "Pattern attributes %s have no ATTRIBUTE_REGISTRY entry and were not "
                "published for workspace '%s'.",
                sorted(self._unmapped_pattern_fields),
                workspace_id,
            )
        if self._fields_outside_model:
            self._log.warning(
                "Field(s) %s are not writable fields of their component type in the model "
                "of workspace '%s' (absent, calculated or read-only); they were not published.",
                [sanitize_for_log(name, 64) for name in sorted(self._fields_outside_model)],
                sanitize_for_log(workspace_id, 64),
            )
        if self._defaults_withheld:
            self._log.warning(
                "The fields of workspace '%s' could not be read, so the default-mapped "
                "field(s) %s were not published.",
                sanitize_for_log(workspace_id, 64),
                [sanitize_for_log(name, 64) for name in sorted(self._defaults_withheld)],
            )
        if self._default_types_unresolved:
            self._log.warning(
                "The model of workspace '%s' listed no component type, so the default type "
                "name(s) %s were not resolved; their components use ARDOQ_COMPONENT_TYPE_ID.",
                sanitize_for_log(workspace_id, 64),
                sorted(self._default_types_unresolved),
            )
        for missing in sorted(self._types_passed_over):
            self._log.warning(
                "The model of workspace '%s' holds no component type '%s'; the components "
                "TYPE_REGISTRY gives it took the next type their keys name.",
                sanitize_for_log(workspace_id, 64),
                sanitize_for_log(missing, 64),
            )
        if dangling:
            self._log.warning(
                "Pruned %d reference(s) to nodes outside the tree for workspace '%s', e.g. %s.",
                len(dangling),
                workspace_id,
                [sanitize_for_log(d, 100) for d in dangling[:5]],
            )
