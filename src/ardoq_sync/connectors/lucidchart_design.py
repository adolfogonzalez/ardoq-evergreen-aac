"""What a Lucidchart shape says of the design it belongs to (ADR 0065).

An architect marks a shape as part of a C4 design in its custom data: a C4
level, the dog-tag of the application or product it designs, and optionally what
kind of thing it is, its technology and the discovered resource it stands for.
The Lucidchart connector reads the level and the dog-tag for every shape; with
the design workspace on it also calls this module, which reads the rest, names
what does not follow the conventions and gives a shape at a C4 level a type of
its own.

Nothing here makes a request. Every value is the architect's text, bounded:
a value too long for its field is left out and named, and a list or a label is
cut between its entries or words, never inside one (``bounded_lists``).
"""

import html
import re
from typing import Any, Collection, Dict, List, Mapping, Optional, Sequence, Tuple

from ardoq_sync.architecture.c4 import RUNTIME_PROVIDERS
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.lucid_design_attributes import (
    BINDING_PROVIDER_FIELD,
    BINDING_RESOURCE_FIELD,
    DESIGN_KIND_KEY,
    DESIGN_KINDS,
    DESIGN_KIT_MARKER_KEY,
    DESIGN_KIT_MARKER_VALUE,
    DESIGN_RESOURCE_TYPES,
    ISSUES_FIELD,
    KIND_FIELD,
    PROVIDER_KEY,
    RELATIONSHIPS_FIELD,
    RESOURCE_ID_KEY,
    TECHNOLOGY_FIELD,
    TECHNOLOGY_KEY,
    WORKSPACE_SETTING,
)
from ardoq_sync.source_descriptors import WORKSPACE_SETTINGS
from ardoq_sync.utils.bounded_lists import joined_within, words_within
from ardoq_sync.utils.json_types import is_json_array, is_json_object

MAX_TECHNOLOGY_LENGTH = 250
# Below the length the connector cuts a custom data value to, so a value that
# was cut is refused: an ID is never taken for the resource a shorter ID names,
# and a technology never written in part.
MAX_RESOURCE_ID_LENGTH = 1000
MAX_LABEL_LENGTH = 250
MAX_RELATIONSHIPS_LENGTH = 1024
MAX_LINE_TEXT_AREAS = 20
_KEY_NOISE = re.compile(r"[\s_\-]+")
_KIND_NOISE = re.compile(r"[\s\-]+")
# Control characters, line and paragraph separators, and the bidirectional
# embeddings, overrides and isolates, which make text read as other text.
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]")
# A tag as the connector's reading of a shape's text knows one.
_MARKUP = re.compile(r"</?[A-Za-z!][^<>]{0,256}>")
MAX_RAW_LENGTH = 8192
# What a spreadsheet reads as the start of a formula.
_FORMULA_STARTS = ("=", "+", "-", "@")


def _key(name: str) -> str:
    """A custom data key as it is compared: lower-cased, without spaces, "_" or "-"."""
    return _KEY_NOISE.sub("", name).lower()


_KIND = _key(DESIGN_KIND_KEY)
_TECHNOLOGY = _key(TECHNOLOGY_KEY)
_PROVIDER = _key(PROVIDER_KEY)
_RESOURCE_ID = _key(RESOURCE_ID_KEY)
_C4_LEVEL = _key("c4_level")
_KIT_MARKER = _key(DESIGN_KIT_MARKER_KEY)


def is_design_kit(pages: Sequence[Mapping[str, Any]]) -> bool:
    """Whether ``pages``, as the connector read them, are the kit of ready-made
    shapes itself: a page of it carries the kit's marker, with the value the
    generator writes and no other, in its own custom data.
    The kit's shapes design nothing until they are copied into a design."""
    for page in pages:
        data = page.get("custom_data")
        if is_json_object(data) and any(
            _key(name) == _KIT_MARKER
            and isinstance(value, str)
            and value.strip() == DESIGN_KIT_MARKER_VALUE
            for name, value in data.items()
        ):
            return True
    return False


DEFAULT_WORKSPACE_SETTING = "ARDOQ_WORKSPACE_ID"


def _workspace(settings: EngineSettings, setting: str) -> str:
    value: object = getattr(settings, setting.lower(), None)
    return value.strip() if isinstance(value, str) else ""


def shared_in(settings: EngineSettings, first: str, second: str) -> Optional[str]:
    """Where two configured workspace IDs name one workspace: as configured, or in
    an Ardoq environment whose routes send both to one ID; None when nowhere."""
    if not first or not second:
        return None
    # Without a route an environment knows a workspace by its configured ID.
    environments: List[Tuple[str, Mapping[str, str]]] = [("the configured IDs", {})]
    environments += [
        (f"Ardoq environment {priority}", routes)
        for priority, routes in sorted(settings.ardoq_workspace_routes.items())
    ]
    for where, routes in environments:
        # Without regard to case: two IDs that differ in it alone are taken for
        # one workspace, which is the safe reading whichever way Ardoq reads them.
        if routes.get(first, first).casefold() == routes.get(second, second).casefold():
            return where
    return None


def isolation_problem(settings: EngineSettings) -> Optional[str]:
    """Why the design workspace is not one of its own, or None when it is: its ID
    must be set, and in every Ardoq environment it must be another workspace than
    the default one and than every other source's. The text names settings and
    environments, never an ID."""
    design = _workspace(settings, WORKSPACE_SETTING)
    if not design:
        return f"{WORKSPACE_SETTING} is not set, so the designs have no workspace of their own"
    for setting in sorted({DEFAULT_WORKSPACE_SETTING, *WORKSPACE_SETTINGS} - {WORKSPACE_SETTING}):
        where = shared_in(settings, design, _workspace(settings, setting))
        if where is not None:
            return (
                f"{WORKSPACE_SETTING} names the workspace {setting} names in {where}; "
                "the design workspace is shared with no other source"
            )
    return None


def _one_line(value: str) -> str:
    """An architect's text as one line of plain text: markup stripped and
    entities decoded as a shape's text is, control characters and the characters
    that reorder what follows them removed. Text longer than ``MAX_RAW_LENGTH``
    is read up to a space before it."""
    text = html.unescape(_MARKUP.sub(" ", words_within(value, MAX_RAW_LENGTH)))
    return " ".join(_CONTROL.sub(" ", text).split())


def _no_formula(text: str) -> str:
    """``text`` as a whole field a spreadsheet will not run: one that starts as a
    formula is given a leading apostrophe. Only the start of a cell is read as
    one, so text further in is left as written."""
    return "'" + text if text.startswith(_FORMULA_STARTS) else text


def line_label(line: Mapping[str, Any]) -> str:
    """The text an architect wrote on a line, its text areas joined, as one line
    cut between two words to ``MAX_LABEL_LENGTH`` characters."""
    areas = line.get("textAreas")
    if not is_json_array(areas):
        return ""
    texts = [
        area["text"]
        for area in areas[:MAX_LINE_TEXT_AREAS]
        if is_json_object(area) and isinstance(area.get("text"), str)
    ]
    return words_within(_one_line(" ".join(texts)), MAX_LABEL_LENGTH)


def design_fields(
    data: Mapping[str, str], c4_level: Optional[str], cut: Collection[str] = ()
) -> Tuple[Dict[str, Any], Optional[str]]:
    """The design fields ``data`` gives a shape or group, and the type it takes
    when it is at a C4 level; no fields and no type for one that carries none of
    the design's keys. A value that does not follow the conventions is left out
    and named in the issues field, never guessed at. ``cut`` names the keys
    whose value the connector cut to its bound: none of those is a whole value."""
    lookup: Dict[str, str] = {}
    lengths: Dict[str, int] = {}
    for name, value in data.items():
        if value.strip():
            lookup.setdefault(_key(name), value.strip())
        if value.strip() or name in cut:
            # As the connector handed it over, before anything is stripped: a
            # value the connector cut, even to nothing, was longer than any
            # bound here.
            length = MAX_RESOURCE_ID_LENGTH if name in cut else len(value)
            lengths.setdefault(_key(name), length)
    marked = c4_level is not None or any(
        key in lookup for key in (_C4_LEVEL, _KIND, _TECHNOLOGY, _PROVIDER, _RESOURCE_ID)
    )
    if not marked:
        return {}, None
    fields: Dict[str, Any] = {}
    issues: List[str] = []
    if c4_level is None:
        issues.append(
            "c4_level is not a C4 level" if _C4_LEVEL in lookup else "c4_level is not set"
        )
    kind = _KIND_NOISE.sub("_", lookup.get(_KIND, "")).lower()
    if kind in DESIGN_KINDS:
        fields[KIND_FIELD] = kind
    elif kind:
        issues.append("design_kind is not one of the kinds the conventions name")
    technology = _no_formula(_one_line(lookup.get(_TECHNOLOGY, "")))
    if (
        len(technology) > MAX_TECHNOLOGY_LENGTH
        or lengths.get(_TECHNOLOGY, 0) >= MAX_RESOURCE_ID_LENGTH
    ):
        issues.append("technology is too long")
    elif technology:
        fields[TECHNOLOGY_FIELD] = technology
    provider = lookup.get(_PROVIDER, "").lower()
    resource_id = _CONTROL.sub("", lookup.get(_RESOURCE_ID, ""))
    too_long = (
        len(resource_id) >= MAX_RESOURCE_ID_LENGTH
        or lengths.get(_RESOURCE_ID, 0) >= MAX_RESOURCE_ID_LENGTH
    )
    if provider or resource_id or too_long:
        if provider not in RUNTIME_PROVIDERS:
            issues.append("provider is not one of " + ", ".join(RUNTIME_PROVIDERS))
        elif too_long:
            issues.append("resource_id is too long")
        elif not resource_id:
            issues.append("provider is set without resource_id")
        else:
            fields[BINDING_PROVIDER_FIELD] = provider
            fields[BINDING_RESOURCE_FIELD] = resource_id
    if issues:
        fields[ISSUES_FIELD] = "; ".join(issues)
    return fields, DESIGN_RESOURCE_TYPES.get(c4_level) if c4_level is not None else None


def relationships_text(labelled: Sequence[Tuple[str, str]]) -> str:
    """The lines leaving one shape as text: each target's name and the label on the
    line, sorted and distinct, as many whole as fit in ``MAX_RELATIONSHIPS_LENGTH``
    characters before the count of the rest. The field starts with a word of the
    sync's, never with an architect's text, and is checked as a whole all the
    same; a label inside it is left as written."""
    parts = sorted(
        {f"to {target}: {label}" if label else f"to {target}" for target, label in labelled}
    )
    return _no_formula(joined_within(parts, MAX_RELATIONSHIPS_LENGTH, "; "))


def stamp_relationships(
    lines: Sequence[Mapping[str, Any]],
    names: Mapping[str, str],
    fields_of: Mapping[str, Dict[str, Any]],
) -> None:
    """Writes on each shape's fields the lines that leave it. ``names`` and
    ``fields_of`` are keyed by the shape's ID on its page."""
    leaving: Dict[str, List[Tuple[str, str]]] = {}
    for line in lines:
        start, end = line.get("from"), line.get("to")
        if (
            isinstance(start, str)
            and isinstance(end, str)
            and start != end
            and start in fields_of
            and end in names
        ):
            label = line.get("text")
            leaving.setdefault(start, []).append(
                (names[end], label if isinstance(label, str) else "")
            )
    for shape, labelled in leaving.items():
        fields_of[shape][RELATIONSHIPS_FIELD] = relationships_text(labelled)
