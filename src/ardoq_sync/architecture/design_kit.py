"""A ready-made set of C4 shapes for Lucidchart (ADR 0065).

An architect marks a shape as part of a design in its custom data
(``connectors.lucidchart_design``). The kit is a Lucid Standard Import package
whose shapes already carry those fields: the C4 level and the kind are set, and
the dog-tag, the technology and the binding are there to be filled in. It is
generated from ``design_kit.json`` beside this module, so the shapes on offer
are data; the fields each carries are the conventions' own, taken from the
module that names them.

Lucid imports a Standard Import package as a document. An architect copies
shapes out of that document; nothing here makes a request. Each page carries a
marker in its own custom data, by which the connector knows the kit document
and reads no design from it.
"""

import json
from importlib import resources
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, cast

from ardoq_sync.architecture import lucid_import as lucid
from ardoq_sync.lucid_design_attributes import (
    C4_LEVELS,
    DESIGN_KIND_KEY,
    DESIGN_KINDS,
    DESIGN_KIT_MARKER_KEY,
    DESIGN_KIT_MARKER_VALUE,
    PROVIDER_KEY,
    RESOURCE_ID_KEY,
    TECHNOLOGY_KEY,
)

KIT_FILE = "design_kit.json"
KIT_PACKAGE_FILE = "c4-design-kit.lucid"
SCHEMA_VERSION = 1
C4_LEVEL_KEY = "c4_level"
DOG_TAG_KEY = "dog_tag"
# The fields every shape of the kit carries, in the order Lucid lists them.
KIT_FIELDS: Tuple[str, ...] = (
    C4_LEVEL_KEY,
    DOG_TAG_KEY,
    DESIGN_KIND_KEY,
    TECHNOLOGY_KEY,
    PROVIDER_KEY,
    RESOURCE_ID_KEY,
)
MAX_KIT_BYTES = 256 * 1024
MAX_PAGES = 20
MAX_SHAPES_PER_PAGE = 60
MAX_TITLE_LENGTH = 80
HINT = "Fill in dog_tag in the shape's custom data"

_LEVEL_STYLES: Mapping[str, str] = {
    "Context": lucid.STYLE_SYSTEM,
    "Container": lucid.STYLE_CONTAINER,
    "Component": lucid.STYLE_COMPONENT,
    "Code": lucid.STYLE_COMPONENT,
    "DeploymentNode": lucid.STYLE_DEPLOYMENT,
    "InfrastructureNode": lucid.STYLE_DEPLOYMENT,
}
_KIND_STYLES: Mapping[str, str] = {
    "person": lucid.STYLE_PERSON,
    "external_system": lucid.STYLE_EXTERNAL,
}


class DesignKitError(ValueError):
    """The kit's data file cannot be used."""


def _title(value: object, what: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > MAX_TITLE_LENGTH:
        raise DesignKitError(f"{what} needs a title of 1 to {MAX_TITLE_LENGTH} characters.")
    if not value.isprintable():
        raise DesignKitError(f"{what} has a title with a character that is not printed.")
    return value.strip()


def _objects(value: object, what: str, limit: int) -> List[Mapping[str, Any]]:
    if not isinstance(value, list) or not value or len(cast(List[object], value)) > limit:
        raise DesignKitError(f"{what} must be a list of 1 to {limit} objects.")
    items = cast(List[object], value)
    if not all(isinstance(item, dict) for item in items):
        raise DesignKitError(f"{what} must be a list of 1 to {limit} objects.")
    return cast(List[Mapping[str, Any]], items)


def _only(item: Mapping[str, Any], allowed: Sequence[str], what: str) -> None:
    unknown = sorted(set(item) - set(allowed))
    if unknown:
        raise DesignKitError(f"{what} has keys the kit does not know: {', '.join(unknown)}.")


def shape_data(level: str, kind: str = "") -> lucid.DataPairs:
    """The custom data of one kit shape: every field of the conventions, the level
    and the kind set and the rest empty."""
    preset = {C4_LEVEL_KEY: level, DESIGN_KIND_KEY: kind}
    return tuple((key, preset.get(key, "")) for key in KIT_FIELDS)


def _node(shape: Mapping[str, Any], key: str, where: str) -> lucid.Node:
    _only(shape, ("title", C4_LEVEL_KEY, DESIGN_KIND_KEY), where)
    title = _title(shape.get("title"), where)
    level: object = shape.get(C4_LEVEL_KEY)
    if level not in C4_LEVELS:
        raise DesignKitError(f"{where} needs a c4_level, one of {', '.join(C4_LEVELS)}.")
    kind: object = shape.get(DESIGN_KIND_KEY, "")
    if kind != "" and kind not in DESIGN_KINDS:
        raise DesignKitError(f"{where} has a design_kind the conventions do not name.")
    level, kind = str(level), str(kind)
    return lucid.Node(
        key=key,
        title=title,
        kind=f"{level}: {kind}" if kind else level,
        description=HINT,
        style=_KIND_STYLES.get(kind, _LEVEL_STYLES[level]),
        data=shape_data(level, kind),
        keep_empty_data=True,
    )


def load_kit(text: str) -> Tuple[lucid.View, ...]:
    """The pages of the kit ``text`` describes, checked: a version, and on each
    page shapes at a C4 level whose kind, if any, is one the conventions name."""
    if len(text.encode("utf-8")) > MAX_KIT_BYTES:
        raise DesignKitError(f"The design kit is larger than {MAX_KIT_BYTES} bytes.")
    try:
        raw: object = json.loads(text)
    except ValueError as error:
        raise DesignKitError("The design kit is not valid JSON.") from error
    if not isinstance(raw, dict):
        raise DesignKitError("The design kit must be a JSON object.")
    kit = cast(Dict[str, Any], raw)
    _only(kit, ("version", "name", "pages"), "The design kit")
    if kit.get("version") != SCHEMA_VERSION:
        raise DesignKitError(f"The design kit must have version {SCHEMA_VERSION}.")
    _title(kit.get("name"), "The design kit")
    views: List[lucid.View] = []
    for number, page in enumerate(_objects(kit.get("pages"), "pages", MAX_PAGES), start=1):
        where = f"Page {number}"
        _only(page, ("title", "shapes"), where)
        shapes = _objects(page.get("shapes"), f"{where}'s shapes", MAX_SHAPES_PER_PAGE)
        views.append(
            lucid.View(
                title=_title(page.get("title"), where),
                items=tuple(
                    _node(shape, f"p{number}s{index}", f"{where}, shape {index}")
                    for index, shape in enumerate(shapes, start=1)
                ),
                # Marks the page as the kit's, so the connector skips the kit
                # document; a shape copied out of it carries no such mark.
                data=((DESIGN_KIT_MARKER_KEY, DESIGN_KIT_MARKER_VALUE),),
            )
        )
    return tuple(views)


def packaged_kit() -> Tuple[lucid.View, ...]:
    """The kit that ships with the package."""
    text = resources.files(__package__ or "ardoq_sync.architecture").joinpath(KIT_FILE)
    return load_kit(text.read_text(encoding="utf-8"))


def render_design_kit(path: Optional[str] = None) -> Dict[str, bytes]:
    """The kit as a Lucid Standard Import package, by file name: the packaged kit,
    or the one the file at ``path`` describes."""
    if path is None:
        views = packaged_kit()
    else:
        try:
            with open(path, encoding="utf-8") as handle:
                views = load_kit(handle.read(MAX_KIT_BYTES + 1))
        except (OSError, UnicodeDecodeError) as error:
            raise DesignKitError(
                f"The design kit could not be read: {type(error).__name__}."
            ) from error
    return {KIT_PACKAGE_FILE: lucid.render_package(views)}
