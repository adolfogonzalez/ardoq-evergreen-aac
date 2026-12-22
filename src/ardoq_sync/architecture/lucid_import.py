"""Lucid Standard Import packages of generated views (ADR 0026).

A package is a ZIP archive whose only member is ``document.json``: one page per
view. This module knows nothing of C4 or products; the diagram generators describe
each view as nodes, boundaries that hold nodes and boundaries, and edges between
nodes, and it lays them out, serialises and packages them.

Layout is a fixed grid: nodes flow in rows of ``COLUMNS``, and each boundary takes
a row of its own, sized to what it holds. Boundaries are container shapes whose
``zIndex`` is their nesting depth, below every element shape and line, so they
are drawn behind what they hold. Item IDs are numbered in generation order
(``p1``, ``s1``, ``l1``), as Lucid allows at most 36 characters of a narrow
alphabet; the element an item stands for is named in its custom data instead.

The bytes are reproducible: JSON with sorted keys, compact separators and ASCII
escapes, integer coordinates, and one archive member with a fixed time, system and
attributes. DEFLATE output depends on the zlib build, so ``same_package`` also
accepts an archive whose ``document.json`` is identical.
"""

import html
import io
import json
import zipfile
import zlib
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union

DOCUMENT_MEMBER = "document.json"
# Lucid accepts up to 2 MB of document.json; this leaves headroom.
MAX_DOCUMENT_BYTES = 1536 * 1024
# An archive holds one document.json; a stored one is barely larger than its member.
MAX_PACKAGE_BYTES = 2 * MAX_DOCUMENT_BYTES
ZIP_DATE_TIME = (1980, 1, 1, 0, 0, 0)
ZIP_CREATE_SYSTEM = 0
# rw-r--r--. zipfile replaces a zero external_attr with 0o600 << 16 when it writes a
# member, so the fixed value is set non-zero.
ZIP_EXTERNAL_ATTR = 0o644 << 16
ZIP_COMPRESS_LEVEL = 9
STANDARD_IMPORT_VERSION = 1

NODE_WIDTH = 240
NODE_HEIGHT = 120
GAP = 40
PADDING = 40
TITLE_HEIGHT = 40
MARGIN = 40
COLUMNS = 4
# Above any boundary: boundaries nest at most as deep as the model (100 levels).
ELEMENT_Z_INDEX = 101
LINE_Z_INDEX = 102

STYLE_PERSON = "person"
STYLE_SYSTEM = "system"
STYLE_CONTAINER = "container"
STYLE_COMPONENT = "component"
STYLE_PRODUCT = "product"
STYLE_EXTERNAL = "external"
STYLE_BOUNDARY = "boundary"
STYLE_DEPLOYMENT = "deployment"


def _style(
    fill: str, stroke: str, text: str, rounding: int, dashed: bool = False
) -> Dict[str, Any]:
    return {
        "fill": {"type": "color", "color": fill},
        "stroke": {
            "color": stroke,
            "width": 2 if dashed else 1,
            "style": "dashed" if dashed else "solid",
        },
        "rounding": rounding,
        "textColor": text,
    }


# The C4 model's conventional colours; external elements are grey.
STYLES: Mapping[str, Dict[str, Any]] = {
    STYLE_PERSON: _style("#08427b", "#073b6f", "#ffffff", 60),
    STYLE_SYSTEM: _style("#1168bd", "#0b4884", "#ffffff", 10),
    STYLE_CONTAINER: _style("#438dd5", "#3c7fc0", "#ffffff", 10),
    STYLE_COMPONENT: _style("#85bbf0", "#78a8d8", "#000000", 10),
    STYLE_PRODUCT: _style("#438dd5", "#3c7fc0", "#ffffff", 10),
    STYLE_EXTERNAL: _style("#999999", "#8a8a8a", "#ffffff", 10),
    STYLE_BOUNDARY: _style("#ffffff", "#444444", "#444444", 0, dashed=True),
    STYLE_DEPLOYMENT: _style("#ffffff", "#888888", "#444444", 0),
}
LINE_STROKE: Mapping[str, Any] = {"color": "#707070", "width": 1, "style": "solid"}

DataPairs = Tuple[Tuple[str, str], ...]


class LucidImportError(ValueError):
    """A view that cannot be written as a Standard Import package."""


class LucidPackageTooLarge(LucidImportError):
    """A document.json over MAX_DOCUMENT_BYTES."""


@dataclass(frozen=True)
class Node:
    """One element: ``key`` is unique on its page and names it to edges."""

    key: str
    title: str
    kind: str = ""
    description: str = ""
    style: str = STYLE_SYSTEM
    data: DataPairs = ()
    # A field left for its reader to fill in is written with an empty value.
    keep_empty_data: bool = False


@dataclass(frozen=True)
class Boundary:
    """A container drawn around the nodes and boundaries it holds."""

    key: str
    title: str
    members: Tuple[Union[Node, "Boundary"], ...] = ()
    style: str = STYLE_BOUNDARY
    data: DataPairs = ()


@dataclass(frozen=True)
class Edge:
    source: str
    target: str
    label: str = ""


@dataclass(frozen=True)
class View:
    """One page: its title, top-level items in layout order, and its edges."""

    title: str
    items: Tuple[Union[Node, Boundary], ...] = ()
    edges: Tuple[Edge, ...] = ()
    # The page's own custom data, which no shape of it carries.
    data: DataPairs = ()


Item = Union[Node, Boundary]
Placement = Tuple[Item, int, int]


def escape(text: str) -> str:
    """``text`` as Lucid shows it: its markup characters escaped, so it cannot open
    a tag of its own."""
    return html.escape(text, quote=False)


def _custom_data(pairs: DataPairs, keep_empty: bool = False) -> List[Dict[str, str]]:
    return [{"key": key, "value": value} for key, value in pairs if value or keep_empty]


Area = Tuple[List[Placement], int, int]


class _Layout:
    """Where one page's items go. A boundary's members are arranged once, however
    deep it sits: its size is asked for by every boundary around it."""

    def __init__(self) -> None:
        self._members: Dict[int, Area] = {}

    def members(self, boundary: Boundary) -> Area:
        area = self._members.get(id(boundary))
        if area is None:
            area = self._members[id(boundary)] = self.arrange(boundary.members)
        return area

    def size(self, item: Item) -> Tuple[int, int]:
        if isinstance(item, Node):
            return NODE_WIDTH, NODE_HEIGHT
        _, width, height = self.members(item)
        return max(width, NODE_WIDTH) + 2 * PADDING, height + TITLE_HEIGHT + 2 * PADDING

    def arrange(self, items: Sequence[Item]) -> Area:
        """Each item's offset from the area's top left, and the area's size: nodes in
        rows of COLUMNS, each boundary on a row of its own."""
        placed: List[Placement] = []
        width = top = 0
        row: List[Node] = []

        def flush() -> None:
            nonlocal width, top
            if not row:
                return
            for column, node in enumerate(row):
                placed.append((node, column * (NODE_WIDTH + GAP), top))
            width = max(width, len(row) * (NODE_WIDTH + GAP) - GAP)
            top += NODE_HEIGHT + GAP
            row.clear()

        for item in items:
            if isinstance(item, Node):
                row.append(item)
                if len(row) == COLUMNS:
                    flush()
                continue
            flush()
            item_width, item_height = self.size(item)
            placed.append((item, 0, top))
            width = max(width, item_width)
            top += item_height + GAP
        flush()
        return placed, width, max(top - GAP, 0)


class _Builder:
    """Numbers items across the document and turns views into pages."""

    def __init__(self) -> None:
        self._counts = {"p": 0, "s": 0, "l": 0}

    def _next(self, prefix: str) -> str:
        self._counts[prefix] += 1
        return f"{prefix}{self._counts[prefix]}"

    def page(self, view: View) -> Dict[str, Any]:
        page_id = self._next("p")
        shapes: List[Dict[str, Any]] = []
        shape_ids: Dict[str, str] = {}
        layout = _Layout()
        placed, _, _ = layout.arrange(view.items)
        for item, x, y in placed:
            self._emit(layout, item, MARGIN + x, MARGIN + y, 0, shapes, shape_ids)
        lines = [
            self._line(edge, shape_ids[edge.source], shape_ids[edge.target])
            for edge in view.edges
            if edge.source in shape_ids and edge.target in shape_ids
        ]
        page: Dict[str, Any] = {
            "id": page_id,
            "title": view.title,
            "shapes": shapes,
            "lines": lines,
        }
        if view.data:
            page["customData"] = _custom_data(view.data)
        return page

    def _emit(
        self,
        layout: _Layout,
        item: Item,
        x: int,
        y: int,
        depth: int,
        shapes: List[Dict[str, Any]],
        shape_ids: Dict[str, str],
    ) -> None:
        width, height = layout.size(item)
        shape_id = self._next("s")
        shape_ids.setdefault(item.key, shape_id)
        shape: Dict[str, Any] = {
            "id": shape_id,
            "boundingBox": {"x": x, "y": y, "w": width, "h": height},
            "style": STYLES[item.style],
            "customData": _custom_data(item.data, isinstance(item, Node) and item.keep_empty_data),
        }
        if isinstance(item, Node):
            parts = [f"<b>{escape(item.title)}</b>"]
            if item.kind:
                parts.append(f"[{escape(item.kind)}]")
            if item.description:
                parts.append(escape(item.description))
            shape.update(type="rectangle", text="<br>".join(parts), zIndex=ELEMENT_Z_INDEX)
            shapes.append(shape)
            return
        # A container takes no rounding (Lucid draws a rounded boundary as another
        # shape type), and what it holds moves with it: Lucid's default, written out.
        shape.update(
            type="rectangleContainer",
            style={key: value for key, value in STYLES[item.style].items() if key != "rounding"},
            containerTitle={"text": escape(item.title)},
            magnetize=True,
            zIndex=depth,
        )
        shapes.append(shape)
        placed, _, _ = layout.members(item)
        for member, dx, dy in placed:
            self._emit(
                layout,
                member,
                x + PADDING + dx,
                y + TITLE_HEIGHT + PADDING + dy,
                depth + 1,
                shapes,
                shape_ids,
            )

    def _line(self, edge: Edge, source: str, target: str) -> Dict[str, Any]:
        """A line between two shapes. Neither endpoint names a position, so Lucid
        draws a smart line that re-attaches as its shapes are moved."""
        line: Dict[str, Any] = {
            "id": self._next("l"),
            "lineType": "straight",
            "endpoint1": {"type": "shapeEndpoint", "style": "none", "shapeId": source},
            "endpoint2": {"type": "shapeEndpoint", "style": "arrow", "shapeId": target},
            "stroke": dict(LINE_STROKE),
            "zIndex": LINE_Z_INDEX,
        }
        if edge.label:
            line["text"] = [{"text": escape(edge.label), "position": 0.5, "side": "middle"}]
        return line


def document(views: Sequence[View]) -> Dict[str, Any]:
    """The Standard Import document of ``views``, one page each, in their order."""
    if not views:
        raise LucidImportError("A Standard Import document needs at least one page.")
    builder = _Builder()
    return {
        "version": STANDARD_IMPORT_VERSION,
        "documentSettings": {"units": "px"},
        "pages": [builder.page(view) for view in views],
    }


def document_json(views: Sequence[View]) -> bytes:
    """``document.json`` of ``views``, refused over MAX_DOCUMENT_BYTES."""
    encoded = json.dumps(
        document(views),
        sort_keys=True,
        ensure_ascii=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("ascii")
    if len(encoded) > MAX_DOCUMENT_BYTES:
        raise LucidPackageTooLarge(
            f"The Lucid document is {len(encoded)} bytes; Standard Import packages are "
            f"limited here to {MAX_DOCUMENT_BYTES}."
        )
    return encoded


def package(document_bytes: bytes) -> bytes:
    """A ``.lucid`` archive holding ``document_bytes`` as its only member."""
    info = zipfile.ZipInfo(DOCUMENT_MEMBER, date_time=ZIP_DATE_TIME)
    info.create_system = ZIP_CREATE_SYSTEM
    info.external_attr = ZIP_EXTERNAL_ATTR
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(
            info,
            document_bytes,
            compress_type=zipfile.ZIP_DEFLATED,
            compresslevel=ZIP_COMPRESS_LEVEL,
        )
    return buffer.getvalue()


def render_package(views: Sequence[View]) -> bytes:
    """The ``.lucid`` package of ``views``."""
    return package(document_json(views))


def package_document(data: bytes) -> Optional[bytes]:
    """The ``document.json`` an archive holds, or None when ``data`` is not an
    archive of that one member within the size bounds."""
    if len(data) > MAX_PACKAGE_BYTES:
        return None
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            members = archive.infolist()
            if len(members) != 1 or members[0].filename != DOCUMENT_MEMBER:
                return None
            if members[0].file_size > MAX_DOCUMENT_BYTES:
                return None
            with archive.open(members[0]) as member:
                content = member.read(MAX_DOCUMENT_BYTES + 1)
    except (zipfile.BadZipFile, OSError, EOFError, RuntimeError, NotImplementedError, zlib.error):
        return None
    return content if len(content) <= MAX_DOCUMENT_BYTES else None


def same_package(current: bytes, expected: bytes) -> bool:
    """Whether ``current`` is ``expected``, or an archive of the same document.json
    that another zlib compressed differently."""
    if current == expected:
        return True
    held, wanted = package_document(current), package_document(expected)
    return held is not None and held == wanted
