"""A strict YAML reader for architecture declaration files.

People review architecture files and the sync publishes them, so the YAML they may
use is the part that maps one to one onto JSON: mappings with string keys, lists,
strings, integers, floats, ``true``, ``false`` and ``null``, in one document.
Everything else YAML offers is refused rather than interpreted:

- anchors and aliases, which can expand a small file into a very large document
  and make a value depend on text elsewhere in the file;
- explicit tags, the standard ones (``!!binary``, ``!!set``, ``!!timestamp``)
  included, since they build values JSON has no form for;
- duplicate keys at any depth, which YAML would resolve to the last one;
- keys that are not strings, and more than one document per file.

PyYAML resolves plain scalars by YAML 1.1 rules; here they resolve as JSON would.
``yes``, ``no``, ``on`` and ``off`` stay strings, as do unquoted dates such as
``2026-12-31``, sexagesimal numbers like ``1:30``, ``0x1F``, ``0o17``, ``1_000``,
``.inf`` and ``.nan``. A merge key (``<<``) is a plain key, which the closed
declaration schemas then reject.
"""

import re
from typing import Any, Dict, Hashable, List, Pattern, Set, Tuple

import yaml
from yaml.events import AliasEvent, CollectionStartEvent, NodeEvent, ScalarEvent
from yaml.nodes import MappingNode, Node, ScalarNode
from yaml.reader import ReaderError

_NULL_TAG = "tag:yaml.org,2002:null"
_STR_TAG = "tag:yaml.org,2002:str"
# JSON's literals and number grammar, without the leading "+" JSON does not allow.
_STRICT_RESOLVERS: Tuple[Tuple[str, Pattern[str], str], ...] = (
    ("tag:yaml.org,2002:bool", re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"), "tTfF"),
    ("tag:yaml.org,2002:int", re.compile(r"^-?(?:0|[1-9][0-9]*)$"), "-0123456789"),
    (
        "tag:yaml.org,2002:float",
        re.compile(r"^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+(?:[eE][-+]?[0-9]+)?|[eE][-+]?[0-9]+)$"),
        "-0123456789",
    ),
)

_Resolvers = Dict[Any, List[Tuple[str, Pattern[str]]]]


class StrictYamlError(ValueError):
    """The text is not YAML, or uses YAML beyond what JSON can express."""


def _position(event_or_node: object) -> str:
    mark: object = getattr(event_or_node, "start_mark", None)
    line: object = getattr(mark, "line", None)
    column: object = getattr(mark, "column", None)
    if isinstance(line, int) and isinstance(column, int):
        return f"line {line + 1}, column {column + 1}"
    return "an unknown position"


def _strict_resolvers() -> _Resolvers:
    """SafeLoader's implicit resolvers with only null kept, plus JSON's bool, int and
    float. YAML 1.1's bool, int, float, timestamp, merge, value and "yaml" go."""
    inherited: _Resolvers = yaml.SafeLoader.yaml_implicit_resolvers
    resolvers: _Resolvers = {
        first: [(tag, regexp) for tag, regexp in entries if tag == _NULL_TAG]
        for first, entries in inherited.items()
    }
    for tag, regexp, first_characters in _STRICT_RESOLVERS:
        for first in first_characters:
            resolvers.setdefault(first, []).append((tag, regexp))
    return resolvers


class StrictArchitectureYamlLoader(yaml.SafeLoader):
    """SafeLoader limited to JSON's data model; see the module docstring."""

    yaml_implicit_resolvers = _strict_resolvers()

    def compose_node(self, parent: Node | None, index: Node | int | None) -> Node:
        # check_event reads the next event into current_event without consuming it.
        if self.check_event(NodeEvent):
            event: object = self.current_event
            if isinstance(event, AliasEvent):
                raise StrictYamlError(f"YAML aliases are not allowed ({_position(event)}).")
            if isinstance(event, NodeEvent) and event.anchor is not None:
                raise StrictYamlError(f"YAML anchors are not allowed ({_position(event)}).")
            if isinstance(event, (ScalarEvent, CollectionStartEvent)) and event.tag is not None:
                raise StrictYamlError(f"YAML tags are not allowed ({_position(event)}).")
        return super().compose_node(parent, index)

    def construct_mapping(self, node: MappingNode, deep: bool = False) -> Dict[Hashable, Any]:
        """Refuses non-string and duplicate keys, then builds the mapping. Tags are
        refused while composing, so a key resolved as a string is a string."""
        seen: Set[str] = set()
        pairs: List[Tuple[Node, Node]] = node.value
        for key_node, _ in pairs:
            if not isinstance(key_node, ScalarNode) or key_node.tag != _STR_TAG:
                raise StrictYamlError(
                    f"Mapping keys must be strings; quote the key ({_position(key_node)})."
                )
            key: str = key_node.value
            if key in seen:
                raise StrictYamlError(f"Duplicate key {key!r} ({_position(key_node)}).")
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


def _describe(error: yaml.MarkedYAMLError) -> str:
    message = "; ".join(part for part in (error.context, error.problem) if part)
    mark = error.problem_mark or error.context_mark
    if mark is None:
        return message or "invalid YAML"
    return f"{message or 'invalid YAML'} (line {mark.line + 1}, column {mark.column + 1})"


def load_yaml_document(text: str) -> Any:
    """The single document ``text`` holds, as JSON values; None for an empty one.

    Raises StrictYamlError for invalid YAML and for anything JSON cannot express.
    Messages give the line and column but never quote the text.
    """
    try:
        loader = StrictArchitectureYamlLoader(text)
    except ReaderError as error:
        raise StrictYamlError(_reader_problem(error)) from error
    try:
        document: Any = loader.get_single_data()
        return document
    except ReaderError as error:
        raise StrictYamlError(_reader_problem(error)) from error
    except yaml.MarkedYAMLError as error:
        raise StrictYamlError(_describe(error)) from error
    except yaml.YAMLError as error:
        raise StrictYamlError(f"invalid YAML ({type(error).__name__})") from error
    except RecursionError as error:
        raise StrictYamlError("YAML is nested too deeply.") from error
    finally:
        loader.dispose()


def _reader_problem(error: ReaderError) -> str:
    return f"{error.reason} (character {error.position + 1})"
